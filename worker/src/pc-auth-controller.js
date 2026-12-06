/* EUNORA PC authentication, production-ready staged rollout.
 * All new /admin/pc-auth/firestore requests are ALWAYS protected.
 * Existing privileged routes are protected when PC_AUTH_ENFORCE === 'true'.
 * Firebase UID signature and one-time TPM signature are both mandatory.
 */
import { handleTrayStatus } from './pc-auth-tray-status.js';
import { verifyFirebaseAdmin } from './official-updates.js';
import { isWebAdminUid } from './admin-web-identity.js';
import { PcAuthError, issueChallenge, issueChallengeHash, verifyRequest, corsHeaders } from './pc-auth.mjs';
import { D1PcAuthStore } from './pc-auth-d1.js';
import { handleAdminFirestore } from './pc-auth-firestore.js';

const WORKER_ORIGIN = 'https://eunora-worker.eunora.workers.dev';
const SITE_ORIGIN = 'https://eunora-host.web.app';
const MAX_JSON = 1_398_200;
const METHODS = Object.freeze({
  '/admin/pc-auth/probe': ['POST'],
  '/admin/pc-auth/firestore': ['POST'],
  '/official/link/issue': ['POST'],
  '/official/admin/devices': ['GET'],
  '/official/admin/devices/approve': ['POST'],
  '/official/admin/devices/reject': ['POST'],
  '/official/admin/devices/revoke': ['POST'],
  '/official/push/dispatch': ['POST'],
  '/official/admin/releases': ['GET', 'POST'],
  '/eunora/admin/releases': ['GET', 'POST'],
});

export function isPrivilegedTarget({method, path, pathname}) {
  if (!METHODS[pathname]?.includes(method)) return false;
  if (!['/official/admin/releases', '/eunora/admin/releases'].includes(pathname) || method !== 'POST') {
    return path === pathname;
  }
  // Version metadata headers are committed in the signed URL query.
  const q = path.slice(pathname.length);
  if (!q.startsWith('?')) return false;
  const query = new URLSearchParams(q.slice(1));
  const fields = pathname === '/eunora/admin/releases' ? ['pc_vc', 'pc_vn', 'pc_fn'] : ['pc_vc', 'pc_vn'];
  return query.size === fields.length && fields.every(k => query.has(k)) &&
    /^\d{1,10}$/.test(query.get('pc_vc') || '') && /^\d+(?:\.\d+){1,3}$/.test(query.get('pc_vn') || '') &&
    (pathname !== '/eunora/admin/releases' || (query.get('pc_fn') || '').length <= 250);
}
export function isPrivilegedRoute(pathname) { return Object.hasOwn(METHODS, pathname); }
function output(payload, status, origin) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin)},
  });
}
function tokenFromRequest(request) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7);
  return token.length <= 16384 && /^[A-Za-z0-9_.-]+$/.test(token) ? token : null;
}
function uidFromVerifiedToken(token) {
  try {
    const segment = token.split('.')[1];
    const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
    const data = JSON.parse(atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '=')));
    return typeof data.sub === 'string' ? data.sub : null;
  } catch { return null; }
}
function configuration(uid) {
  return {audience: WORKER_ORIGIN, origin: SITE_ORIGIN, adminUid: uid, isProtectedTarget: isPrivilegedTarget};
}
function decodeBytes(value) {
  if (typeof value !== 'string' || value.length > 1398104 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new PcAuthError('invalid_body_encoding', 400);
  }
  let raw;
  try { raw = atob(value); } catch { throw new PcAuthError('invalid_body_encoding', 400); }
  if (raw.length > 1024*1024) throw new PcAuthError('invalid_request_body', 413);
  return Uint8Array.from(raw, ch => ch.charCodeAt(0));
}
async function parseJSON(request) {
  const type = (request.headers.get('Content-Type') || '').toLowerCase();
  if (!['application/json', 'application/json; charset=utf-8'].includes(type)) throw new PcAuthError('invalid_content_type', 415);
  const size = Number(request.headers.get('Content-Length') || 0);
  if (size > MAX_JSON) throw new PcAuthError('request_too_large', 413);
  if (!request.body) throw new PcAuthError('invalid_json', 400);
  const reader = request.body.getReader();
  const parts = []; let total = 0;
  try {
    while (true) {
      const {value, done} = await reader.read(); if (done) break;
      total += value.length;
      if (total > MAX_JSON) { reader.cancel().catch(() => {}); throw new PcAuthError('request_too_large', 413); }
      parts.push(value);
    }
  } finally { reader.releaseLock(); }
  const data = new Uint8Array(total); let offset = 0;
  for (const part of parts) { data.set(part, offset); offset += part.length; }
  let parsed;
  try { parsed = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(data)); }
  catch { throw new PcAuthError('invalid_json', 400); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new PcAuthError('invalid_json', 400);
  return parsed;
}
async function identityFor(request, env) {
  const token = tokenFromRequest(request);
  if (!token || !await verifyFirebaseAdmin(request, env)) throw new PcAuthError('admin_required');
  const uid = uidFromVerifiedToken(token);
  if (!uid || !isWebAdminUid(uid, env)) throw new PcAuthError('admin_required');
  if (!env.PC_AUTH_DB) throw new PcAuthError('pc_auth_not_configured', 503);
  return { uid, token };
}
function verifyOrigin(request) {
  if (request.headers.get('Origin') !== SITE_ORIGIN) throw new PcAuthError('origin_not_allowed');
}

export function pcPreflight(request) {
  const origin = request.headers.get('Origin');
  const method = request.headers.get('Access-Control-Request-Method');
  const url = new URL(request.url);
  if (origin !== SITE_ORIGIN || !METHODS[url.pathname]?.includes(method)) {
    return output({ok:false,error:'origin_not_allowed'},403,origin);
  }
  return new Response(null, {status:204,headers:{'Cache-Control':'no-store',...corsHeaders(origin)}});
}

// Called by the outer router before invoking an existing administrator API.
// This function ALWAYS fails closed: a missing D1 binding or token is a denial.
export async function requirePrivilegedPc(request,env) {
  const origin = request.headers.get('Origin') || '';
  try {
    verifyOrigin(request);
    const identity = await identityFor(request,env);
    const config = configuration(identity.uid);
    const verified = await verifyRequest({config,identity,request,store:new D1PcAuthStore(env.PC_AUTH_DB)});
    return {ok:true,uid:verified.uid,keyId:verified.keyId};
  } catch (error) {
    if (error instanceof PcAuthError) return {ok:false,response:output({ok:false,error:error.code},error.status,origin)};
    console.error('pc_auth_failure',error?.name||'Error');
    return {ok:false,response:output({ok:false,error:'pc_auth_unavailable'},503,origin)};
  }
}

export async function handlePcAuthRequest(request, env, getAccessToken) {
  const pathname = new URL(request.url).pathname;
  if (pathname === '/admin/pc-auth/tray-status') return handleTrayStatus(request, env);
  const origin = request.headers.get('Origin') || '';
  if (!['/admin/pc-auth/challenge', '/admin/pc-auth/probe', '/admin/pc-auth/firestore'].includes(pathname))
    return output({ok:false,error:'not_found'},404,origin);
  if (origin !== SITE_ORIGIN) return output({ok:false,error:'origin_not_allowed'},403,origin);
  if (request.method === 'OPTIONS') return pcPreflightForInternal(request);
  if (request.method !== 'POST') return output({ok:false,error:'method_not_allowed'},405,origin);
  try {
    const identity = await identityFor(request,env);
    const config = configuration(identity.uid);
    const store = new D1PcAuthStore(env.PC_AUTH_DB);
    if (pathname === '/admin/pc-auth/challenge') {
      const body = await parseJSON(request);
      const keys = Object.keys(body);
      if (keys.length !== 4 || !['keyId','method','path'].every(k => Object.hasOwn(body,k)) ||
          (Object.hasOwn(body,'bodyBase64') === Object.hasOwn(body,'bodyHash'))) {
        throw new PcAuthError('invalid_challenge_request',400);
      }
      const common = {config,identity,keyId:body.keyId,method:body.method,path:body.path,store};
      return output(Object.hasOwn(body,'bodyHash')
        ? await issueChallengeHash({...common,bodyHash:body.bodyHash})
        : await issueChallenge({...common,bodyBytes:decodeBytes(body.bodyBase64)}),200,origin);
    }
    const verified = await verifyRequest({config,identity,request,store});
    if (pathname === '/admin/pc-auth/probe') return output({ok:true,authenticated:true,workerEnforcement:env.PC_AUTH_ENFORCE==='true'},200,origin);
    return await handleAdminFirestore(request,env,getAccessToken,origin,verified.uid);
  } catch (error) {
    if (error instanceof PcAuthError) return output({ok:false,error:error.code},error.status,origin);
    console.error('pc_auth_failure',error?.name||'Error');
    return output({ok:false,error:'pc_auth_unavailable'},503,origin);
  }
}
function pcPreflightForInternal(request) {
  if (request.headers.get('Access-Control-Request-Method') !== 'POST')
    return output({ok:false,error:'method_not_allowed'},405,request.headers.get('Origin'));
  return new Response(null,{status:204,headers:{'Cache-Control':'no-store',...corsHeaders(request.headers.get('Origin'))}});
}
