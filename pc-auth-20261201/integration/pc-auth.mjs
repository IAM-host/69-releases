// Companion verifier, NOT connected to the deployed EUNORA Worker.
// The caller MUST validate the Firebase ID token before constructing identity.
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
export const DOMAIN = 'EUNORA-PC-AUTH-V1\n';
export const HEADER_CHALLENGE = 'X-Eunora-PC-Challenge';
export const HEADER_SIGNATURE = 'X-Eunora-PC-Signature';
const FIELDS = ['v', 'aud', 'origin', 'uid', 'keyId', 'deviceEpoch', 'tokenHash', 'method', 'path', 'bodyHash', 'nonce', 'iat', 'exp'];
const MAX_BODY = 1024 * 1024;

export class PcAuthError extends Error {
  constructor(code, status = 403) { super(code); this.name = 'PcAuthError'; this.code = code; this.status = status; }
}
function reject(code, status) { throw new PcAuthError(code, status); }
export function base64url(bytes) {
  let raw = '';
  for (const byte of new Uint8Array(bytes)) raw += String.fromCharCode(byte);
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
export function decode64(value, exactLength) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) reject('invalid_encoding');
  let raw;
  try { raw = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4)); }
  catch { reject('invalid_encoding'); }
  const bytes = Uint8Array.from(raw, char => char.charCodeAt(0));
  if (base64url(bytes) !== value || (exactLength !== undefined && bytes.length !== exactLength)) reject('invalid_encoding');
  return bytes;
}
export async function sha256hex(bytes) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), byte => byte.toString(16).padStart(2, '0')).join('');
}
export function signingBytes(payload) { return encoder.encode(DOMAIN + payload); }
export async function keyThumbprint(jwk) {
  validateJwk(jwk);
  const value = JSON.stringify({ e: jwk.e, kty: 'RSA', n: jwk.n });
  return base64url(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
}
function validateJwk(jwk) {
  if (!jwk || jwk.kty !== 'RSA' || jwk.e !== 'AQAB' ||
      (Object.hasOwn(jwk, 'alg') && jwk.alg !== 'RS256') || (Object.hasOwn(jwk, 'use') && jwk.use !== 'sig') ||
      Object.keys(jwk).some(key => !['kty', 'n', 'e', 'alg', 'use'].includes(key))) reject('invalid_device_key');
  const modulus = decode64(jwk.n, 256);
  if ((modulus[0] & 0x80) === 0) reject('invalid_device_key');
}
function requireConfig(config) {
  if (!config || config.audience !== 'https://eunora-worker.eunora.workers.dev' || config.origin !== 'https://eunora-host.web.app' ||
      typeof config.adminUid !== 'string' || !config.adminUid || config.adminUid.length > 128 || typeof config.isProtectedTarget !== 'function') reject('pc_auth_not_configured', 503);
}
function requireIdentity(config, identity) {
  if (!identity || identity.uid !== config.adminUid || typeof identity.token !== 'string' || identity.token.length < 1 || identity.token.length > 16384) reject('admin_required');
}
function requireIntent(config, method, path) {
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || typeof path !== 'string' || path.length > 2048 || !path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]|[#\\]/.test(path)) reject('invalid_request_target');
  let parsed;
  try { parsed = new URL(path, config.audience); } catch { reject('invalid_request_target'); }
  if (parsed.origin !== config.audience || parsed.pathname + parsed.search !== path) reject('invalid_request_target');
  if (config.isProtectedTarget({ method, path, pathname: parsed.pathname }) !== true) reject('unsupported_request_target');
}
function requireBody(bytes, method) {
  if (!(bytes instanceof Uint8Array) || bytes.length > MAX_BODY || (method === 'GET' && bytes.length !== 0)) reject('invalid_request_body', 413);
}
function requireChallenge(config, object, now) {
  if (!object || Array.isArray(object) || Object.keys(object).length !== FIELDS.length || FIELDS.some(field => !Object.hasOwn(object, field)) || Object.keys(object).some(field => !FIELDS.includes(field))) reject('invalid_challenge');
  if (object.v !== 1 || object.aud !== config.audience || object.origin !== config.origin || object.uid !== config.adminUid ||
      !Number.isSafeInteger(object.deviceEpoch) || object.deviceEpoch < 1 || !/^[a-f0-9]{64}$/.test(object.tokenHash) || !/^[a-f0-9]{64}$/.test(object.bodyHash)) reject('invalid_challenge');
  decode64(object.keyId, 32); decode64(object.nonce, 32);
  if (!Number.isSafeInteger(object.iat) || !Number.isSafeInteger(object.exp) || object.exp <= object.iat || object.exp - object.iat > 120 || object.iat > now + 30 || object.exp <= now) reject('expired_challenge');
  requireIntent(config, object.method, object.path);
}
function requireDevice(device, epoch) {
  if (!device || !Number.isSafeInteger(device.epoch) || device.epoch < 1 || (epoch !== undefined && epoch !== device.epoch)) reject('device_not_approved');
  validateJwk(device.jwk);
}
export async function issueChallenge({ config, identity, keyId, method, path, bodyBytes, store, now = Math.floor(Date.now() / 1000) }) {
  requireConfig(config); requireIdentity(config, identity); requireIntent(config, method, path); requireBody(bodyBytes, method);
  decode64(keyId, 32);
  const device = await store.getActiveDevice(identity.uid, keyId);
  requireDevice(device);
  if (await keyThumbprint(device.jwk) !== keyId) reject('invalid_device_key');
  const challenge = {
    v: 1, aud: config.audience, origin: config.origin, uid: identity.uid, keyId, deviceEpoch: device.epoch,
    tokenHash: await sha256hex(encoder.encode(identity.token)), method, path,
    bodyHash: await sha256hex(bodyBytes), nonce: base64url(crypto.getRandomValues(new Uint8Array(32))), iat: now, exp: now + 60,
  };
  const payload = base64url(encoder.encode(JSON.stringify(challenge)));
  const inserted = await store.insertNonce({ nonce: challenge.nonce, uid: identity.uid, keyId, deviceEpoch: device.epoch, payloadHash: await sha256hex(signingBytes(payload)), issuedAt: now, expiresAt: challenge.exp });
  if (inserted !== true) reject('challenge_not_issued', 409);
  return { v: 1, payload };
}
async function readBody(request) {
  const rawLength = request.headers.get('content-length');
  if (rawLength && (!/^\d+$/.test(rawLength) || Number(rawLength) > MAX_BODY)) reject('invalid_request_body', 413);
  if (!request.body) return new Uint8Array();
  const reader = request.clone().body.getReader();
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      // clone() tees the body; awaiting cancellation here can wait forever for
      // the unconsumed original branch. Reject promptly and cancel asynchronously.
      if (total > MAX_BODY) { reader.cancel().catch(() => {}); reject('invalid_request_body', 413); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const result = new Uint8Array(total); let offset = 0;
  for (const value of chunks) { result.set(value, offset); offset += value.length; }
  return result;
}
export async function verifyRequest({ config, identity, request, store, now = Math.floor(Date.now() / 1000) }) {
  requireConfig(config); requireIdentity(config, identity);
  const url = new URL(request.url);
  if (url.origin !== config.audience || request.headers.get('origin') !== config.origin || request.headers.get('authorization') !== 'Bearer ' + identity.token) reject('invalid_request_context');
  const path = url.pathname + url.search;
  requireIntent(config, request.method, path);
  const payload = request.headers.get(HEADER_CHALLENGE);
  const signatureText = request.headers.get(HEADER_SIGNATURE);
  if (!payload || payload.length > 8192 || !signatureText || signatureText.length > 512) reject('missing_pc_proof');
  let challenge;
  try { challenge = JSON.parse(decoder.decode(decode64(payload))); } catch { reject('invalid_challenge'); }
  requireChallenge(config, challenge, now);
  const bodyBytes = await readBody(request);
  requireBody(bodyBytes, request.method);
  // The reference API accepts JSON bodies only. These unsigned headers must not
  // change how the same signed bytes are interpreted or which route is called.
  if (request.headers.has('x-http-method-override') || request.headers.has('x-method-override')) reject('unsupported_request_headers');
  if (bodyBytes.length > 0 && !['application/json', 'application/json; charset=utf-8'].includes((request.headers.get('content-type') || '').toLowerCase())) reject('unsupported_content_type');
  if (challenge.method !== request.method || challenge.path !== path || challenge.tokenHash !== await sha256hex(encoder.encode(identity.token)) || challenge.bodyHash !== await sha256hex(bodyBytes)) reject('request_binding_mismatch');
  const device = await store.getActiveDevice(identity.uid, challenge.keyId);
  requireDevice(device, challenge.deviceEpoch);
  if (await keyThumbprint(device.jwk) !== challenge.keyId) reject('invalid_device_key');
  let valid = false;
  try {
    const key = await crypto.subtle.importKey('jwk', device.jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode64(signatureText, 256), signingBytes(payload));
  } catch { reject('invalid_pc_signature'); }
  if (!valid) reject('invalid_pc_signature');
  const consumed = await store.consumeNonce({ nonce: challenge.nonce, uid: identity.uid, keyId: challenge.keyId, deviceEpoch: challenge.deviceEpoch, payloadHash: await sha256hex(signingBytes(payload)), now });
  if (consumed !== true) reject('challenge_used_or_revoked', 409);
  return { uid: identity.uid, keyId: challenge.keyId, deviceEpoch: challenge.deviceEpoch };
}

// CORS is browser isolation, never a replacement for Firebase + PC proof checks.
export function corsHeaders(origin) {
  if (origin !== 'https://eunora-host.web.app') return {};
  return {
    'Access-Control-Allow-Origin': origin, 'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Eunora-PC-Challenge, X-Eunora-PC-Signature',
    'Access-Control-Max-Age': '600',
  };
}
