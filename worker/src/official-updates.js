import { isWebAdminUid } from "./admin-web-identity.js";
/** EUNORA OFFICIAL release management (independent of the existing EUNORA app). 
 * ADMIN: verified Firebase JWT + fixed UID, GitHub fine-grained PAT as Wrangler secret.
 * PUBLIC: version metadata only. APK assets are public GitHub releases.
 */
const LATEST_KEY = "official_update_latest_v1";
const PROJECT_ID = "eunora-host";
let jwksCache = null;
let jwksUntil = 0;

const json = (obj, status=200, headers={}) => new Response(JSON.stringify(obj), {
  status, headers: { "Content-Type":"application/json; charset=utf-8", "Cache-Control":"no-store", ...headers }
});
export function adminCors(response, request, env) {
  const h = new Headers(response.headers);
  const origin = request.headers.get("Origin");
  if (origin && origin === env.OFFICIAL_ADMIN_ORIGIN) {
    h.set("Access-Control-Allow-Origin", origin);
    h.set("Vary", "Origin");
    h.set("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    h.set("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Version-Code,X-Version-Name,X-APK-File-Name,X-Eunora-PC-Challenge,X-Eunora-PC-Signature");
  }
  return new Response(response.body, { status:response.status, headers:h });
}
function decode64url(s) {
  const b64 = s.replace(/-/g,"+").replace(/_/g,"/");
  const str = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
  return Uint8Array.from(str, c => c.charCodeAt(0));
}
export async function verifyFirebaseAdmin(req, env) {
  if (!env.OFFICIAL_ADMIN_UID) throw new Error("OFFICIAL_ADMIN_UID not configured");
  const header = req.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return false;
  const token = header.slice(7);
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  let jwtHeader, claims;
  try {
    jwtHeader = JSON.parse(new TextDecoder().decode(decode64url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(decode64url(parts[1])));
  } catch { return false; }
  const now = Math.floor(Date.now() / 1000);
  if (jwtHeader.alg !== "RS256" || !jwtHeader.kid ||
      claims.aud !== PROJECT_ID || claims.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
      typeof claims.sub !== "string" || !claims.sub || !isWebAdminUid(claims.sub, env) ||
      !(claims.exp > now) || !(claims.iat <= now) || !(claims.auth_time <= now)) return false;
  if (!jwksCache || Date.now() > jwksUntil) {
    const res = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
    if (!res.ok) throw new Error("Cannot fetch Firebase signing keys");
    jwksCache = await res.json();
    const maxAge = Number((res.headers.get("Cache-Control") || "").match(/max-age=(\d+)/)?.[1] || 1800);
    jwksUntil = Date.now() + Math.min(maxAge, 3600) * 1000;
  }
  const jwk = jwksCache.keys.find(x => x.kid === jwtHeader.kid && x.kty === "RSA");
  if (!jwk) { jwksUntil = 0; return false; }
  const key = await crypto.subtle.importKey("jwk", jwk, { name:"RSASSA-PKCS1-v1_5", hash:"SHA-256" }, false, ["verify"]);
  const signature = decode64url(parts[2]);
  const message = new TextEncoder().encode(parts[0] + "." + parts[1]);
  return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, message);
}
function githubHeaders(env, contentType) {
  return { Authorization: `Bearer ${env.OFFICIAL_GITHUB_TOKEN}`,
    Accept:"application/vnd.github+json", "User-Agent":"EUNORA-OFFICIAL-Release-Manager",
    "X-GitHub-Api-Version":"2022-11-28", ...(contentType?{"Content-Type":contentType}:{}) };
}
async function githubJson(env, url, method, payload) {
  const res = await fetch(url, { method, headers:githubHeaders(env,"application/json"), body: JSON.stringify(payload) });
  const text = await res.text();
  let data = {}; try { data=JSON.parse(text); } catch {}
  if (!res.ok) throw new Error(`GitHub ${res.status}: ${data.message || text.slice(0,200)}`);
  return data;
}
async function publishRelease(req, env) {
  const repo = String(env.OFFICIAL_GITHUB_REPO || "");
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !env.OFFICIAL_GITHUB_TOKEN) {
    return json({ ok:false, error:"Worker GitHub settings are missing" }, 503);
  }
  const code = Number(req.headers.get("X-Version-Code"));
  const name = (req.headers.get("X-Version-Name") || "").trim();
  if (!Number.isSafeInteger(code) || code <= 0 || code > 2147483647 || !/^\d+(?:\.\d+){1,3}$/.test(name)) {
    return json({ ok:false, error:"Invalid versionCode / versionName" }, 400);
  }
  const inputLength = Number(req.headers.get("Content-Length") || 0);
  if (inputLength > 30*1024*1024) return json({ok:false,error:"APK is larger than 30MB"},413);
  const body = await req.arrayBuffer();
  if (body.byteLength < 1024 || body.byteLength > 30*1024*1024) return json({ok:false,error:"APK size must be 1KB–30MB"},400);
  const bytes = new Uint8Array(body);
  if (!(bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04)) {
    return json({ ok:false, error:"File does not look like an APK (ZIP)" },400);
  }
  const last = JSON.parse((await env.SESSIONS.get(LATEST_KEY)) || "null");
  if (last && code <= last.versionCode) return json({ok:false,error:"versionCode must exceed current release"},409);
  const digest = await crypto.subtle.digest("SHA-256", body);
  const sha256 = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,"0")).join("");
  // Create DRAFT first, publish only when the asset has uploaded successfully.
  const base = `https://api.github.com/repos/${repo}`;
  const tag = `official-v${code}`;
  let release;
  try {
    release = await githubJson(env, `${base}/releases`, "POST", {
      tag_name:tag, name:`EUNORA OFFICIAL ${name} (${code})`, draft:true, prerelease:false,
      body:`EUNORA OFFICIAL release v${name} (versionCode ${code}).`
    });
    const assetName = `EUNORAOFFICIAL-${code}.apk`;
    const uploadUrl = `https://uploads.github.com/repos/${repo}/releases/${release.id}/assets?name=${encodeURIComponent(assetName)}`;
    const upload = await fetch(uploadUrl, { method:"POST",
      headers:githubHeaders(env,"application/vnd.android.package-archive"), body });
    const uploadData = await upload.json();
    if (!upload.ok || !uploadData.browser_download_url) throw new Error(`GitHub asset upload failed: ${upload.status}`);
    await githubJson(env, `${base}/releases/${release.id}`, "PATCH", { draft:false });
    const metadata = { ok:true, versionCode:code, versionName:name,
      apkUrl: uploadData.browser_download_url, sha256, publishedAt: new Date().toISOString() };
    await env.SESSIONS.put(LATEST_KEY, JSON.stringify(metadata));
    return json(metadata, 201);
  } catch (error) {
    console.error("OFFICIAL release failure", String(error));
    return json({ ok:false, error: String(error),
      note: release ? "A draft/published release may exist on GitHub; inspect it before retrying." : undefined }, 502);
  }
}
export async function handleOfficialUpdaterRequest(request, env) {
  const url = new URL(request.url);
  if (url.pathname === "/official/version" && request.method === "GET") {
    const value = await env.SESSIONS.get(LATEST_KEY);
    return json(value ? JSON.parse(value) : {ok:true,versionCode:0,versionName:"",apkUrl:"",sha256:""});
  }
  if (url.pathname !== "/official/admin/releases") return json({ok:false,error:"Not found"},404);
  if (request.method === "OPTIONS") return adminCors(new Response(null,{status:204}), request, env);
  if (!(["GET","POST"].includes(request.method))) return adminCors(json({ok:false,error:"Method not allowed"},405),request,env);
  try {
    if (!await verifyFirebaseAdmin(request, env)) return adminCors(json({ok:false,error:"Administrator authentication required"},403),request,env);
    if (request.method === "GET") {
      const value = await env.SESSIONS.get(LATEST_KEY);
      return adminCors(json({ok:true, latest:value?JSON.parse(value):null}),request,env);
    }
    return adminCors(await publishRelease(request, env),request,env);
  } catch (error) {
    console.error("OFFICIAL updater endpoint error", String(error));
    return adminCors(json({ok:false,error:"Update service error"},503),request,env);
  }
}
