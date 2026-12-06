import { isWebAdminUid } from "./admin-web-identity.js";
/** EUNORA OFFICIAL member linking: one-time codes, Firebase custom auth, paid access.
 * Keeps existing EUNORA device/license and Telegram bot endpoints unchanged.
 * Data never trusts a client-submitted member ID after enrollment.
 */
const PROJECT = "eunora-host";
const BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const KEY_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const encoder = new TextEncoder();
let publicKeys = null;
let publicKeysUntil = 0;

const reply = (value, status=200) => new Response(JSON.stringify(value), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
});
function cors(response, req, env) {
  const h = new Headers(response.headers);
  const origin = req.headers.get("Origin");
  if (origin && origin === env.OFFICIAL_ADMIN_ORIGIN) {
    h.set("Access-Control-Allow-Origin", origin);
    h.set("Vary", "Origin");
    h.set("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Eunora-PC-Challenge,X-Eunora-PC-Signature");
    h.set("Access-Control-Allow-Methods", "POST,GET,OPTIONS");
  }
  return new Response(response.body, { status: response.status, headers: h });
}
const fromUrl64 = (x) => Uint8Array.from(atob(x.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(x.length/4)*4,"=")), c=>c.charCodeAt(0));
const url64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const idPart = x => typeof x === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(x);

async function firebaseJwt(req) {
  const header = req.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return null;
  const parts = header.slice(7).split(".");
  if (parts.length !== 3) return null;
  let jwtHeader, claims;
  try {
    jwtHeader = JSON.parse(new TextDecoder().decode(fromUrl64(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(fromUrl64(parts[1])));
  } catch { return null; }
  const now = Math.floor(Date.now()/1000);
  if (jwtHeader.alg !== "RS256" || !jwtHeader.kid ||
      claims.aud !== PROJECT || claims.iss !== `https://securetoken.google.com/${PROJECT}` ||
      !idPart(claims.sub) || !(claims.exp > now) || !(claims.iat <= now) ||
      !(claims.auth_time <= now)) return null;
  if (!publicKeys || Date.now() >= publicKeysUntil) {
    const res = await fetch(KEY_URL);
    if (!res.ok) throw Error("Firebase identity verification unavailable");
    publicKeys = await res.json();
    const maxAge = Number((res.headers.get("Cache-Control") || "").match(/max-age=(\d+)/)?.[1] || 1800);
    publicKeysUntil = Date.now() + Math.min(maxAge,3600)*1000;
  }
  const jwk = publicKeys.keys?.find(k=>k.kid === jwtHeader.kid && k.kty === "RSA");
  if (!jwk) { publicKeysUntil = 0; return null; }
  const key = await crypto.subtle.importKey("jwk", jwk,
    {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,
    fromUrl64(parts[2]),encoder.encode(`${parts[0]}.${parts[1]}`));
  return valid ? claims : null;
}

async function fs(reqToken, url, method="GET", data=null) {
  const res = await fetch(url, {method,headers: {
    Authorization:`Bearer ${reqToken}`,
    ...(data ? {"Content-Type":"application/json"} : {})
  },...(data ? {body:JSON.stringify(data)} : {})});
  if (res.status === 404) return null;
  if (!res.ok) throw Error(`Firestore ${method} failed (${res.status})`);
  return await res.json();
}
const docUrl = (c,id) => `${BASE}/${c}/${encodeURIComponent(id)}`;
const val = (f,k) => f?.[k]?.stringValue || "";
const iso = (f,k) => f?.[k]?.timestampValue || "";
async function memberPaid(token,id) {
  const d = await fs(token,docUrl("members",id));
  if (!d) return null;
  const f=d.fields || {};
  const until=Date.parse(iso(f,"expiresAt"));
  if (val(f,"status") !== "paid" || !Number.isFinite(until) || until <= Date.now() ||
      (val(f,"product") && val(f,"product") !== "eunora")) return null;
  return d;
}
const codeAlphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function createCode() {
  const bytes=crypto.getRandomValues(new Uint8Array(20));
  return Array.from(bytes.slice(0,16),b=>codeAlphabet[b%codeAlphabet.length]).join("").replace(/(.{4})/g,"$1-").replace(/-$/ ,"");
}
const cleanCode = c => String(c||"").toUpperCase().replace(/[^A-Z0-9]/g,"");
async function codeHash(code) { return url64(await crypto.subtle.digest("SHA-256",encoder.encode(code))); }
function keyFromEnv(env) {
  const pem=atob(env.FIREBASE_PRIVATE_KEY||"");
  const b64=pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\\n|\n|\r|\s/g,"");
  return fromUrl64(b64.replace(/\+/g,"-").replace(/\//g,"_").replace(/=/g,""));
}
async function firebaseCustomToken(env,uid,memberId=null,extraClaims=null) {
  if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) throw Error("Firebase signing secrets missing");
  const now=Math.floor(Date.now()/1000);
  const header=url64(encoder.encode(JSON.stringify({alg:"RS256",typ:"JWT"})));
  const payload=url64(encoder.encode(JSON.stringify({
    iss:env.FIREBASE_CLIENT_EMAIL, sub:env.FIREBASE_CLIENT_EMAIL,
    aud:"https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
    iat:now,exp:now+3600,uid,claims:extraClaims || {memberId}
  })));
  const key=await crypto.subtle.importKey("pkcs8",keyFromEnv(env),
    {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  return `${header}.${payload}.${url64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,encoder.encode(`${header}.${payload}`)))}`;
}

async function issue(req,env,getAccessToken) {
  const claims=await firebaseJwt(req);
  if (!claims || !isWebAdminUid(claims.sub, env)) {
    return reply({ok:false,error:"관리자 인증이 필요합니다."},403);
  }
  const body=await req.json();
  const id=String(body.memberId||"");
  if (!idPart(id)) return reply({ok:false,error:"회원 정보가 올바르지 않습니다."},400);
  const token=await getAccessToken(env);
  if (!await memberPaid(token,id)) return reply({ok:false,error:"현재 이용 중인 EUNORA 회원만 연결할 수 있습니다."},403);
  const code=createCode(), hash=await codeHash(cleanCode(code));
  const expires=new Date(Date.now()+10*60*1000).toISOString();
  const now=new Date().toISOString();
  await fs(token,`${BASE}/official_link_codes?documentId=${encodeURIComponent(hash)}`,"POST",{
    fields:{memberId:{stringValue:id}, used:{booleanValue:false},
      expiresAt:{timestampValue:expires},createdAt:{timestampValue:now}}
  });
  return reply({ok:true,code,expiresAt:expires});
}

async function redeem(req,env,getAccessToken) {
  const body=await req.json();
  const code=cleanCode(body.code);
  if (!/^[A-Z2-9]{16}$/.test(code)) return reply({ok:false,error:"연결 코드를 확인하세요."},400);
  const token=await getAccessToken(env);
  // The shared administrator code is verified ONLY on the server.
  const enteredHash=await codeHash(code);
  await checkRedemptionLimit(req,token);
  if (env.OFFICIAL_ADMIN_CODE_HASH && safeEqual(enteredHash,env.OFFICIAL_ADMIN_CODE_HASH)) {
    return startAdminEnrollment(req,env,token,String(body.deviceLabel||""));
  }
  const d=await fs(token,docUrl("official_link_codes",enteredHash));
  if (!d || d.fields?.used?.booleanValue !== false || Date.parse(iso(d.fields,"expiresAt")) <= Date.now()) {
    await recordBadCode(req,token);
    return reply({ok:false,error:"연결 코드가 만료되었거나 이미 사용되었습니다."},400);
  }
  const memberId=val(d.fields,"memberId");
  if (!idPart(memberId) || !await memberPaid(token,memberId))
    return reply({ok:false,error:"현재 이용 중인 회원만 연결할 수 있습니다."},403);
  const uid="of_"+url64(crypto.getRandomValues(new Uint8Array(24)));
  const customToken=await firebaseCustomToken(env,uid,memberId);
  const now=new Date().toISOString();
  const id=await codeHash(code);
  // Firestore commit is atomic. updateTime precondition makes the code single-use.
  await fs(token,`${BASE}:commit`,"POST",{
    writes:[
      {update:{name:`projects/${PROJECT}/databases/(default)/documents/official_link_codes/${id}`,
        fields:{used:{booleanValue:true}, usedAt:{timestampValue:now}}},
        updateMask:{fieldPaths:["used","usedAt"]},currentDocument:{updateTime:d.updateTime}},
      {update:{name:`projects/${PROJECT}/databases/(default)/documents/official_accounts/${uid}`,
        fields:{memberId:{stringValue:memberId},createdAt:{timestampValue:now}}},currentDocument:{exists:false}},
      {update:{name:`projects/${PROJECT}/databases/(default)/documents/official_member_links/${memberId}`,
        fields:{uid:{stringValue:uid},updatedAt:{timestampValue:now}}},
        updateMask:{fieldPaths:["uid","updatedAt"]}}
    ]
  });
  return reply({ok:true,customToken});
}

async function session(req,env,getAccessToken) {
  const user=await firebaseJwt(req);
  if (!user || user.firebase?.sign_in_provider !== "custom") return reply({ok:false,allowed:false,error:"기기 연결이 필요합니다."},401);
  const token=await getAccessToken(env);
  if (user.role === "official_admin") {
    const device=await fs(token,docUrl("official_admin_devices",user.sub));
    if (val(device?.fields,"status") === "active")
      return reply({ok:true,allowed:true,status:"admin",role:"admin",memberId:`official_admin_${user.sub}`});
    return reply({ok:true,allowed:false,status:"unlinked"});
  }
  const account=await fs(token,docUrl("official_accounts",user.sub));
  const memberId=val(account?.fields,"memberId");
  if (!idPart(memberId) || memberId !== user.memberId) return reply({ok:true,allowed:false,status:"unlinked"});
  const link=await fs(token,docUrl("official_member_links",memberId));
  if (val(link?.fields,"uid") !== user.sub) return reply({ok:true,allowed:false,status:"unlinked"});
  const member=await fs(token,docUrl("members",memberId));
  if (!member) return reply({ok:true,allowed:false,status:"blocked"});
  const status=val(member.fields,"status");
  const until=Date.parse(iso(member.fields,"expiresAt"));
  const allowed=status==="paid" && Number.isFinite(until) && until>Date.now() &&
    (!val(member.fields,"product") || val(member.fields,"product")==="eunora");
  return reply({ok:true,allowed,status:allowed?"paid":status||"blocked",memberId:allowed?memberId:undefined});
}

export async function handleOfficialLink(req,env,getAccessToken) {
  const path=new URL(req.url).pathname;
  if (req.method==="OPTIONS") return cors(new Response(null,{status:204}),req,env);
  if (req.method!=="POST" && !(req.method==="GET" && ["/official/session","/official/admin/devices"].includes(path)))
    return cors(reply({ok:false,error:"허용되지 않은 요청입니다."},405),req,env);
  try {
    const res=path==="/official/link/issue" ? await issue(req,env,getAccessToken) :
      path==="/official/link/redeem" ? await redeem(req,env,getAccessToken) :
      path==="/official/session" ? await session(req,env,getAccessToken) :
      path==="/official/admin/enroll/status" ? await adminPendingStatus(req,env,getAccessToken) :
      path.startsWith("/official/admin/devices") ? await adminDeviceControl(req,env,getAccessToken) : reply({ok:false},404);
    return cors(res,req,env);
  } catch(e) {
    if (e?.response) return cors(e.response,req,env);
    console.error("OFFICIAL linking failed",e?.message||String(e));
    return cors(reply({ok:false,error:"요청을 처리하지 못했습니다."},503),req,env);
  }
}


/* OFFICIAL-only administrator devices: shared code, manual approval and at most two slots.
   These accounts never inherit the administrator WEB privilege. */
function safeEqual(a,b) {
  if (typeof a!=="string" || typeof b!=="string" || a.length!==b.length) return false;
  let mismatch=0;
  for(let i=0;i<a.length;i++) mismatch |= a.charCodeAt(i)^b.charCodeAt(i);
  return mismatch===0;
}
function newId(prefix,n=20) { return prefix+url64(crypto.getRandomValues(new Uint8Array(n))); }
const activeSlotIds=["slot1","slot2"];
const validDeviceLabel=x=>String(x||"Android 기기").replace(/[\x00-\x1f<>]/g,"").slice(0,70);
function fsBody(f){return {fields:f};}
const sval=v=>({stringValue:String(v)});
const tval=v=>({timestampValue:v});
const nowIso=()=>new Date().toISOString();
const fullDoc=(collection,id)=>`projects/${PROJECT}/databases/(default)/documents/${collection}/${id}`;
async function listCollection(token,collection) {
  let docs=[], page="";
  for(let i=0;i<3;i++) {
    const u=`${BASE}/${collection}?pageSize=100`+(page?`&pageToken=${encodeURIComponent(page)}`:"");
    const result=await fs(token,u);
    docs.push(...(result?.documents||[]));
    page=result?.nextPageToken||"";
    if(!page) break;
  }
  return docs;
}
async function slotList(token) {
  return Promise.all(activeSlotIds.map(id=>fs(token,docUrl("official_admin_slots",id))));
}
async function checkRedemptionLimit(req,token) {
  const ip=req.headers.get("CF-Connecting-IP")||"unknown";
  const id=await codeHash("official-rate:"+ip);
  const row=await fs(token,docUrl("official_code_attempts",id));
  const reset=Date.parse(iso(row?.fields,"resetAt"));
  const failures=Number(row?.fields?.failures?.integerValue||0);
  if(Number.isFinite(reset) && reset>Date.now() && failures>=8) {
    const error=reply({ok:false,error:"인증 시도가 너무 많습니다. 잠시 후 다시 시도하세요."},429);
    throw Object.assign(new Error("rate_limited"),{response:error});
  }
}
async function recordBadCode(req,token) {
  const ip=req.headers.get("CF-Connecting-IP")||"unknown";
  const id=await codeHash("official-rate:"+ip);
  const row=await fs(token,docUrl("official_code_attempts",id));
  const reset=Date.parse(iso(row?.fields,"resetAt"));
  const failures=Number(row?.fields?.failures?.integerValue||0);
  const continuing=Number.isFinite(reset) && reset>Date.now();
  const until=continuing ? new Date(reset).toISOString():new Date(Date.now()+15*60*1000).toISOString();
  const f=fsBody({failures:{integerValue:String(continuing?Math.min(100,failures+1):1)},resetAt:tval(until)});
  await fs(token,docUrl("official_code_attempts",id)+"?updateMask.fieldPaths=failures&updateMask.fieldPaths=resetAt","PATCH",f);
}
async function startAdminEnrollment(req,env,token,label) {
  // Authorization by code is NOT authorization to access the application.
  // Someone logged into the original admin website must approve the request.
  const slots=await slotList(token);
  if(slots.every(Boolean)) return reply({ok:false,error:"관리자 기기 2대가 이미 등록되어 있습니다."},409);
  const requestId=newId("pending_",18), secret=newId("",32), uid=newId("oa_",24);
  const createdAt=nowIso(),expiresAt=new Date(Date.now()+30*60*1000).toISOString();
  await fs(token,`${BASE}/official_admin_pending?documentId=${encodeURIComponent(requestId)}`,"POST",fsBody({
    uid:sval(uid), secretHash:sval(await codeHash(secret)), status:sval("pending"),
    deviceLabel:sval(validDeviceLabel(label)),createdAt:tval(createdAt),expiresAt:tval(expiresAt)
  }));
  return reply({ok:true,pendingApproval:true,requestId,requestSecret:secret,expiresAt});
}
async function adminPendingStatus(req,env,getAccessToken) {
  const body=await req.json();
  const id=String(body.requestId||""), secret=String(body.requestSecret||"");
  if(!/^pending_[A-Za-z0-9_-]{24}$/.test(id) || !/^[A-Za-z0-9_-]{40,64}$/.test(secret))
    return reply({ok:false,error:"승인 요청 정보가 올바르지 않습니다."},400);
  const token=await getAccessToken(env);
  const row=await fs(token,docUrl("official_admin_pending",id));
  if(!row || !safeEqual(val(row.fields,"secretHash"),await codeHash(secret)))
    return reply({ok:false,error:"승인 요청을 찾을 수 없습니다."},404);
  const status=val(row.fields,"status");
  if(Date.parse(iso(row.fields,"expiresAt"))<=Date.now())
    return reply({ok:true,status:"expired"});
  if(status!=="approved") return reply({ok:true,status});
  const uid=val(row.fields,"uid");
  const device=await fs(token,docUrl("official_admin_devices",uid));
  if(val(device?.fields,"status")!=="active") return reply({ok:true,status:"revoked"});
  const customToken=await firebaseCustomToken(env,uid,null,{role:"official_admin"});
  return reply({ok:true,status:"approved",customToken});
}
async function adminWebUser(req,env) {
  const claims=await firebaseJwt(req);
  return !!(claims && isWebAdminUid(claims.sub, env));
}
async function adminDeviceControl(req,env,getAccessToken) {
  if(!await adminWebUser(req,env)) return reply({ok:false,error:"관리자 홈페이지 인증이 필요합니다."},403);
  const token=await getAccessToken(env);
  const path=new URL(req.url).pathname;
  if(path==="/official/admin/devices" && req.method==="GET") {
    const [pending,active]=await Promise.all([
      listCollection(token,"official_admin_pending"),listCollection(token,"official_admin_devices")]);
    return reply({ok:true,pending:pending.filter(d=>val(d.fields,"status")==="pending" && Date.parse(iso(d.fields,"expiresAt"))>Date.now()).map(d=>({
      requestId:d.name.split("/").pop(),label:val(d.fields,"deviceLabel"),createdAt:iso(d.fields,"createdAt"),expiresAt:iso(d.fields,"expiresAt")
    })),devices:active.filter(d=>val(d.fields,"status")==="active").map(d=>({
      uid:d.name.split("/").pop(),label:val(d.fields,"deviceLabel"),createdAt:iso(d.fields,"createdAt")
    }))});
  }
  if(req.method!=="POST") return reply({ok:false,error:"허용되지 않은 요청입니다."},405);
  const body=await req.json();
  if(path==="/official/admin/devices/approve") {
    const id=String(body.requestId||"");
    if(!/^pending_[A-Za-z0-9_-]{24}$/.test(id)) return reply({ok:false,error:"요청 ID 오류"},400);
    const row=await fs(token,docUrl("official_admin_pending",id));
    if(!row || val(row.fields,"status")!=="pending" || Date.parse(iso(row.fields,"expiresAt"))<=Date.now())
      return reply({ok:false,error:"승인할 수 없는 요청입니다."},409);
    const slots=await slotList(token);
    const slot=activeSlotIds.find((_,i)=>!slots[i]);
    if(!slot) return reply({ok:false,error:"관리자 기기는 최대 2대까지 등록할 수 있습니다."},409);
    const uid=val(row.fields,"uid");
    if(!idPart(uid) || !row.updateTime) return reply({ok:false,error:"승인 요청 정보 오류"},409);
    const at=nowIso();
    await fs(token,`${BASE}:commit`,"POST",{writes:[
      {update:{name:fullDoc("official_admin_slots",slot),fields:{uid:sval(uid),createdAt:tval(at)}},currentDocument:{exists:false}},
      {update:{name:row.name,fields:{status:sval("approved"),slot:sval(slot),updatedAt:tval(at)}},updateMask:{fieldPaths:["status","slot","updatedAt"]},currentDocument:{updateTime:row.updateTime}},
      {update:{name:fullDoc("official_admin_devices",uid),fields:{status:sval("active"),slot:sval(slot),deviceLabel:sval(val(row.fields,"deviceLabel")),createdAt:tval(at)}},currentDocument:{exists:false}}
    ]});
    return reply({ok:true});
  }
  if(path==="/official/admin/devices/reject") {
    const id=String(body.requestId||"");
    if(!/^pending_[A-Za-z0-9_-]{24}$/.test(id)) return reply({ok:false,error:"요청 ID 오류"},400);
    const row=await fs(token,docUrl("official_admin_pending",id));
    if(!row || val(row.fields,"status")!=="pending" || !row.updateTime)
      return reply({ok:false,error:"거절할 수 없는 요청입니다."},409);
    await fs(token,`${BASE}:commit`,"POST",{writes:[{update:{name:row.name,fields:{status:sval("rejected"),updatedAt:tval(nowIso())}},updateMask:{fieldPaths:["status","updatedAt"]},currentDocument:{updateTime:row.updateTime}}]});
    return reply({ok:true});
  }
  if(path==="/official/admin/devices/revoke") {
    const uid=String(body.uid||"");
    if(!/^oa_[A-Za-z0-9_-]{32}$/.test(uid)) return reply({ok:false,error:"기기 ID 오류"},400);
    const device=await fs(token,docUrl("official_admin_devices",uid));
    const slot=val(device?.fields,"slot");
    if(val(device?.fields,"status")!=="active" || !activeSlotIds.includes(slot) || !device?.updateTime)
      return reply({ok:false,error:"해제할 수 없는 기기입니다."},409);
    const slotDoc=await fs(token,docUrl("official_admin_slots",slot));
    if(val(slotDoc?.fields,"uid")!==uid || !slotDoc?.updateTime)
      return reply({ok:false,error:"기기 등록 정보가 일치하지 않습니다."},409);
    await fs(token,`${BASE}:commit`,"POST",{writes:[
      {delete:slotDoc.name,currentDocument:{updateTime:slotDoc.updateTime}},
      {update:{name:device.name,fields:{status:sval("revoked"),updatedAt:tval(nowIso())}},updateMask:{fieldPaths:["status","updatedAt"]},currentDocument:{updateTime:device.updateTime}}
    ]});
    return reply({ok:true});
  }
  return reply({ok:false,error:"요청 경로를 확인하세요."},404);
}

// Reuse the same verified Firebase session as /official/session for FCM registration.
// NEVER trust a memberId, role or UID from the Android request body.
export async function officialPushIdentity(req,env,getAccessToken) {
  const identity=await firebaseJwt(req);
  if(!identity || identity.firebase?.sign_in_provider!=="custom") return null;
  const r=await session(req,env,getAccessToken);
  const d=await r.json();
  if(!d?.allowed || d?.ok!==true) return null;
  return {uid:identity.sub,memberId:d.memberId,role:d.role==="admin"?"admin":"member"};
}

export async function officialWebAdmin(req,env) {
  return adminWebUser(req,env);
}
