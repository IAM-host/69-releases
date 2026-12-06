/** EUNORA OFFICIAL push notifications (isolated from existing EUNORA endpoints).
 * All writes use an authenticated Firebase service account. No Firebase credentials or
 * delivery tokens are exposed to the admin browser. The browser triggers after a
 * successful Firestore write; the Worker loads the document and chooses recipients.
 */
import { officialPushIdentity, officialWebAdmin } from './official-link.js';

const PROJECT = 'eunora-host';
const BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const FCM_ENDPOINT = `https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`;
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const DOC_ID = /^[A-Za-z0-9_-]{1,128}$/;
const TOKEN_RE = /^[A-Za-z0-9:_~.=-]{30,4096}$/;
const enc = new TextEncoder();

function result(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: {
    'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store'
  }});
}
function addCors(response, request, env) {
  const h = new Headers(response.headers);
  const origin = request.headers.get('Origin');
  if (origin && origin === env.OFFICIAL_ADMIN_ORIGIN) {
    h.set('Access-Control-Allow-Origin',origin);
    h.set('Vary','Origin');
    h.set('Access-Control-Allow-Headers','Authorization,Content-Type,X-Eunora-PC-Challenge,X-Eunora-PC-Signature');
    h.set('Access-Control-Allow-Methods','POST,OPTIONS');
  }
  return new Response(response.body,{status:response.status,headers:h});
}
function get(f,k){return f?.[k]?.stringValue || '';}
function timestamp(f,k){return f?.[k]?.timestampValue || '';}
function path(collection,id) { return `${BASE}/${collection}/${encodeURIComponent(id)}`; }
function stringField(v) {return {stringValue:String(v)};}
async function firestore(oauth, url, method='GET', payload=null) {
  const r=await fetch(url,{method,headers:{Authorization:`Bearer ${oauth}`,
    ...(payload ? {'Content-Type':'application/json'} : {})},
    ...(payload ? {body:JSON.stringify(payload)} : {})});
  if(r.status===404) return null;
  if(!r.ok) {
    const e=new Error(`Firestore ${method} ${r.status}`);
    e.status=r.status;
    throw e;
  }
  if(r.status===204) return {};
  const text=await r.text();
  return text ? JSON.parse(text) : {};
}
async function createEvent(oauth,id) {
  try {
    await firestore(oauth,`${BASE}/official_push_events?documentId=${encodeURIComponent(id)}`,'POST',{
      fields:{createdAt:{timestampValue:new Date().toISOString()}}
    });
    return true;
  } catch(e) { if(e.status===409) return false; throw e; }
}
async function hash(v) {
  const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(v)));
  return Array.from(bytes).map(x=>x.toString(16).padStart(2,'0')).join('');
}
async function eligible(oauth, row) {
  const f=row.fields || {},uid=row.name?.split('/').pop();
  if(!DOC_ID.test(uid || '') || get(f,'uid')!==uid) return false;
  if(get(f,'role')==='admin') {
    const device=await firestore(oauth,path('official_admin_devices',uid));
    return get(device?.fields,'status')==='active';
  }
  if(get(f,'role')!=='member') return false;
  const memberId=get(f,'memberId');
  if(!DOC_ID.test(memberId)) return false;
  const [account,link,member]=await Promise.all([
    firestore(oauth,path('official_accounts',uid)),
    firestore(oauth,path('official_member_links',memberId)),
    firestore(oauth,path('members',memberId))
  ]);
  const fields=member?.fields;
  const expires=Date.parse(timestamp(fields,'expiresAt'));
  return get(account?.fields,'memberId')===memberId && get(link?.fields,'uid')===uid &&
    get(fields,'status')==='paid' && Number.isFinite(expires) && expires>Date.now() &&
    (!get(fields,'product') || get(fields,'product')==='eunora');
}
async function sendOne(oauth,fcmToken,kind,docId,accessToken) {
  // Data-only FCM: onMessageReceived runs even while the app is backgrounded,
  // letting the app post a high-importance notification and briefly wake its screen.
  // The payload holds only the target type + document ID, never notice/reply text.
  const payload={message:{token:fcmToken,
    data:{kind,docId},
    android:{priority:'HIGH',ttl:'86400s'}
  }};
  const r=await fetch(FCM_ENDPOINT,{method:'POST',headers:{Authorization:`Bearer ${accessToken}`,
    'Content-Type':'application/json'},body:JSON.stringify(payload)});
  if(r.ok) return {ok:true};
  const err=await r.text();
  // This is a delivery failure, not a Firestore error. Token invalidation is handled
  // conservatively: FCM may also return 400 for errors unrelated to a token.
  return {ok:false,status:r.status,reason:err.slice(0,600)};
}
async function pushRecipient(oauth, fcmAccess, row, kind, docId, eventKey) {
  const f=row.fields || {},uid=get(f,'uid'),fcmToken=get(f,'token');
  if(!DOC_ID.test(uid) || !TOKEN_RE.test(fcmToken)) return 'skipped';
  if(!await eligible(oauth,row)) return 'skipped';
  const id=`${eventKey}_${uid}`;
  if(!await createEvent(oauth,id)) return 'duplicate';
  const outcome=await sendOne(oauth,fcmToken,kind,docId,fcmAccess);
  if(!outcome.ok) {
    // Let an admin retry the same event later; never log FCM tokens or secrets.
    await firestore(oauth,path('official_push_events',id),'DELETE').catch(()=>{});
    console.warn('OFFICIAL FCM delivery failed', outcome.status);
    return 'failed';
  }
  return 'sent';
}
async function tokenRegister(req,env,getAccessToken) {
  const identity=await officialPushIdentity(req,env,getAccessToken);
  if(!identity) return result({ok:false,error:'기기 인증이 필요합니다.'},403);
  const body=await req.json();
  const token=String(body.token||'').trim();
  if(!TOKEN_RE.test(token)) return result({ok:false,error:'FCM 토큰 형식이 올바르지 않습니다.'},400);
  const oauth=await getAccessToken(env);
  await firestore(oauth,path('official_push_tokens',identity.uid),'PATCH',{
    fields:{uid:stringField(identity.uid),memberId:stringField(identity.memberId),
      role:stringField(identity.role),token:stringField(token),
      updatedAt:{timestampValue:new Date().toISOString()}}
  });
  return result({ok:true});
}
async function dispatch(req,env,getAccessToken) {
  if(!await officialWebAdmin(req,env)) return result({ok:false,error:'관리자 인증이 필요합니다.'},403);
  const body=await req.json();
  const kind=String(body.kind||''),docId=String(body.docId||'');
  if(!['notice','inquiry'].includes(kind) || !DOC_ID.test(docId))
    return result({ok:false,error:'알림 대상이 올바르지 않습니다.'},400);
  const oauth=await getAccessToken(env);
  const doc=await firestore(oauth,path(kind==='notice'?'official_notices':'official_inquiries',docId));
  if(!doc) return result({ok:false,error:'해당 문서를 찾을 수 없습니다.'},404);
  let eventKey;
  if(kind==='notice') {
    if(get(doc.fields,'status')!=='published') return result({ok:false,error:'게시된 공지만 알림을 보낼 수 있습니다.'},409);
    eventKey=`notice_${docId}`;
  } else {
    if(get(doc.fields,'status')!=='answered' || !get(doc.fields,'reply').trim())
      return result({ok:false,error:'등록된 문의 답변이 없습니다.'},409);
    eventKey=`reply_${docId}_${(await hash(get(doc.fields,'reply'))).slice(0,18)}`;
  }
  const fcmAccess=await getAccessToken(env,FCM_SCOPE);
  const counts={sent:0,skipped:0,duplicate:0,failed:0};
  let nextCursor=null,rows=[];
  if(kind==='notice') {
    const cursor=String(body.cursor||'');
    if(cursor.length>2500) return result({ok:false,error:'페이지 정보 오류'},400);
    const url=`${BASE}/official_push_tokens?pageSize=8`+(cursor?`&pageToken=${encodeURIComponent(cursor)}`:'');
    const data=await firestore(oauth,url);
    rows=data?.documents||[];
    nextCursor=data?.nextPageToken||null;
  } else {
    const uid=get(doc.fields,'ownerUid');
    const memberId=get(doc.fields,'memberId');
    if(!DOC_ID.test(uid)||!DOC_ID.test(memberId)) return result({ok:false,error:'문의 작성자 인증 정보를 확인할 수 없습니다.'},409);
    const row=await firestore(oauth,path('official_push_tokens',uid));
    if(row && get(row.fields,'memberId')===memberId) rows=[row];
  }
  for(const row of rows) {
    // FCM credential acquired once; each recipient entitlement checked immediately before delivery.
    const outcome=await pushRecipient(oauth,fcmAccess,row,kind,docId,eventKey);
    counts[outcome]++;
  }
  return result({ok:true,...counts,nextCursor});
}
export async function handleOfficialPush(req,env,getAccessToken) {
  if(req.method==='OPTIONS') return addCors(new Response(null,{status:204}),req,env);
  if(req.method!=='POST') return addCors(result({ok:false,error:'POST만 허용됩니다.'},405),req,env);
  try {
    const route=new URL(req.url).pathname;
    const r=route==='/official/push/token' ? await tokenRegister(req,env,getAccessToken) :
      route==='/official/push/dispatch' ? await dispatch(req,env,getAccessToken) :
      result({ok:false,error:'잘못된 경로'},404);
    return addCors(r,req,env);
  } catch(e) {
    console.error('OFFICIAL push request error',e?.message||String(e));
    return addCors(result({ok:false,error:'푸시 요청을 처리하지 못했습니다.'},503),req,env);
  }
}
