import { keyThumbprint } from './pc-auth.mjs';
const encoder = new TextEncoder();
const prefix = 'EUNORA-PC-TRAY-STATUS-V1\n';
function output(status, value) {
  return new Response(JSON.stringify(value), {status, headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
}
function decode64(s, n) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s) || s.length !== Math.ceil(n*8/6)) throw new Error('bad encoding');
  const data = Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')), c=>c.charCodeAt(0));
  if(data.length!==n) throw new Error('bad length');
  const canonical=btoa(String.fromCharCode(...data)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  if(canonical!==s) throw new Error('bad encoding');
  return data;
}
// Read-only status, no Firebase token or authorization grant. Separate signing domain;
// replay within the short timestamp window can only repeat this non-privileged response.
export async function handleTrayStatus(request, env, now = Math.floor(Date.now()/1000)) {
  const deny=()=>output(403,{ok:false,error:'not_approved'});
  if(request.method!=='POST') return output(405,{ok:false,error:'method_not_allowed'});
  if(new URL(request.url).search || request.headers.has('Origin') || !/^application\/json(?:;\s*charset=utf-8)?$/i.test(request.headers.get('Content-Type')||'')) return output(400,{ok:false,error:'invalid_request'});
  let body;
  try {
    if(!request.body) return output(400,{ok:false,error:'invalid_request'});
    const reader=request.body.getReader(); let total=0; const chunks=[];
    try {while(true){const {value,done}=await reader.read();if(done)break;total+=value.length;if(total>2048){reader.cancel().catch(()=>{});return output(413,{ok:false,error:'too_large'});}chunks.push(value);}}finally{reader.releaseLock();}
    const bytes=new Uint8Array(total);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
    body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    if(!body || Array.isArray(body) || Object.keys(body).length!==4 || !Number.isSafeInteger(body.iat) || Math.abs(now-body.iat)>45) return deny();
    decode64(body.keyId,32); decode64(body.nonce,32); decode64(body.signature,256);
  } catch {return deny();}
  if(!env.PC_AUTH_DB || !env.OFFICIAL_ADMIN_UID || !env.OFFICIAL_ADMIN_UID_2 || env.OFFICIAL_ADMIN_UID===env.OFFICIAL_ADMIN_UID_2) return output(503,{ok:false,error:'unavailable'});
  try {
    const row=await env.PC_AUTH_DB.prepare('SELECT uid, public_jwk FROM pc_auth_devices WHERE key_id = ? AND status = ?').bind(body.keyId,'active').first();
    if(!row) return deny();
    const role=row.uid===env.OFFICIAL_ADMIN_UID?'WHITE':row.uid===env.OFFICIAL_ADMIN_UID_2?'BLACK':null;
    if(!role) return deny();
    const jwk=JSON.parse(row.public_jwk);
    if(await keyThumbprint(jwk)!==body.keyId) return deny();
    const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    const message=prefix+body.keyId+'\n'+body.iat+'\n'+body.nonce;
    if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode64(body.signature,256),encoder.encode(message))) return deny();
    return output(200,{ok:true,role,nonce:body.nonce});
  } catch {return output(503,{ok:false,error:'unavailable'});}
}
