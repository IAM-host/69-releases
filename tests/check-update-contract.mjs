import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {pathToFileURL} from 'node:url';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', {value:webcrypto});
const root = new URL('.', import.meta.url).pathname.replace(/\/$/, '');
const src = `${root}/../worker/src/`;
const {isPrivilegedTarget} = await import(pathToFileURL(src+'pc-auth-controller.js'));
const {issueChallengeHash, verifyRequest, keyThumbprint, signingBytes, sha256hex, base64url, corsHeaders} = await import(pathToFileURL(src+'pc-auth.mjs'));
const {verifyFirebaseAdmin} = await import(pathToFileURL(src+'official-updates.js'));
const {publishEunoraRelease, getEunoraVersionInfo} = await import(pathToFileURL(src+'eunora-updates.js'));
const uid1='BCqvBT6GEHgjpRAe5i3VPz9LrB32',uid2='DctKtHJk5WXDhYRKDO0q8K9OUKl2';
const site='https://eunora-host.web.app', worker='https://eunora-worker.eunora.workers.dev';
const algorithm={name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'};
const firebaseKey=await crypto.subtle.generateKey(algorithm,true,['sign','verify']);
const tpmKey=await crypto.subtle.generateKey(algorithm,true,['sign','verify']);
const publicTpm=await crypto.subtle.exportKey('jwk',tpmKey.publicKey);delete publicTpm.key_ops;delete publicTpm.ext;
const keyId=await keyThumbprint(publicTpm);
const firebaseJwk={...await crypto.subtle.exportKey('jwk',firebaseKey.publicKey),kid:'offline-test-key'};
const env={OFFICIAL_ADMIN_UID:uid1,OFFICIAL_ADMIN_UID_2:uid2,EUNORA_GITHUB_TOKEN:'offline-token'};
const kv=new Map();env.SESSIONS={get:async k=>kv.get(k)||null,put:async(k,v)=>{kv.set(k,v);}};
const events=[];const checks=[];
const check=(value,name)=>{assert.ok(value,name);checks.push(name);};
const jwt=async uid=>{
 const now=Math.floor(Date.now()/1000);
 const header=base64url(new TextEncoder().encode(JSON.stringify({alg:'RS256',kid:'offline-test-key'})));
 const body=base64url(new TextEncoder().encode(JSON.stringify({aud:'eunora-host',iss:'https://securetoken.google.com/eunora-host',sub:uid,exp:now+600,iat:now-1,auth_time:now-1})));
 const unsigned=header+'.'+body;
 return unsigned+'.'+base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',firebaseKey.privateKey,new TextEncoder().encode(unsigned)));
};
const tokens={one:await jwt(uid1),two:await jwt(uid2),other:await jwt('unapproved-admin')};
globalThis.fetch=async(url,init={})=>{
 const u=String(url);events.push({url:u,method:init.method||'GET'});
 if(u.startsWith('https://www.googleapis.com/service_accounts/v1/jwk/'))return Response.json({keys:[firebaseJwk]});
 if(u.includes('/releases/tags/'))return Response.json({message:'Not Found'},{status:404});
 if(u==='https://api.github.com/repos/IAM-host/69-releases/releases'&&init.method==='POST')return Response.json({id:9001});
 if(u.startsWith('https://uploads.github.com/repos/IAM-host/69-releases/releases/9001/assets?')){
  check(new Uint8Array(init.body).length===1024,'publisher receives original complete APK body');
  return Response.json({browser_download_url:'https://github.com/IAM-host/69-releases/releases/download/v1.0.14/EUNORA-v1.0.14.apk'});
 }
 if(u==='https://api.github.com/repos/IAM-host/69-releases/releases/9001'&&init.method==='PATCH')return Response.json({html_url:'https://github.com/IAM-host/69-releases/releases/tag/v1.0.14',published_at:new Date().toISOString()});
 if(u==='https://fcm.googleapis.com/v1/projects/eunora-host/messages:send'){
  const payload=JSON.parse(init.body).message;
  check(payload.topic==='eunora_self_updates_v1'&&payload.data.kind==='eunora_self_update'&&payload.data.versionCode==='16','publisher emits EUNORA-only FCM hint after publication');
  return Response.json({name:'projects/offline/messages/test'});
 }
 throw new Error('Unmocked network request forbidden: '+u);
};
for(const [name,token,expected] of [['one',tokens.one,true],['two',tokens.two,true],['other',tokens.other,false]]){
 check(await verifyFirebaseAdmin(new Request(worker,{headers:{Authorization:'Bearer '+token}}),env)===expected,'actual Firebase JWT authorizer '+name);
}
const approved={epoch:1,jwk:publicTpm};const nonces=new Map();
const store={
 async getActiveDevice(uid,k){return uid===uid1&&k===keyId?approved:null;},
 async insertNonce(r){nonces.set(r.nonce,{...r,used:false});return true;},
 async consumeNonce(r){const n=nonces.get(r.nonce);if(!n||n.used||n.uid!==r.uid||n.keyId!==r.keyId||n.payloadHash!==r.payloadHash||n.expiresAt<=r.now)return false;n.used=true;return true;}
};
const identity={uid:uid1,token:tokens.one};
const config={audience:worker,origin:site,adminUid:uid1,isProtectedTarget:isPrivilegedTarget};
const denied=async(fn,code,name)=>{let error;try{await fn();}catch(e){error=e;}check(error?.code===code,name);};
const browserEvents=[];
const browserFetch=async(url,init={})=>{
 const u=new URL(url);const body=typeof init.body==='string'?JSON.parse(init.body):null;
 if(u.hostname==='127.0.0.1'&&u.pathname==='/v1/identity')return Response.json({keyId});
 if(u.hostname==='127.0.0.1'&&u.pathname==='/v1/sign')return Response.json({keyId,payload:body.payload,algorithm:'RS256',signature:base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',tpmKey.privateKey,signingBytes(body.payload)))});
 if(u.pathname==='/admin/pc-auth/challenge'){
  check(await verifyFirebaseAdmin(new Request(url,{headers:init.headers}),env),'challenge Firebase JWT validated');
  check(isPrivilegedTarget({method:body.method,path:body.path,pathname:new URL(body.path,worker).pathname}),'uploaded website signed query accepted by latest Worker');
  browserEvents.push({stage:'challenge',method:body.method,path:body.path});
  return Response.json(await issueChallengeHash({config,identity,...body,store}));
 }
 if(u.pathname==='/eunora/admin/releases'){
  const headers=new Headers(init.headers);headers.set('Origin',site);
  const request=new Request(url,{method:init.method,headers,body:init.body});
  const badHeaders=new Headers(headers);badHeaders.set('X-Version-Code','17');
  await denied(()=>verifyRequest({config,identity,store,request:new Request(url,{method:'POST',headers:badHeaders,body:init.body})}),'request_binding_mismatch','modified version header rejected against signed query');
  await denied(()=>verifyRequest({config,identity,store,request:new Request(url,{method:'POST',headers,body:new Uint8Array(1025)})}),'request_binding_mismatch','modified APK bytes rejected against signed body hash');
  const oversizedHeaders=new Headers(headers);oversizedHeaders.set('Content-Length',String(30*1024*1024+1));
  await denied(()=>verifyRequest({config,identity,store,request:new Request(url,{method:'POST',headers:oversizedHeaders,body:init.body})}),'invalid_request_body','APK upload above 30MiB declared length rejected');
  const verified=await verifyRequest({config,identity,store,request});
  check(verified.uid===uid1&&verified.keyId===keyId,'actual TPM signature and one-use nonce verified');
  check(!request.bodyUsed,'PC verification preserves original request body for publisher');
  await denied(()=>verifyRequest({config,identity,store,request:request.clone()}),'challenge_used_or_revoked','same signed upload cannot replay');
  browserEvents.push({stage:'release',path:u.pathname+u.search,headers:[...headers.keys()]});
  return publishEunoraRelease(env,request,async()=> 'offline-fcm-oauth');
 }
 throw new Error('Unmocked browser request forbidden: '+url);
};
const context={window:{firebase:{auth:()=>({currentUser:{uid:uid1,getIdToken:async()=>tokens.one}})}},location:{origin:site},URL,Headers,Blob,ArrayBuffer,Uint8Array,TextEncoder,crypto:webcrypto,AbortSignal,fetch:browserFetch};
vm.runInNewContext(fs.readFileSync(root+'/../admin/public/pc-auth-client.js','utf8'),context);
const apk=new Uint8Array(1024);apk.set([0x50,0x4b,0x03,0x04]);
const response=await context.window.EUNORA_PC_AUTH.fetch('/eunora/admin/releases',{method:'POST',headers:{'Content-Type':'application/vnd.android.package-archive','X-Version-Code':'16','X-Version-Name':'1.0.14','X-APK-File-Name':'app-release.apk'},body:new Blob([apk])});
const result=await response.json();
check(response.status===201&&result.ok===true,'actual publisher returns release success for uploaded-web request');
check(result.sha256===await sha256hex(apk)&&result.sizeBytes===1024&&result.versionCode===16,'canonical publisher metadata matches exact APK bytes and declared code');
check(result.updateSignal.status==='accepted','FCM accepted status is separate release result');
const metadata=await getEunoraVersionInfo(env);
check(metadata.ok===true&&metadata.versionCode===16&&metadata.sha256===result.sha256&&metadata.sizeBytes===1024,'public app-version meets current EUNORA updater metadata contract');
for(const name of ['X-Version-Code','X-Version-Name','X-APK-File-Name'])check(corsHeaders(site)['Access-Control-Allow-Headers'].includes(name),'CORS permits '+name);
const output={scope:'Offline only: actual uploaded browser client, latest Worker PC protocol/Firebase verifier/publisher. Ephemeral RSA keys, in-memory nonce/KV stores, and every external request mocked. No operating-system TPM/D1/production deployment tested.',checks:checks.length,passed:checks,browserEvents,networkStages:events.map(e=>({url:e.url,method:e.method}))};
fs.writeFileSync(root+'/update-pc-contract-results.json',JSON.stringify(output,null,2)+'\n');
console.log(JSON.stringify({checks:checks.length,passed:true,browserEvents},null,2));
