/* EUNORA two-PC authenticator. No TPM private key or Firebase token enters local API.
 * For EACH protected call: Firebase JWT -> Worker one-use challenge (body SHA-256) ->
 * Windows TPM sign -> original protected Worker call with proof headers.
 */
(() => {
  'use strict';
  const WORKER = 'https://eunora-worker.eunora.workers.dev';
  const LOCAL = 'http://127.0.0.1:32145';
  const SITE = 'https://eunora-host.web.app';
  const UID = new Set(['BCqvBT6GEHgjpRAe5i3VPz9LrB32','DctKtHJk5WXDhYRKDO0q8K9OUKl2']);
  const ADMIN_ENDPOINTS = new Set([
    '/admin/pc-auth/probe','/admin/pc-auth/firestore','/official/link/issue',
    '/official/admin/devices','/official/admin/devices/approve',
    '/official/admin/devices/reject','/official/admin/devices/revoke',
    '/official/push/dispatch','/official/admin/releases','/eunora/admin/releases'
  ]);
  const encoder = new TextEncoder();
  function error(text) {return new Error(text);}
  function mustBeReady() {
    if(location.origin!==SITE) throw error('허용된 관리자 홈페이지에서만 PC 인증을 사용할 수 있습니다.');
    const user=window.firebase?.auth()?.currentUser;
    if(!user||!UID.has(user.uid))throw error('White 또는 Black 계정으로 로그인해 주세요.');
    return user;
  }
  async function asJSON(response,label) {
    let data;
    try {data=await response.json();}catch{throw error(label+'에서 올바르지 않은 응답이 왔습니다.');}
    if(!response.ok){
      const reason=data?.error||response.status;
      const messages={
        admin_required:'관리자 로그인 정보가 유효하지 않습니다.',
        device_not_approved:'이 PC는 현재 로그인한 관리자 계정에 등록되지 않았습니다.',
        missing_pc_proof:'PC 서명 정보가 없습니다.',
        challenge_used_or_revoked:'PC 인증이 만료되거나 사용되었습니다.',
        invalid_pc_signature:'PC의 TPM 서명이 일치하지 않습니다.',
        origin_not_allowed:'허용되지 않은 관리자 홈페이지입니다.',
        pc_auth_not_configured:'Worker의 PC 인증 설정을 확인해 주세요.',
        firestore_unavailable:'서버 데이터 조회에 실패했습니다.'
      };
      throw error(messages[reason]||`${label} 요청 실패 (${reason})`);
    }
    return data;
  }
  async function local(path,body) {
    let response;
    try {
      response=await fetch(LOCAL+path,{method:'POST',mode:'cors',cache:'no-store',credentials:'omit',
        headers:{'Content-Type':'application/json','X-Eunora-Local-Request':'1'},
        body:JSON.stringify(body),signal:AbortSignal.timeout(10000)});
    }catch{throw error('인증된 환경에서만 접근할 수 있습니다.');}
    return asJSON(response,'PC 인증 프로그램');
  }
  async function postChallenge(data,token) {
    let response;
    try{response=await fetch(WORKER+'/admin/pc-auth/challenge',{
      method:'POST',mode:'cors',cache:'no-store',credentials:'omit',
      headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
      body:JSON.stringify(data),signal:AbortSignal.timeout(15000)});
    }catch{throw error('Cloudflare 인증 서버에 연결하지 못했습니다.');}
    return asJSON(response,'PC 인증 서버');
  }
  async function digest(data) {
    const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',data));
    return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
  }
  async function getBodyBytes(body) {
    if(body==null)return new Uint8Array();
    if(typeof body==='string')return encoder.encode(body);
    if(body instanceof Blob)return new Uint8Array(await body.arrayBuffer());
    if(body instanceof ArrayBuffer)return new Uint8Array(body);
    if(ArrayBuffer.isView(body))return new Uint8Array(body.buffer,body.byteOffset,body.byteLength);
    throw error('이 요청의 본문 형식은 PC 인증을 지원하지 않습니다.');
  }
  async function signedFetch(resource,init={}) {
    const user=mustBeReady();
    const url=new URL(String(resource),WORKER);
    if(url.origin!==WORKER||!ADMIN_ENDPOINTS.has(url.pathname))throw error('지원하지 않는 관리자 요청입니다.');
    const method=String(init.method||'GET').toUpperCase();
    if(method!=='GET'&&method!=='POST')throw error('지원하지 않는 요청 방식입니다.');
    const headers=new Headers(init.headers||{});
    const body=init.body;
    if(method==='GET'&&body!=null)throw error('GET 요청에는 본문을 넣을 수 없습니다.');
    if(method==='POST'&&body!=null&&!headers.has('Content-Type'))headers.set('Content-Type','application/json');
    if(method==='POST'&&['/official/admin/releases','/eunora/admin/releases'].includes(url.pathname)){
      const code=headers.get('X-Version-Code'),name=headers.get('X-Version-Name');
      if(!code||!name)throw error('배포 버전 정보가 없습니다.');
      url.searchParams.set('pc_vc',code);
      url.searchParams.set('pc_vn',name);
      if(url.pathname==='/eunora/admin/releases'){
        const fileName=headers.get('X-APK-File-Name');
        if(!fileName)throw error('APK 파일명이 없습니다.');
        url.searchParams.set('pc_fn',fileName);
      }
    }
    const token=await user.getIdToken();
    headers.set('Authorization','Bearer '+token);
    const path=url.pathname+url.search;
    const bodyHash=await digest(await getBodyBytes(body));
    const registration=await local('/v1/identity',{});
    const keyId=registration.keyId;
    if(!/^[A-Za-z0-9_-]{43}$/.test(keyId||''))throw error('PC 인증 프로그램의 TPM 키를 확인할 수 없습니다.');
    const challenge=await postChallenge({keyId,method,path,bodyHash},token);
    if(challenge.v!==1||typeof challenge.payload!=='string')throw error('서버 인증 요청이 올바르지 않습니다.');
    const proof=await local('/v1/sign',{payload:challenge.payload});
    if(proof.keyId!==keyId||proof.payload!==challenge.payload||proof.algorithm!=='RS256'||
       !/^[A-Za-z0-9_-]{342}$/.test(proof.signature||''))throw error('TPM 서명 결과가 올바르지 않습니다.');
    headers.set('X-Eunora-PC-Challenge',proof.payload);
    headers.set('X-Eunora-PC-Signature',proof.signature);
    // Return the original Response for existing UI modules (including APK upload).
    return fetch(url.toString(),{...init,method,headers,cache:'no-store',mode:'cors',credentials:'omit',
      signal:init.signal||AbortSignal.timeout(body instanceof Blob?120000:30000)});
  }
  async function verify() {
    const result=await asJSON(await signedFetch('/admin/pc-auth/probe',{
      method:'POST',headers:{'Content-Type':'application/json'},body:'{}'
    }),'PC 인증 서버');
    if(result.ok!==true||result.authenticated!==true)throw error('서버의 PC 인증 확인에 실패했습니다.');
    return true;
  }
  window.EUNORA_PC_AUTH=Object.freeze({fetch:signedFetch,verify});
})();
