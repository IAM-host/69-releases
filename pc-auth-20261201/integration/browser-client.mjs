// REFERENCE ONLY: do not paste into the deployed admin UI until the Worker,
// approved devices, data proxy and Firestore rules migration are complete.
const WORKER = 'https://eunora-worker.eunora.workers.dev';
const LOCAL = 'http://127.0.0.1:32145';
const ORIGIN = 'https://eunora-host.web.app';

async function localRequest(path, body) {
  const response = await fetch(LOCAL + path, {
    method: 'POST', cache: 'no-store', credentials: 'omit', mode: 'cors',
    headers: { 'Content-Type': 'application/json', 'X-Eunora-Local-Request': '1' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error('PC 인증 프로그램 요청 실패 (' + response.status + ')');
  return response.json();
}

export function createPcAuthClient({ getIdToken }) {
  if (typeof getIdToken !== 'function') throw new Error('Firebase 토큰 함수가 필요합니다.');
  async function request(path, { method = 'GET', body = undefined, headers = {} } = {}) {
    if (location.origin !== ORIGIN) throw new Error('허용된 관리자 홈페이지에서만 사용할 수 있습니다.');
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) throw new Error('잘못된 API 경로');
    method = method.toUpperCase();
    const bytes = body === undefined ? new Uint8Array() : typeof body === 'string' ? new TextEncoder().encode(body) : body;
    if (!(bytes instanceof Uint8Array) || bytes.length > 1024 * 1024) throw new Error('이 참조 클라이언트는 1 MiB 이하의 본문만 지원합니다.');
    const target = new URL(path, WORKER);
    if (target.origin !== WORKER || target.pathname + target.search !== path || target.hash) throw new Error('잘못된 API 경로');
    const token = await getIdToken();
    const identity = await localRequest('/v1/identity', {});
    const challengeResponse = await fetch(WORKER + '/admin/pc-auth/challenge', {
      method: 'POST', cache: 'no-store', credentials: 'omit',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      // This endpoint is a proposed integration contract, NOT a deployed route.
      // The server must decode bodyBase64 and pass those exact bytes to issueChallenge.
      body: JSON.stringify({ keyId: identity.keyId, method, path, bodyBase64: bytesToBase64(bytes) }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!challengeResponse.ok) throw new Error('PC 인증 요청 발급 실패 (' + challengeResponse.status + ')');
    const challenge = await challengeResponse.json();
    const proof = await localRequest('/v1/sign', { payload: challenge.payload });
    if (proof.payload !== challenge.payload || proof.keyId !== identity.keyId || proof.algorithm !== 'RS256') throw new Error('잘못된 PC 서명 응답');
    const finalHeaders = new Headers(headers);
    if (bytes.length > 0) {
      if (!finalHeaders.has('Content-Type')) finalHeaders.set('Content-Type', 'application/json');
      if (!['application/json', 'application/json; charset=utf-8'].includes(finalHeaders.get('Content-Type').toLowerCase())) throw new Error('이 참조 클라이언트는 JSON 본문만 지원합니다.');
    }
    if (finalHeaders.has('X-HTTP-Method-Override') || finalHeaders.has('X-Method-Override')) throw new Error('메서드 변경 헤더는 허용하지 않습니다.');
    finalHeaders.set('Authorization', 'Bearer ' + token);
    finalHeaders.set('X-Eunora-PC-Challenge', proof.payload);
    finalHeaders.set('X-Eunora-PC-Signature', proof.signature);
    return fetch(target, {
      method, headers: finalHeaders, body: method === 'GET' ? undefined : bytes,
      credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(60_000),
    });
  }
  return { identity: () => localRequest('/v1/identity', {}), request };
}
function bytesToBase64(bytes) {
  let binary = '';
  for (const value of bytes) binary += String.fromCharCode(value);
  return btoa(binary);
}
