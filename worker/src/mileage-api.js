import { authenticateEunora } from "./eunora-link.js";
import { redeemMileage } from './referral-finance.js';

const ROOT = 'projects/eunora-host/databases/(default)/documents';
const API = 'https://firestore.googleapis.com/v1/' + ROOT;
const SITE = 'https://eunora-host.web.app';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MESSAGES = {
  invalid_redemption_request: '요청 정보를 다시 확인해 주세요.',
  session_required: '인증코드로 연결해 주세요.',
  session_invalid: '기기 연결을 다시 확인해 주세요.',
  device_not_registered: '등록된 기기를 확인해 주세요.',
  device_binding_mismatch: '등록된 기기에서 다시 시도해 주세요.',
  device_binding_ambiguous: '기기 등록 정보를 관리자에게 확인해 주세요.',
  member_phone_mismatch: '회원 정보를 다시 확인해 주세요.',
  member_not_payable: '현재 이용 상태에서는 마일리지를 사용할 수 없습니다.',
  payment_product_mismatch: 'EUNORA 이용료에만 사용할 수 있습니다.',
  insufficient_mileage: '사용 가능한 마일리지가 부족합니다.',
  redemption_identity_mismatch: '이전 사용 요청을 확인해 주세요.',
  finance_conflict: '다른 처리가 진행 중입니다. 잠시 후 다시 시도해 주세요.',
  finance_service_unavailable: '서버 연결을 확인한 후 다시 시도해 주세요.'
};
function fail(code, status = 400, retryable = false) {
  const error = new Error(code);
  Object.assign(error, {publicCode: code, status, retryable});
  throw error;
}
function output(body, status, origin) {
  return new Response(JSON.stringify(body), {status, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    ...(origin === SITE ? {'Access-Control-Allow-Origin': SITE, 'Vary': 'Origin'} : {})
  }});
}
async function google(oauth, url, method = 'GET', body) {
  let response;
  try {
    response = await fetch(url, {method, headers: {Authorization: 'Bearer ' + oauth,
      ...(body === undefined ? {} : {'Content-Type': 'application/json'})},
      ...(body === undefined ? {} : {body: JSON.stringify(body)})});
    if (!response.ok) fail('finance_service_unavailable', 503, true);
    return await response.json();
  } catch { fail('finance_service_unavailable', 503, true); }
}

/** Device identity is resolved here, never supplied as a member ID by the app.
 * The ledger re-reads and validates the binding/phone inside its CAS retry.
 */
export async function handleMileageRedemption(request, env, getAccessToken, buildProfile, { linked = false } = {}) {
  const origin = request.headers.get('Origin') || '';
  try {
    if (origin && origin !== SITE) fail('invalid_redemption_request', 403);
    if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/json'))
      fail('invalid_redemption_request', 415);
    const raw = await request.text();
    if (raw.length > 8192) fail('invalid_redemption_request', 413);
    let body;
    try { body = JSON.parse(raw); } catch { fail('invalid_redemption_request'); }
    if (linked) {
      if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length !== 1 ||
          typeof body.requestId !== 'string' || !UUID.test(body.requestId)) fail('invalid_redemption_request');
      if (!/^Bearer [a-f0-9]{64}$/.test(request.headers.get('Authorization') || '')) fail('session_required', 401);
      const oauth = await getAccessToken(env);
      const session = await authenticateEunora(request, oauth);
      const result = await redeemMileage(oauth, {member: session.member, product: 'eunora',
        requestId: body.requestId.toLowerCase(), linkHash: session.linkHash,
        deviceId: session.member.fields?.deviceId?.stringValue});
      const current = await authenticateEunora(request, oauth);
      const profile = await buildProfile(oauth, current.member);
      return output({ok: true, duplicate: !!result.duplicate, redemptionId: result.redemptionId, profile}, 200, origin);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body) ||
        Object.keys(body).length !== 4 || Object.keys(body).some(key => !['deviceId', 'phone', 'product', 'requestId'].includes(key)) ||
        typeof body.deviceId !== 'string' || !body.deviceId.trim() || body.deviceId.length > 200 || body.deviceId === 'unknown' ||
        typeof body.phone !== 'string' || body.phone.length > 40 || !/^01[016789]\d{7,8}$/.test(body.phone.replace(/\D/g, '')) ||
        body.product !== 'eunora' || typeof body.requestId !== 'string' || !UUID.test(body.requestId))
      fail('invalid_redemption_request');
    body = {...body, deviceId: body.deviceId.trim(), phone: body.phone.replace(/\D/g, ''), requestId: body.requestId.toLowerCase()};
    if (body.deviceId === 'unknown') fail('invalid_redemption_request');
    const oauth = await getAccessToken(env);
    const query = await google(oauth, API + ':runQuery', 'POST', {structuredQuery: {
      from: [{collectionId: 'members'}],
      where: {fieldFilter: {field: {fieldPath: 'deviceId'}, op: 'EQUAL', value: {stringValue: body.deviceId}}}, limit: 2
    }});
    if (!Array.isArray(query)) fail('finance_service_unavailable', 503, true);
    const members = query.filter(row => row.document).map(row => row.document);
    if (!members.length) fail('device_not_registered', 404);
    if (members.length !== 1) fail('device_binding_ambiguous', 409);
    const result = await redeemMileage(oauth, {...body, member: members[0]});
    // Reload this exact member, rather than performing another device query that
    // could select a different document after a concurrent binding change.
    const memberId = members[0].name.split('/').pop();
    const current = await google(oauth, API + '/members/' + encodeURIComponent(memberId));
    const profile = await buildProfile(oauth, current);
    return output({ok: true, duplicate: !!result.duplicate, redemptionId: result.redemptionId, profile}, 200, origin);
  } catch (error) {
    const code = error.publicCode || 'finance_service_unavailable';
    const status = error.status || 503;
    return output({ok: false, error: code,
      message: MESSAGES[code] || error.publicMessage || '처리 결과를 확인한 후 다시 시도해 주세요.',
      retryable: !!error.retryable || status >= 500}, status, origin);
  }
}
