const ROOT = 'projects/eunora-host/databases/(default)/documents';
const API = `https://firestore.googleapis.com/v1/${ROOT}`;
const MEMBERS = 'members';
const CODES = 'eunora_link_codes';
const SESSIONS = 'eunora_app_sessions';
const ATTEMPTS = 'eunora_code_attempts';
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_PATTERN = /^[A-HJ-NP-Z2-9]{16}$|^(?:[A-HJ-NP-Z2-9]{4}-){3}[A-HJ-NP-Z2-9]{4}$/i;
const MEMBER_ID = /^[A-Za-z0-9_-]{1,200}$/;
const DEVICE_ID = /^[A-Za-z0-9_-]{1,128}$/;
const TOKEN = /^[a-f0-9]{64}$/;
const CODE_VALID_MS = 10 * 60 * 1000;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS_PER_WINDOW = 12;
const MAX_BODY_BYTES = 2048;
const MAX_WRITE_ATTEMPTS = 4;
const ENCODER = new TextEncoder();

const MESSAGES = {
  admin_required: '관리자 인증이 필요합니다.',
  invalid_request: '요청 정보를 다시 확인해 주세요.',
  invalid_code: '인증코드가 올바르지 않거나 만료되었습니다.',
  method_not_allowed: '허용되지 않은 요청입니다.',
  member_ineligible: '회원의 EUNORA 이용 상태를 확인해 주세요.',
  session_token_conflict: '기기 연결 정보를 다시 확인해 주세요.',
  session_required: '기기 연결이 필요합니다.',
  session_invalid: '기기가 연결되어 있지 않습니다.',
  too_many_attempts: '인증 시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.',
  server_error: '서버에 연결할 수 없습니다. 잠시 후 다시 시도해 주세요.'
};

class LinkError extends Error {
  constructor(code, status) {
    super(MESSAGES[code]);
    this.publicCode = code;
    this.publicMessage = this.message;
    this.status = status;
  }
}

const unavailable = () => new LinkError('server_error', 503);
const invalidRequest = () => new LinkError('invalid_request', 400);
const invalidCode = () => new LinkError('invalid_code', 400);
const sessionInvalid = () => new LinkError('session_invalid', 401);
const docName = (collection, id) => `${ROOT}/${collection}/${id}`;
const fieldString = (doc, key) => doc?.fields?.[key]?.stringValue || '';
const fieldTime = (doc, key) => Date.parse(doc?.fields?.[key]?.timestampValue);
const instant = value => ({timestampValue: new Date(value).toISOString()});
const str = stringValue => ({stringValue});
const isMemberId = id => typeof id === 'string' && MEMBER_ID.test(id);

function isEunoraMember(doc) {
  const product = fieldString(doc, 'product') || fieldString(doc, 'app') || 'eunora';
  return !!doc && product === 'eunora';
}

function memberExpiryTime(member) {
  const expiresAt = member?.fields?.expiresAt;
  return Date.parse(expiresAt?.timestampValue || expiresAt?.stringValue || '');
}

function eligibleToLink(member, now) {
  const status = fieldString(member, 'status');
  const expiresAt = memberExpiryTime(member);
  return isEunoraMember(member) && Number.isFinite(expiresAt) &&
    (status === 'paid' || (status === 'expired' && expiresAt <= now));
}

function response(body, status = 200) {
  return new Response(JSON.stringify(body), {status, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store'
  }});
}

async function sha256(value) {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', ENCODER.encode(value)));
  return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
}

async function firestore(oauth, url, options = {}) {
  try {
    return await fetch(url, {...options, headers: {
      Authorization: `Bearer ${oauth}`,
      ...(options.body ? {'Content-Type': 'application/json'} : {})
    }});
  } catch {
    throw unavailable();
  }
}

async function readDoc(oauth, collection, id) {
  const res = await firestore(oauth, `${API}/${collection}/${encodeURIComponent(id)}`);
  if (res.status === 404) return null;
  if (!res.ok) throw unavailable();
  let doc;
  try { doc = await res.json(); } catch { throw unavailable(); }
  if (!doc?.updateTime || doc.name !== docName(collection, id)) throw unavailable();
  return doc;
}

function createDoc(collection, id, fields) {
  return {update: {name: docName(collection, id), fields}, currentDocument: {exists: false}};
}

function updateDoc(doc, fields, fieldPaths = Object.keys(fields)) {
  return {update: {name: doc.name, fields}, updateMask: {fieldPaths},
    currentDocument: {updateTime: doc.updateTime}};
}

// A false result means a concurrent writer won the precondition. Reread before retrying.
async function commit(oauth, writes) {
  const res = await firestore(oauth, `${API}:commit`, {method: 'POST', body: JSON.stringify({writes})});
  if (res.ok) return true;
  if (res.status === 409 || res.status === 412) return false;
  if (res.status === 400) {
    const result = await res.json().catch(() => null);
    if (result?.error?.status === 'FAILED_PRECONDITION') return false;
  }
  throw unavailable();
}

function generateCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  // The alphabet has exactly 32 symbols, so each one has the same probability.
  return Array.from(bytes, byte => CODE_ALPHABET[byte % CODE_ALPHABET.length]).join('');
}

async function accessToken(env, getAccessToken) {
  try { return await getAccessToken(env); } catch { throw unavailable(); }
}

/** Only call from the Firestore admin route after verifying Firebase UID and TPM proof. */
export async function issueEunoraCode(body, env, getAccessToken, actorUid) {
  if (!isMemberId(actorUid)) throw new LinkError('admin_required', 403);
  if (!body || Object.keys(body).length !== 1 || !isMemberId(body.memberId)) throw invalidRequest();
  const memberId = body.memberId;
  const oauth = await accessToken(env, getAccessToken);

  for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
    const member = await readDoc(oauth, MEMBERS, memberId);
    const now = Date.now();
    if (!eligibleToLink(member, now)) throw new LinkError('member_ineligible', 409);
    const rawCode = generateCode();
    const hash = await sha256(rawCode);
    const expiresAt = instant(now + CODE_VALID_MS);
    const writes = [
      createDoc(CODES, hash, {memberId: str(memberId), used: {booleanValue: false},
        issuedBy: str(actorUid), createdAt: instant(now), expiresAt}),
      updateDoc(member, {eunoraPendingCodeHash: str(hash)})
    ];
    if (await commit(oauth, writes)) {
      return {ok: true, code: rawCode.match(/.{4}/g).join('-'), expiresAt: expiresAt.timestampValue};
    }
  }
  throw unavailable();
}

async function readRedemption(request) {
  if (request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json' ||
      !request.body) throw invalidRequest();
  const data = new Uint8Array(MAX_BODY_BYTES);
  const reader = request.body.getReader();
  let size = 0;
  let body;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      if (size + value.length > data.length) {
        await reader.cancel();
        throw invalidRequest();
      }
      data.set(value, size);
      size += value.length;
    }
    body = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(data.subarray(0, size)));
  } catch {
    throw invalidRequest();
  } finally {
    reader.releaseLock();
  }
  if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length !== 3 ||
      typeof body.deviceId !== 'string' || !DEVICE_ID.test(body.deviceId) || body.deviceId.toLowerCase() === 'unknown' ||
      typeof body.sessionToken !== 'string' || !TOKEN.test(body.sessionToken)) throw invalidRequest();
  const enteredCode = typeof body.code === 'string' ? body.code.trim() : '';
  if (!CODE_PATTERN.test(enteredCode)) throw invalidCode();
  return {code: enteredCode.replaceAll('-', '').toUpperCase(), deviceId: body.deviceId, sessionToken: body.sessionToken};
}

async function reserveRedemptionAttempt(request, oauth) {
  // Cloudflare sets this header at the edge. Missing metadata uses one shared bucket.
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const id = await sha256(`eunora-code-attempt:${ip}`);
  for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
    const row = await readDoc(oauth, ATTEMPTS, id);
    const now = Date.now();
    const reset = fieldTime(row, 'resetAt');
    const active = reset > now;
    const attempts = active ? Number(row.fields?.attempts?.integerValue || 0) : 0;
    if (attempts >= MAX_ATTEMPTS_PER_WINDOW) throw new LinkError('too_many_attempts', 429);
    const fields = {attempts: {integerValue: String(attempts + 1)},
      resetAt: instant(active ? reset : now + RATE_WINDOW_MS)};
    const write = row ? updateDoc(row, fields) : createDoc(ATTEMPTS, id, fields);
    if (await commit(oauth, [write])) return;
  }
  throw unavailable();
}

async function authenticateSession(oauth, linkHash) {
  const link = await readDoc(oauth, SESSIONS, linkHash);
  const memberId = fieldString(link, 'memberId');
  const deviceId = fieldString(link, 'deviceId');
  if (!isMemberId(memberId) || !deviceId) throw sessionInvalid();
  const member = await readDoc(oauth, MEMBERS, memberId);
  if (!isEunoraMember(member) || fieldString(member, 'eunoraLinkHash') !== linkHash ||
      fieldString(member, 'deviceId') !== deviceId) throw sessionInvalid();
  return {member, linkHash, role: 'member'};
}

export async function authenticateEunora(request, oauth) {
  const token = request.headers.get('Authorization')?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
  if (!token) throw new LinkError('session_required', 401);
  return authenticateSession(oauth, await sha256(token));
}

async function connectMember(oauth, codeHash, linkHash, deviceId, generateInviteCode) {
  for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
    const code = await readDoc(oauth, CODES, codeHash);
    const memberId = fieldString(code, 'memberId');
    if (!isMemberId(memberId)) throw invalidCode();
    const used = code.fields?.used?.booleanValue;
    const replay = used === true && fieldString(code, 'usedByLinkHash') === linkHash;
    if (!replay && (used !== false || !(fieldTime(code, 'expiresAt') > Date.now()))) throw invalidCode();
    const member = await readDoc(oauth, MEMBERS, memberId);
    if (replay) {
      // Retrying after a lost response can recover this same session, but cannot change its binding.
      const session = await readDoc(oauth, SESSIONS, linkHash);
      if (isEunoraMember(member) && fieldString(member, 'eunoraLinkHash') === linkHash &&
          fieldString(member, 'deviceId') === deviceId && fieldString(session, 'memberId') === memberId &&
          fieldString(session, 'deviceId') === deviceId) return;
      throw invalidCode();
    }
    if (fieldString(member, 'eunoraPendingCodeHash') !== codeHash) throw invalidCode();
    const now = Date.now();
    if (!(fieldTime(code, 'expiresAt') > now)) throw invalidCode();
    if (!eligibleToLink(member, now)) throw new LinkError('member_ineligible', 409);
    if (await readDoc(oauth, SESSIONS, linkHash)) throw new LinkError('session_token_conflict', 409);
    const fields = {eunoraLinkHash: str(linkHash), deviceId: str(deviceId), deviceCode: str(deviceId),
      deviceBoundAt: instant(now), updatedAt: instant(now)};
    if (generateInviteCode && !fieldString(member, 'inviteCode')) {
      const inviteCode = generateInviteCode(fieldString(member, 'name'), fieldString(member, 'phone'));
      if (inviteCode) fields.inviteCode = str(inviteCode);
    }
    const writes = [
      updateDoc(code, {used: {booleanValue: true}, usedAt: instant(now), usedByLinkHash: str(linkHash)}),
      updateDoc(member, fields, [...Object.keys(fields), 'eunoraPendingCodeHash']),
      createDoc(SESSIONS, linkHash, {memberId: str(memberId), deviceId: str(deviceId), createdAt: instant(now)})
    ];
    if (await commit(oauth, writes)) return;
  }
  throw unavailable();
}

export async function redeemEunoraCode(request, env, getAccessToken, buildProfile, generateInviteCode) {
  try {
    if (request.method !== 'POST') throw new LinkError('method_not_allowed', 405);
    const {code, sessionToken, deviceId} = await readRedemption(request);
    const oauth = await accessToken(env, getAccessToken);
    await reserveRedemptionAttempt(request, oauth);
    const [codeHash, linkHash] = await Promise.all([sha256(code), sha256(sessionToken)]);
    await connectMember(oauth, codeHash, linkHash, deviceId, generateInviteCode);
    const {member} = await authenticateSession(oauth, linkHash);
    return response({ok: true, profile: await buildProfile(oauth, member)});
  } catch (error) {
    const failure = error instanceof LinkError ? error : unavailable();
    return response({ok: false, error: failure.publicCode, message: failure.message,
      retryable: failure.status === 429 || failure.status >= 500}, failure.status);
  }
}
