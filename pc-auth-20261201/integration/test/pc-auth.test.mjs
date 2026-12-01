import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { issueChallenge, verifyRequest, keyThumbprint, signingBytes, sha256hex, base64url, PcAuthError, decode64 } from '../pc-auth.mjs';
import { D1PcAuthStore } from '../d1-store.mjs';

const configuration = {
  audience: 'https://eunora-worker.eunora.workers.dev', origin: 'https://eunora-host.web.app', adminUid: 'test-admin-uid',
  isProtectedTarget: ({ pathname }) => pathname === '/admin/members' || pathname === '/admin/notices',
};
const identity = { uid: 'test-admin-uid', token: 'verified-firebase-token-placeholder' };
const now = 1_800_000_000;
const encoder = new TextEncoder();
const keyPair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const rawJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
const jwk = { kty: rawJwk.kty, n: rawJwk.n, e: rawJwk.e };
const keyId = await keyThumbprint(jwk);

function database() {
  const sql = new DatabaseSync(':memory:');
  sql.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  sql.prepare("INSERT INTO pc_auth_devices(key_id, uid, slot, public_jwk, epoch, status, approved_at) VALUES(?, ?, 1, ?, 1, 'active', ?)").run(keyId, identity.uid, JSON.stringify(jwk), now);
  const db = {
    prepare(query) {
      const statement = sql.prepare(query);
      return { bind(...values) { return {
        async first() { return statement.get(...values) || null; },
        async run() { const result = statement.run(...values); return { success: true, meta: { changes: Number(result.changes) } }; },
      }; } };
    },
  };
  return { sql, store: new D1PcAuthStore(db) };
}
async function setup({ method = 'POST', path = '/admin/members', body = '{"status":"paid"}', config = configuration } = {}) {
  const { sql, store } = database();
  const bytes = encoder.encode(body);
  const challenge = await issueChallenge({ config, identity, keyId, method, path, bodyBytes: bytes, store, now });
  const signature = base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keyPair.privateKey, signingBytes(challenge.payload)));
  function request({ token = identity.token, requestMethod = method, requestPath = path, requestBody = body, payload = challenge.payload, proof = signature, origin = config.origin } = {}) {
    const headers = { origin, Authorization: 'Bearer ' + token, 'X-Eunora-PC-Challenge': payload, 'X-Eunora-PC-Signature': proof, ...(requestMethod === 'GET' ? {} : { 'content-type': 'application/json' }) };
    return new Request(config.audience + requestPath, { method: requestMethod, headers, ...(requestMethod === 'GET' ? {} : { body: requestBody }) });
  }
  return { sql, store, challenge, signature, request };
}
async function denied(operation, expected) {
  await assert.rejects(operation, error => error instanceof PcAuthError && error.code === expected);
}

test('approved key signs exact request; same challenge cannot be replayed', async () => {
  const f = await setup();
  assert.deepEqual(await verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now }), { uid: identity.uid, keyId, deviceEpoch: 1 });
  await denied(verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now }), 'challenge_used_or_revoked');
});
test('concurrent proof submissions consume exactly once in atomic SQL', async () => {
  const f = await setup();
  const results = await Promise.allSettled(Array.from({ length: 8 }, () => verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now })));
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(f.sql.prepare('SELECT COUNT(*) AS count FROM pc_auth_nonces WHERE used_at IS NOT NULL').get().count, 1);
});
test('body, method, path and Firebase token are bound to signed request', async t => {
  for (const [name, altered, principal] of [
    ['body', { requestBody: '{"status":"unpaid"}' }, identity],
    ['method', { requestMethod: 'PATCH' }, identity],
    ['path', { requestPath: '/admin/notices' }, identity],
    ['token', { token: 'different-validated-token' }, { ...identity, token: 'different-validated-token' }],
  ]) await t.test(name, async () => {
    const f = await setup();
    await denied(verifyRequest({ config: configuration, identity: principal, request: f.request(altered), store: f.store, now }), 'request_binding_mismatch');
    assert.equal(f.sql.prepare('SELECT used_at FROM pc_auth_nonces').get().used_at, null);
  });
});
test('query string pagination is bound exactly', async () => {
  const f = await setup({ method: 'GET', path: '/admin/members?limit=20&cursor=a%2Fb', body: '' });
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ requestPath: '/admin/members?limit=20&cursor=other' }), store: f.store, now }), 'request_binding_mismatch');
  await verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now });
});
test('expired challenge is rejected before execution', async () => {
  const f = await setup();
  await denied(verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now: now + 60 }), 'expired_challenge');
});
test('revoked device fails even with fresh unconsumed valid signature', async () => {
  const f = await setup();
  f.sql.prepare("UPDATE pc_auth_devices SET status = 'revoked' WHERE key_id = ?").run(keyId);
  await denied(verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now }), 'device_not_approved');
});
test('device epoch change invalidates pre-existing challenge', async () => {
  const f = await setup();
  f.sql.prepare('UPDATE pc_auth_devices SET epoch = 2 WHERE key_id = ?').run(keyId);
  await denied(verifyRequest({ config: configuration, identity, request: f.request(), store: f.store, now }), 'device_not_approved');
});
test('revocation racing after signature verification is checked again atomically', async () => {
  const f = await setup();
  const store = { getActiveDevice: f.store.getActiveDevice.bind(f.store), async consumeNonce(record) {
    f.sql.prepare("UPDATE pc_auth_devices SET status = 'revoked' WHERE key_id = ?").run(keyId);
    return f.store.consumeNonce(record);
  } };
  await denied(verifyRequest({ config: configuration, identity, request: f.request(), store, now }), 'challenge_used_or_revoked');
});
test('wrong RSA key and tampered signature fail without consuming nonce', async () => {
  const f = await setup();
  const wrong = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
  const signature = base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', wrong.privateKey, signingBytes(f.challenge.payload)));
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ proof: signature }), store: f.store, now }), 'invalid_pc_signature');
  const tampered = decode64(f.signature); tampered[0] ^= 1;
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ proof: base64url(tampered) }), store: f.store, now }), 'invalid_pc_signature');
  assert.equal(f.sql.prepare('SELECT used_at FROM pc_auth_nonces').get().used_at, null);
});
test('unsigned/unknown/altered challenges cannot reuse existing nonce', async () => {
  const f = await setup();
  const object = JSON.parse(new TextDecoder().decode(decode64(f.challenge.payload)));
  object.exp += 1;
  const payload = base64url(encoder.encode(JSON.stringify(object)));
  const signature = base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keyPair.privateKey, signingBytes(payload)));
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ payload, proof: signature }), store: f.store, now }), 'challenge_used_or_revoked');
});
test('unapproved key cannot issue challenge', async () => {
  const f = database();
  await denied(issueChallenge({ config: configuration, identity, keyId: base64url(new Uint8Array(32)), method: 'GET', path: '/admin/members', bodyBytes: new Uint8Array(), store: f.store, now }), 'device_not_approved');
});
test('missing config, incorrect admin UID, Origin and bearer context fail closed', async () => {
  const f = await setup();
  await denied(verifyRequest({ config: undefined, identity, request: f.request(), store: f.store, now }), 'pc_auth_not_configured');
  await denied(verifyRequest({ config: configuration, identity: { ...identity, uid: 'other' }, request: f.request(), store: f.store, now }), 'admin_required');
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ origin: 'https://evil.example' }), store: f.store, now }), 'invalid_request_context');
  await denied(verifyRequest({ config: configuration, identity, request: f.request({ token: 'mismatched' }), store: f.store, now }), 'invalid_request_context');
});
test('challenge issuance denies target confusion and unsupported API paths', async t => {
  for (const path of ['//evil.example/admin/members', '/admin/../admin/members', '/admin/members#x', '/admin/members\n', '/public', '/admin\\members']) await t.test(JSON.stringify(path), async () => {
    const f = database();
    await assert.rejects(issueChallenge({ config: configuration, identity, keyId, method: 'GET', path, bodyBytes: new Uint8Array(), store: f.store, now }), PcAuthError);
  });
});
test('two slots per admin; a third active device in a used slot fails', async () => {
  const f = database();
  const insert = f.sql.prepare("INSERT INTO pc_auth_devices(key_id, uid, slot, public_jwk, epoch, status, approved_at) VALUES(?, ?, ?, ?, 1, 'active', ?)");
  insert.run('second', identity.uid, 2, JSON.stringify(jwk), now);
  assert.throws(() => insert.run('third', identity.uid, 2, JSON.stringify(jwk), now));
  assert.throws(() => insert.run('third', identity.uid, 3, JSON.stringify(jwk), now));
});
test('public cross-language fixture agrees on thumbprint, digest and signature', async () => {
  const vector = JSON.parse(readFileSync(new URL('./vector.json', import.meta.url), 'utf8'));
  assert.equal(await keyThumbprint(vector.jwk), vector.keyId);
  assert.equal(await sha256hex(signingBytes(vector.payload)), vector.signingDigestHex);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(decode64(vector.payload))), vector.decoded);
  const key = await crypto.subtle.importKey('jwk', vector.jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode64(vector.signature, 256), signingBytes(vector.payload)), true);
});
test('oversized streaming body is rejected promptly without content-length', { timeout: 2000 }, async () => {
  const f = await setup();
  const request = f.request();
  const oversized = new Request(request.url, { method: 'POST', headers: request.headers,
    body: new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(1024 * 1024 + 1)); controller.close(); } }), duplex: 'half' });
  await denied(verifyRequest({ config: configuration, identity, request: oversized, store: f.store, now }), 'invalid_request_body');
  await oversized.body.cancel();
});
test('exported JWK metadata permits only explicit RS256/signature values', async () => {
  assert.equal(await keyThumbprint({ ...jwk, alg: 'RS256', use: 'sig' }), keyId);
  await denied(keyThumbprint({ ...jwk, alg: 'RSA-OAEP' }), 'invalid_device_key');
  await denied(keyThumbprint({ ...jwk, use: 'enc' }), 'invalid_device_key');
  await denied(keyThumbprint({ ...jwk, d: 'private' }), 'invalid_device_key');
});
test('unsigned content-type and method override cannot change request semantics', async () => {
  const f = await setup();
  const wrongType = f.request(); wrongType.headers.set('content-type', 'application/x-www-form-urlencoded');
  await denied(verifyRequest({ config: configuration, identity, request: wrongType, store: f.store, now }), 'unsupported_content_type');
  const override = f.request(); override.headers.set('x-http-method-override', 'DELETE');
  await denied(verifyRequest({ config: configuration, identity, request: override, store: f.store, now }), 'unsupported_request_headers');
  assert.equal(f.sql.prepare('SELECT used_at FROM pc_auth_nonces').get().used_at, null);
});
test('helper/server path length limit is 2048 ASCII bytes', async () => {
  const f = database();
  await denied(issueChallenge({ config: { ...configuration, isProtectedTarget: () => true }, identity, keyId, method: 'GET', path: '/' + 'x'.repeat(2048), bodyBytes: new Uint8Array(), store: f.store, now }), 'invalid_request_target');
});
