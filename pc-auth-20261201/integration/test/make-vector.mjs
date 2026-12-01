// Generates a public-only software test fixture. Never writes a private key.
import { writeFileSync } from 'node:fs';
import { issueChallenge, keyThumbprint, signingBytes, sha256hex, base64url, decode64 } from '../pc-auth.mjs';
const key = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const full = await crypto.subtle.exportKey('jwk', key.publicKey);
const jwk = { kty: full.kty, n: full.n, e: full.e };
const keyId = await keyThumbprint(jwk);
const config = { audience: 'https://eunora-worker.eunora.workers.dev', origin: 'https://eunora-host.web.app', adminUid: 'fixture-admin-not-a-real-user', isProtectedTarget: () => true };
const now = 1_800_000_000;
const challenge = await issueChallenge({ config, identity: { uid: config.adminUid, token: 'fixture-token-not-valid' }, keyId, method: 'GET', path: '/admin/members?limit=20', bodyBytes: new Uint8Array(), now,
  store: { getActiveDevice: async () => ({ jwk, epoch: 1 }), insertNonce: async () => true } });
const signature = base64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.privateKey, signingBytes(challenge.payload)));
const vector = { note: 'Public-only software fixture. Not a TPM attestation or approved production key.', now, jwk, keyId, payload: challenge.payload,
  decoded: JSON.parse(new TextDecoder().decode(decode64(challenge.payload))), signingDigestHex: await sha256hex(signingBytes(challenge.payload)), signature };
writeFileSync(new URL('./vector.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('Wrote public-only integration/test/vector.json');
