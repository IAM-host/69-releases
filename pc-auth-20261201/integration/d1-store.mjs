// Bind an actual D1 database only after deployment and supervised enrollment.
// Every write below is a single atomic SQL statement. Do NOT port to KV get+put.
export class D1PcAuthStore {
  constructor(db) { this.db = db; }
  async getActiveDevice(uid, keyId) {
    const row = await this.db.prepare('SELECT public_jwk, epoch FROM pc_auth_devices WHERE uid = ? AND key_id = ? AND status = ?').bind(uid, keyId, 'active').first();
    if (!row) return null;
    try { return { jwk: JSON.parse(row.public_jwk), epoch: row.epoch }; } catch { return null; }
  }
  async insertNonce(record) {
    const result = await this.db.prepare(`INSERT INTO pc_auth_nonces(nonce, uid, key_id, device_epoch, payload_hash, issued_at, expires_at, used_at)
      SELECT ?, ?, ?, ?, ?, ?, ?, NULL WHERE EXISTS (
        SELECT 1 FROM pc_auth_devices WHERE uid = ? AND key_id = ? AND epoch = ? AND status = 'active'
      )`).bind(record.nonce, record.uid, record.keyId, record.deviceEpoch, record.payloadHash, record.issuedAt, record.expiresAt, record.uid, record.keyId, record.deviceEpoch).run();
    return result.success === true && result.meta.changes === 1;
  }
  async consumeNonce(record) {
    const result = await this.db.prepare(`UPDATE pc_auth_nonces SET used_at = ?
      WHERE nonce = ? AND uid = ? AND key_id = ? AND device_epoch = ? AND payload_hash = ? AND used_at IS NULL AND expires_at > ?
      AND EXISTS (SELECT 1 FROM pc_auth_devices WHERE uid = ? AND key_id = ? AND epoch = ? AND status = 'active')`)
      .bind(record.now, record.nonce, record.uid, record.keyId, record.deviceEpoch, record.payloadHash, record.now, record.uid, record.keyId, record.deviceEpoch).run();
    return result.success === true && result.meta.changes === 1;
  }
}
