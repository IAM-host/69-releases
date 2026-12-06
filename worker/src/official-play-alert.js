/**
 * Private EUNORA OFFICIAL FCM bridge: Google Play monitor -> admin devices.
 * v5 supports versionName changes, while retaining the existing v4 date input.
 * The shared Secret stays in Cloudflare; no Firebase key or FCM token is shared
 * with the monitoring Worker.
 */
const PROJECT = 'eunora-host';
const BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const FCM_ENDPOINT = `https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`;
const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const APP_KEYS = new Set(['kakao', 'tmap', 'idriver', 'logi', 'callmaner']);
const DATE = /^20\d{2}-\d{2}-\d{2}$/;
const VERSION = /^\d+(?:\.\d+){1,7}$/;
const ADMIN_UID = /^oa_[A-Za-z0-9_-]{32}$/;
const FCM_TOKEN = /^[A-Za-z0-9:_~.=-]{30,4096}$/;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function safeMatch(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  const encoder = new TextEncoder();
  const [x, y] = await Promise.all([a, b].map(async value =>
    new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value)))
  ));
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];
  return difference === 0;
}

function field(doc, key) {
  return doc?.fields?.[key]?.stringValue || '';
}

async function getDoc(token, collection, id) {
  const response = await fetch(`${BASE}/${collection}/${encodeURIComponent(id)}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Firestore GET ${response.status}`);
  return response.json();
}

// Firestore document create-with-ID is used as the duplicate suppression key.
async function claimEvent(token, id, kind) {
  const response = await fetch(`${BASE}/official_push_events?documentId=${encodeURIComponent(id)}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields: {
      createdAt: { timestampValue: new Date().toISOString() },
      kind: { stringValue: kind },
    } }),
  });
  if (response.status === 409) return false;
  if (!response.ok) throw new Error(`Firestore event ${response.status}`);
  return true;
}

async function releaseEvent(token, id) {
  // A failed FCM send should be retryable on the next scheduled pass.
  const response = await fetch(`${BASE}/official_push_events/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok && response.status !== 404) {
    throw new Error(`Firestore event release ${response.status}`);
  }
}

function normalVersion(value) {
  return typeof value === 'string' && value.length <= 64 && VERSION.test(value) ? value : null;
}

function compareVersions(left, right) {
  if (!normalVersion(left) || !normalVersion(right)) return null;
  const l = left.split('.').map(n => BigInt(n));
  const r = right.split('.').map(n => BigInt(n));
  for (let i = 0; i < Math.max(l.length, r.length); i++) {
    const a = l[i] ?? 0n;
    const b = r[i] ?? 0n;
    if (a !== b) return a > b ? 1 : -1;
  }
  return 0;
}

function parseAlert(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body) || !APP_KEYS.has(body.appKey)) return null;

  // New v5 payload (explicit eventType prevents accidentally treating a
  // malformed version request as a legacy date request).
  if (body.eventType === 'play_version_changed') {
    if (!normalVersion(body.previousVersion) || !normalVersion(body.currentVersion) ||
        compareVersions(body.currentVersion, body.previousVersion) !== 1 ||
        (body.updatedDate !== undefined &&
          (typeof body.updatedDate !== 'string' ||
           (body.updatedDate !== '' && !DATE.test(body.updatedDate))))) return null;
    return {
      eventType: 'play_version_changed',
      appKey: body.appKey,
      previousVersion: body.previousVersion,
      currentVersion: body.currentVersion,
      // Separate namespace from v4's play_<app>_<date>_<uid> documents.
      eventId: uid => `play_version_${body.appKey}_${body.currentVersion}_${uid}`,
      kind: 'play_version_change',
      // Existing Android app recognises kind=app_update and docId=appKey.
      // Extra fields allow a future client to show exact version details.
      data: {
        kind: 'app_update',
        docId: body.appKey,
        // Kept for clients of the existing v4 APK. May be unchanged even
        // though the versionName has increased.
        updatedDate: body.updatedDate ?? '',
        previousVersion: body.previousVersion,
        currentVersion: body.currentVersion,
      },
    };
  }

  // Backward compatible v4. Unknown event types are rejected.
  if (body.eventType !== undefined && body.eventType !== 'play_date_changed') return null;
  if (typeof body.previousDate !== 'string' || typeof body.currentDate !== 'string' ||
      !DATE.test(body.previousDate) || !DATE.test(body.currentDate) ||
      body.currentDate <= body.previousDate) return null;
  return {
    eventType: 'play_date_changed',
    appKey: body.appKey,
    currentDate: body.currentDate,
    eventId: uid => `play_${body.appKey}_${body.currentDate}_${uid}`,
    kind: 'play_date_change',
    data: {
      kind: 'app_update',
      docId: body.appKey,
      updatedDate: body.currentDate,
    },
  };
}

async function sendFcm(oauth, token, data) {
  const message = { message: {
    token,
    data,
    android: { priority: 'HIGH', ttl: '86400s' },
  } };
  const response = await fetch(FCM_ENDPOINT, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${oauth}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(message),
  });
  return response.ok;
}

export async function handleOfficialPlayAlert(req, env, getAccessToken) {
  if (req.method !== 'POST') return json({ ok: false, error: 'METHOD_NOT_ALLOWED' }, 405);
  const suppliedAuth = req.headers.get('Authorization') || '';
  const secret = env.OFFICIAL_MONITOR_SHARED_SECRET;
  if (typeof secret !== 'string' || secret.length < 32 ||
      !await safeMatch(suppliedAuth, `Bearer ${secret}`)) {
    return json({ ok: false, error: 'UNAUTHORIZED' }, 403);
  }

  try {
    const bodyText = await req.text();
    if (bodyText.length > 1024) return json({ ok: false, error: 'BAD_REQUEST' }, 400);
    let body;
    try { body = JSON.parse(bodyText); }
    catch { return json({ ok: false, error: 'BAD_REQUEST' }, 400); }
    const alert = parseAlert(body);
    if (!alert) return json({ ok: false, error: 'BAD_FIELDS' }, 400);

    const firestoreAccess = await getAccessToken(env);
    const fcmAccess = await getAccessToken(env, FCM_SCOPE);
    const counts = { sent: 0, duplicate: 0, failed: 0, skipped: 0 };

    // Approved admins only; at most two configured slots.
    for (const slot of ['slot1', 'slot2']) {
      const slotDoc = await getDoc(firestoreAccess, 'official_admin_slots', slot);
      const uid = field(slotDoc, 'uid');
      if (!ADMIN_UID.test(uid)) { counts.skipped++; continue; }
      const device = await getDoc(firestoreAccess, 'official_admin_devices', uid);
      if (field(device, 'status') !== 'active' || field(device, 'slot') !== slot) {
        counts.skipped++; continue;
      }
      const registration = await getDoc(firestoreAccess, 'official_push_tokens', uid);
      const token = field(registration, 'token');
      if (field(registration, 'role') !== 'admin' || field(registration, 'uid') !== uid ||
          !FCM_TOKEN.test(token)) {
        counts.skipped++; continue;
      }

      const id = alert.eventId(uid);
      if (!await claimEvent(firestoreAccess, id, alert.kind)) {
        counts.duplicate++; continue;
      }
      const ok = await sendFcm(fcmAccess, token, alert.data);
      if (ok) {
        counts.sent++;
      } else {
        // Release the claim, so the next scheduled attempt may retry.
        await releaseEvent(firestoreAccess, id);
        counts.failed++;
      }
    }

    return json({
      ok: true,
      eventType: alert.eventType,
      ...(alert.eventType === 'play_version_changed'
        ? { currentVersion: alert.currentVersion }
        : { currentDate: alert.currentDate }),
      ...counts,
    });
  } catch (error) {
    console.error('Play monitor bridge error:', String(error?.message || error).slice(0, 120));
    return json({ ok: false, error: 'BRIDGE_UNAVAILABLE' }, 503);
  }
}
