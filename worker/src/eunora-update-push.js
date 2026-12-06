/** Main-app update hints. FCM acceptance never means a device installed an APK. */
const PROJECT_ID = "eunora-host";
const TOPIC = "eunora_self_updates_v1";
const LATEST_KEY = "eunora_update_latest_v1";
const SIGNAL_PREFIX = "eunora_update_signal_v1:";
const MAX_TTL_SECONDS = 28 * 24 * 60 * 60;
const MAX_ATTEMPTS = 12;
const MESSAGING_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";

function expiryFor(metadata) {
  const publishedAt = Date.parse(metadata.publishedAt);
  // A malformed/legacy record must never start an unbounded retry cycle.
  return Number.isFinite(publishedAt) ? publishedAt + MAX_TTL_SECONDS * 1000 : 0;
}

export async function getEunoraUpdateSignal(env, versionCode) {
  try {
    const raw = await env.SESSIONS.get(`${SIGNAL_PREFIX}${versionCode}`);
    if (!raw) return null;
    const state = JSON.parse(raw);
    return state?.versionCode === versionCode &&
      ["pending", "accepted", "failed"].includes(state.status) ? state : null;
  } catch {
    return null;
  }
}

async function saveState(env, state) {
  try {
    await env.SESSIONS.put(`${SIGNAL_PREFIX}${state.versionCode}`, JSON.stringify(state));
  } catch {
    // The committed release is the durable retry source even if this write fails.
    console.error("EUNORA update signal state could not be saved");
  }
}

/** Call only after GitHub publication AND the canonical metadata write succeeded. */
export async function signalEunoraUpdate(env, metadata, getAccessToken, { respectBackoff = false } = {}) {
  const now = Date.now();
  const expiresAt = expiryFor(metadata);
  const prior = await getEunoraUpdateSignal(env, metadata.versionCode);
  if (prior?.status === "accepted") return prior;
  if (respectBackoff && prior && (!prior.retryScheduled || prior.nextAttemptAt > now)) return prior;
  const previousAttempts = Number.isSafeInteger(prior?.attempts) ? Math.max(0, prior.attempts) : 0;
  if (!Number.isSafeInteger(metadata.versionCode) || metadata.versionCode < 1 ||
      expiresAt <= now || previousAttempts >= MAX_ATTEMPTS) {
    return { status: "failed", versionCode: metadata.versionCode, attempts: previousAttempts,
      retryScheduled: false, reason: "signal_expired_or_exhausted" };
  }

  const attempts = previousAttempts + 1;
  const nextAttemptAt = Math.min(expiresAt, now + Math.min(60_000 * 2 ** (attempts - 1), 6 * 60 * 60_000));
  const base = { versionCode: metadata.versionCode, attempts, expiresAt, nextAttemptAt };
  // Write only the final result: KV limits writes to the same key per second.
  // The canonical release recovers interrupted attempts. KV consistency still
  // permits duplicate hints, which the Android updater treats idempotently.
  let failureReason = "signal_unavailable";
  let retryable = true;
  let timeout;
  try {
    if (typeof getAccessToken !== "function") throw new Error("Messaging credentials unavailable");
    const controller = new AbortController();
    const deadline = new Promise((_, reject) => {
      timeout = setTimeout(() => {
        controller.abort();
        reject(new Error("Messaging deadline exceeded"));
      }, 15_000);
    });
    // The shared OAuth helper has no AbortSignal. Bound our wait for both OAuth
    // and FCM so a stalled upstream cannot hide a successfully published APK.
    const token = await Promise.race([getAccessToken(env, MESSAGING_SCOPE), deadline]);
    const response = await Promise.race([fetch(`https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({ message: {
        topic: TOPIC,
        data: { kind: "eunora_self_update", versionCode: String(metadata.versionCode) },
        android: {
          priority: "HIGH",
          ttl: `${Math.max(1, Math.min(MAX_TTL_SECONDS, Math.floor((expiresAt - now) / 1000)))}s`,
          collapse_key: "eunora_self_update"
        }
      } })
    }), deadline]);
    if (!response.ok) {
      failureReason = `fcm_http_${response.status}`;
      retryable = response.status !== 400 && response.status !== 404;
    } else {
      const body = await Promise.race([response.json(), deadline]);
      if (typeof body.name === "string" && body.name) {
        const accepted = { ...base, status: "accepted", retryScheduled: false,
          acceptedAt: new Date().toISOString(), messageName: body.name };
        await saveState(env, accepted);
        return accepted;
      }
      failureReason = "fcm_invalid_response";
    }
  } catch {
    // Do not expose OAuth responses, service-account details, or upstream bodies.
    failureReason = "signal_request_failed";
  } finally {
    if (timeout) clearTimeout(timeout);
  }
  const failed = { ...base, status: "failed", reason: failureReason,
    retryScheduled: retryable && attempts < MAX_ATTEMPTS && nextAttemptAt < expiresAt };
  await saveState(env, failed);
  return failed;
}

/** Retry only the latest committed release; newer releases supersede old hints. */
export async function retryEunoraUpdateSignals(env, getAccessToken) {
  try {
    const raw = await env.SESSIONS.get(LATEST_KEY);
    if (!raw) return null;
    const metadata = JSON.parse(raw);
    if (!metadata || !Number.isSafeInteger(metadata.versionCode) || !metadata.apkUrl ||
        !/^[a-f0-9]{64}$/.test(metadata.sha256 || "") ||
        !Number.isSafeInteger(metadata.sizeBytes) || metadata.sizeBytes < 1024) return null;
    return await signalEunoraUpdate(env, metadata, getAccessToken, { respectBackoff: true });
  } catch {
    console.error("EUNORA update signal retry unavailable");
    return null;
  }
}