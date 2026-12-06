/**
 * EUNORA main-app APK releases. Separate from EUNORA OFFICIAL's releases.
 * POST/GET admin endpoint: Firebase admin JWT verified by the existing code.
 * Public version: /app-version supplies the exact APK hash and size for verification.
 * GitHub repository: IAM-host/69-releases; preserve v#.# tags, publish new signed Release APK assets.
 */
import { adminCors, verifyFirebaseAdmin } from "./official-updates.js";
import { getEunoraUpdateSignal, signalEunoraUpdate } from "./eunora-update-push.js";

const REPO = "IAM-host/69-releases";
const KEY = "eunora_update_latest_v1";
const MAX_APK_BYTES = 30 * 1024 * 1024;
const APP_NAME = "EUNORA";
// Reject known debug and unsigned build filenames. This is a guardrail, NOT a cryptographic signature check.

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function emptyVersionInfo(env, ok = true) {
  // This production rollout starts at code 1. Unreleased development settings
  // (including old APP_VERSION_CODE/APK_URL values) are never advertised.
  return {
    ok,
    versionCode: 0,
    versionName: "",
    apkUrl: "",
    sha256: "",
    sizeBytes: 0,
    message: env.APP_UPDATE_MESSAGE || "새 버전이 있습니다."
  };
}

async function readStoredRelease(env) {
  const value = await env.SESSIONS.get(KEY);
  if (!value) return null;
  const metadata = JSON.parse(value);
  if (!metadata || !Number.isSafeInteger(metadata.versionCode) ||
      metadata.versionCode < 1 || metadata.versionCode > 2147483647 ||
      !/^\d+(?:\.\d+){1,3}$/.test(metadata.versionName || "") ||
      typeof metadata.apkUrl !== "string" || !metadata.apkUrl ||
      !/^[a-f0-9]{64}$/.test(metadata.sha256 || "") ||
      !Number.isSafeInteger(metadata.sizeBytes) || metadata.sizeBytes < 1024 ||
      metadata.sizeBytes > MAX_APK_BYTES) {
    throw new Error("EUNORA release metadata is invalid");
  }
  return metadata;
}

export async function getEunoraVersionInfo(env) {
  try {
    const stored = await readStoredRelease(env);
    // The managed KV record is the only source of downloadable APK metadata.
    if (stored) {
      return {
        ok: true,
        versionCode: stored.versionCode,
        versionName: stored.versionName,
        apkUrl: stored.apkUrl,
        sha256: stored.sha256,
        sizeBytes: stored.sizeBytes,
        message: env.APP_UPDATE_MESSAGE || "새 버전이 있습니다."
      };
    }
  } catch (err) {
    console.error("EUNORA /app-version metadata unavailable");
    return emptyVersionInfo(env, false);
  }
  return emptyVersionInfo(env);
}

function githubHeaders(env, contentType) {
  return {
    Authorization: `Bearer ${env.EUNORA_GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "EUNORA-Release-Manager",
    ...(contentType ? { "Content-Type": contentType } : {})
  };
}

async function githubRequest(env, url, method = "GET", payload) {
  const options = { method, headers: githubHeaders(env, payload === undefined ? undefined : "application/json") };
  if (payload !== undefined) options.body = JSON.stringify(payload);
  const response = await fetch(url, options);
  const content = await response.text();
  let data;
  try { data = JSON.parse(content); } catch { data = {}; }
  if (!response.ok) {
    const message = typeof data.message === "string" ? data.message : content.slice(0, 150);
    const err = new Error(`GitHub ${response.status}: ${message}`);
    err.status = response.status;
    throw err;
  }
  return data;
}

function normalizeRelease(release) {
  const tagName = String(release.tag_name || "");
  const versionName = /^v(\d+(?:\.\d+){1,3})$/.exec(tagName)?.[1] || "";
  const desc = String(release.body || "") + " " + String(release.name || "");
  const codeString = /versionCode\s*[:=]\s*(\d+)/i.exec(desc)?.[1] ||
                     /\(code\s+(\d+)\)/i.exec(desc)?.[1] || null;
  const asset = (release.assets || []).find(a => String(a.name || "").toLowerCase().endsWith(".apk"));
  return {
    releaseTag: tagName,
    releaseUrl: typeof release.html_url === "string" ? release.html_url : "",
    versionName: versionName || String(release.tag_name || release.name || ""),
    // Old releases may not record Android versionCode. Never invent it.
    versionCode: codeString ? Number(codeString) : null,
    sizeBytes: asset && Number.isFinite(asset.size) ? asset.size : null,
    apkUrl: asset?.browser_download_url || "",
    publishedAt: release.published_at || null
  };
}

async function fetchReleaseList(env) {
  const list = await githubRequest(env, `https://api.github.com/repos/${REPO}/releases?per_page=30`);
  if (!Array.isArray(list)) throw new Error("Unexpected GitHub release list");
  return list.filter(r => !r.draft && !r.prerelease).map(normalizeRelease);
}

async function ensureTagAvailable(env, tag) {
  // Avoid accidental reuse or changes to existing releases, including the existing v1.0.
  try {
    await githubRequest(env, `https://api.github.com/repos/${REPO}/releases/tags/${encodeURIComponent(tag)}`);
    return false;
  } catch (error) {
    if (error.status === 404) return true;
    throw error;
  }
}

export async function publishEunoraRelease(env, request, getAccessToken) {
  const rawCode = request.headers.get("X-Version-Code") || "";
  const versionName = (request.headers.get("X-Version-Name") || "").trim();
  const code = Number(rawCode);
  if (!/^\d+$/.test(rawCode) || !Number.isSafeInteger(code) || code <= 0 || code > 2147483647 ||
      !/^\d+(?:\.\d+){1,3}$/.test(versionName)) {
    return json({ ok: false, error: "버전 이름 또는 버전 코드가 올바르지 않습니다." }, 400);
  }

  const encodedFileName = request.headers.get("X-APK-File-Name") || "";
  let originalFileName = "";
  try {
    originalFileName = decodeURIComponent(encodedFileName);
  } catch {
    return json({ ok: false, error: "APK 파일 이름이 올바르지 않습니다." }, 400);
  }
  if (!originalFileName || originalFileName.length > 200 ||
      !/^[^/\\]+\.apk$/i.test(originalFileName) ||
      /(?:^|[_.-])(?:debug|unsigned)(?:[_.-]|$)/i.test(originalFileName)) {
    return json({ ok: false, error: "서명된 Release APK를 선택하세요. Debug 및 unsigned APK는 배포하지 않습니다." }, 400);
  }

  const current = await readStoredRelease(env);
  const minimum = current?.versionCode || 0;
  if (code <= minimum) {
    return json({ ok: false, error: `버전 코드는 현재 버전 코드 ${minimum}보다 커야 합니다.` }, 409);
  }

  const tag = `v${versionName}`;
  if (!(await ensureTagAvailable(env, tag))) {
    return json({ ok: false, error: `GitHub에 ${tag} 태그의 릴리스가 이미 존재합니다.` }, 409);
  }

  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_APK_BYTES) {
    return json({ ok: false, error: "APK 파일은 30MB 이하여야 합니다." }, 413);
  }
  const apk = await request.arrayBuffer();
  const bytes = new Uint8Array(apk);
  if (bytes.length < 1024 || bytes.length > MAX_APK_BYTES ||
      !(bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04)) {
    return json({ ok: false, error: "올바른 APK 파일(1KB~30MB)을 선택하세요." }, 400);
  }

  const sha = await crypto.subtle.digest("SHA-256", apk);
  const sha256 = Array.from(new Uint8Array(sha), b => b.toString(16).padStart(2, "0")).join("");
  const root = `https://api.github.com/repos/${REPO}`;
  let release = null;
  let wasPublished = false;
  let metadata;
  try {
    // A draft prevents clients seeing a release without a complete APK asset.
    release = await githubRequest(env, `${root}/releases`, "POST", {
      tag_name: tag,
      name: `${APP_NAME} ${versionName} (code ${code})`,
      draft: true,
      prerelease: false,
      body: `${APP_NAME} release. versionCode: ${code}.`
    });
    const assetName = `EUNORA-v${versionName}.apk`;
    const uploadUrl = `https://uploads.github.com/repos/${REPO}/releases/${release.id}/assets?name=${encodeURIComponent(assetName)}`;
    const uploadResponse = await fetch(uploadUrl, {
      method: "POST",
      headers: githubHeaders(env, "application/vnd.android.package-archive"),
      body: apk
    });
    const uploadJson = await uploadResponse.json();
    if (!uploadResponse.ok || !uploadJson.browser_download_url) {
      throw new Error(`GitHub APK asset upload failed: ${uploadResponse.status}`);
    }
    const published = await githubRequest(env, `${root}/releases/${release.id}`, "PATCH", { draft: false });
    wasPublished = true;
    // One canonical release record is stored for /app-version and admin current.
    // Its tag, URL and published time point to the exact GitHub release.
    metadata = {
      ok: true,
      versionCode: code,
      versionName,
      releaseTag: tag,
      releaseUrl: published.html_url || `https://github.com/${REPO}/releases/tag/${encodeURIComponent(tag)}`,
      apkUrl: uploadJson.browser_download_url,
      sha256,
      sizeBytes: bytes.length,
      publishedAt: published.published_at || new Date().toISOString()
    };
    await env.SESSIONS.put(KEY, JSON.stringify(metadata));
  } catch (error) {
    console.error("EUNORA release publish error", String(error));
    return json({
      ok: false,
      error: String(error),
      note: release ? (wasPublished
        ? "릴리스는 공개됐지만 최신 버전 메타데이터 저장에 실패했을 수 있습니다. 재시도 전 GitHub 릴리스와 KV를 확인하세요."
        : "GitHub에 임시 릴리스가 남아 있을 수 있습니다. 재시도 전 확인하세요.") : undefined
    }, 502);
  }
  // Publication is committed. A messaging problem must never turn this into a
  // failed APK release or encourage an administrator to upload the same tag.
  let updateSignal;
  try {
    updateSignal = await signalEunoraUpdate(env, metadata, getAccessToken);
  } catch {
    updateSignal = { status: "failed", versionCode: code, retryScheduled: true,
      reason: "signal_unavailable" };
  }
  return json({ ...metadata, updateSignal }, 201);
}

export async function handleEunoraUpdaterRequest(request, env, getAccessToken) {
  const url = new URL(request.url);
  if (url.pathname !== "/eunora/admin/releases") {
    return json({ ok: false, error: "Not found" }, 404);
  }
  if (request.method === "OPTIONS") {
    return adminCors(new Response(null, { status: 204 }), request, env);
  }
  if (!["GET", "POST"].includes(request.method)) {
    return adminCors(json({ ok: false, error: "Method not allowed" }, 405), request, env);
  }
  try {
    if (!await verifyFirebaseAdmin(request, env)) {
      return adminCors(json({ ok: false, error: "Administrator authentication required" }, 403), request, env);
    }
    if (!env.EUNORA_GITHUB_TOKEN) {
      return adminCors(json({ ok: false, error: "EUNORA GitHub token is not configured" }, 503), request, env);
    }
    if (request.method === "GET") {
      const [stored, releases] = await Promise.all([readStoredRelease(env), fetchReleaseList(env)]);
      const updateSignal = stored ? await getEunoraUpdateSignal(env, stored.versionCode) : null;
      const latest = stored ? { ...stored, source: "managed", updateSignal } : null;
      if (stored) {
        const tag = stored.releaseTag || `v${stored.versionName}`;
        let historyMatch = releases.find(r => r.releaseTag === tag);
        if (!historyMatch) {
          // An older managed release can move outside the first 30 results;
          // fetch its real GitHub tag instead of inventing a history entry.
          let githubRelease;
          try {
            githubRelease = await githubRequest(env,
              `https://api.github.com/repos/${REPO}/releases/tags/${encodeURIComponent(tag)}`);
          } catch (err) {
            return adminCors(json({ ok: false,
              error: "서버에 기록된 최신 버전을 GitHub에서 확인할 수 없습니다." }, 409), request, env);
          }
          historyMatch = normalizeRelease(githubRelease);
          releases.unshift(historyMatch);
        }
        if (historyMatch.versionCode !== stored.versionCode ||
            historyMatch.versionName !== stored.versionName ||
            historyMatch.apkUrl !== stored.apkUrl) {
          return adminCors(json({ ok: false,
            error: "최신 GitHub 릴리스와 서버 버전 정보가 일치하지 않습니다. 배포 기록을 확인하세요." }, 409), request, env);
        }
      }
      return adminCors(json({ ok: true, latest, releases }), request, env);
    }
    return adminCors(await publishEunoraRelease(env, request, getAccessToken), request, env);
  } catch (error) {
    console.error("EUNORA updater endpoint error", String(error));
    return adminCors(json({ ok: false, error: "EUNORA update service error" }, 503), request, env);
  }
}