import { authenticateEunora, redeemEunoraCode } from "./eunora-link.js";
import { handleMileageRedemption } from "./mileage-api.js";
import { recordDepositInbox, commitConfirmedPayment, runAutomaticSettlements, getMileageAvailability } from "./referral-finance.js";
import { handleOfficialUpdaterRequest } from "./official-updates.js";
import { handlePcAuthRequest, isPrivilegedRoute, pcPreflight, requirePrivilegedPc } from "./pc-auth-controller.js";
import { normalizeRegion } from "./region-normalizer.js";
import { handleEunoraUpdaterRequest, getEunoraVersionInfo } from "./eunora-updates.js";
import { handleOfficialLink } from "./official-link.js";
import { handleOfficialPush } from "./official-push.js";
import { handleOfficialPlayAlert } from "./official-play-alert.js";
import { retryEunoraUpdateSignals } from "./eunora-update-push.js";
/**
 * EUNORA Telegram Bot + Device Bind API
 */

const ADMIN_TELEGRAM_ID = "1289706382";
// 가입 신청 알림만 수신하는 대상. 관리자 명령 권한과는 별개.
const SIGNUP_NOTIFICATION_TELEGRAM_IDS = [ADMIN_TELEGRAM_ID, "6271237115"];
const ADMIN_LOGIN_NAME = "@admin";
const ADMIN_LOGIN_PHONE = "0616669999";

function isAdminAccount(name, phone) {
  const n = String(name || "").trim();
  const p = String(phone || "").replace(/\D/g, "");
  return n === ADMIN_LOGIN_NAME && p === ADMIN_LOGIN_PHONE;
}

function adminCheckPayload(phone) {
  return {
    ok: true,
    bound: true,
    allowed: true,
    status: "paid",
    memberId: "admin",
    name: ADMIN_LOGIN_NAME,
    phone: phone || ADMIN_LOGIN_PHONE,
    inviteCode: "ADMIN",
    expiresAt: null,
    mileage: 0,
    admin: true,
  };
}

async function rememberAdminDevice(env, deviceId, phone, name) {
  if (!deviceId) return;
  const accessToken = await getAccessToken(env);
  const url =
    `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/adminDevices/${encodeURIComponent(deviceId)}`;
  const now = new Date().toISOString();
  await fetch(url, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      fields: {
        deviceId: { stringValue: deviceId },
        phone: { stringValue: String(phone || "") },
        name: { stringValue: String(name || "") },
        admin: { booleanValue: true },
        updatedAt: { timestampValue: now },
      },
    }),
  });
}

async function findAdminDevice(accessToken, deviceId) {
  if (!deviceId) return null;
  const url =
    `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/adminDevices/${encodeURIComponent(deviceId)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) return null;
  const data = await res.json();
  return data && data.fields ? data : null;
}
const PROJECT_ID = "eunora-host";

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);

      // New Firestore admin API is ALWAYS Firebase+TPM protected.
      if (url.pathname.startsWith("/admin/pc-auth/")) {
        return await handlePcAuthRequest(request, env, getAccessToken);
      }
      // Staged deployment: migrate website BEFORE setting PC_AUTH_ENFORCE=true.
      // When enabled, every existing privileged admin route fails closed without
      // a one-use TPM proof bound to this exact request, UID and token.
      if (isPrivilegedRoute(url.pathname) && env.PC_AUTH_ENFORCE === "true") {
        if (request.method === "OPTIONS") return pcPreflight(request);
        const pc = await requirePrivilegedPc(request, env);
        if (!pc.ok) return pc.response;
      }

      // EUNORA OFFICIAL: Play Store 업데이트 감지 알림
      if (url.pathname === "/official/push/play-alert") {
      return await handleOfficialPlayAlert(request, env, getAccessToken);
      }

      // EUNORA OFFICIAL: member linking and license status, isolated from EUNORA APIs.
      if (["/official/link/issue", "/official/link/redeem", "/official/session",
        "/official/admin/enroll/status", "/official/admin/devices", "/official/admin/devices/approve",
        "/official/admin/devices/reject", "/official/admin/devices/revoke"].includes(url.pathname)) {
        return await handleOfficialLink(request, env, getAccessToken);
      }

      // EUNORA OFFICIAL FCM: authenticated token enrollment / server-mediated delivery.
      if (url.pathname === "/official/push/token" || url.pathname === "/official/push/dispatch") {
        return await handleOfficialPush(request, env, getAccessToken);
      }

      // EUNORA OFFICIAL: separate admin release manager & public version endpoint.
      if (url.pathname === "/official/version" || url.pathname === "/official/admin/releases") {
        return await handleOfficialUpdaterRequest(request, env);
      }

      // EUNORA: authenticated APK release management; completely separate from OFFICIAL.
      if (url.pathname === "/eunora/admin/releases") {
        return await handleEunoraUpdaterRequest(request, env, getAccessToken);
      }

      if (request.method === "OPTIONS") {
        return cors(new Response(null, { status: 204 }));
      }

      if (url.pathname === "/eunora/link/redeem") {
        return redeemEunoraCode(request, env, getAccessToken, buildMemberCheckPayload, generateInviteCode);
      }
      if (request.method === "POST" && url.pathname === "/eunora/mileage/redeem") {
        return handleMileageRedemption(request, env, getAccessToken, buildMemberCheckPayload, { linked: true });
      }
      if (request.method === "POST" && ["/eunora/session", "/eunora/my-referrals", "/eunora/my-mileage"].includes(url.pathname)) {
        return handleEunoraMemberRead(request, env, url.pathname);
      }

      // 기기 연결: 이름+전화+deviceId
      if (request.method === "POST" && url.pathname === "/bind-device") {
        const body = await request.json();
        const result = await bindDevice(env, body);
        return cors(json(result, result.ok ? 200 : 400));
      }

      // 기기 상태 확인
      if (request.method === "POST" && url.pathname === "/check-device") {
        const body = await request.json();
        const result = await checkDevice(env, body);
        return cors(json(result, result.ok ? 200 : 400));
      }

      // 관리자 확인 (이름+전화)
      if (request.method === "POST" && url.pathname === "/check-admin") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const phone = String(body.phone || "").replace(/\D/g, "");
        const admin = isAdminAccount(name, phone);
        return cors(json({ ok: true, admin }));
      }

      // 내 추천 목록
      if (request.method === "POST" && url.pathname === "/my-referrals") {
        const body = await request.json();
        const result = await myReferrals(env, body);
        return cors(json(result, result.ok ? 200 : 400));
      }

      if (request.method === "POST" && url.pathname === "/mileage/redeem") {
        return handleMileageRedemption(request, env, getAccessToken, buildMemberCheckPayload);
      }

      // 내 마일리지 내역
      if (request.method === "POST" && url.pathname === "/my-mileage") {
        const body = await request.json();
        const result = await myMileage(env, body);
        return cors(json(result, result.ok ? 200 : 400));
      }

      // EUNORA app update check: preserve the original response contract.
      // Until an admin publishes via /eunora/admin/releases, use legacy env values.
      if (url.pathname === "/app-version") {
        const response = json(await getEunoraVersionInfo(env));
response.headers.set("Cache-Control", "no-store");
return cors(response);
      }

      // 입금 문자
      if (request.method === "POST" && url.pathname === "/deposit-sms") {
        const body = await request.json();
        const result = await handleDepositSms(env, body);
        return cors(json(result, result.ok ? 200 : 400));
      }

      // 텔레그램 웹훅
      if (request.method === "POST") {
        const update = await request.json();
        await handleUpdate(update, env, ctx);
        return new Response("OK");
      }

      return new Response("EUNORA Bot is running");
    } catch (err) {
      console.error(err);
      return cors(json({ ok: false, error: String(err) }, 500));
    }
  },

  async scheduled(event, env, ctx) {
    if (event.cron === "* * * * *") {
      ctx.waitUntil(runAutomaticSettlements(env, getAccessToken));
      return;
    }
    ctx.waitUntil(expireMembers(env));
ctx.waitUntil(retryEunoraUpdateSignals(env, getAccessToken));
    // Expired one-use TPM challenges must not accumulate indefinitely.
    if (env.PC_AUTH_DB) ctx.waitUntil(env.PC_AUTH_DB.prepare(
      'DELETE FROM pc_auth_nonces WHERE expires_at < ?'
    ).bind(Math.floor(Date.now() / 1000) - 3600).run().catch(() => {}));
  },
};

function cors(res) {
  const headers = new Headers(res.headers);
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "POST, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Content-Type");
  return new Response(res.body, { status: res.status, headers });
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function fieldString(fields, key) {
  return fields?.[key]?.stringValue || "";
}

function fieldNumber(fields, key) {
  const v = fields?.[key];
  if (!v) return 0;
  if (v.integerValue != null) return Number(v.integerValue);
  if (v.doubleValue != null) return Number(v.doubleValue);
  if (v.stringValue != null) return Number(v.stringValue) || 0;
  return 0;
}

function fieldTimestamp(fields, key) {
  return fields?.[key]?.timestampValue || fields?.[key]?.stringValue || null;
}

async function bindDevice(env, body) {
  const phone = String(body.phone || "").replace(/\D/g, "");
  const name = String(body.name || "").trim();
  const deviceId = String(body.deviceId || "").trim();

  if (!phone || !name || !deviceId) {
    return { ok: false, error: "name, phone, deviceId 필요" };
  }

  // 관리자 번호/지정 계정: 결제·회원 없이 통과 + 기기 기록
  if (isAdminAccount(name, phone)) {
    try {
      await rememberAdminDevice(env, deviceId, phone, name);
    } catch (e) {
      console.error("rememberAdminDevice", e);
    }
    return {
      ok: true,
      memberId: "admin",
      name: name || "관리자",
      phone,
      status: "paid",
      inviteCode: "ADMIN",
      expiresAt: null,
      mileage: 0,
      admin: true,
    };
  }

  const accessToken = await getAccessToken(env);
  const member = await findMemberByPhone(accessToken, phone);

  if (!member) {
    return { ok: false, error: "회원을 찾을 수 없습니다" };
  }

  if (fieldString(member.fields, "eunoraLinkHash")) {
    return { ok: false, error: "인증코드로 연결한 회원입니다.", status: "code_required" };
  }

  const memberName = fieldString(member.fields, "name").trim();
  if (memberName !== name) {
    return { ok: false, error: "이름이 일치하지 않습니다" };
  }

  const status = fieldString(member.fields, "status") || "pending";
  if (status !== "paid") {
    return { ok: false, error: "결제완료 상태가 아닙니다", status };
  }

  const expiresAt = fieldTimestamp(member.fields, "expiresAt");
  if (expiresAt) {
    const exp = new Date(expiresAt);
    if (!isNaN(exp.getTime()) && exp < new Date()) {
      return { ok: false, error: "이용 기간이 만료되었습니다", status: "expired" };
    }
  }

  // 이미 다른 기기에 묶여 있으면 거부 (같은 기면 재등록 허용)
  const existingDevice = fieldString(member.fields, "deviceId");
  // Only already-registered devices may continue to use legacy EUNORA login.
  const product = fieldString(member.fields, "product") || fieldString(member.fields, "app") || "eunora";
  if (!existingDevice && product === "eunora") {
    return { ok: false, error: "EUNORA 앱을 업데이트한 후 인증코드로 연결해 주세요.", status: "code_required" };
  }
  if (existingDevice && existingDevice !== deviceId) {
    return { ok: false, error: "이미 다른 기기에 등록되어 있습니다" };
  }

  let inviteCode = fieldString(member.fields, "inviteCode");
  if (!inviteCode) {
    inviteCode = generateInviteCode(memberName, phone);
  }

  const now = new Date().toISOString();
  const updateUrl =
    `https://firestore.googleapis.com/v1/${member.name}` +
    `?updateMask.fieldPaths=deviceId` +
    `&updateMask.fieldPaths=deviceCode` +
    `&updateMask.fieldPaths=deviceBoundAt` +
    `&updateMask.fieldPaths=inviteCode` +
    `&updateMask.fieldPaths=updatedAt` +
    `&currentDocument.updateTime=${encodeURIComponent(member.updateTime)}`;

  const patchRes = await fetch(updateUrl, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      fields: {
        deviceId: { stringValue: deviceId },
        deviceCode: { stringValue: deviceId },
        deviceBoundAt: { timestampValue: now },
        inviteCode: { stringValue: inviteCode },
        updatedAt: { timestampValue: now },
      },
    }),
  });

  if (!patchRes.ok) {
    return { ok: false, error: "등록 실패: " + (await patchRes.text()) };
  }

  return {
    ok: true,
    memberId: member.name.split("/").pop(),
    name: memberName,
    phone,
    status,
    inviteCode,
    expiresAt,
    mileage: fieldNumber(member.fields, "mileage"),
  };
}

async function checkDevice(env, body) {
  const deviceId = String(body.deviceId || "").trim();
  const phone = String(body.phone || "").replace(/\D/g, "");
  if (!deviceId) {
    return { ok: false, error: "deviceId 필요" };
  }

  const accessToken = await getAccessToken(env);
  const adminDev = await findAdminDevice(accessToken, deviceId);
  if (adminDev) {
    return adminCheckPayload(fieldString(adminDev.fields, "phone") || phone);
  }

  const member = await findMemberByDeviceId(accessToken, deviceId);

  if (!member) {
    return { ok: false, error: "등록된 기기가 아닙니다", bound: false };
  }

  if (fieldString(member.fields, "eunoraLinkHash")) {
    return { ok: false, error: "인증코드 연결을 확인해 주세요.", status: "code_required", bound: false };
  }
  return buildMemberCheckPayload(accessToken, member);
}

async function buildMemberCheckPayload(accessToken, member) {
  const status = fieldString(member.fields, "status") || "pending";
  const expiresAt = fieldTimestamp(member.fields, "expiresAt");
  let effectiveStatus = status;

  if (status === "paid") {
    const deadline = Date.parse(expiresAt);
    if ((Number.isFinite(deadline) && deadline <= Date.now()) ||
        (!Number.isFinite(deadline) && fieldString(member.fields, "eunoraLinkHash"))) {
      effectiveStatus = "expired";
    }
  }

  const allowed = effectiveStatus === "paid";
  const inviteCode = fieldString(member.fields, "inviteCode");
  let referralActive = 0;
  let referralTotal = 0;
  if (inviteCode) {
    try {
      const counts = await countReferrals(accessToken, inviteCode);
      referralActive = counts.active;
      referralTotal = counts.total;
    } catch (e) {
      console.error("referral count error", e);
    }
  }

  let mileageAvailable = 0;
  try {
    mileageAvailable = (await getMileageAvailability(accessToken, member)).mileageAvailable;
  } catch (error) {
    // Profile reads remain usable if the separate accounting query is down.
    // A redemption always revalidates all balances in its atomic transaction.
    console.warn("mileage availability unavailable", error.publicCode || "service_unavailable");
  }

  return {
    ok: true,
    bound: true,
    allowed,
    status: effectiveStatus,
    memberId: member.name.split("/").pop(),
    name: fieldString(member.fields, "name"),
    phone: fieldString(member.fields, "phone"),
    inviteCode,
    expiresAt,
    paidAt: fieldTimestamp(member.fields, "paidAt"),
    createdAt: fieldTimestamp(member.fields, "createdAt") || fieldString(member.fields, "createdAt"),
    mileage: fieldNumber(member.fields, "mileage"),
    mileageAvailable,
    referredBy: fieldString(member.fields, "referredBy"),
    referralActive,
    referralTotal,
  };
}


async function handleEunoraMemberRead(request, env, path) {
  function response(result, status = 200) {
    const reply = json(result, status);
    reply.headers.set("Cache-Control", "no-store");
    return reply;
  }
  try {
    if (!/^Bearer [a-f0-9]{64}$/.test(request.headers.get("Authorization") || "")) {
      return response({ok: false, error: "session_required", message: "인증코드로 연결해 주세요."}, 401);
    }
    const accessToken = await getAccessToken(env);
    const identity = await authenticateEunora(request, accessToken);
    const member = identity.member;
    if (path === "/eunora/session") return response(await buildMemberCheckPayload(accessToken, member));
    if (!["paid", "expired"].includes(fieldString(member.fields, "status"))) {
      return response({ok: false, error: "member_not_available", message: "현재 이용 상태를 확인해 주세요."}, 403);
    }
    const result = path === "/eunora/my-referrals"
      ? await readMemberReferrals(accessToken, member)
      : await readMemberMileage(accessToken, member);
    return response(result, result.ok ? 200 : 503);
  } catch (error) {
    return response({ok: false, error: error.publicCode || "server_error",
      message: error.publicMessage || "서버에 연결하지 못했습니다. 다시 시도해 주세요."},
      error.status || 503);
  }
}

async function myReferrals(env, body) {
  const deviceId = String(body.deviceId || "").trim();
  if (!deviceId) return { ok: false, error: "deviceId 필요" };

  const accessToken = await getAccessToken(env);
  const me = await findMemberByDeviceId(accessToken, deviceId);
  if (!me || fieldString(me.fields, "eunoraLinkHash")) return { ok: false, error: "등록된 기기가 아닙니다" };
  return readMemberReferrals(accessToken, me);
}

async function readMemberReferrals(accessToken, me) {

  const inviteCode = fieldString(me.fields, "inviteCode");
  if (!inviteCode) return { ok: true, items: [] };

  const queryUrl = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:runQuery`;
  const res = await fetch(queryUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: "members" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "referredBy" },
            op: "EQUAL",
            value: { stringValue: inviteCode },
          },
        },
        limit: 200,
      },
    }),
  });

  if (!res.ok) return { ok: false, error: "조회 실패" };

  const rows = await res.json();
  const items = [];
  for (const row of rows) {
    if (!row.document) continue;
    const f = row.document.fields || {};
    items.push({
      name: fieldString(f, "name"),
      status: fieldString(f, "status") || "pending",
      region: fieldString(f, "region"),
      createdAt: fieldTimestamp(f, "createdAt") || fieldString(f, "createdAt"),
      paidAt: fieldTimestamp(f, "paidAt"),
    });
  }

  // 이용중(paid) 우선
  items.sort((a, b) => {
    if (a.status === "paid" && b.status !== "paid") return -1;
    if (b.status === "paid" && a.status !== "paid") return 1;
    return 0;
  });

  return { ok: true, items };
}

async function myMileage(env, body) {
  const deviceId = String(body.deviceId || "").trim();
  if (!deviceId) return { ok: false, error: "deviceId 필요" };

  const accessToken = await getAccessToken(env);
  const me = await findMemberByDeviceId(accessToken, deviceId);
  if (!me || fieldString(me.fields, "eunoraLinkHash")) return { ok: false, error: "등록된 기기가 아닙니다" };
  return readMemberMileage(accessToken, me);
}

async function readMemberMileage(accessToken, me) {

  const memberId = me.name.split("/").pop();
  const balance = fieldNumber(me.fields, "mileage");

  // members/{id}/mileageLogs
  const listUrl = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/members/${memberId}/mileageLogs?pageSize=100&orderBy=createdAt%20desc`;
  const res = await fetch(listUrl, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  const items = [];
  if (res.ok) {
    const data = await res.json();
    for (const doc of data.documents || []) {
      const f = doc.fields || {};
      items.push({
        amount: fieldNumber(f, "amount"),
        type: fieldString(f, "type") || "earn",
        memo: fieldString(f, "memo"),
        createdAt: fieldTimestamp(f, "createdAt") || fieldString(f, "createdAt"),
      });
    }
    items.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  }

  return { ok: true, items, balance };
}

async function countReferrals(accessToken, inviteCode) {
  const queryUrl = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:runQuery`;
  const res = await fetch(queryUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: "members" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "referredBy" },
            op: "EQUAL",
            value: { stringValue: inviteCode },
          },
        },
        limit: 500,
      },
    }),
  });
  if (!res.ok) return { active: 0, total: 0 };
  const rows = await res.json();
  let total = 0;
  let active = 0;
  for (const row of rows) {
    if (!row.document) continue;
    total++;
    const st = row.document.fields?.status?.stringValue || "";
    if (st === "paid") active++;
  }
  return { active, total };
}

const SURNAME_INITIAL = {
  김: "K", 이: "L", 리: "L", 박: "P", 최: "C", 정: "J",
  강: "K", 조: "J", 윤: "Y", 장: "J", 임: "L", 림: "L",
  한: "H", 오: "O", 서: "S", 신: "S", 권: "K", 황: "H",
  안: "A", 송: "S", 류: "R", 유: "Y", 홍: "H", 고: "K",
  문: "M", 양: "Y", 손: "S", 배: "B", 백: "B", 허: "H",
  남: "N", 심: "S", 노: "N", 하: "H", 곽: "K", 성: "S",
  차: "C", 주: "J", 우: "W", 구: "K", 전: "J", 민: "M",
  진: "J", 현: "H", 원: "W", 변: "B", 방: "B", 도: "D",
  석: "S", 선: "S", 설: "S", 엄: "E", 여: "Y", 연: "Y",
  염: "Y", 예: "Y", 용: "Y", 위: "W", 은: "E", 인: "I",
  추: "C", 표: "P", 마: "M", 맹: "M", 모: "M", 반: "B",
  소: "S", 온: "O", 왕: "W", 육: "Y", 채: "C", 천: "C",
  탁: "T", 편: "P", 함: "H", 호: "H",
};

function hangulSyllableRoman(ch) {
  const code = ch.charCodeAt(0) - 0xac00;
  if (code < 0 || code > 11171) return "";
  const choList = ["g","kk","n","d","tt","r","m","b","pp","s","ss","","j","jj","ch","k","t","p","h"];
  const jungList = ["a","ae","ya","yae","eo","e","yeo","ye","o","wa","wae","oe","yo","u","wo","we","wi","yu","eu","ui","i"];
  const cho = Math.floor(code / 588);
  const jung = Math.floor((code % 588) / 28);
  return (choList[cho] || "") + (jungList[jung] || "");
}

function nameInitials(name) {
  const chars = [...String(name || "").replace(/\s+/g, "")];
  let out = "";
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    if (/[A-Za-z]/.test(ch)) {
      out += ch.toUpperCase();
      continue;
    }
    if (i === 0 && SURNAME_INITIAL[ch]) {
      out += SURNAME_INITIAL[ch];
      continue;
    }
    const roman = hangulSyllableRoman(ch);
    if (roman) out += roman.charAt(0).toUpperCase();
  }
  return out;
}

function generateInviteCode(name, phone) {
  const tail = String(phone || "").replace(/\D/g, "").slice(-4);
  const initials = nameInitials(name);
  if (initials && tail.length === 4) return `${initials}${tail}`;
  if (initials) return initials;
  return tail ? `EUN${tail}` : "";
}

async function findMemberByPhone(accessToken, phone) {
  return runMemberQuery(accessToken, "phone", phone);
}

async function findMemberByDeviceId(accessToken, deviceId) {
  return runMemberQuery(accessToken, "deviceId", deviceId);
}

async function runMemberQuery(accessToken, fieldPath, value) {
  const queryUrl = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:runQuery`;
  const res = await fetch(queryUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: "members" }],
        where: {
          fieldFilter: {
            field: { fieldPath },
            op: "EQUAL",
            value: { stringValue: value },
          },
        },
        limit: 1,
      },
    }),
  });

  if (!res.ok) {
    throw new Error("query failed: " + (await res.text()));
  }

  const rows = await res.json();
  for (const row of rows) {
    if (row.document) return row.document;
  }
  return null;
}

const DEPOSIT_PRICES = {
  50000: "pantyche", // 과거 PANTYCHE 가입자 호환성 유지
  100000: "eunora",
};
const MEMBERSHIP_DAYS = 30;
const MEMBERSHIP_MS = MEMBERSHIP_DAYS * 24 * 60 * 60 * 1000;
const FIRESTORE_ROOT = `projects/${PROJECT_ID}/databases/(default)/documents`;

function normalizeName(s) {
  return String(s || "").replace(/\s+/g, "").trim();
}

// 앱의 SHA-256 eventId를 우선 사용한다. 이전 앱 버전은 SMS 원문으로 고정 ID를 생성한다.
// (기존 앱 호환을 위한 대체 방식이며, 서로 다른 실제 입금이 본문까지 완전히 같으면
//  하나로 인식할 수 있다. 최신 EUNORA SMS는 SMS 타임스탬프까지 ID에 반영한다.)
async function getDepositEventId(body) {
  const given = String(body.eventId || "").trim();
  if (given) {
    if (!/^[a-f0-9]{64}$/.test(given)) return null;
    return given;
  }
  const raw = String(body.raw || "").trim();
  if (!raw) return null;
  const stableInput = JSON.stringify({
    bank: String(body.bank || ""),
    accountTail: String(body.accountTail || ""),
    amount: Number(body.amount || 0),
    name: String(body.name || ""),
    timeText: String(body.timeText || ""),
    raw,
  });
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(stableInput));
  return [...new Uint8Array(bytes)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// 이미 승인된 SMS는 중복 요청 / WorkManager 자동 재시도에서도 다시 연장하지 않는다.
async function getDepositEvent(accessToken, eventId) {
  const url = `https://firestore.googleapis.com/v1/${FIRESTORE_ROOT}/depositEvents/${eventId}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`deposit event read failed: ${res.status} ${await res.text()}`);
  return await res.json();
}

function depositEventMatches(eventDoc, rawName, amount, product) {
  const f = eventDoc.fields || {};
  return normalizeName(fieldString(f, "depositName")) === normalizeName(rawName) &&
    fieldNumber(f, "amount") === amount && fieldString(f, "product") === product;
}

function priorDepositResponse(eventDoc) {
  const f = eventDoc.fields || {};
  return {
    ok: true,
    approved: true,
    duplicate: true,
    product: fieldString(f, "product"),
    amount: fieldNumber(f, "amount"),
    name: fieldString(f, "memberName"),
    memberId: fieldString(f, "memberId"),
    expiresAt: fieldTimestamp(f, "expiresAt"),
  };
}

async function handleDepositSms(env, body) {
  const secret = String(body.secret || "");
  const expected = env.SMS_SECRET || "eunora-admin-69";
  if (!secret || secret !== expected) {
    return { ok: false, error: "비밀키가 다릅니다" };
  }

  const amount = Number(body.amount || 0);
  const product = DEPOSIT_PRICES[amount];
  if (!product) {
    return { ok: false, error: "처리 대상 금액이 아닙니다", amount };
  }
  const rawName = String(body.name || "").trim();
  if (!rawName) return { ok: false, error: "입금자명이 없습니다" };

  const eventId = await getDepositEventId(body);
  if (!eventId) {
    return { ok: false, error: "입금 문자 식별 정보가 없습니다. 앱을 확인해 주세요" };
  }

  const accessToken = await getAccessToken(env);
  const existing = await getDepositEvent(accessToken, eventId);
  if (existing) {
    if (!depositEventMatches(existing, rawName, amount, product)) {
      return { ok: false, error: "입금 식별 정보가 일치하지 않습니다" };
    }
    return priorDepositResponse(existing);
  }

  // Keep each received bank event visible for manual matching. Manual approval
  // uses this same immutable event ID, so an SMS retry cannot extend or award twice.
  await recordDepositInbox(accessToken, { eventId, depositName: rawName, amount, product });

  // 최초 가입(pending), 이용 중(paid), 기간 만료(expired) 모두 동일한
  // 이름 + 휴대폰 뒤 4자리 규칙으로 검증한다. 대상자가 여러 명이면 승인하지 않는다.
  const members = await listPayableMembers(accessToken);
  const matched = members.filter((doc) => memberMatchesDeposit(doc, rawName, product));
  if (matched.length === 0) {
    return { ok: false, error: "대기 회원을 찾지 못했습니다", name: rawName, amount, product };
  }
  if (matched.length > 1) {
    return {
      ok: false,
      error: "동명이인입니다. 관리자가 확인하세요",
      name: rawName,
      amount,
      product,
      candidates: matched.map((d) => ({
        id: d.name.split("/").pop(),
        name: fieldString(d.fields, "name"),
        phone: fieldString(d.fields, "phone"),
      })),
    };
  }

  const member = matched[0];
  const confirmation = await commitConfirmedPayment(accessToken, {
    eventId, member, depositName: rawName, amount, product, source: "sms"
  });
  if (!confirmation.ok || confirmation.duplicate) return confirmation;
  const f = member.fields || {};
  const memberId = confirmation.memberId;
  const memberName = confirmation.name;
  const paidType = confirmation.paymentType;
  const expiresIso = confirmation.expiresAt;
  const phone = fieldString(f, "phone");
  const telegramId = fieldString(f, "telegramId");
  if (telegramId) {
    const label = product === "eunora" ? "EUNORA" : "PANTYCHE";
    const notice = paidType === "renewal"
      ? "이용 기간이 기존 만료일부터 30일 연장되었습니다."
      : paidType === "reactivation"
        ? "이용 기간이 재결제 시점부터 30일 시작되었습니다."
        : "이용 기간이 30일 시작되었습니다.";
    try {
      await sendMessage(env, telegramId, `${label} 입금이 확인되었습니다.\n${notice}`);
      if (product === "pantyche") {
        await sendApkIfConfigured(env, telegramId, env.PANTYCHE_APK_URL, "pantyche.apk");
      }
    } catch (e) {
      console.error("deposit telegram notify", e);
    }
  }

  return confirmation;
}

function memberMatchesDeposit(doc, depositName, product) {
  const f = doc.fields || {};
  const memberName = normalizeName(fieldString(f, "name"));
  const phone = String(fieldString(f, "phone")).replace(/\D/g, "");
  const tail = phone.slice(-4);
  const incoming = normalizeName(depositName);
  const memberProduct = fieldString(f, "product") || fieldString(f, "app");
  if (memberProduct && memberProduct !== product) return false;
  if (!memberName || phone.length < 4) return false;
  return incoming === `${memberName}${tail}`;
}

// 기존 500명 제한으로 정상 회원이 조회되지 않던 문제도 방지한다.
// 상품/이름 확인 규칙은 바꾸지 않고 상태별 모든 후보를 조회한다.
async function listPayableMembers(accessToken) {
  return listMembersWithStatuses(accessToken, ["pending", "paid", "expired"]);
}

async function listMembersWithStatuses(accessToken, statuses) {
  const queryUrl = `https://firestore.googleapis.com/v1/${FIRESTORE_ROOT}:runQuery`;
  // 실제 REST 경로: projects/{project}/databases/(default)/documents:runQuery
  const out = [];
  const pageSize = 300;
  for (let offset = 0; ; offset += pageSize) {
    const res = await fetch(queryUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId: "members" }],
          where: {
            fieldFilter: {
              field: { fieldPath: "status" },
              op: statuses.length === 1 ? "EQUAL" : "IN",
              value: statuses.length === 1
                ? { stringValue: statuses[0] }
                : { arrayValue: { values: statuses.map((s) => ({ stringValue: s })) } },
            },
          },
          limit: pageSize,
          offset,
        },
      }),
    });
    if (!res.ok) throw new Error("member query failed: " + (await res.text()));
    const rows = await res.json();
    const page = rows.filter((row) => row.document).map((row) => row.document);
    out.push(...page);
    if (page.length < pageSize) return out;
  }
}

// ========== Telegram ==========
// false: 상품 선택 화면 없이 신규 가입은 EUNORA로만 진행.
// true: 기존 PANTYCHE / EUNORA 상품 선택 화면과 가입 경로 복구.
const PANTYCHE_SIGNUP_ENABLED = false;

async function handleUpdate(update, env, ctx) {
  if (update.callback_query) {
    await handleCallback(update.callback_query, env);
    return;
  }
  if (!update.message) return;

  const msg = update.message;
  const chatId = msg.chat.id;
  const text = (msg.text || "").trim();
  const telegramId = String(msg.from.id);
  const username = msg.from.username || "";

  if (msg.chat.type !== "private") return;

  if (telegramId === ADMIN_TELEGRAM_ID && text.startsWith("/공지")) {
    const notice = text.replace(/^\/공지\s*/, "").trim();
    if (!notice) {
      await sendMessage(env, chatId, "사용법:\n/공지 공지내용");
      return;
    }
    await sendNoticeToPaidMembers(env, chatId, notice);
    return;
  }

  if (text === "/start" || text === "/reset" || text === "/cancel" || !text) {
    await beginSignup(env, telegramId, chatId);
    return;
  }

  let session = null;
  const raw = await env.SESSIONS.get(telegramId);
  if (raw) {
    try { session = JSON.parse(raw); } catch (_) {}
  }

  if (!session) {
    await beginSignup(env, telegramId, chatId);
    return;
  }

  if (session.step === "consent" || session.step === "terms") {
    await sendMessage(env, chatId, "아래 버튼을 눌러 주세요.");
    return;
  }

  if (session.step === "name") {
    if (text.length < 2) {
      await sendMessage(env, chatId, "이름을 다시 입력해 주세요.");
      return;
    }
    session.name = text;
    session.step = "phone";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendMessage(env, chatId, "전화번호를 입력해 주세요.\n예시) 01012345678");
    return;
  }

  if (session.step === "phone") {
    const phone = text.replace(/\D/g, "");
    if (!/^01[016789]\d{7,8}$/.test(phone)) {
      await sendMessage(env, chatId, "전화번호 형식이 올바르지 않습니다.\n예시) 01012345678");
      return;
    }
    session.phone = phone;
    session.step = "region";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendMessage(env, chatId, "활동 지역을 입력해 주세요.");
    return;
  }

  if (session.step === "region") {
    const normalized = normalizeRegion(text);
    if (!normalized.ok) {
      const guide = normalized.reason === "ambiguous"
        ? "지역을 정확하게 확인할 수 없습니다.\n시·도와 지역명을 함께 입력해 주세요.\n예시) 서울 중구, 대구 중구"
        : "활동 지역을 시·군·구까지 입력해 주세요.\n예시) 전남 여수 / 경기도 수원 / 서울 강남구";
      await sendMessage(env, chatId, guide);
      return;
    }
    session.region = normalized.region;
    if (!PANTYCHE_SIGNUP_ENABLED) {
      // 상품 선택 화면을 생략하고 기존 EUNORA 가입 절차로 바로 연결.
      await chooseProduct(env, chatId, telegramId, session, "eunora");
      return;
    }
    session.step = "product";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendProductChoice(env, chatId);
    return;
  }

  if (session.step === "product") {
    // 배포 전 생성된 상품 선택 세션도 EUNORA로 안전하게 전환.
    if (!PANTYCHE_SIGNUP_ENABLED) {
      await chooseProduct(env, chatId, telegramId, session, "eunora");
      return;
    }
    const picked = parseProductChoice(text);
    if (!picked) {
      await sendProductChoice(env, chatId);
      return;
    }
    await chooseProduct(env, chatId, telegramId, session, picked);
    return;
  }

  if (session.step === "referrer") {
    const code = text.trim();
    if (code === "없음" || code === "없어요" || code.toLowerCase() === "none") {
      session.referredBy = "";
    } else if (code.length < 2) {
      await sendMessage(env, chatId, "추천인 코드를 다시 입력해 주세요.\n없으면 없음 이라고 입력해 주세요.");
      return;
    } else {
      session.referredBy = code;
    }
    session.step = "account";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendMessage(env, chatId, "추천 마일리지를 받으실 계좌번호를 입력해 주세요.\n(은행명 + 계좌번호)\n예시) 카카오뱅크 3333-01-1234567");
    return;
  }

  if (session.step === "account") {
    if (text.length < 5) {
      await sendMessage(env, chatId, "계좌번호를 다시 입력해 주세요.");
      return;
    }
    session.userAccount = text;
    if (PANTYCHE_SIGNUP_ENABLED && session.product === "pantyche") {
      await finishMemberSignup(env, chatId, telegramId, username, session, "", ctx);
      return;
    }
    session.step = "address";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendMessage(
      env,
      chatId,
      "세팅된 휴대폰을 <b>다시 받으실 주소</b>를 입력해 주세요.\n\n" +
        "예시)\n서울시 강남구 OO동 OO아파트 101동 202호",
      "HTML"
    );
    return;
  }

  if (session.step === "address") {
    if (text.length < 8) {
      await sendMessage(env, chatId, "주소를 좀 더 자세히 입력해 주세요.");
      return;
    }
    await finishMemberSignup(env, chatId, telegramId, username, session, text, ctx);
  }
}

async function handleCallback(query, env) {
  const chatId = query.message?.chat?.id;
  const telegramId = String(query.from?.id || "");
  const data = query.data || "";
  if (!chatId || !telegramId) return;

  await answerCallback(env, query.id);

  if (query.message?.chat?.type && query.message.chat.type !== "private") return;

  let session = null;
  const raw = await env.SESSIONS.get(telegramId);
  if (raw) {
    try { session = JSON.parse(raw); } catch (_) {}
  }
  if (!session) {
    await beginSignup(env, telegramId, chatId);
    return;
  }

  if (data === "consent_yes" && session.step === "consent") {
    session.consent = true;
    session.consentedAt = new Date().toISOString();
    session.step = "terms";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendTerms(env, chatId);
    return;
  }

  if (data === "consent_no" && session.step === "consent") {
    await env.SESSIONS.delete(telegramId);
    await sendMessage(env, chatId, "동의하지 않으면 가입을 진행할 수 없습니다.");
    return;
  }

  if (data === "terms_yes" && session.step === "terms") {
    session.terms = true;
    session.termsAt = new Date().toISOString();
    session.step = "name";
    await env.SESSIONS.put(telegramId, JSON.stringify(session));
    await sendMessage(env, chatId, "동의했습니다.\n\n이름을 입력해 주세요.");
    return;
  }

  if (data === "terms_no" && session.step === "terms") {
    await env.SESSIONS.delete(telegramId);
    await sendMessage(env, chatId, "약관에 동의하지 않으면 가입을 진행할 수 없습니다.");
    return;
  }

  if ((data === "product_pantyche" || data === "product_eunora") && session.step === "product") {
    await chooseProduct(env, chatId, telegramId, session, data === "product_eunora" ? "eunora" : "pantyche");
  }
}

async function beginSignup(env, telegramId, chatId) {
  await env.SESSIONS.put(telegramId, JSON.stringify({ step: "consent" }));
  await sendConsent(env, chatId);
}

async function chooseProduct(env, chatId, telegramId, session, product) {
  // 과거 PANTYCHE 버튼 클릭을 포함해 비활성화 중에는 EUNORA만 지정.
  session.product = PANTYCHE_SIGNUP_ENABLED && product === "pantyche" ? "pantyche" : "eunora";
  session.step = "referrer";
  await env.SESSIONS.put(telegramId, JSON.stringify(session));
  await sendMessage(
    env,
    chatId,
    "추천인 코드를 입력해 주세요.\n없으면 <b>없음</b> 이라고 입력해 주세요.",
    "HTML"
  );
}

async function sendConsent(env, chatId) {
  await sendButtons(
    env,
    chatId,
    "<b>[개인정보 수집·이용 동의]</b>\n\n" +
      "가입 및 이용을 위해 아래 정보를 수집합니다.\n\n" +
      "1. 수집 항목\n" +
      "- 이름, 휴대폰 번호, 활동 지역\n" +
      "- 본인 계좌, 추천인 코드\n" +
      "- 텔레그램 계정 (입금 확인·안내 발송)\n" +
      "- 입금자명 확인에 필요한 정보\n" +
      "- 앱 설치 시 기기 식별값\n" +
      "- EUNORA 선택 시 휴대폰 수령 주소\n" +
      "- 서비스 오류 발생 시 오류 코드, 앱 버전, 발생 시각\n\n" +
      "2. 이용 목적\n" +
      "- 회원 식별 및 이용 권한 확인\n" +
      "- 입금 확인 및 이용 기간 부여\n" +
      "- 고객 지원, 장애 점검\n" +
      "- EUNORA 이용 시 휴대폰 수령·발송\n\n" +
      "3. 보유 기간\n" +
      "회원정보 및 결제·계약 기록 모두\n" +
      "이용 종료 또는 탈퇴 후 5년.\n" +
      "기간이 지나면 자동으로 파기합니다.\n\n" +
      "4. 처리 위탁\n" +
      "가입·입금 확인·안내 발송을 위해\n" +
      "서버 및 메신저 운영 업체에\n" +
      "필요한 범위에서 처리를 위탁합니다.\n\n" +
      "동의하지 않으면 가입이 진행되지 않습니다.",
    [
      [
        { text: "동의", callback_data: "consent_yes" },
        { text: "거부", callback_data: "consent_no" },
      ],
    ]
  );
}

async function sendTerms(env, chatId) {
  await sendButtons(
    env,
    chatId,
    TERMS_TEXT,
    [
      [
        { text: "동의합니다", callback_data: "terms_yes" },
        { text: "거부", callback_data: "terms_no" },
      ],
    ]
  );
}

async function sendProductChoice(env, chatId) {
  await sendButtons(
    env,
    chatId,
    "이용할 상품을 선택해 주세요.",
    [
      [{ text: "PANTYCHE  50,000원", callback_data: "product_pantyche" }],
      [{ text: "EUNORA  100,000원", callback_data: "product_eunora" }],
    ]
  );
}

const TERMS_TEXT =
  "<b>이용약관</b>\n\n" +
  "제1조 (목적)\n" +
  "이 약관은 EUNORA(이하 \"회사\")가 제공하는 자동배차프로그램(대리운전, 탁송) 이용자 모집 등 관련 서비스(이하 \"서비스\")의 이용과 관련하여 회사와 이용자 간의 권리, 의무 및 책임사항, 이용조건 및 절차 등 기본적인 사항을 규정함을 목적으로 합니다.\n\n" +
  "제2조 (정의)\n" +
  "1. \"서비스\"란 회사가 제공하는 대리운전 및 탁송오더 자동 감지 및 클릭 보조 프로그램 및 이에 부수되는 일체의 기능을 의미합니다.\n" +
  "2. \"이용자\"란 이 약관에 따라 회사가 제공하는 서비스를 이용하는 대리운전·탁송기사 또는 개인을 말합니다.\n" +
  "3. \"외부플랫폼\"이란 이용자가 수행하는 대리운전, 탁송 서비스를 중개하는 카카오대리, 티맵, 로지, 콜마너, 아이콘 등의 제3자 제휴·비제휴 대리운전 플랫폼을 말합니다.\n\n" +
  "제3조 (약관의 명시와 개정)\n" +
  "1. 회사는 이 약관의 내용을 이용자가 쉽게 확인할 수 있도록 서비스 화면 또는 연결화면에 게시합니다.\n" +
  "2. 회사는 관련 법령을 위배하지 않는 범위에서 이 약관을 개정할 수 있으며, 개정 시 적용일자 및 개정사유를 명시하여 사전에 공지합니다.\n" +
  "3. 이용자가 변경된 약관에 동의하지 않을 경우 서비스 이용을 중단하고 탈퇴할 수 있으며, 개정 이후에도 계속 서비스를 이용하는 경우 약관 변경에 동의한 것으로 간주합니다.\n\n" +
  "제4조 (서비스의 제공 및 변경)\n" +
  "1. 회사는 연중무휴, 1일 24시간 서비스 제공을 원칙으로 합니다. 다만 시스템 점검, 통신 장애, 천재지변 등 부득이한 사유가 있는 경우 서비스가 일시 중단될 수 있습니다.\n" +
  "2. 회사는 운영상·기술상 필요에 따라 제공하는 서비스의 내용을 변경할 수 있으며, 변경 시 그 내용을 사전에 공지합니다.\n" +
  "3. 회사는 외부플랫폼사의 시스템 변경, 보안 알고리즘, 로직변경, 업데이트, 점검, 또는 운영상 기술상 필요에 따라 서비스의 전부 또는 일부를 일시 중지하거나 변경할 수 있습니다.\n\n" +
  "제5조 (서비스의 이용 및 환불 규정)\n" +
  "1. 이용자는 전용 애플리케이션(텔레그램)을 통해 서비스를 신청할 수 있습니다.\n" +
  "2. 회사는 이용자의 신청 내용을 확인한 후 등록가능 여부를 안내하며, 등록이 완료된 때에 이용계약이 성립합니다.\n" +
  "3. 이용권은 구매 및 승인 즉시 효력이 발생하며 디지털 콘텐츠의 특성상 등록 사용한 이후에는 원칙적으로 환불이 불가능합니다.\n" +
  "4. 회사의 귀책사유로 인해 서비스를 더 이상 제공할 수 없는 영구 종결의 경우, 미사용 잔여 기간에 대해 일할 계산하여 환불 조치합니다.\n\n" +
  "제6조 (이용요금 및 결제)\n" +
  "1. 서비스 이용요금은 프로그램의 종류에 따라서 책정되며, 신청 시 안내됩니다.\n" +
  "2. 결제는 회사가 정한 방법에 따라 계좌이체로 합니다.\n\n" +
  "제7조 (추천코드와 추천인수당)\n" +
  "1. 이용자 모두에게는 추천인코드가 부여됩니다.(이용자의 이니셜과 전화번호 끝4자리)\n" +
  "2. 추천코드를 등록한 회원의 EUNORA 이용료 100,000원 결제가 확인될 때마다 추천인에게 20,000원을 적립합니다. 첫 결제와 매월 연장 결제에 동일하게 적용하며, 같은 입금은 한 번만 적립합니다.\n" +
  "3. 적립금은 한국시간 기준 당월 말일까지 마감하며, 다음 달 1일부터 5일까지 등록된 이용자 계좌로 지급합니다. 지급이 완료된 금액과 내역은 별도로 기록합니다.\n" +
  "4. 회원별 월 정산 대상 총액이 120,000원 미만이면 공제 없이 전액 지급합니다. 120,000원 이상이면 정산 총액의 10%를 공제합니다. 예: 100,000원 적립 시 100,000원 지급, 120,000원 적립 시 108,000원 지급.\n" +
  "5. 추천인수당의 소멸은\n" +
  "· 추천인이용자가 EUNORA를 해지 탈퇴한경우\n" +
  "· 추천받은이용자가 EUNORA를 해지 탈퇴한경우(탈퇴한1명분)\n" +
  "· 회사가 더 이상의 서비스를 제공할 수 없을 때(사전공지합니다.)\n\n" +
  "제8조 (회사의 의무)\n" +
  "1. 회사는 관련 법령과 이 약관이 정하는 바에 따라 지속적이고 안정적으로 서비스를 제공하기 위하여 노력합니다.\n\n" +
  "제9조 (이용자의 의무)\n" +
  "1. 이용자는 서비스 신청 시 정확한 정보를 제공하여야 합니다.\n" +
  "2. 이용자는 이용에 필요한 정보를 사실대로 고지하여야 하며, 법령과 이 약관, 회사의 안내사항을 준수하여야 합니다.\n" +
  "3. 이용자는 본 서비스를 정상적인 업무 보조목적으로만 사용하여야 하며, 시스템개조, 역공학, 무단 재배포 등의 행위를 해서는 안됩니다.\n\n" +
  "제10조 (책임 및 면책)\n" +
  "1. 회사는 천재지변, 이용자의 고의 또는 과실, 기타 회사의 합리적 통제를 벗어난 사유로 발생한 손해에 대하여 책임을 지지 않습니다.\n" +
  "2. 이용자가 고지하지 않은 사항으로 인하여 발생한 손해에 대하여는 회사가 책임을 지지 않습니다.\n" +
  "3. 본 서비스 이용으로 인하여 이용자에게 발생하는 외부 플랫폼 계정의 오더제한, 일시정지, 영구제재 등 어떠한 형태의 불이익 및 영업 손실에 대해서도 회사는 일체의 법적, 민형사상 책임을 지지 않습니다.\n" +
  "4. 이용자의 통신 환경(LTE/5G/Wi-Fi), 기기 성능, 기기 설정(배터리최적화, 권한 미승인등), 서버지연, 경쟁 이용자 수 등에 따라 오더 누락, 수주 실패, 앱 튕김 등이 발생하는 경우에 대해서는 회사가 책임을 지지 않습니다.\n\n" +
  "제11조 (개인정보의 보호)\n" +
  "회사는 서비스 제공을 위하여 필요한 최소한의 개인정보를 수집하며, 개인정보의 처리에 관한 사항은 회사의 개인정보처리방침에 따릅니다.\n\n" +
  "제12조 (분쟁 해결 및 관할법원)\n" +
  "1. 서비스 이용과 관련하여 분쟁이 발생한 경우 회사와 이용자는 성실히 협의하여 해결합니다.\n" +
  "2. 협의가 이루어지지 않을 경우 회사의 소재지를 관할하는 법원을 전속 관할법원으로 합니다.";

function parseProductChoice(text) {
  const t = String(text || "").trim().toLowerCase();
  if (t === "1" || t === "pantyche" || t.includes("팬티") || t.includes("panty")) return "pantyche";
  if (t === "2" || t === "eunora" || t.includes("유노라") || t.includes("euno")) return "eunora";
  return null;
}

async function finishMemberSignup(env, chatId, telegramId, username, session, address, ctx) {
  // 이전 세션에 PANTYCHE가 남아 있더라도 비활성화 중엔 EUNORA로 저장.
  const product = PANTYCHE_SIGNUP_ENABLED && session.product === "pantyche" ? "pantyche" : "eunora";
  const amount = product === "eunora" ? "100,000원" : "50,000원";
  const label = product === "eunora" ? "EUNORA" : "PANTYCHE";
  const memberName = session.name;
  const account = session.userAccount;
  const depositName = `${memberName}${String(session.phone || "").replace(/\D/g, "").slice(-4)}`;

  try {
    await saveToFirestore(env, {
      name: session.name,
      phone: session.phone,
      region: session.region,
      userAccount: account,
      shippingAddress: address || "",
      referredBy: session.referredBy || "",
      product,
      status: "pending",
      telegramId,
      telegramUsername: username,
      consent: true,
      consentedAt: session.consentedAt || new Date().toISOString(),
      terms: true,
      termsAt: session.termsAt || new Date().toISOString(),
      mileage: 0,
      deviceCode: "",
      inviteCode: generateInviteCode(session.name, session.phone),
      deviceId: "",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    await env.SESSIONS.delete(telegramId);

    // 가입 알림은 Worker 요청의 백그라운드 작업으로 처리: 회원 안내 지연 방지.
    ctx.waitUntil(notifySignupAdmins(env, { name: session.name, phone: session.phone, region: session.region, product: label }));

    let summary =
      "가입 신청이 접수되었습니다.\n\n" +
      `상품: ${label}\n` +
      `이름: ${session.name}\n` +
      `전화번호: ${session.phone}\n` +
      `지역: ${session.region}\n` +
      `본인 계좌: ${account}\n`;
    if (product === "eunora") summary += `반송 주소: ${address}\n`;
    if (session.referredBy) summary += `추천인 코드: ${session.referredBy}\n`;
    summary += "\n입금 안내는 이어서 전달됩니다.";
    await sendMessage(env, chatId, summary);

    await new Promise((r) => setTimeout(r, 3000));

    await sendMessage(
      env,
      chatId,
      "<b>[입금 안내]</b>\n\n" +
        `상품: <b>${label}</b>\n` +
        `금액: <b>${amount}</b>\n` +
        "입금 계좌: <b>카카오뱅크 3333-38-1805320</b>\n" +
        "예금주: <b>우상구</b>\n\n" +
        `입금자명은 <b>${depositName}</b> 으로 해주세요.\n` +
        "(이름 + 휴대폰 뒤 4자리)\n\n" +
        (product === "pantyche"
          ? "입금 확인후 이 채팅을 통해 보내드립니다."
          : "입금 확인 후 휴대폰 세팅이 진행됩니다."),
      "HTML"
    );

    if (product === "eunora") {
      await new Promise((r) => setTimeout(r, 3000));
      await sendMessage(
        env,
        chatId,
        "<b>[휴대폰 발송 안내]</b>\n\n" +
          "대리운전 전용전화기는 대리운전에 맞게 세팅된 폰입니다. 대리운전용으로만 사용해 주세요.\n\n" +
          "고장이나 파손 시 서비스센터에서 수리가 되지 않습니다. 파손·고장 시에는 다른 휴대폰으로 바꿔 사용해 주세요. 바꾸실 때는 새 폰을 택배로 보내 주시면 프로그램 설치 후 발송합니다.\n\n" +
          "보내실 때는 가까운 CU 또는 GS25에서 반값택배로 보내 주세요. 보낼 때 택배비는 선불입니다.\n" +
          "받으실 때도 반값택배를 원하시면 받으실 CU 또는 GS25 점포명을 적어 주세요.\n" +
          "집으로 받으실 분은 집주소를 보내 주세요. 집으로 보낼 때 택배비는 착불입니다.\n\n" +
          "<b>받는 곳</b>\n" +
          "CU 여수시 CU여수미평주공점\n" +
          "GS25 여수시 GS25여수미평점\n" +
          "우상구 010-3009-0039",
        "HTML"
      );
    }
  } catch (err) {
    console.error("Firestore error:", err);
    await sendMessage(env, chatId, "처리 중 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.");
  }
}

function escapeTelegramHtml(value) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** 가입 완료 알림 전용. 텔레그램 봇 관리자 명령 권한에는 영향을 주지 않는다. */
async function notifySignupAdmins(env, member) {
  const token = env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    console.warn("signup admin notification: TELEGRAM_BOT_TOKEN is missing");
    return;
  }
  const at = new Date().toLocaleString("ko-KR", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hour12: false,
  });
  const message =
    "<b>EUNORA | 신규 가입 신청</b>\n\n" +
    `이름: <b>${escapeTelegramHtml(member.name)}</b>\n` +
    `연락처: ${escapeTelegramHtml(member.phone)}\n` +
    `지역: ${escapeTelegramHtml(member.region)}\n` +
    `상품: ${escapeTelegramHtml(member.product)}\n` +
    `신청일: ${escapeTelegramHtml(at)}\n` +
    "상태: 입금 대기";

  const recipients = [...new Set(SIGNUP_NOTIFICATION_TELEGRAM_IDS)];
  await Promise.all(recipients.map(async (chatId) => {
    try {
      const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text: message, parse_mode: "HTML" }),
        signal: AbortSignal.timeout(8000),
      });
      // Telegram은 HTTP 성공 여부와 JSON ok 필드를 모두 확인해야 한다.
      const result = await res.json();
      if (!res.ok || result?.ok !== true) {
        console.warn("signup admin notification rejected", chatId, res.status, result?.description);
      }
    } catch (err) {
      console.warn("signup admin notification failed", chatId, String(err));
    }
  }));
}

async function sendMessage(env, chatId, text, parseMode) {
  return sendButtons(env, chatId, text, null, parseMode);
}

async function sendButtons(env, chatId, text, keyboard, parseMode) {
  const token = env.TELEGRAM_BOT_TOKEN;
  if (!token) return;
  const body = { chat_id: chatId, text };
  if (parseMode !== "") body.parse_mode = parseMode || "HTML";
  if (keyboard) {
    body.reply_markup = { inline_keyboard: keyboard };
  }
  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function answerCallback(env, callbackId) {
  const token = env.TELEGRAM_BOT_TOKEN;
  if (!token || !callbackId) return;
  await fetch(`https://api.telegram.org/bot${token}/answerCallbackQuery`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ callback_query_id: callbackId }),
  });
}

async function sendApkIfConfigured(env, chatId, fileUrl, filename) {
  const token = env.TELEGRAM_BOT_TOKEN;
  if (!token || !fileUrl) return;
  await fetch(`https://api.telegram.org/bot${token}/sendDocument`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      document: fileUrl,
      caption: filename || "app.apk",
    }),
  });
}

async function sendNoticeToPaidMembers(env, adminChatId, notice) {
  try {
    await sendMessage(env, adminChatId, "공지 발송을 시작합니다...");
    const accessToken = await getAccessToken(env);
    const queryUrl = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents:runQuery`;
    const res = await fetch(queryUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId: "members" }],
          where: {
            fieldFilter: {
              field: { fieldPath: "status" },
              op: "EQUAL",
              value: { stringValue: "paid" },
            },
          },
          limit: 1000,
        },
      }),
    });

    if (!res.ok) {
      await sendMessage(env, adminChatId, "회원 조회 실패");
      return;
    }

    const rows = await res.json();
    let sent = 0;
    let failed = 0;
    const safeNotice = notice.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const message = `<b>[EUNORA 공지]</b>\n\n<b>${safeNotice}</b>`;

    for (const row of rows) {
      if (!row.document) continue;
      const tid = row.document.fields?.telegramId?.stringValue;
      if (!tid) continue;
      try {
        await sendMessage(env, tid, message, "HTML");
        sent++;
      } catch (_) {
        failed++;
      }
    }

    await sendMessage(env, adminChatId, `공지 발송 완료\n성공: ${sent}명\n실패: ${failed}명`);
  } catch (err) {
    console.error("sendNotice error:", err);
    await sendMessage(env, adminChatId, "공지 발송 중 오류가 발생했습니다.");
  }
}

async function expireMembers(env) {
  try {
    const accessToken = await getAccessToken(env);
    const now = new Date().toISOString();
    const paidMembers = await listMembersWithStatuses(accessToken, ["paid"]);
    let expiredCount = 0;

    for (const member of paidMembers) {
      const fields = member.fields || {};
      const expiresAt = fields.expiresAt?.timestampValue || fields.expiresAt?.stringValue;
      if (!expiresAt) continue;
      const expireDate = new Date(expiresAt);
      if (isNaN(expireDate.getTime()) || expireDate > new Date()) continue;

      // 결제 직후 예약 만료 작업이 겹쳐도 새 만료일을 덮어쓰지 않는다.
      if (!member.updateTime) continue;
      const patchRes = await fetch(
        `https://firestore.googleapis.com/v1/${member.name}` +
          `?updateMask.fieldPaths=status&updateMask.fieldPaths=updatedAt` +
          `&currentDocument.updateTime=${encodeURIComponent(member.updateTime)}`,
        {
          method: "PATCH",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            fields: {
              status: { stringValue: "expired" },
              updatedAt: { timestampValue: now },
            },
          }),
        }
      );
      if (patchRes.ok) expiredCount++;
      else console.warn("expiry update skipped due to conflict/error", patchRes.status);
    }

    console.log(`Expired ${expiredCount} members`);
  } catch (err) {
    console.error("expireMembers error:", err);
  }
}

async function saveToFirestore(env, data) {
  const accessToken = await getAccessToken(env);
  const url = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/members`;
  const fields = {};
  for (const [key, value] of Object.entries(data)) {
    if (typeof value === "number") fields[key] = { integerValue: String(value) };
    else fields[key] = { stringValue: String(value) };
  }

  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ fields }),
  });

  if (!res.ok) throw new Error(`Firestore error: ${res.status} ${await res.text()}`);
  const result = await res.json();
  return (result.name || "").split("/").pop();
}

async function getAccessToken(env, scope = "https://www.googleapis.com/auth/datastore") {
  const clientEmail = env.FIREBASE_CLIENT_EMAIL;
  const privateKeyPem = atob(env.FIREBASE_PRIVATE_KEY);
  const header = { alg: "RS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const claim = {
    iss: clientEmail,
    scope,
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now,
  };

  const encoder = new TextEncoder();
  const headerB64 = btoa(JSON.stringify(header)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const claimB64 = btoa(JSON.stringify(claim)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const unsigned = `${headerB64}.${claimB64}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, encoder.encode(unsigned));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  const jwt = `${unsigned}.${sigB64}`;
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`,
  });

  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) throw new Error("Failed to get access token: " + JSON.stringify(tokenData));
  return tokenData.access_token;
}

function pemToArrayBuffer(pem) {
  let b64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/-----BEGIN RSA PRIVATE KEY-----/g, "")
    .replace(/-----END RSA PRIVATE KEY-----/g, "")
    .replace(/\\n/g, "")
    .replace(/\n/g, "")
    .replace(/\r/g, "")
    .replace(/\s/g, "");
  while (b64.length % 4 !== 0) b64 += "=";
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
