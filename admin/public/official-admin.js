/* EUNORA OFFICIAL — administrator notices and inquiry replies.
 * Uses the existing Firebase Auth session and Firestore instance.
 * Push notifications and buyer-app authentication are NOT implemented here.
 */
(function () {
  "use strict";

  const NOTICE_COLLECTION = "official_notices";
  const INQUIRY_COLLECTION = "official_inquiries";
  const NOTICE_CATEGORIES = { notice: "공지", update: "업데이트", guide: "안내" };
  const INQUIRY_STATUSES = { open: "답변 대기", answered: "답변 완료", closed: "처리 완료" };

  const $ = (id) => document.getElementById(id);
  let db = null;
  let readMembers = () => [];
  let stopNotices = null;
  let stopInquiries = null;
  let eventsBound = false;
  let notices = [];
  let inquiries = [];
  let selectedNoticeId = null;
  let selectedInquiryId = null;

  function safe(value) {
    return String(value == null ? "" : value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function dateLabel(value) {
    if (!value) return "-";
    const d = value && typeof value.toDate === "function" ? value.toDate() : new Date(value);
    if (Number.isNaN(d.getTime())) return "-";
    return new Intl.DateTimeFormat("ko-KR", {
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", hour12: false
    }).format(d);
  }

  function message(id, value, isError = false) {
    const el = $(id);
    if (!el) return;
    el.hidden = !value;
    el.textContent = value || "";
    el.classList.toggle("is-error", !!isError);
  }

  function errorText(error) {
    if (error && error.code === "permission-denied") {
      return "권한이 없습니다. 현재 로그인 계정과 Firestore 보안 규칙을 확인하세요.";
    }
    return (error && error.message) || String(error);
  }

  function noticeStatusBadge(status) {
    return status === "published"
      ? '<span class="official-badge published">게시 중</span>'
      : '<span class="official-badge draft">임시 저장</span>';
  }

  function renderNotices() {
    const filter = $("notice-filter").value;
    const visible = notices.filter((n) => filter === "all" || n.status === filter);
    $("notice-count").textContent = String(visible.length);
    if (!visible.length) {
      $("notice-list").innerHTML = '<p class="official-empty">표시할 공지사항이 없습니다.</p>';
      return;
    }
    $("notice-list").innerHTML = visible.map((n) => `
      <button type="button" class="official-list-item ${n.id === selectedNoticeId ? "selected" : ""}" data-notice-id="${safe(n.id)}">
        <span class="official-list-top">${noticeStatusBadge(n.status)}<span class="official-muted">${safe(dateLabel(n.publishedAt || n.createdAt))}</span></span>
        <strong>${safe(n.title || "(제목 없음)")}</strong>
        <span class="official-muted">${safe(NOTICE_CATEGORIES[n.category] || "공지")}</span>
      </button>
    `).join("");
  }

  function resetNotice() {
    selectedNoticeId = null;
    $("notice-form").reset();
    $("notice-category").value = "notice";
    $("notice-status").value = "draft";
    $("notice-editor-title").textContent = "새 공지 작성";
    $("notice-delete").hidden = true;
    message("notice-message", "");
    renderNotices();
  }

  function openNotice(id) {
    const n = notices.find((item) => item.id === id);
    if (!n) return;
    selectedNoticeId = id;
    $("notice-editor-title").textContent = "공지 수정";
    $("notice-title").value = n.title || "";
    $("notice-body").value = n.body || "";
    $("notice-category").value = NOTICE_CATEGORIES[n.category] ? n.category : "notice";
    $("notice-status").value = n.status === "published" ? "published" : "draft";
    $("notice-delete").hidden = false;
    message("notice-message", "");
    renderNotices();
  }


  // Worker verifies Firebase admin UID, checks Firestore content and recipient access,
  // and sends only generic FCM notification text (never the notice/reply body).
  async function dispatchPush(kind, docId) {
    const user = firebase.auth().currentUser;
    if (!user) throw new Error("관리자 인증이 필요합니다.");
    const token = await user.getIdToken();
    let cursor = null;
    let sent = 0;
    let failed = 0;
    for (let page = 0; page < 200; page++) {
      const response = await window.EUNORA_PC_AUTH.fetch("https://eunora-worker.eunora.workers.dev/official/push/dispatch", {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + token,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ kind, docId, ...(cursor ? {cursor} : {}) })
      });
      const result = await response.json();
      if (!response.ok || !result.ok) throw new Error(result.error || "푸시 발송 요청 실패");
      sent += Number(result.sent || 0);
      failed += Number(result.failed || 0);
      cursor = result.nextCursor || null;
      if (!cursor) {
        if (failed) throw new Error(`${failed}대에 알림을 보내지 못했습니다.`);
        return sent;
      }
    }
    throw new Error("알림 전송 대상이 많습니다. 발송 상태를 확인해 주세요.");
  }

  async function saveNotice(event) {
    event.preventDefault();
    if (!db) return;
    const title = $("notice-title").value.trim();
    const body = $("notice-body").value.trim();
    const category = $("notice-category").value;
    const status = $("notice-status").value;
    if (!title || !body || !NOTICE_CATEGORIES[category] || !["draft", "published"].includes(status)) {
      message("notice-message", "제목, 내용, 분류, 게시 상태를 확인하세요.", true);
      return;
    }
    const button = $("notice-save");
    button.disabled = true;
    message("notice-message", "저장 중입니다…");
    try {
      const now = window.EUNORA_ADMIN_DB.serverTimestamp();
      const oldNotice = selectedNoticeId ? notices.find((item) => item.id === selectedNoticeId) : null;
      const shouldNotify = status === "published" && (!selectedNoticeId || oldNotice?.status !== "published");
      const data = { title, body, category, status, updatedAt: now };
      if (selectedNoticeId) {
        const existing = notices.find((item) => item.id === selectedNoticeId);
        if (!existing) throw new Error("수정할 공지를 찾을 수 없습니다. 목록을 새로 확인하세요.");
        if (status === "published" && existing.status !== "published") data.publishedAt = now;
        if (status === "draft") data.publishedAt = null;
        await db.collection(NOTICE_COLLECTION).doc(selectedNoticeId).update(data);
      } else {
        data.createdAt = now;
        data.publishedAt = status === "published" ? now : null;
        const ref = await db.collection(NOTICE_COLLECTION).add(data);
        selectedNoticeId = ref.id;
        $("notice-editor-title").textContent = "공지 수정";
        $("notice-delete").hidden = false;
      }
      message("notice-message", status === "published"
        ? "게시 상태로 저장되었습니다."
        : "임시 저장되었습니다.");
      renderNotices();
      if (shouldNotify) {
        try {
          await dispatchPush("notice", selectedNoticeId);
        } catch (notifyError) {
          message("notice-message", "공지는 저장됐지만 알림 발송에 실패했습니다: " + errorText(notifyError), true);
        }
      }
    } catch (e) {
      message("notice-message", "저장 실패: " + errorText(e), true);
    } finally {
      button.disabled = false;
    }
  }

  async function deleteNotice() {
    if (!selectedNoticeId || !db) return;
    if (!confirm("이 공지를 삭제할까요? 삭제 후에는 복구할 수 없습니다.")) return;
    const button = $("notice-delete");
    button.disabled = true;
    try {
      await db.collection(NOTICE_COLLECTION).doc(selectedNoticeId).delete();
      resetNotice();
      message("notice-message", "공지가 삭제되었습니다.");
    } catch (e) {
      message("notice-message", "삭제 실패: " + errorText(e), true);
    } finally {
      button.disabled = false;
    }
  }

  function inquiryStatus(value) {
    return Object.hasOwn(INQUIRY_STATUSES, value) ? value : "open";
  }

  function inquiryBadge(value) {
    const key = inquiryStatus(value);
    return `<span class="official-badge ${key}">${INQUIRY_STATUSES[key]}</span>`;
  }

  function memberInfo(item) {
    const memberId = item.memberId || item.memberDocId || "";
    const member = memberId && readMembers().find((m) => m.id === memberId);
    const name = (member && member.name) || item.memberName || item.name || "미확인 구매자";
    const phone = (member && member.phone) || item.phone || "";
    return { name, phone, memberId };
  }

  function renderInquiries() {
    const filter = $("inquiry-filter").value;
    const search = $("inquiry-search").value.trim().toLowerCase();
    const visible = inquiries.filter((item) => {
      if (filter !== "all" && inquiryStatus(item.status) !== filter) return false;
      const info = memberInfo(item);
      const queryText = [item.subject, item.title, info.name, info.phone, info.memberId]
        .join(" ").toLowerCase();
      return !search || queryText.includes(search);
    });
    $("inquiry-count").textContent = String(visible.length);
    if (!visible.length) {
      $("inquiry-list").innerHTML = '<p class="official-empty">접수된 문의가 없습니다.</p>';
      return;
    }
    $("inquiry-list").innerHTML = visible.map((item) => {
      const info = memberInfo(item);
      return `<button type="button" class="official-list-item ${selectedInquiryId === item.id ? "selected" : ""}" data-inquiry-id="${safe(item.id)}">
        <span class="official-list-top">${inquiryBadge(item.status)}<span class="official-muted">${safe(dateLabel(item.createdAt))}</span></span>
        <strong>${safe(item.subject || item.title || "(제목 없음)")}</strong>
        <span class="official-muted">${safe(info.name)}${info.phone ? " · " + safe(info.phone) : ""}</span>
      </button>`;
    }).join("");
  }

  function renderInquiryDetail(refreshReply = true) {
    const item = inquiries.find((i) => i.id === selectedInquiryId);
    if (!item) {
      selectedInquiryId = null;
      $("inquiry-reply").value = "";
      $("inquiry-detail").hidden = true;
      $("inquiry-detail-empty").hidden = false;
      return;
    }
    $("inquiry-detail").hidden = false;
    $("inquiry-detail-empty").hidden = true;
    const info = memberInfo(item);
    $("inquiry-detail-subject").textContent = item.subject || item.title || "(제목 없음)";
    $("inquiry-detail-member").textContent = info.name + (info.phone ? ` · ${info.phone}` : "");
    $("inquiry-detail-meta").textContent = `${dateLabel(item.createdAt)} · ${INQUIRY_STATUSES[inquiryStatus(item.status)]}`;
    $("inquiry-detail-body").textContent = item.message || item.body || "(내용 없음)";
    if (refreshReply) $("inquiry-reply").value = item.reply || "";
    $("inquiry-toggle-closed").textContent = inquiryStatus(item.status) === "closed" ? "다시 열기" : "처리 완료";
  }

  function openInquiry(id) {
    selectedInquiryId = id;
    message("inquiry-message", "");
    message("inquiry-list-message", "");
    renderInquiryDetail(true);
    renderInquiries();
  }

  async function saveReply(event) {
    event.preventDefault();
    if (!db || !selectedInquiryId) return;
    const reply = $("inquiry-reply").value.trim();
    if (!reply) {
      message("inquiry-message", "답변 내용을 입력하세요.", true);
      return;
    }
    const button = $("inquiry-reply-save");
    button.disabled = true;
    message("inquiry-message", "답변 저장 중…");
    try {
      const beforeReply = inquiries.find((item) => item.id === selectedInquiryId)?.reply || "";
      await db.collection(INQUIRY_COLLECTION).doc(selectedInquiryId).update({
        reply,
        status: "answered",
        repliedAt: window.EUNORA_ADMIN_DB.serverTimestamp(),
        updatedAt: window.EUNORA_ADMIN_DB.serverTimestamp()
      });
      message("inquiry-message", "답변이 저장되었습니다.");
      if (beforeReply !== reply) {
        try {
          await dispatchPush("inquiry", selectedInquiryId);
        } catch (notifyError) {
          message("inquiry-message", "답변은 저장됐지만 알림 발송에 실패했습니다: " + errorText(notifyError), true);
        }
      }
    } catch (e) {
      message("inquiry-message", "답변 저장 실패: " + errorText(e), true);
    } finally {
      button.disabled = false;
    }
  }

  async function toggleClosed() {
    if (!db || !selectedInquiryId) return;
    const item = inquiries.find((i) => i.id === selectedInquiryId);
    if (!item) return;
    const status = inquiryStatus(item.status) === "closed" ? "open" : "closed";
    const button = $("inquiry-toggle-closed");
    button.disabled = true;
    try {
      await db.collection(INQUIRY_COLLECTION).doc(selectedInquiryId).update({
        status,
        updatedAt: window.EUNORA_ADMIN_DB.serverTimestamp()
      });
      message("inquiry-message", status === "closed" ? "처리 완료로 변경되었습니다." : "답변 대기로 다시 열었습니다.");
    } catch (e) {
      message("inquiry-message", "상태 변경 실패: " + errorText(e), true);
    } finally {
      button.disabled = false;
    }
  }

  async function deleteInquiry() {
    const id = selectedInquiryId;
    if (!db || !id) return;
    const item = inquiries.find((i) => i.id === id);
    if (!item) {
      message("inquiry-message", "삭제할 문의를 찾을 수 없습니다. 목록을 다시 확인하세요.", true);
      return;
    }
    const title = item.subject || item.title || "(제목 없음)";
    if (!confirm(`「${title}」 문의를 삭제할까요?\n문의 내용과 답변이 구매자 앱에서도 사라지며, 삭제 후에는 복구할 수 없습니다.`)) return;

    const button = $("inquiry-delete");
    button.disabled = true;
    message("inquiry-message", "문의 삭제 중…");
    message("inquiry-list-message", "");
    try {
      await db.collection(INQUIRY_COLLECTION).doc(id).delete();
      if (selectedInquiryId === id) {
        selectedInquiryId = null;
        $("inquiry-reply").value = "";
        renderInquiryDetail();
      }
      // Firestore onSnapshot will remove it from the list; update immediately as well.
      inquiries = inquiries.filter((entry) => entry.id !== id);
      renderInquiries();
      message("inquiry-list-message", "문의가 삭제되었습니다.");
    } catch (e) {
      message("inquiry-message", "문의 삭제 실패: " + errorText(e), true);
    } finally {
      button.disabled = false;
    }
  }

  function bindEvents() {
    if (eventsBound) return;
    eventsBound = true;
    $("notice-new").addEventListener("click", resetNotice);
    $("notice-reset").addEventListener("click", resetNotice);
    $("notice-form").addEventListener("submit", saveNotice);
    $("notice-delete").addEventListener("click", deleteNotice);
    $("notice-filter").addEventListener("change", renderNotices);
    $("notice-list").addEventListener("click", (event) => {
      const row = event.target.closest("[data-notice-id]");
      if (row) openNotice(row.dataset.noticeId);
    });
    $("inquiry-filter").addEventListener("change", renderInquiries);
    $("inquiry-search").addEventListener("input", renderInquiries);
    $("inquiry-list").addEventListener("click", (event) => {
      const row = event.target.closest("[data-inquiry-id]");
      if (row) openInquiry(row.dataset.inquiryId);
    });
    $("inquiry-reply-form").addEventListener("submit", saveReply);
    $("inquiry-toggle-closed").addEventListener("click", toggleClosed);
    $("inquiry-delete").addEventListener("click", deleteInquiry);
  }

  function stop() {
    if (stopNotices) stopNotices();
    if (stopInquiries) stopInquiries();
    stopNotices = stopInquiries = null;
    db = null;
    readMembers = () => [];
    notices = [];
    inquiries = [];
    selectedNoticeId = null;
    selectedInquiryId = null;
    if (eventsBound) {
      resetNotice();
      renderInquiries();
      renderInquiryDetail();
      message("inquiry-message", "");
      message("inquiry-list-message", "");
    }
  }

  function start(firestore, membersGetter) {
    stop();
    if (!firestore) return;
    bindEvents();
    db = firestore;
    readMembers = typeof membersGetter === "function" ? membersGetter : () => [];
    $("notice-list").innerHTML = '<p class="official-empty">공지를 불러오는 중입니다.</p>';
    $("inquiry-list").innerHTML = '<p class="official-empty">문의를 불러오는 중입니다.</p>';

    stopNotices = db.collection(NOTICE_COLLECTION).orderBy("createdAt", "desc").onSnapshot(
      (snapshot) => {
        notices = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
        if (selectedNoticeId && !notices.some((n) => n.id === selectedNoticeId)) resetNotice();
        renderNotices();
      },
      (error) => {
        $("notice-list").innerHTML = `<p class="official-empty official-error">공지 조회 실패: ${safe(errorText(error))}</p>`;
      }
    );
    stopInquiries = db.collection(INQUIRY_COLLECTION).orderBy("createdAt", "desc").onSnapshot(
      (snapshot) => {
        inquiries = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
        renderInquiries();
        if (selectedInquiryId) {
          const editing = document.activeElement === $("inquiry-reply");
          renderInquiryDetail(!editing);
        }
      },
      (error) => {
        $("inquiry-list").innerHTML = `<p class="official-empty official-error">문의 조회 실패: ${safe(errorText(error))}</p>`;
      }
    );
  }

  function refreshMembers() {
    if (!db) return;
    renderInquiries();
    if (selectedInquiryId) renderInquiryDetail(false);
  }

  window.EUNORA_OFFICIAL_ADMIN = { start, stop, refreshMembers };
})();
