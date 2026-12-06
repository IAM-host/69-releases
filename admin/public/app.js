(function () {
  // ID is a login alias; Firebase Email/Password continues to verify passwords.
  // Client-side mappings grant no permissions. Worker + Firestore enforce the UID list.
  const ADMIN_ACCOUNTS = Object.freeze({
    white: Object.freeze({ id: "White", email: "admin@eunora.com", uid: "BCqvBT6GEHgjpRAe5i3VPz9LrB32" }),
    black: Object.freeze({ id: "Black", email: "admin2@eunora.com", uid: "DctKtHJk5WXDhYRKDO0q8K9OUKl2" })
  });

  function getAdminAccount(user) {
    return user && Object.values(ADMIN_ACCOUNTS).find(account =>
      account.uid === user.uid && account.email === user.email) || null;
  }
  const STATUS_LABEL = {
    pending: "승인 대기중",
    paid: "결제완료",
    expired: "만료",
    blocked: "차단"
  };

  const PRODUCT_LABEL = {
    pantyche: "PANTYCHE",
    eunora: "EUNORA"
  };

  const els = {
    loginView: document.getElementById("login-view"),
    appView: document.getElementById("app-view"),
    loginId: document.getElementById("login-id"),
    loginPassword: document.getElementById("login-password"),
    loginBtn: document.getElementById("login-btn"),
    loginError: document.getElementById("login-error"),
    logoutBtn: document.getElementById("logout-btn"),
    adminName: document.getElementById("admin-name"),
    tbody: document.getElementById("member-tbody"),
    searchInput: document.getElementById("search-input"),
    refreshBtn: document.getElementById("refresh-btn"),
    modal: document.getElementById("modal"),
    modalTitle: document.getElementById("modal-title"),
    modalBody: document.getElementById("modal-body"),
    modalStatus: document.getElementById("modal-status"),
    modalSave: document.getElementById("modal-save"),
    modalDelete: document.getElementById("modal-delete"),
    modalEdit: document.getElementById("modal-edit"),
    modalClose: document.getElementById("modal-close"),
    modalMsg: document.getElementById("modal-msg"),
    pageDashboard: document.getElementById("page-dashboard"),
    pageMembers: document.getElementById("page-members"),
    pageMileage: document.getElementById("page-mileage"),
    pageErrors: document.getElementById("page-errors"),
    pageReferral: document.getElementById("page-referral"),
    chartSignup: document.getElementById("chart-signup"),
    statusBars: document.getElementById("status-bars"),
    regionList: document.getElementById("region-list"),
    mileageList: document.getElementById("mileage-list"),
    mileageRankTbody: document.getElementById("mileage-rank-tbody"),
    mileageDetailTbody: document.getElementById("mileage-detail-tbody"),
    mileageDetail: document.getElementById("mileage-detail"),
    mileageDetailTitle: document.getElementById("mileage-detail-title"),
    mileageDetailSub: document.getElementById("mileage-detail-sub"),
    convertRate: document.getElementById("convert-rate"),
    referralTbody: document.getElementById("referral-tbody"),
    referralDetail: document.getElementById("referral-detail"),
    referralDetailTitle: document.getElementById("referral-detail-title"),
    referralDetailList: document.getElementById("referral-detail-list"),
    refCodeCount: document.getElementById("ref-code-count"),
    refTotalCount: document.getElementById("ref-total-count"),
    refJoinedCount: document.getElementById("ref-joined-count")
  };

  let db = null;
  let auth = null;
  let members = [];
  let currentFilter = "all";
  let currentProduct = "all";
  let currentPage = "members";
  let currentDash = "summary";
  let selectedId = null;
  let selectedMileageId = null;
  let isEditMode = false;
  let unsub = null;

  function showError(el, message) {
    if (!el) return;
    if (!message) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.hidden = false;
    el.textContent = message;
  }

  function formatDate(value) {
    if (!value) return "-";
    try {
      const date = value.toDate ? value.toDate() : new Date(value);
      if (Number.isNaN(date.getTime())) return "-";
      const y = date.getFullYear();
      const m = String(date.getMonth() + 1).padStart(2, "0");
      const d = String(date.getDate()).padStart(2, "0");
      const hh = String(date.getHours()).padStart(2, "0");
      const mm = String(date.getMinutes()).padStart(2, "0");
      return `${y}-${m}-${d} ${hh}:${mm}`;
    } catch (_) {
      return "-";
    }
  }

  /** datetime-local 입력용 (yyyy-MM-ddTHH:mm) */
  function formatDateInput(value) {
    if (!value) return "";
    try {
      const date = value.toDate ? value.toDate() : new Date(value);
      if (Number.isNaN(date.getTime())) return "";
      const y = date.getFullYear();
      const m = String(date.getMonth() + 1).padStart(2, "0");
      const d = String(date.getDate()).padStart(2, "0");
      const hh = String(date.getHours()).padStart(2, "0");
      const mm = String(date.getMinutes()).padStart(2, "0");
      return `${y}-${m}-${d}T${hh}:${mm}`;
    } catch (_) {
      return "";
    }
  }

  function parseDateInput(str) {
    const s = String(str || "").trim();
    if (!s) return null;
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return null;
    return d;
  }

  function toDate(value) {
    if (!value) return null;
    try {
      if (value.toDate) return value.toDate();
      const d = new Date(value);
      return Number.isNaN(d.getTime()) ? null : d;
    } catch (_) {
      return null;
    }
  }

  function statusBadge(status) {
    const key = STATUS_LABEL[status] ? status : "pending";
    return `<span class="badge ${key}">${STATUS_LABEL[key]}</span>`;
  }

  function productBadge(product) {
    const key = PRODUCT_LABEL[product] ? product : "";
    if (!key) return '<span class="muted">-</span>';
    return `<span class="badge product ${key}">${PRODUCT_LABEL[key]}</span>`;
  }

  function memberTitle(member) {
    const product = PRODUCT_LABEL[member.product] || "";
    const name = member.name || "회원 상세";
    return product ? `${name} · ${product}` : name;
  }

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function getFilteredMembers() {
    const q = (els.searchInput.value || "").trim().toLowerCase();
    return members.filter((m) => {
      if (currentFilter !== "all" && m.status !== currentFilter) return false;
      if (currentProduct !== "all" && (m.product || "") !== currentProduct) return false;
      if (!q) return true;
      const blob = [
        m.name,
        m.phone,
        m.phoneDevice,
        m.region,
        m.virtualAccount,
        m.userAccount,
        m.deviceCode,
        m.inviteCode,
        m.status,
        m.product,
        PRODUCT_LABEL[m.product] || "",
        STATUS_LABEL[m.status] || ""
      ]
        .join(" ")
        .toLowerCase();
      return blob.includes(q);
    });
  }

  function updateTabCounts() {
    const scoped =
      currentProduct === "all"
        ? members
        : members.filter((m) => (m.product || "") === currentProduct);
    const counts = { pending: 0, paid: 0, expired: 0, blocked: 0 };
    scoped.forEach((m) => {
      if (counts[m.status] !== undefined) counts[m.status] += 1;
    });
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    set("count-all", scoped.length);
    set("count-pending", counts.pending);
    set("count-paid", counts.paid);
    set("count-expired", counts.expired);
    set("count-blocked", counts.blocked);

    const pAll = members.length;
    const pPanty = members.filter((m) => m.product === "pantyche").length;
    const pEunora = members.filter((m) => m.product === "eunora").length;
    set("count-product-all", pAll);
    set("count-product-pantyche", pPanty);
    set("count-product-eunora", pEunora);
  }

  function startOfDay(d) {
    const x = new Date(d);
    x.setHours(0, 0, 0, 0);
    return x;
  }

  function renderDashboard() {
    const counts = { pending: 0, paid: 0, expired: 0, blocked: 0 };
    const now = new Date();
    const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    let weekNew = 0;
    const regionMap = {};

    members.forEach((m) => {
      if (counts[m.status] !== undefined) counts[m.status] += 1;
      const created = toDate(m.createdAt);
      if (created && created >= weekAgo) weekNew += 1;
      const region = (m.region || "").trim() || "(미입력)";
      regionMap[region] = (regionMap[region] || 0) + 1;
    });

    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    setText("dash-total", members.length);
    setText("dash-pending", counts.pending);
    setText("dash-paid", counts.paid);
    setText("dash-week", weekNew);

    const days = [];
    for (let i = 13; i >= 0; i--) {
      const day = startOfDay(new Date(now.getTime() - i * 24 * 60 * 60 * 1000));
      days.push({
        day,
        count: 0,
        label: `${day.getMonth() + 1}/${day.getDate()}`
      });
    }
    members.forEach((m) => {
      const created = toDate(m.createdAt);
      if (!created) return;
      const key = startOfDay(created).getTime();
      const hit = days.find((d) => d.day.getTime() === key);
      if (hit) hit.count += 1;
    });
    const maxCount = Math.max(1, ...days.map((d) => d.count));
    if (els.chartSignup) {
      els.chartSignup.innerHTML = days
        .map((d) => {
          const h = Math.max(4, Math.round((d.count / maxCount) * 130));
          return `
            <div class="bar-col" title="${d.label}: ${d.count}명">
              <div class="bar-count">${d.count || ""}</div>
              <div class="bar-fill" style="height:${h}px"></div>
              <div class="bar-label">${d.label}</div>
            </div>
          `;
        })
        .join("");
    }

    const total = Math.max(1, members.length);
    const statusOrder = ["pending", "paid", "expired", "blocked"];
    if (els.statusBars) {
      els.statusBars.innerHTML = statusOrder
        .map((key) => {
          const n = counts[key];
          const pct = Math.round((n / total) * 100);
          return `
            <div class="status-row">
              <div class="label">${STATUS_LABEL[key]}</div>
              <div class="status-track">
                <div class="status-fill ${key}" style="width:${pct}%"></div>
              </div>
              <div class="num">${n}</div>
            </div>
          `;
        })
        .join("");
    }

    const regions = Object.entries(regionMap)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10);
    if (els.regionList) {
      if (!regions.length) {
        els.regionList.innerHTML =
          '<div class="region-empty">아직 데이터가 없습니다.</div>';
      } else {
        els.regionList.innerHTML = regions
          .map(
            ([name, count]) => `
            <div class="region-row">
              <div class="region-name">${escapeHtml(name)}</div>
              <div class="region-count">${count}</div>
            </div>
          `
          )
          .join("");
      }
    }

  }

  function invitedCount(member) {
    const code = (member.inviteCode || "").trim();
    if (!code) return 0;
    return members.filter((x) => (x.referredBy || "").trim() === code).length;
  }

  function renderMileagePage() {
    const tbody = document.getElementById("mileage-rank-tbody") || els.mileageRankTbody;
    if (!tbody) return;
    const ranked = [...members]
      .sort((a, b) => Number(b.mileage || 0) - Number(a.mileage || 0));
    if (!ranked.length) {
      tbody.innerHTML =
        '<tr class="empty-row"><td colspan="5">아직 마일리지 데이터가 없습니다.</td></tr>';
      return;
    }
    tbody.innerHTML = ranked
      .map((m, i) => {
        const active = m.id === selectedMileageId ? "active-row" : "";
        return `
          <tr class="mileage-row ${active}" data-id="${escapeHtml(m.id)}">
            <td>${i + 1}</td>
            <td>${escapeHtml(m.name || "-")}</td>
            <td>${productBadge(m.product)}</td>
            <td>${Number(m.mileage || 0).toLocaleString("ko-KR")}</td>
            <td>${invitedCount(m)}</td>
          </tr>
        `;
      })
      .join("");
    if (selectedMileageId) {
      const selected = members.find((m) => m.id === selectedMileageId);
      if (selected) showInvitedBy(selected);
    }
  }

  function showInvitedBy(member) {
    selectedMileageId = member.id;
    const title = els.mileageDetailTitle;
    const sub = els.mileageDetailSub;
    const tbody = els.mileageDetailTbody;
    const code = (member.inviteCode || "").trim();
    const invited = code
      ? members.filter((x) => (x.referredBy || "").trim() === code)
      : [];
    if (title) title.textContent = member.name || "-";
    if (sub) {
      sub.textContent = code
        ? `초대코드 ${code} · ${invited.length}명`
        : "초대코드 없음";
    }
    if (!tbody) return;
    if (!invited.length) {
      tbody.innerHTML =
        '<tr class="empty-row"><td colspan="4">초대한 사람이 없습니다.</td></tr>';
      return;
    }
    tbody.innerHTML = invited
      .map((x) => `
        <tr>
          <td>${escapeHtml(x.name || "-")}</td>
          <td>${escapeHtml(x.region || "-")}</td>
          <td class="mono">${escapeHtml(x.phone || "-")}</td>
          <td>${statusBadge(x.status)}</td>
        </tr>
      `)
      .join("");
    renderMileagePageHighlight();
  }

  function renderMileagePageHighlight() {
    document.querySelectorAll("#mileage-rank-tbody .mileage-row").forEach((row) => {
      row.classList.toggle("active-row", row.dataset.id === selectedMileageId);
    });
  }

  function ensureProductColumnHeader() {
    const table = document.querySelector(".member-table");
    if (!table) return;
    const row = table.querySelector("thead tr");
    if (!row) return;
    const ths = [...row.querySelectorAll("th")];
    if (ths.some((th) => th.textContent.trim() === "상품")) return;
    const statusTh = ths.find((th) => th.textContent.trim() === "상태");
    const productTh = document.createElement("th");
    productTh.textContent = "상품";
    if (statusTh && statusTh.parentNode) {
      statusTh.insertAdjacentElement("afterend", productTh);
    } else {
      row.insertBefore(productTh, row.firstChild);
    }
  }

  function renderTable() {
    ensureProductColumnHeader();
    const list = getFilteredMembers();
    updateTabCounts();
    renderDashboard();
    if (currentPage === "referral") renderReferral();
    if (currentPage === "mileage") renderMileagePage();
    if (currentPage === "finance" && window.EUNORA_FINANCE) window.EUNORA_FINANCE.refresh({silent: true});
    if (currentPage === "errors") renderErrors();

    if (!list.length) {
      els.tbody.innerHTML =
        '<tr class="empty-row"><td colspan="12">표시할 회원이 없습니다.</td></tr>';
      return;
    }

    els.tbody.innerHTML = list
      .map((m) => {
        return `
          <tr data-id="${escapeHtml(m.id)}">
            <td>${statusBadge(m.status)}</td>
            <td>${productBadge(m.product)}</td>
            <td>${escapeHtml(m.name || "-")}</td>
            <td class="mono">${escapeHtml(m.phone || "-")}</td>
            <td class="mono">${escapeHtml(m.phoneDevice || "-")}</td>
            <td>${escapeHtml(m.region || "-")}</td>
            <td class="mono">${escapeHtml(m.userAccount || m.virtualAccount || "-")}</td>
            <td class="mono">${escapeHtml(m.deviceCode || "-")}</td>
            <td class="mono">${escapeHtml(m.inviteCode || "-")}</td>
            <td>${Number(m.mileage || 0).toLocaleString("ko-KR")}</td>
            <td>${formatDate(m.createdAt)}</td>
            <td class="actions">
              <button class="btn ghost" data-action="detail">상세</button>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function renderReferral() {
    const withCode = members.filter((m) => (m.inviteCode || "").trim());
    const referred = members.filter((m) => (m.referredBy || "").trim());

    if (els.refCodeCount) els.refCodeCount.textContent = String(withCode.length);
    if (els.refTotalCount) els.refTotalCount.textContent = String(referred.length);
    if (els.refJoinedCount) els.refJoinedCount.textContent = String(referred.length);

    if (!withCode.length) {
      if (els.referralTbody) {
        els.referralTbody.innerHTML =
          '<tr class="empty-row"><td colspan="6">아직 초대코드가 있는 회원이 없습니다.</td></tr>';
      }
      if (els.referralDetail) els.referralDetail.hidden = true;
      return;
    }

    const rows = withCode
      .map((m) => {
        const code = (m.inviteCode || "").trim();
        const count = members.filter((x) => (x.referredBy || "").trim() === code).length;
        return { member: m, count };
      })
      .sort((a, b) => b.count - a.count);

    if (els.referralTbody) {
      els.referralTbody.innerHTML = rows
        .map(({ member: m, count }) => {
          return `
            <tr data-code="${escapeHtml(m.inviteCode || "")}">
              <td>${escapeHtml(m.name || "-")}</td>
              <td class="mono">${escapeHtml(m.inviteCode || "-")}</td>
              <td><strong>${count}</strong></td>
              <td>${Number(m.mileage || 0).toLocaleString("ko-KR")}</td>
              <td>${statusBadge(m.status)}</td>
              <td class="actions">
                <button class="btn ghost" data-action="ref-detail" type="button">보기</button>
              </td>
            </tr>
          `;
        })
        .join("");
    }
  }

  function showReferralDetail(code) {
    if (!els.referralDetail) return;

    const list = members.filter((m) => (m.referredBy || "").trim() === code);

    if (els.referralDetailTitle) {
      els.referralDetailTitle.textContent = `초대코드 ${code} · ${list.length}명`;
    }

    if (!list.length) {
      els.referralDetailList.innerHTML =
        '<div class="referral-empty">아직 이 코드로 가입한 사람이 없습니다.</div>';
    } else {
      els.referralDetailList.innerHTML = list
        .map((m) => {
          return `
            <div class="referral-person">
              <div>
                <div class="referral-person-name">${escapeHtml(m.name || "-")}</div>
                <div class="referral-person-meta">${escapeHtml(m.region || "")} · ${formatDate(m.createdAt)}</div>
              </div>
              <div>${statusBadge(m.status)}</div>
            </div>
          `;
        })
        .join("");
    }

    els.referralDetail.hidden = false;
  }

  function getSelectedMember() {
    return members.find((m) => m.id === selectedId) || null;
  }

  function renderModalBody(member) {
    if (!member) return;
    if (isEditMode) {
      els.modalBody.innerHTML = `
        <div class="k">상태</div><div class="v">${statusBadge(member.status)}</div>
        <div class="k">상품</div><div class="v">
          <select id="edit-product" class="edit-input">
            <option value="" ${!member.product ? "selected" : ""}>-</option>
            <option value="pantyche" ${member.product === "pantyche" ? "selected" : ""}>PANTYCHE</option>
            <option value="eunora" ${member.product === "eunora" ? "selected" : ""}>EUNORA</option>
          </select>
        </div>
        <div class="k">이름</div><div class="v"><input id="edit-name" class="edit-input" type="text" value="${escapeHtml(member.name || "")}" /></div>
        <div class="k">전화번호</div><div class="v"><input id="edit-phone" class="edit-input mono" type="text" value="${escapeHtml(member.phone || "")}" /></div>
        <div class="k">지역</div><div class="v"><input id="edit-region" class="edit-input" type="text" value="${escapeHtml(member.region || "")}" /></div>
        <div class="k">본인 계좌</div><div class="v"><input id="edit-userAccount" class="edit-input mono" type="text" value="${escapeHtml(member.userAccount || "")}" /></div>
        <div class="k">반송 주소</div><div class="v"><textarea id="edit-shippingAddress" class="edit-input edit-textarea" rows="3">${escapeHtml(member.shippingAddress || "")}</textarea></div>
        <div class="k">기기코드</div><div class="v"><input id="edit-deviceCode" class="edit-input mono" type="text" value="${escapeHtml(member.deviceCode || "")}" /></div>
        <div class="k">초대코드</div><div class="v"><input id="edit-inviteCode" class="edit-input mono" type="text" value="${escapeHtml(member.inviteCode || "")}" /></div>
        <div class="k">추천인 코드</div><div class="v"><input id="edit-referredBy" class="edit-input mono" type="text" value="${escapeHtml(member.referredBy || "")}" /></div>
        <div class="k">마일리지</div><div class="v"><input id="edit-mileage" class="edit-input" type="number" step="1" value="${Number(member.mileage || 0)}" readonly aria-readonly="true" /><div class="muted">적립·지급은 월 정산 메뉴에서 처리됩니다.</div></div>
        <div class="k">가입일</div><div class="v">${formatDate(member.createdAt)}</div>
        <div class="k">결제일</div><div class="v"><input id="edit-paidAt" class="edit-input" type="datetime-local" value="${formatDateInput(member.paidAt)}" /></div>
        <div class="k">만료일</div><div class="v"><input id="edit-expiresAt" class="edit-input" type="datetime-local" value="${formatDateInput(member.expiresAt)}" /></div>
        <div class="k">앱 연동일</div><div class="v"><input id="edit-deviceBoundAt" class="edit-input" type="datetime-local" value="${formatDateInput(member.deviceBoundAt)}" /></div>
        <div class="k">문서 ID</div><div class="v mono">${escapeHtml(member.id)}</div>
      `;
    } else {
      els.modalBody.innerHTML = `
        <div class="k">상태</div><div class="v">${statusBadge(member.status)}</div>
        <div class="k">상품</div><div class="v">${productBadge(member.product)}</div>
        <div class="k">이름</div><div class="v">${escapeHtml(member.name || "-")}</div>
        <div class="k">전화번호</div><div class="v mono">${escapeHtml(member.phone || "-")}</div>
        <div class="k">지역</div><div class="v">${escapeHtml(member.region || "-")}</div>
        <div class="k">본인 계좌</div><div class="v mono">${escapeHtml(member.userAccount || "-")}</div>
        <div class="k">반송 주소</div><div class="v">${escapeHtml(member.shippingAddress || "-")}</div>
        <div class="k">기기코드</div><div class="v mono">${escapeHtml(member.deviceCode || "-")}</div>
        <div class="k">초대코드</div><div class="v mono">${escapeHtml(member.inviteCode || "-")}</div>
        <div class="k">추천인 코드</div><div class="v mono">${escapeHtml(member.referredBy || "-")}</div>
        <div class="k">마일리지</div><div class="v">${Number(member.mileage || 0).toLocaleString("ko-KR")}</div>
        <div class="k">가입일</div><div class="v">${formatDate(member.createdAt)}</div>
        <div class="k">결제일</div><div class="v">${formatDate(member.paidAt)}</div>
        <div class="k">만료일</div><div class="v">${formatDate(member.expiresAt)}</div>
        <div class="k">앱 연동일</div><div class="v">${formatDate(member.deviceBoundAt)}</div>
        <div class="k">문서 ID</div><div class="v mono">${escapeHtml(member.id)}</div>
      `;
    }
    if (els.modalEdit) {
      els.modalEdit.textContent = isEditMode ? "수정 취소" : "수정";
    }
  }

  function openModal(member) {
    selectedId = member.id;
    isEditMode = false;
    els.modalTitle.textContent = memberTitle(member);
    els.modalStatus.value = STATUS_LABEL[member.status]
      ? member.status
      : "pending";
    els.modalMsg.textContent = "";
    els.modalMsg.hidden = true;
    renderModalBody(member);
    els.modal.hidden = false;
    document.dispatchEvent(new CustomEvent("eunora:member-open", { detail: {
      memberId: member.id, product: member.product, status: member.status
    } }));
  }

  function closeModal() {
    selectedId = null;
    isEditMode = false;
    els.modal.hidden = true;
    document.dispatchEvent(new CustomEvent("eunora:member-open", { detail: null }));
  }

  function toggleEditMode() {
    const member = getSelectedMember();
    if (!member) return;
    isEditMode = !isEditMode;
    els.modalMsg.hidden = true;
    els.modalMsg.textContent = "";
    renderModalBody(member);
  }

  function readEditFields() {
    const get = (id) => {
      const el = document.getElementById(id);
      return el ? String(el.value || "").trim() : "";
    };
    const mileageRaw = get("edit-mileage");
    const mileage = mileageRaw === "" ? 0 : Number(mileageRaw);
    return {
      product: get("edit-product"),
      name: get("edit-name"),
      phone: get("edit-phone"),
      region: get("edit-region"),
      userAccount: get("edit-userAccount"),
      shippingAddress: get("edit-shippingAddress"),
      deviceCode: get("edit-deviceCode"),
      inviteCode: get("edit-inviteCode"),
      referredBy: get("edit-referredBy"),
      mileage: Number.isFinite(mileage) ? mileage : 0,
      paidAt: parseDateInput(get("edit-paidAt")),
      expiresAt: parseDateInput(get("edit-expiresAt")),
      deviceBoundAt: parseDateInput(get("edit-deviceBoundAt"))
    };
  }

  async function saveStatus() {
    if (!selectedId || !db) return;
    const status = els.modalStatus.value;
    const prev = getSelectedMember();
    const prevStatus = prev ? prev.status : null;
    if (status === "paid" && prevStatus !== "paid") {
      els.modalMsg.hidden = false;
      els.modalMsg.textContent = "결제 승인은 월 정산 메뉴의 수신 입금 내역에서 처리해 주세요. 이용 기간과 추천 적립을 함께 기록합니다.";
      closeModal();
      setPage("finance");
      return;
    }
    els.modalMsg.hidden = false;
    els.modalMsg.textContent = "저장 중…";
    try {
      const ref = db
        .collection(window.EUNORA_MEMBERS_COLLECTION || "members")
        .doc(selectedId);

      const payload = {
        status,
        updatedAt: window.EUNORA_ADMIN_DB.serverTimestamp()
      };

      // 수정 모드면 필드 값도 함께 저장
      if (isEditMode) {
        const fields = readEditFields();
        payload.product = fields.product;
        payload.name = fields.name;
        payload.phone = fields.phone;
        payload.region = fields.region;
        payload.userAccount = fields.userAccount;
        payload.shippingAddress = fields.shippingAddress;
        payload.deviceCode = fields.deviceCode;
        payload.inviteCode = fields.inviteCode;
        payload.referredBy = fields.referredBy;

        // 날짜: 비우면 삭제, 값 있으면 Timestamp 로 저장
        if (fields.paidAt) {
          payload.paidAt = fields.paidAt.toISOString();
        } else {
          payload.paidAt = window.EUNORA_ADMIN_DB.deleteField();
        }
        if (fields.expiresAt) {
          payload.expiresAt = fields.expiresAt.toISOString();
        } else {
          payload.expiresAt = window.EUNORA_ADMIN_DB.deleteField();
        }
        if (fields.deviceBoundAt) {
          payload.deviceBoundAt = fields.deviceBoundAt.toISOString();
        } else {
          payload.deviceBoundAt = window.EUNORA_ADMIN_DB.deleteField();
        }
      }

      await ref.update(payload);

      isEditMode = false;
      els.modalMsg.textContent = "저장되었습니다.";
      // 스냅샷이 곧 갱신되지만, 즉시 보기 모드로 전환
      setTimeout(() => {
        const m = getSelectedMember();
        if (m) {
          els.modalTitle.textContent = memberTitle(m);
          renderModalBody(m);
        }
      }, 300);
    } catch (err) {
      els.modalMsg.textContent = "저장 실패: " + (err.message || String(err));
    }
  }

  async function deleteMember() {
    if (!selectedId || !db) return;
    if (!confirm("이 회원을 삭제할까요? 복구할 수 없습니다.")) return;
    els.modalMsg.hidden = false;
    els.modalMsg.textContent = "삭제 중…";
    try {
      await db
        .collection(window.EUNORA_MEMBERS_COLLECTION || "members")
        .doc(selectedId)
        .delete();
      closeModal();
    } catch (err) {
      els.modalMsg.textContent = "삭제 실패: " + (err.message || String(err));
    }
  }

  function subscribeMembers() {
    if (unsub) {
      unsub();
      unsub = null;
    }
    const col = window.EUNORA_MEMBERS_COLLECTION || "members";
    unsub = db
      .collection(col)
      .orderBy("createdAt", "desc")
      .onSnapshot(
        (snap) => {
          members = snap.docs.map((doc) => {
            const data = doc.data() || {};
            return {
              id: doc.id,
              name: data.name || "",
              product: data.product || data.app || "",
              phone: data.phone || "",
              phoneDevice: data.phoneDevice || data.phone_device || "",
              region: data.region || "",
              virtualAccount: data.virtualAccount || data.virtual_account || "",
              userAccount: data.userAccount || "",
              shippingAddress: data.shippingAddress || data.shipping_address || "",
              deviceCode: data.deviceCode || data.device_code || data.deviceId || "",
              inviteCode: data.inviteCode || data.invite_code || "",
              referredBy: data.referredBy || data.referred_by || "",
              telegramId: data.telegramId || "",
              mileage: data.mileage || 0,
              status: data.status || "pending",
              createdAt: data.createdAt || null,
              paidAt: data.paidAt || null,
              expiresAt: data.expiresAt || null,
              deviceBoundAt: data.deviceBoundAt || null
            };
          });
          renderTable();
          if (window.EUNORA_OFFICIAL_ADMIN) window.EUNORA_OFFICIAL_ADMIN.refreshMembers();
        },
        (err) => {
          els.tbody.innerHTML = `<tr class="empty-row"><td colspan="12">불러오기 실패: ${escapeHtml(
            err.message || String(err)
          )}</td></tr>`;
        }
      );
  }

  function ensureProductTabs() {
    let wrap = document.getElementById("product-tabs");
    if (!wrap) {
      const statusTabs = document.querySelector(".status-tabs");
      if (!statusTabs || !statusTabs.parentNode) return;
      wrap = document.createElement("div");
      wrap.className = "product-tabs";
      wrap.id = "product-tabs";
      wrap.innerHTML = `
        <button type="button" class="tab active" data-product="all">
          전체 회원 <span class="tab-count" id="count-product-all">0</span>
        </button>
        <button type="button" class="tab" data-product="pantyche">
          PANTYCHE <span class="tab-count" id="count-product-pantyche">0</span>
        </button>
        <button type="button" class="tab" data-product="eunora">
          EUNORA <span class="tab-count" id="count-product-eunora">0</span>
        </button>
      `;
      statusTabs.parentNode.insertBefore(wrap, statusTabs);
    }
    if (wrap.dataset.bound === "1") return;
    wrap.dataset.bound = "1";
    wrap.querySelectorAll("[data-product]").forEach((tab) => {
      tab.addEventListener("click", () => setProductFilter(tab.dataset.product));
    });
  }

  function setProductFilter(product) {
    currentProduct = product || "all";
    document.querySelectorAll("#product-tabs .tab").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.product === currentProduct);
    });
    renderTable();
  }

  function setFilter(status) {
    currentFilter = status || "all";
    document.querySelectorAll(".status-tabs .tab").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.status === currentFilter);
    });
    renderTable();
  }

  function setDashTab(dash) {
    currentDash = dash || "summary";
    document.querySelectorAll(".dash-tab").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.dash === currentDash);
    });
    ["summary", "signup", "status", "rank"].forEach((key) => {
      const pane = document.getElementById("dash-" + key);
      if (pane) pane.hidden = key !== currentDash;
    });
  }

  function setPage(page) {
    currentPage = page || "members";
    document.querySelectorAll(".main-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.page === currentPage);
    });
    if (els.pageMembers) els.pageMembers.hidden = currentPage !== "members";
    if (els.pageDashboard) els.pageDashboard.hidden = currentPage !== "dashboard";
    const pageMileage = document.getElementById("page-mileage") || els.pageMileage;
    if (pageMileage) pageMileage.hidden = currentPage !== "mileage";
    if (els.pageErrors) els.pageErrors.hidden = currentPage !== "errors";
    const pageFinance = document.getElementById("page-finance");
    if (pageFinance) pageFinance.hidden = currentPage !== "finance";
    const pageNotices = document.getElementById("page-notices");
    const pageInquiries = document.getElementById("page-inquiries");
    if (pageNotices) pageNotices.hidden = currentPage !== "notices";
    if (pageInquiries) pageInquiries.hidden = currentPage !== "inquiries";
    const pageUpdates = document.getElementById("page-updates");
    if (pageUpdates) pageUpdates.hidden = currentPage !== "updates";
    const pageAdminDevices = document.getElementById("page-admin-devices");
    if (pageAdminDevices) pageAdminDevices.hidden = currentPage !== "admin-devices";
    if (els.pageReferral) els.pageReferral.hidden = currentPage !== "referral";

    if (currentPage === "referral") renderReferral();
    if (currentPage === "mileage") renderMileagePage();
    if (currentPage === "finance" && window.EUNORA_FINANCE) window.EUNORA_FINANCE.refresh();
  }

  function showApp(account) {
    els.loginView.hidden = true;
    els.appView.hidden = false;
    els.adminName.textContent = account.id;
    setPage("members");
    setDashTab("summary");
    ensureProductTabs();
    subscribeMembers();
    if (window.EUNORA_FINANCE) window.EUNORA_FINANCE.start(() => members);
    if (window.EUNORA_OFFICIAL_ADMIN) {
      window.EUNORA_OFFICIAL_ADMIN.start(db, () => members);
    }
  }

  function showLogin() {
    if (window.EUNORA_FINANCE) window.EUNORA_FINANCE.stop();
    if (window.EUNORA_OFFICIAL_ADMIN) window.EUNORA_OFFICIAL_ADMIN.stop();
    if (unsub) {
      unsub();
      unsub = null;
    }
    members = [];
    els.appView.hidden = true;
    els.loginView.hidden = false;
    els.adminName.textContent = "";
  }

  function initFirebase() {
    const config = window.EUNORA_FIREBASE_CONFIG;
    if (!config || !config.apiKey || config.apiKey === "YOUR_API_KEY") {
      showError(
        els.loginError,
        "config.js 에 Firebase 설정을 넣어 주세요."
      );
      return false;
    }
    firebase.initializeApp(config);
    auth = firebase.auth();
    db = window.EUNORA_ADMIN_DB.db();
    return true;
  }

  function bindEvents() {
    els.loginBtn.addEventListener("click", async () => {
      showError(els.loginError, "");
      const id = els.loginId.value.trim().toLowerCase();
      const password = els.loginPassword.value;
      if (!id || !password) {
        showError(els.loginError, "아이디와 비밀번호를 입력하세요.");
        return;
      }
      const account = ADMIN_ACCOUNTS[id];
      if (!account) {
        showError(els.loginError, "아이디 또는 비밀번호를 확인하세요.");
        return;
      }
      try {
        els.loginBtn.disabled = true;
        const credential = await auth.signInWithEmailAndPassword(account.email, password);
        if (!getAdminAccount(credential.user)) {
          await auth.signOut();
          throw new Error("not_an_allowed_admin");
        }
      } catch (_) {
        showError(els.loginError, "아이디 또는 비밀번호를 확인하세요.");
      } finally {
        els.loginPassword.value = "";
        els.loginBtn.disabled = false;
      }
    });

    els.loginId.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.loginPassword.focus();
    });
    els.loginPassword.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.loginBtn.click();
    });

    els.logoutBtn.addEventListener("click", () => auth.signOut());

    document.querySelectorAll(".main-tab").forEach((btn) => {
      btn.addEventListener("click", () => setPage(btn.dataset.page));
    });

    document.querySelectorAll(".dash-tab").forEach((btn) => {
      btn.addEventListener("click", () => setDashTab(btn.dataset.dash));
    });

    document.querySelectorAll(".status-tabs .tab").forEach((tab) => {
      tab.addEventListener("click", () => setFilter(tab.dataset.status));
    });

    document.querySelectorAll(".stat-card[data-filter]").forEach((card) => {
      card.addEventListener("click", () => {
        setPage("members");
        setFilter(card.dataset.filter || "all");
      });
    });

    els.searchInput.addEventListener("input", () => renderTable());
    if (els.mileageRankTbody) {
      els.mileageRankTbody.addEventListener("click", (e) => {
        const row = e.target.closest(".mileage-row");
        if (!row) return;
        const member = members.find((m) => m.id === row.dataset.id);
        if (member) {
          showInvitedBy(member);
          renderMileagePage();
        }
      });
    }
    if (els.refreshBtn) els.refreshBtn.addEventListener("click", () => renderTable());

    els.tbody.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-action='detail']");
      if (!btn) return;
      const tr = btn.closest("tr");
      const id = tr && tr.dataset.id;
      const member = members.find((m) => m.id === id);
      if (member) openModal(member);
    });

    if (els.referralTbody) {
      els.referralTbody.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-action='ref-detail']");
        if (!btn) return;
        const tr = btn.closest("tr");
        const code = tr && tr.dataset.code;
        if (code) showReferralDetail(code);
      });
    }

    els.modalClose.addEventListener("click", closeModal);
    els.modal.addEventListener("click", (e) => {
      if (e.target === els.modal) closeModal();
    });
    els.modalSave.addEventListener("click", saveStatus);
    if (els.modalDelete) {
      els.modalDelete.addEventListener("click", deleteMember);
    }
    if (els.modalEdit) {
      els.modalEdit.addEventListener("click", toggleEditMode);
    }
  }

  async function start() {
    if (!initFirebase()) return;

    // Never retain an administrator session across a page reload or reopen.
    // Clear previously persisted LOCAL sessions before registering auth listeners
    // or allowing new sign-in attempts (migration from the previous release).
    els.loginBtn.disabled = true;
    try {
      await auth.setPersistence(firebase.auth.Auth.Persistence.NONE);
      await auth.signOut();
    } catch (_) {
      showLogin();
      showError(els.loginError, "로그인 초기화에 실패했습니다. 새로고침 후 다시 시도해 주세요.");
      return;
    }
    bindEvents();
    els.loginBtn.disabled = false;

    auth.onAuthStateChanged(async (user) => {
      if (!user) {
        showLogin();
        return;
      }
      const account = getAdminAccount(user);
      if (!account) {
        showLogin();
        // The UI check does not replace Firestore/Worker authorization.
        try {
          await auth.signOut();
          showError(els.loginError, "허용되지 않은 관리자 계정입니다.");
        } catch (_) {
          showError(els.loginError, "로그아웃에 실패했습니다. 다시 접속해 주세요.");
        }
        return;
      }
      // Firebase password login does NOT grant dashboard/data access.
      // A one-use TPM proof on this administrator's registered PC is required.
      try {
        els.loginBtn.disabled = true;
        if (!window.EUNORA_PC_AUTH) throw new Error('PC 인증 모듈을 불러오지 못했습니다.');
        await window.EUNORA_PC_AUTH.verify();
        if (auth.currentUser !== user) return;
        showError(els.loginError, '');
        showApp(account);
      } catch (error) {
        showLogin();
        try { await auth.signOut(); } catch (_) {}
        showError(els.loginError, error?.message || '등록된 PC의 인증이 필요합니다.');
      } finally { els.loginBtn.disabled = false; }
    });
  }

  start();
})();


async function renderErrors() {
  // Logs can contain attacker-controlled text. Never interpolate raw fields into HTML.
  const safe = value => String(value ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;')
    .replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
  const body = document.getElementById("error-table-body");
  if (!body) return;
  body.innerHTML = '<tr><td colspan="5">불러오는 중...</td></tr>';

  try {
    // No browser-to-Firestore access; every error-list request is TPM-signed.
    const data = await window.EUNORA_ADMIN_DB.rawErrors();
    const docs = data.documents || [];

    if (docs.length === 0) {
      body.innerHTML = '<tr><td colspan="5">오류가 없습니다</td></tr>';
      return;
    }

    body.innerHTML = docs.map(doc => {
      const f = doc.fields || {};
      const time = f.createdAt?.timestampValue || "";
      const phone = f.phone?.stringValue || "";
      const app = f.app?.stringValue || "";
      const code = f.code?.stringValue || "";
      const msg = f.message?.stringValue || "";
      return `<tr>
        <td>${safe(time.slice(0, 16).replace("T", " "))}</td>
        <td>${safe(phone)}</td>
        <td>${safe(app)}</td>
        <td>${safe(code)}</td>
        <td>${safe(msg)}</td>
      </tr>`;
    }).join("");
  } catch (e) {
    body.innerHTML = `<tr><td colspan="5">오류: ${safe(e.message)}</td></tr>`;
  }
}
