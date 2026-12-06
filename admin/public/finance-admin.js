/* EUNORA referral payments and monthly settlement. All commands retain PC proof. */
(function () {
  "use strict";
  const ENDPOINT = "https://eunora-worker.eunora.workers.dev/admin/pc-auth/firestore";
  const $ = id => document.getElementById(id);
  const page = $("page-finance");
  if (!page) return;
  let active = false;
  let generation = 0;
  let sessionEpoch = 0;
  let busy = false;
  let loading = false;
  let getMembers = () => [];
  let rows = [];
  let accounts = [];
  let pending = [];
  let payments = [];
  let payout = null;
  const money = value => Number(value || 0).toLocaleString("ko-KR") + "원";
  const text = value => value == null || value === "" ? "—" : String(value);
  const currentUid = () => window.firebase?.auth()?.currentUser?.uid || "";
  function kstMonth(date = new Date()) { return new Date(date.getTime() + 9 * 60 * 60 * 1000).toISOString().slice(0, 7); }
  function previousMonth() {
    const [year, month] = kstMonth().split("-").map(Number);
    return new Date(Date.UTC(year, month - 2, 1)).toISOString().slice(0, 7);
  }
  function date(value) {
    if (!value) return "—";
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("ko-KR", {timeZone: "Asia/Seoul", hour12: false});
  }
  function message(value, error = false) {
    const el = $("finance-message");
    el.textContent = value || "";
    el.hidden = !value;
    el.classList.toggle("is-error", error);
  }
  function element(tag, value, className) {
    const node = document.createElement(tag);
    if (value != null) node.textContent = String(value);
    if (className) node.className = className;
    return node;
  }
  function cell(row, value, className) { const td = element("td", text(value), className); row.appendChild(td); return td; }
  function empty(body, count, value) {
    body.replaceChildren();
    const row = element("tr"); const td = element("td", value, "finance-empty");
    td.colSpan = count; row.appendChild(td); body.appendChild(row);
  }
  function status(value, row) {
    if (value === "paid") return "지급 완료";
    if (value === "open") return "목록 미확정";
    if (value === "pending" && row?.payoutWindowEnd && Date.now() > Date.parse(row.payoutWindowEnd)) return "지급 기한 경과";
    return value === "pending" ? "지급 대기" : text(value);
  }
  function button(label, callback, disabled = false) {
    const btn = element("button", label, "btn ghost finance-row-button");
    btn.type = "button"; btn.disabled = disabled || busy || loading;
    btn.addEventListener("click", callback); return btn;
  }
  function memberSelect(excludedId) {
    const select = element("select", null, "finance-member-select");
    const first = element("option", "회원을 선택하세요"); first.value = ""; select.appendChild(first);
    for (const member of getMembers()) {
      if (member.id === excludedId) continue;
      const option = element("option", `${member.name || "이름 없음"} · ${member.phone || "전화 없음"}${member.inviteCode ? " · " + member.inviteCode : ""}`);
      option.value = member.id; select.appendChild(option);
    }
    select.disabled = busy || loading;
    return select;
  }
  async function command(action, values = {}) {
    if (!active) throw new Error("관리자 로그인이 필요합니다.");
    const response = await window.EUNORA_PC_AUTH.fetch(ENDPOINT, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({op: "finance", action, ...values})
    });
    let data;
    try { data = await response.json(); } catch (_) { throw new Error("정산 서버 응답을 확인할 수 없습니다."); }
    if (!response.ok || data?.ok !== true) {
      const labels = {
        month_not_closed: "이번 달은 아직 마감되지 않았습니다. 마감된 정산월을 선택하세요.",
        settlement_not_ready: "정산 목록을 먼저 확정해 주세요.",
        no_pending_deposit: "이미 처리됐거나 확인할 입금 내역이 없습니다. 새로고침하세요.",
        deposit_not_found: "입금 내역을 찾지 못했습니다. 새로고침하세요.",
        referral_already_resolved: "이미 추천 적립이 처리됐습니다. 새로고침하세요.",
        opening_already_imported: "기존 잔액은 이미 이월 반영됐습니다.",
        insufficient_balance: "현재 잔액과 정산 금액이 다릅니다. 내역을 확인해 주세요.",
        conflict: "다른 관리자의 처리와 겹쳤습니다. 새로고침 후 확인하세요.",
        finance_conflict: "다른 관리자의 처리와 겹쳤습니다. 새로고침 후 확인하세요.",
        settlement_month_not_closed: "이번 달은 아직 마감되지 않았습니다. 마감된 정산월을 선택하세요.",
        settlement_period_closed: "이미 마감된 정산월입니다. 정산 내역을 새로고침해 주세요.",
        settlement_not_prepared: "지급 목록을 먼저 확정해 주세요.",
        settlement_not_found: "정산 내역을 찾지 못했습니다. 새로고침하세요.",
        settlement_account_changed: "회원의 등록 계좌가 변경됐습니다. 계좌를 확인한 뒤 등록 계좌 갱신을 눌러 주세요.",
        bank_account_missing: "회원에게 지급할 계좌가 없습니다. 회원 정보에서 계좌를 등록하고 갱신하세요.",
        settlement_member_not_found: "정산할 회원 정보를 찾지 못했습니다.",
        insufficient_pending_balance: "미정산 잔액과 정산 금액이 다릅니다. 내역을 확인해 주세요.",
        deposit_inbox_not_found: "수신 입금 내역을 찾지 못했습니다. 새로고침하세요.",
        deposit_member_mismatch: "이미 다른 회원에게 연결된 입금입니다. 처리 내역을 확인하세요.",
        deposit_identity_mismatch: "입금 확인 정보가 기존 기록과 다릅니다. 내역을 확인하세요.",
        payment_product_mismatch: "입금 상품과 회원 상품이 맞지 않습니다. 회원 선택을 확인하세요.",
        payment_not_found: "결제 기록을 찾지 못했습니다. 새로고침하세요.",
        payment_not_resolvable: "이 결제는 추천인 연결 대상이 아닙니다. 처리 내역을 확인하세요.",
        referral_already_credited: "이미 추천 적립이 처리됐습니다. 새로고침하세요.",
        referrer_not_found: "추천 받을 회원 정보를 찾지 못했습니다.",
        self_referral: "결제 회원 본인을 추천인으로 지정할 수 없습니다.",
        member_not_found: "회원 정보를 찾지 못했습니다. 새로고침하세요.",
        member_not_payable: "현재 상태의 회원은 결제 승인할 수 없습니다. 회원 상태를 확인하세요.",
        no_legacy_balance: "정산 장부로 옮길 기존 잔액이 없습니다.",
        invalid_month: "정산월이 올바르지 않습니다.",
        admin_required: "관리자 로그인을 다시 확인해 주세요.",
        finance_service_unavailable: "정산 서버에 일시적으로 연결하지 못했습니다. 처리 내역을 새로고침해 주세요."
      };
      throw new Error(labels[data?.error] || "요청을 처리하지 못했습니다. 입력 내용과 최신 내역을 확인한 뒤 다시 시도하세요.");
    }
    return data;
  }
  function setControls() {
    const blocked = !active || busy || loading;
    $("finance-month").disabled = blocked;
    $("finance-refresh").disabled = blocked;
    $("finance-prepare").disabled = blocked || !$("finance-month").value || $("finance-month").value >= kstMonth();
    $("finance-export").disabled = blocked || !rows.some(row => row.status === "pending");
    $("finance-payout-save").disabled = blocked || !payout || !$("finance-payout-confirm").checked;
    $("finance-payout-close").disabled = busy;
  }
  function renderSettlements() {
    const body = $("finance-settlement-tbody");
    if (!rows.length) empty(body, 9, "이 정산월에 확정된 적립금이 없습니다.");
    else {
      body.replaceChildren();
      for (const item of rows) {
        const row = element("tr");
        const who = cell(row, item.name || item.memberId);
        who.appendChild(element("div", item.phone || "", "finance-subtext"));
        cell(row, item.userAccount || "계좌 확인 필요", "finance-account");
        cell(row, Number(item.awardCount || 0).toLocaleString("ko-KR") + "건");
        cell(row, money(item.gross)); cell(row, money(item.deduction)); cell(row, money(item.net), "finance-money");
        const state = cell(row, ""); state.replaceChildren(element("span", status(item.status, item), "finance-status finance-status-" + (item.status || "open")));
        const when = cell(row, item.paidAt ? date(item.paidAt) : "—");
        if (item.reference) when.appendChild(element("div", item.reference, "finance-subtext"));
        const actions = cell(row, ""); actions.replaceChildren();
        actions.appendChild(button("내역", () => showDetail(item)));
        actions.appendChild(button("지급 완료 처리", () => openPayout(item), item.status !== "pending" || !item.userAccount));
        if (item.status === "pending") actions.appendChild(button("등록 계좌 갱신", async () => {
          if (!confirm(`${item.name || "회원"}의 현재 등록 계좌를 확인해 이 지급 목록에 반영할까요? 정산 금액은 변경되지 않습니다.`)) return;
          await mutate("refreshSettlementAccount", {settlementId: item.settlementId || item.id}, "지급 목록의 등록 계좌를 갱신했습니다. 송금 전에 계좌를 다시 확인하세요.");
        }));
        body.appendChild(row);
      }
    }
    $("finance-recipient-count").textContent = String(rows.filter(row => row.status === "pending").length) + "명";
    $("finance-pending-gross").textContent = money(rows.filter(row => row.status === "pending").reduce((sum, row) => sum + Number(row.gross || 0), 0));
    $("finance-pending-net").textContent = money(rows.filter(row => row.status === "pending").reduce((sum, row) => sum + Number(row.net || 0), 0));
  }
  function renderDeposits() {
    const body = $("finance-deposit-tbody");
    if (!pending.length) { empty(body, 5, "확인이 필요한 수신 입금 내역이 없습니다."); return; }
    body.replaceChildren();
    for (const item of pending) {
      const row = element("tr"); cell(row, date(item.receivedAt)); cell(row, item.depositName); cell(row, money(item.amount));
      const selection = cell(row, ""); selection.replaceChildren(); const select = memberSelect(); selection.appendChild(select);
      const actions = cell(row, ""); actions.replaceChildren(button("입금 확인·승인", async () => {
        if (!select.value) return message("입금자와 승인할 회원을 확인하고 회원을 선택하세요.", true);
        const member = getMembers().find(m => m.id === select.value);
        if (!confirm(`${item.depositName || "입금자"}의 ${money(item.amount)} 입금을 ${member?.name || "선택 회원"}에게 연결하여 승인할까요? 이용 기간과 추천 적립이 함께 처리됩니다.`)) return;
        await mutate("confirmPayment", {eventId: item.eventId || item.id, memberId: select.value}, "입금 확인이 처리됐습니다.");
      })); body.appendChild(row);
    }
  }
  function renderPayments() {
    const body = $("finance-payment-tbody");
    if (!payments.length) { empty(body, 6, "결제 확인 기록이 없습니다."); return; }
    body.replaceChildren();
    const labels = {first: "첫 결제", renewal: "연장", reactivation: "재이용"};
    for (const item of payments) {
      const row = element("tr"); cell(row, date(item.paidAt)); cell(row, item.memberName || item.memberId); cell(row, money(item.amount));
      cell(row, labels[item.paymentType] || "결제 확인");
      const unresolved = item.referralStatus === "unresolved";
      cell(row, unresolved ? "추천인 확인 필요" : item.referralStatus === "credited" || item.referralStatus === "awarded" ? "적립 완료" : item.referralStatus === "none" || item.referralStatus === "no_referral" ? "추천인 없음" : text(item.referralStatus));
      const actions = cell(row, ""); actions.replaceChildren();
      if (unresolved) {
        const select = memberSelect(item.memberId); actions.appendChild(select);
        actions.appendChild(button("추천인 연결·적립", async () => {
          if (!select.value) return message("추천 받을 회원을 선택하세요.", true);
          const member = getMembers().find(m => m.id === select.value);
          if (!confirm(`${item.memberName || "결제 회원"}의 이 결제 추천인을 ${member?.name || "선택 회원"}로 확인하고 20,000원을 적립할까요?`)) return;
          await mutate("resolveReferral", {eventId: item.eventId || item.id, referrerMemberId: select.value}, "추천인 확인과 적립이 처리됐습니다.");
        }));
      } else actions.textContent = "—";
      body.appendChild(row);
    }
  }
  function renderLegacy() {
    const body = $("finance-legacy-tbody");
    const legacy = accounts.filter(item => Number(item.legacyBalance || 0) !== 0);
    if (!legacy.length) { empty(body, 4, "정산 장부로 옮길 기존 잔액이 없습니다."); return; }
    body.replaceChildren();
    for (const item of legacy) {
      const row = element("tr"); const name = cell(row, item.name || item.memberId);
      name.appendChild(element("div", item.phone || "", "finance-subtext"));
      cell(row, money(item.legacyBalance)); cell(row, item.userAccount || "계좌 확인 필요");
      const action = cell(row, ""); action.replaceChildren(button("선택 월에 이월 반영", async () => {
        const month = $("finance-month").value;
        if (!confirm(`${item.name || "회원"}의 기존 잔액 ${money(item.legacyBalance)}을 ${month} 정산 장부에 반영할까요? 잔액을 추가 지급하거나 다시 적립하지 않습니다.`)) return;
        await mutate("importOpeningBalance", {memberId: item.memberId, month}, "기존 잔액을 정산 장부에 이월 반영했습니다.");
      }, Number(item.legacyBalance) <= 0 || item.openingImported || $("finance-month").value >= kstMonth()));
      body.appendChild(row);
    }
  }
  function render() { renderSettlements(); renderDeposits(); renderPayments(); renderLegacy(); setControls(); }
  async function refresh() {
    if (!active || busy) return;
    const month = $("finance-month").value;
    if (!/^\d{4}-\d{2}$/.test(month)) return message("정산월을 선택하세요.", true);
    const ticket = ++generation; const uid = currentUid(); loading = true; setControls();
    message("정산 내역을 확인하고 있습니다.");
    try {
      const [list, summary, deposits] = await Promise.all([
        command("settlements", {month}), command("summary"), command("payments")
      ]);
      if (!active || ticket !== generation || uid !== currentUid() || month !== $("finance-month").value) return;
      rows = list.rows || []; accounts = summary.accounts || []; pending = deposits.pending || []; payments = deposits.payments || [];
      $("finance-detail").hidden = true; message("");
      return true;
    } catch (error) {
      if (active && ticket === generation && uid === currentUid()) {
        rows = []; accounts = []; pending = []; payments = []; message(error.message, true);
        return false;
      }
    } finally {
      if (active && ticket === generation && uid === currentUid()) { loading = false; render(); }
    }
  }
  async function mutate(action, values, success) {
    if (!active || busy || loading) return;
    const ticket = ++generation; const uid = currentUid(); const epoch = sessionEpoch; busy = true; render();
    message("처리 중입니다. 완료될 때까지 기다려 주세요.");
    try {
      let result = await command(action, values);
      while (action === "prepareSettlement" && result.hasMore) {
        if (!active || ticket !== generation || uid !== currentUid()) return;
        message("지급 목록을 확정하고 있습니다. 완료될 때까지 기다려 주세요.");
        result = await command(action, values);
      }
      if (!active || ticket !== generation || uid !== currentUid()) return;
      closePayout(); busy = false;
      const refreshed = await refresh();
      if (active && epoch === sessionEpoch && uid === currentUid()) message(refreshed ? (result.duplicate ? "이미 처리된 내역입니다. 현재 상태를 갱신했습니다." : success) : success + " 내역을 다시 새로고침해 주세요.", !refreshed);
    } catch (error) {
      if (active && ticket === generation && uid === currentUid()) message(error.message, true);
    } finally {
      if (active && epoch === sessionEpoch && uid === currentUid()) { busy = false; render(); }
    }
  }
  async function showDetail(item) {
    if (!active || busy || loading) return;
    const ticket = generation; const uid = currentUid();
    try {
      const data = await command("settlementDetail", {month: item.month || $("finance-month").value, memberId: item.memberId});
      if (!active || ticket !== generation || uid !== currentUid()) return;
      const box = $("finance-detail-body"); box.replaceChildren();
      const entries = data.entries || [];
      $("finance-detail-title").textContent = `${item.name || item.memberId} · ${item.month || $("finance-month").value} 적립 내역`;
      if (!entries.length) box.appendChild(element("p", "적립 내역이 없습니다.", "muted"));
      for (const entry of entries) {
        const line = element("div", null, "finance-detail-line");
        line.appendChild(element("strong", entry.kind === "opening" ? "기존 잔액 이월" : entry.referredMemberName || entry.referredMemberId || "추천 결제"));
        line.appendChild(element("span", money(entry.amount)));
        line.appendChild(element("span", date(entry.earnedAt), "finance-subtext"));
        box.appendChild(line);
      }
      $("finance-detail").hidden = false;
    } catch (error) { if (active && ticket === generation && uid === currentUid()) message(error.message, true); }
  }
  function openPayout(item) {
    if (!active || busy || loading || item.status !== "pending") return;
    payout = item;
    $("finance-payout-title").textContent = `${item.name || item.memberId} · ${item.month || $("finance-month").value} 지급 완료`;
    const info = $("finance-payout-info"); info.replaceChildren();
    for (const [key, value] of [["등록 계좌", item.userAccount], ["정산 총액", money(item.gross)], ["공제액", money(item.deduction)], ["실제 지급액", money(item.net)]]) {
      info.appendChild(element("dt", key)); info.appendChild(element("dd", text(value)));
    }
    $("finance-payout-reference").value = ""; $("finance-payout-confirm").checked = false;
    $("finance-payout-modal").hidden = false; setControls();
    $("finance-payout-reference").focus();
  }
  function closePayout() { payout = null; $("finance-payout-modal").hidden = true; $("finance-payout-confirm").checked = false; }
  function csvCell(value) {
    let v = String(value ?? "");
    if (/^[\s]*[=+\-@]/.test(v)) v = "'" + v;
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function exportCsv() {
    if (!active || busy || loading) return;
    const selected = rows.filter(row => row.status === "pending");
    if (!selected.length) return;
    const lines = [["정산월", "회원명", "전화번호", "등록 계좌", "총 적립금", "공제액", "실제 지급액", "상태"],
      ...selected.map(row => [row.month || $("finance-month").value, row.name || row.memberId, row.phone || "", row.userAccount || "", row.gross, row.deduction, row.net, "지급 대기"])]
      .map(line => line.map(csvCell).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob(["\ufeff" + lines], {type: "text/csv;charset=utf-8"}));
    const link = element("a"); link.href = url; link.download = `EUNORA-정산-${$("finance-month").value}.csv`;
    document.body.appendChild(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    message("지급 대기 목록을 내려받았습니다. 실제 송금 전 최신 지급 상태를 다시 확인하세요.");
  }
  $("finance-month").value = previousMonth();
  $("finance-refresh").addEventListener("click", refresh);
  $("finance-month").addEventListener("change", () => { closePayout(); refresh(); });
  $("finance-prepare").addEventListener("click", async () => {
    const month = $("finance-month").value;
    if (busy || loading || !active || !confirm(`${month} 말일까지의 적립금을 마감하여 지급 목록을 확정할까요? 12만원 미만은 전액, 12만원 이상은 총액의 10% 공제가 적용됩니다.`)) return;
    await mutate("prepareSettlement", {month}, "월 정산 지급 목록을 확정했습니다.");
  });
  $("finance-export").addEventListener("click", exportCsv);
  $("finance-payout-close").addEventListener("click", () => { if (!busy) closePayout(); });
  $("finance-payout-confirm").addEventListener("change", setControls);
  $("finance-payout-save").addEventListener("click", async () => {
    if (!payout || !$("finance-payout-confirm").checked) return;
    await mutate("markSettlementPaid", {settlementId: payout.settlementId || payout.id, reference: $("finance-payout-reference").value.trim()}, "지급 완료를 기록했습니다. 해당 정산 금액만 미정산 잔액에서 차감됐습니다.");
  });
  $("finance-detail-close").addEventListener("click", () => { $("finance-detail").hidden = true; });
  document.addEventListener("keydown", event => { if (event.key === "Escape" && !busy) closePayout(); });
  window.EUNORA_FINANCE = Object.freeze({
    start(provider) { this.stop(); active = true; getMembers = typeof provider === "function" ? provider : () => []; setControls(); },
    stop() {
      active = false; generation++; sessionEpoch++; busy = false; loading = false; getMembers = () => [];
      rows = []; accounts = []; pending = []; payments = []; closePayout();
      $("finance-detail-body").replaceChildren(); $("finance-detail-title").textContent = "적립 내역"; $("finance-detail").hidden = true;
      $("finance-payout-info").replaceChildren(); $("finance-payout-title").textContent = "지급 완료 처리"; $("finance-payout-reference").value = "";
      message(""); render();
    },
    refresh,
    open() { const tab = document.querySelector('.main-tab[data-page="finance"]'); if (tab) tab.click(); }
  });
  setControls();
})();
