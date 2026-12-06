(() => {
  "use strict";

  const endpoint = "https://eunora-worker.eunora.workers.dev/admin/pc-auth/firestore";
  const byId = id => document.getElementById(id);
  const panel = byId("eunora-link-panel");
  const issueButton = byId("eunora-link-button");
  const resultPanel = byId("eunora-link-result");
  const code = byId("eunora-link-code");
  const copyButton = byId("eunora-link-copy");
  const message = byId("eunora-link-message");
  const appView = byId("app-view");
  let selection = null;

  function clearResult() {
    code.textContent = "";
    resultPanel.hidden = true;
    message.textContent = "";
  }

  function showMember(member) {
    selection = member?.product === "eunora" && member.memberId
      ? { memberId: member.memberId, canIssue: member.status === "paid" || member.status === "expired" }
      : null;
    clearResult();
    panel.hidden = !selection;
    issueButton.disabled = !selection?.canIssue;
  }

  function getUser() {
    return appView.hidden ? null : window.firebase?.auth().currentUser;
  }

  document.addEventListener("eunora:member-open", event => showMember(event.detail));
  new MutationObserver(() => {
    if (appView.hidden) showMember(null);
  }).observe(appView, { attributes: true, attributeFilter: ["hidden"] });

  issueButton.addEventListener("click", async () => {
    if (issueButton.disabled || !selection?.canIssue) return;
    const member = selection;
    const user = getUser();
    if (!user) return;
    const isCurrent = () => selection === member && getUser() === user;
    issueButton.disabled = true;
    clearResult();
    try {
      const response = await window.EUNORA_PC_AUTH.fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ op: "issueEunoraCode", memberId: member.memberId })
      });
      const result = await response.json();
      if (!isCurrent()) return;
      if (!response.ok || result?.ok !== true || typeof result.code !== "string" || !result.code) {
        message.textContent = typeof result?.error === "string" && result.error
          ? result.error : "인증코드를 발급하지 못했습니다.";
        return;
      }
      code.textContent = result.code;
      copyButton.hidden = !navigator.clipboard?.writeText;
      resultPanel.hidden = false;
    } catch (error) {
      if (isCurrent()) message.textContent = error?.message || "인증코드를 발급하지 못했습니다.";
    } finally {
      if (isCurrent()) issueButton.disabled = false;
    }
  });

  copyButton.addEventListener("click", async () => {
    const member = selection;
    const value = code.textContent;
    if (resultPanel.hidden || !value || !getUser()) return;
    let status;
    try {
      await navigator.clipboard.writeText(value);
      status = "복사했습니다.";
    } catch {
      status = "인증코드를 복사하지 못했습니다.";
    }
    if (selection === member && code.textContent === value && getUser()) message.textContent = status;
  });
})();
