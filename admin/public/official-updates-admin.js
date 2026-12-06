/* EUNORA / EUNORA OFFICIAL release manager.
   The OFFICIAL endpoint and credentials are unchanged. EUNORA is separate:
   it must respond successfully to GET before a deployment is enabled. */
(function () {
  "use strict";

  const WORKER = "https://eunora-worker.eunora.workers.dev";
  const ENDPOINTS = {
    eunora: WORKER + "/eunora/admin/releases", // Backend route must be implemented separately.
    official: WORKER + "/official/admin/releases"
  };
  const LABELS = { eunora: "EUNORA", official: "EUNORA OFFICIAL" };
  const $ = id => document.getElementById(id);
  const buttons = Array.from(document.querySelectorAll(".update-app-tab"));
  const submit = $("official-update-submit");
  const form = $("official-update-form");
  const current = $("official-update-current");
  const details = $("official-update-details");
  const history = $("official-update-history");
  let selectedApp = "eunora";
  let endpointReady = false;
  let fetching = false;
  let uploading = false;
  let requestNumber = 0;

  function msg(value, error = false) {
    const element = $("official-update-message");
    element.hidden = !value;
    element.textContent = value;
    element.classList.toggle("is-error", error);
  }

  async function authHeader() {
    const user = firebase.auth().currentUser;
    if (!user) throw new Error("관리자로 먼저 로그인하세요.");
    return "Bearer " + await user.getIdToken();
  }

  function setSubmitState() {
    submit.disabled = !endpointReady || fetching || uploading;
  }

  function clearHistory(message) {
    history.replaceChildren();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "update-history-empty";
    cell.textContent = message;
    row.appendChild(cell);
    history.appendChild(row);
  }

  function displayVersion(release) {
    if (!release || release.versionName == null) return "—";
    const name = String(release.versionName).trim();
    if (!name) return "—";
    return /^v/i.test(name) ? name : `v${name}`;
  }

  function displaySize(release) {
    const bytes = Number(release.sizeBytes ?? release.apkSize ?? release.size ?? NaN);
    if (!Number.isFinite(bytes) || bytes < 0) return "—";
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function displayDate(release) {
    const raw = release.publishedAt ?? release.releasedAt ?? release.createdAt ?? release.published_at;
    if (!raw) return "—";
    const value = typeof raw === "number" && raw < 1e11 ? raw * 1000 : raw;
    const dt = new Date(value);
    if (Number.isNaN(dt.getTime())) return "—";
    const p = number => String(number).padStart(2, "0");
    return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())} ${p(dt.getHours())}:${p(dt.getMinutes())}`;
  }

  function renderHistory(payload) {
    // Existing OFFICIAL server currently exposes `latest`; it does not provide
    // the full historical list. Display only real returned data, never demo rows.
    const releases = Array.isArray(payload.releases)
      ? payload.releases
      : (payload.latest && payload.latest.versionCode ? [payload.latest] : []);
    if (!releases.length) { clearHistory("배포 이력이 없습니다."); return; }

    history.replaceChildren();
    for (const item of releases) {
      const release = item || {};
      const row = document.createElement("tr");
      const values = [
        displayVersion(release),
        release.versionCode == null ? "—" : String(release.versionCode),
        displaySize(release),
        displayDate(release)
      ];
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      }
      const status = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = "update-history-status";
      pill.textContent = "배포 완료";
      status.appendChild(pill);
      row.appendChild(status);
      history.appendChild(row);
    }
  }

  function resetForm() {
    form.reset();
    $("official-update-file-name").textContent = "선택된 파일 없음";
    msg("");
  }

  function switchApp(app) {
    if (uploading || !ENDPOINTS[app]) return;
    selectedApp = app;
    endpointReady = false;
    fetching = true;
    ++requestNumber;
    buttons.forEach(button => {
      const active = button.dataset.releaseApp === app;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", String(active));
    });
    resetForm();
    current.classList.add("is-muted");
    current.textContent = "—";
    details.hidden = true;
    clearHistory("조회 중...");
    setSubmitState();
    refresh();
  }

  async function refresh() {
    const app = selectedApp;
    const sequence = ++requestNumber;
    fetching = true;
    endpointReady = false;
    setSubmitState();
    current.textContent = "조회 중...";
    current.classList.add("is-muted");
    details.hidden = true;
    clearHistory("조회 중...");
    try {
      const response = await window.EUNORA_PC_AUTH.fetch(ENDPOINTS[app], {
        headers: { Authorization: await authHeader() }
      });
      const type = response.headers.get("content-type") || "";
      if (!type.includes("json")) throw new Error("조회 실패");
      const payload = await response.json();
      if (!response.ok || !payload.ok) throw new Error(payload.error || "조회 실패");
      if (sequence !== requestNumber || selectedApp !== app) return;

      endpointReady = true;
      const latest = payload.latest;
      if (latest && latest.versionCode) {
        current.textContent = displayVersion(latest);
        current.classList.remove("is-muted");
        const meta = [`버전 코드 ${latest.versionCode}`];
        const publishedAt = displayDate(latest);
        if (publishedAt !== "—") meta.push(`배포일 ${publishedAt}`);
        details.textContent = meta.join(" · ");
        details.hidden = false;
      } else {
        current.textContent = "배포 내역 없음";
      }
      renderHistory(payload);
      msg("");
    } catch (error) {
      if (sequence !== requestNumber || selectedApp !== app) return;
      const unavailable = app === "eunora";
      current.textContent = unavailable ? "—" : "조회 실패";
      clearHistory(unavailable ? "—" : "배포 이력을 조회할 수 없습니다.");
      // Never enable EUNORA POST if the separate endpoint is not ready.
      if (!unavailable) {
        details.textContent = error.message;
        details.hidden = false;
      }
      msg("");
    } finally {
      if (sequence === requestNumber) {
        fetching = false;
        setSubmitState();
      }
    }
  }

  buttons.forEach(button => button.addEventListener("click", () => switchApp(button.dataset.releaseApp)));
  const updatesTab = document.querySelector('.main-tab[data-page="updates"]');
  if (updatesTab) updatesTab.addEventListener("click", refresh);

  $("official-update-apk").addEventListener("change", function () {
    const file = this.files && this.files[0];
    $("official-update-file-name").textContent = file ? file.name : "선택된 파일 없음";
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    if (!endpointReady || uploading || fetching) {
      msg("현재 배포할 수 없습니다.", true);
      return;
    }
    const app = selectedApp;
    const apk = $("official-update-apk").files[0];
    const code = Number($("official-update-code").value);
    const name = $("official-update-name").value.trim();
    if (!apk || !apk.name.toLowerCase().endsWith(".apk") || apk.size > 30 * 1024 * 1024 ||
        !Number.isInteger(code) || code < 1 || !/^\d+(?:\.\d+){1,3}$/.test(name)) {
      msg("버전 정보와 30MB 이하의 APK 파일을 확인하세요.", true);
      return;
    }
    if (app === "eunora" && /(?:^|[_.-])(?:debug|unsigned)(?:[_.-]|$)/i.test(apk.name)) {
      msg("서명된 Release APK를 선택하세요. Debug 및 unsigned APK는 배포할 수 없습니다.", true);
      return;
    }
    if (!confirm(`${LABELS[app]} ${name} (code ${code})을 GitHub에 공개 배포하시겠습니까?`)) return;
    uploading = true;
    buttons.forEach(button => { button.disabled = true; });
    setSubmitState();
    msg("GitHub에 APK를 업로드하고 있습니다. 창을 닫지 마세요.");
    try {
      const headers = {
        Authorization: await authHeader(),
        "Content-Type": "application/vnd.android.package-archive",
        "X-Version-Code": String(code),
        "X-Version-Name": name
      };
      if (app === "eunora") headers["X-APK-File-Name"] = encodeURIComponent(apk.name);
      const response = await window.EUNORA_PC_AUTH.fetch(ENDPOINTS[app], {
        method: "POST",
        headers,
        body: apk
      });
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || "배포 실패");
      msg(`${LABELS[app]} v${data.versionName || name} 배포 완료`);
      form.reset();
      $("official-update-file-name").textContent = "선택된 파일 없음";
      await refresh();
      msg(`${LABELS[app]} v${data.versionName || name} 배포 완료`);
    } catch (error) {
      msg(`배포 실패: ${error.message}`, true);
    } finally {
      uploading = false;
      buttons.forEach(button => { button.disabled = false; });
      setSubmitState();
    }
  });
})();
