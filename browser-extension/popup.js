const tabStatus = document.getElementById("tab-status");
const tabSettings = document.getElementById("tab-settings");
const viewStatus = document.getElementById("view-status");
const viewSettings = document.getElementById("view-settings");

const loadingBox = document.getElementById("loading-box");
const errorBox = document.getElementById("error-box");
const resultBox = document.getElementById("result-box");
const scoreVal = document.getElementById("score-val");
const gaugeArc = document.getElementById("gauge-arc");
const verdictBadge = document.getElementById("verdict-badge");
const urlText = document.getElementById("url-text");
const reasonsList = document.getElementById("reasons-list");

let currentUrl = "";

function setTab(mode) {
  const isStatus = mode === "status";
  tabStatus.classList.toggle("active", isStatus);
  tabSettings.classList.toggle("active", !isStatus);
  viewStatus.classList.toggle("hidden", !isStatus);
  viewSettings.classList.toggle("hidden", isStatus);
}

tabStatus.addEventListener("click", () => setTab("status"));
tabSettings.addEventListener("click", () => {
  setTab("settings");
  loadSettingsUI();
});

function renderGauge(score) {
  const clamped = Math.max(0, Math.min(100, Number(score || 0)));
  const maxLen = 141.37;
  const offset = maxLen - (clamped / 100) * maxLen;
  gaugeArc.setAttribute("stroke-dashoffset", String(offset.toFixed(2)));
  let color = "#10b981";
  let bg = "rgba(16,185,129,0.15)";
  if (clamped >= 67) {
    color = "#ef4444";
    bg = "rgba(239,68,68,0.18)";
  } else if (clamped >= 34) {
    color = "#f59e0b";
    bg = "rgba(245,158,11,0.18)";
  }
  gaugeArc.setAttribute("stroke", color);
  verdictBadge.style.color = color;
  verdictBadge.style.background = bg;
  scoreVal.textContent = String(Math.round(clamped));
}

function renderResult(data) {
  loadingBox.classList.add("hidden");
  errorBox.classList.add("hidden");
  if (!data || data.status === "unsupported") {
    resultBox.classList.add("hidden");
    errorBox.textContent = data?.message || "Cannot scan internal browser tabs.";
    errorBox.classList.remove("hidden");
    return;
  }
  currentUrl = data.url || "";
  resultBox.classList.remove("hidden");
  renderGauge(data.risk_score);
  verdictBadge.textContent = `${data.verdict || "Analyzed"} (${data.risk_level || "Low"})`;
  urlText.textContent = currentUrl;

  reasonsList.innerHTML = "";
  const reasons = Array.isArray(data.top_reasons) ? data.top_reasons.slice(0, 3) : [];
  reasons.forEach((r) => {
    const li = document.createElement("li");
    li.textContent = String(r);
    reasonsList.appendChild(li);
  });
}

function requestTabCheck(forceRefresh = false) {
  loadingBox.classList.remove("hidden");
  errorBox.classList.add("hidden");
  resultBox.classList.add("hidden");
  chrome.runtime.sendMessage({ type: "GET_CURRENT_TAB_RESULT", forceRefresh }, (resp) => {
    if (chrome.runtime.lastError || !resp || resp.error) {
      loadingBox.classList.add("hidden");
      errorBox.textContent = resp?.error || "Could not reach PhishShield backend at http://127.0.0.1:8000.";
      errorBox.classList.remove("hidden");
      return;
    }
    renderResult(resp.data);
  });
}

document.getElementById("btn-rescan").addEventListener("click", () => requestTabCheck(true));

document.getElementById("btn-trust").addEventListener("click", async () => {
  if (!currentUrl) return;
  try {
    const host = new URL(currentUrl).hostname.toLowerCase();
    const res = await chrome.storage.sync.get(["phishshieldSettings"]);
    const settings = res.phishshieldSettings || {
      apiUrl: "http://127.0.0.1:8000/api/analyze",
      sensitivity: "balanced",
      whitelist: ["localhost", "127.0.0.1"]
    };
    if (!settings.whitelist.includes(host)) {
      settings.whitelist.push(host);
    }
    await chrome.storage.sync.set({ phishshieldSettings: settings });
    requestTabCheck(true);
  } catch {}
});

async function loadSettingsUI() {
  const res = await chrome.storage.sync.get(["phishshieldSettings"]);
  const s = res.phishshieldSettings || {
    apiUrl: "http://127.0.0.1:8000/api/analyze",
    sensitivity: "balanced",
    whitelist: ["localhost", "127.0.0.1"]
  };
  document.getElementById("inp-api-url").value = s.apiUrl || "http://127.0.0.1:8000/api/analyze";
  document.getElementById("inp-sensitivity").value = s.sensitivity || "balanced";
  document.getElementById("inp-whitelist").value = (s.whitelist || []).join(", ");
}

document.getElementById("btn-save-settings").addEventListener("click", async () => {
  const apiUrl = document.getElementById("inp-api-url").value.trim() || "http://127.0.0.1:8000/api/analyze";
  const sensitivity = document.getElementById("inp-sensitivity").value;
  const whitelist = document
    .getElementById("inp-whitelist")
    .value.split(",")
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
  await chrome.storage.sync.set({ phishshieldSettings: { apiUrl, sensitivity, whitelist } });
  const savedMsg = document.getElementById("settings-saved");
  savedMsg.classList.remove("hidden");
  setTimeout(() => savedMsg.classList.add("hidden"), 2000);
});

requestTabCheck(false);
