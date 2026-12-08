/**
 * PhishShield ML Manifest V3 Service Worker.
 * Sends ONLY the active HTTP/HTTPS URL to local PhishShield API (/api/analyze).
 * Never inspects or transmits page DOM content, forms, or cookies.
 */

const CACHE_TTL_MS = 10 * 60 * 1000; // 10-minute result cache
const DEFAULT_SETTINGS = {
  apiUrl: "http://127.0.0.1:8000/api/analyze",
  sensitivity: "balanced", // strict (>=34), balanced (>=50), high_only (>=67)
  whitelist: ["localhost", "127.0.0.1"]
};

function getThresholdForSensitivity(sensitivity) {
  if (sensitivity === "strict") return 34;
  if (sensitivity === "high_only") return 67;
  return 50;
}

async function getSettings() {
  const stored = await chrome.storage.sync.get(["phishshieldSettings"]);
  return { ...DEFAULT_SETTINGS, ...(stored.phishshieldSettings || {}) };
}

function isHttpUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function getHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isWhitelistedHost(host, whitelist) {
  if (!host || !Array.isArray(whitelist)) return false;
  return whitelist.some((entry) => {
    const clean = String(entry || "").trim().toLowerCase();
    return clean && (host === clean || host.endsWith("." + clean));
  });
}

async function getCachedAnalysis(url) {
  const key = "cache_" + url;
  const res = await chrome.storage.local.get([key]);
  const entry = res[key];
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    await chrome.storage.local.remove([key]);
    return null;
  }
  return entry.data;
}

async function setCachedAnalysis(url, data) {
  const key = "cache_" + url;
  await chrome.storage.local.set({
    [key]: { timestamp: Date.now(), data }
  });
}

function formatTopReasons(analysis) {
  const reasons = [];
  if (Array.isArray(analysis.indicators)) {
    for (const ind of analysis.indicators) {
      if (ind && (ind.description || ind.title)) {
        reasons.push(ind.description || ind.title);
      }
      if (reasons.length >= 3) break;
    }
  }
  if (reasons.length < 3 && Array.isArray(analysis.top_contributing_features)) {
    for (const f of analysis.top_contributing_features) {
      if (f && f.feature) {
        reasons.push(`Feature signal: ${f.feature} (${Number(f.value).toFixed(2)})`);
      }
      if (reasons.length >= 3) break;
    }
  }
  if (reasons.length === 0) {
    reasons.push(analysis.verdict || "Analyzed by PhishShield ML.");
  }
  return reasons.slice(0, 3);
}

async function updateTabBadge(tabId, score, isWhitelisted) {
  if (isWhitelisted) {
    await chrome.action.setBadgeText({ tabId, text: "OK" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
    return;
  }
  if (score >= 67) {
    await chrome.action.setBadgeText({ tabId, text: String(score) });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
  } else if (score >= 34) {
    await chrome.action.setBadgeText({ tabId, text: String(score) });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
  } else {
    await chrome.action.setBadgeText({ tabId, text: String(score) });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
  }
}

async function evaluateTabUrl(tabId, url, forceRefresh = false) {
  if (!isHttpUrl(url)) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return { status: "unsupported", message: "Only http/https tabs are scanned." };
  }

  const settings = await getSettings();
  const host = getHostname(url);

  if (isWhitelistedHost(host, settings.whitelist)) {
    await updateTabBadge(tabId, 0, true);
    const trustedResult = {
      url,
      verdict: "Trusted Whitelisted Domain",
      risk_score: 0,
      risk_level: "Low Risk",
      whitelisted: true,
      top_reasons: [`Domain '${host}' is in your trusted whitelist.`]
    };
    return trustedResult;
  }

  let data = forceRefresh ? null : await getCachedAnalysis(url);
  if (!data) {
    const response = await fetch(settings.apiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    if (!response.ok) {
      throw new Error(`API HTTP ${response.status}`);
    }
    const raw = await response.json();
    data = {
      url: raw.url || url,
      verdict: raw.verdict,
      risk_score: Number(raw.risk_score || 0),
      risk_level: raw.risk_level || "Low Risk",
      probability: Number(raw.probability || 0),
      top_reasons: formatTopReasons(raw),
      cached_at: Date.now()
    };
    await setCachedAnalysis(url, data);
  }

  await updateTabBadge(tabId, data.risk_score, false);

  const alertThreshold = getThresholdForSensitivity(settings.sensitivity);
  if (data.risk_score >= alertThreshold) {
    chrome.tabs.sendMessage(tabId, {
      type: "PHISHSHIELD_SHOW_BANNER",
      payload: {
        risk_score: data.risk_score,
        risk_level: data.risk_level,
        verdict: data.verdict,
        top_reasons: data.top_reasons
      }
    }).catch(() => {});
  }

  return data;
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && tab.url) {
    evaluateTabUrl(tabId, tab.url).catch(() => {
      chrome.action.setBadgeText({ tabId, text: "ERR" }).catch(() => {});
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" }).catch(() => {});
    });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "GET_CURRENT_TAB_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs && tabs[0];
      if (!tab) {
        sendResponse({ error: "No active tab found." });
        return;
      }
      try {
        const res = await evaluateTabUrl(tab.id, tab.url, Boolean(msg.forceRefresh));
        sendResponse({ data: res });
      } catch (err) {
        sendResponse({ error: err.message || "PhishShield API unreachable." });
      }
    });
    return true;
  }

  if (msg?.type === "CHECK_TAB_FROM_CONTENT" && sender?.tab?.id && sender?.tab?.url) {
    evaluateTabUrl(sender.tab.id, sender.tab.url)
      .then((res) => sendResponse({ data: res }))
      .catch((err) => sendResponse({ error: err.message }));
    return true;
  }
});
