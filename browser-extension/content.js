/**
 * PhishShield ML Content Script.
 * Renders a Shadow-DOM isolated red warning banner on High-risk URLs
 * without modifying or inspecting any host page cookies or form secrets.
 */

(() => {
  const BANNER_HOST_ID = "phishshield-ml-warning-host";

  function renderWarningBanner(payload) {
    if (!payload || document.getElementById(BANNER_HOST_ID)) return;

    const host = document.createElement("div");
    host.id = BANNER_HOST_ID;
    host.style.position = "fixed";
    host.style.top = "0";
    host.style.left = "0";
    host.style.right = "0";
    host.style.zIndex = "2147483647";

    const shadow = host.attachShadow({ mode: "closed" });
    const wrapper = document.createElement("div");
    wrapper.setAttribute(
      "style",
      "background:#991b1b;color:#ffffff;font-family:system-ui,-apple-system,sans-serif;padding:12px 18px;box-shadow:0 4px 16px rgba(0,0,0,0.45);border-bottom:3px solid #fecaca;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;"
    );

    const left = document.createElement("div");
    left.setAttribute("style", "flex:1 1 320px;");

    const title = document.createElement("div");
    title.setAttribute("style", "font-weight:800;font-size:14px;margin-bottom:4px;");
    title.textContent = `PHISHSHIELD SECURITY ALERT — ${payload.verdict || "High Phishing Risk"} (Score ${payload.risk_score}/100)`;

    const reasonsList = document.createElement("ul");
    reasonsList.setAttribute("style", "margin:0;padding-left:18px;font-size:12px;color:#fee2e2;");
    const reasons = Array.isArray(payload.top_reasons) ? payload.top_reasons.slice(0, 3) : [];
    reasons.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = String(r);
      reasonsList.appendChild(li);
    });

    left.appendChild(title);
    left.appendChild(reasonsList);

    const actions = document.createElement("div");
    actions.setAttribute("style", "display:flex;gap:8px;align-items:center;");

    const backBtn = document.createElement("button");
    backBtn.textContent = "Go back to safety";
    backBtn.setAttribute(
      "style",
      "background:#ffffff;color:#991b1b;border:none;border-radius:8px;padding:8px 14px;font-weight:800;font-size:12px;cursor:pointer;"
    );
    backBtn.addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.replace("about:blank");
      }
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.textContent = "Dismiss";
    dismissBtn.setAttribute(
      "style",
      "background:transparent;color:#fecaca;border:1px solid #fca5a5;border-radius:8px;padding:7px 10px;font-weight:600;font-size:12px;cursor:pointer;"
    );
    dismissBtn.addEventListener("click", () => {
      host.remove();
    });

    actions.appendChild(backBtn);
    actions.appendChild(dismissBtn);
    wrapper.appendChild(left);
    wrapper.appendChild(actions);
    shadow.appendChild(wrapper);
    document.documentElement.prepend(host);
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "PHISHSHIELD_SHOW_BANNER") {
      renderWarningBanner(msg.payload);
    }
  });
})();
