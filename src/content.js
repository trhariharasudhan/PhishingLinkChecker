/*
 * Phishing Link Checker — page script.
 * - Hovering a suspicious link shows a small warning next to it.
 * - Clicking a dangerous link stops and asks first ("Go back" / "Open anyway").
 * - A page that asks for a password but imitates a known brand gets a red banner.
 * Nothing leaves the browser: all checks are in checker.js.
 */
(function () {
  "use strict";
  if (window.__plcLoaded) return;
  window.__plcLoaded = true;

  const PLC = globalThis.PLC;
  let settings = { enabled: true, allow: [] };
  const sessionAllow = new Set();

  const ready = new Promise((resolve) => {
    try {
      chrome.storage.local.get({ enabled: true, allow: [] }, (s) => {
        settings = s || settings;
        resolve();
      });
    } catch (_e) {
      resolve(); // storage unavailable (e.g. tests): defaults
    }
  });
  try {
    chrome.storage.onChanged.addListener((changes) => {
      if (changes.enabled) settings.enabled = changes.enabled.newValue;
      if (changes.allow) settings.allow = changes.allow.newValue || [];
    });
  } catch (_e) {
    /* not in an extension context */
  }

  const allowed = (domain) => sessionAllow.has(domain) || (settings.allow || []).includes(domain);

  // ---- UI lives in a shadow root so the page's CSS can't hide or restyle it.
  const host = document.createElement("plc-root");
  host.style.cssText = "all: initial; position: fixed; z-index: 2147483647; inset: 0 auto auto 0;";
  const shadow = host.attachShadow({ mode: "closed" });
  shadow.innerHTML = `<style>
    :host { all: initial; }
    * { box-sizing: border-box; font-family: system-ui, "Segoe UI", sans-serif; }
    .tip { position: fixed; max-width: 320px; padding: 8px 10px; border-radius: 8px; font-size: 12.5px; line-height: 1.4;
           color: #fff; box-shadow: 0 6px 20px rgba(0,0,0,.25); pointer-events: none; }
    .tip.caution { background: #b45309; } .tip.danger { background: #b91c1c; }
    .tip b { display: block; margin-bottom: 2px; }
    .veil { position: fixed; inset: 0; width: 100vw; height: 100vh; background: rgba(15,23,42,.6); display: grid; place-items: center; }
    .card { width: min(480px, 92vw); background: #fff; color: #111827; border-radius: 12px; padding: 22px; border-top: 6px solid #b91c1c; }
    .card h2 { margin: 0 0 6px; font-size: 19px; } .card .to { font-family: ui-monospace, monospace; word-break: break-all; color: #b91c1c; font-size: 13px; }
    .card ul { padding-left: 18px; font-size: 14px; } .row { display: flex; gap: 10px; justify-content: flex-end; margin-top: 14px; }
    button { border: 0; border-radius: 6px; padding: 9px 14px; font-size: 14px; font-weight: 600; cursor: pointer; }
    .safe { background: #15803d; color: #fff; } .risk { background: #f3f4f6; color: #374151; }
    .banner { position: fixed; top: 0; left: 0; width: 100vw; padding: 10px 16px; background: #b91c1c; color: #fff; font-size: 14px;
              display: flex; gap: 12px; align-items: center; justify-content: center; }
    .banner button { background: #fff; color: #b91c1c; padding: 5px 10px; }
  </style>`;
  const mount = () => {
    if (!host.isConnected) (document.documentElement || document.body).appendChild(host);
  };
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text; // always text, never HTML
    return n;
  };

  // ---- Hover tooltip
  let tip = null;
  let hoverTimer = 0;
  function hideTip() {
    if (tip) tip.remove();
    tip = null;
  }
  function showTip(a, result) {
    hideTip();
    mount();
    tip = el("div", `tip ${result.level}`);
    tip.appendChild(el("b", null, result.level === "danger" ? "⚠ Likely phishing link" : "Careful with this link"));
    tip.appendChild(el("span", null, result.reasons[0] || ""));
    const r = a.getBoundingClientRect();
    tip.style.left = `${Math.max(8, Math.min(r.left, innerWidth - 330))}px`;
    tip.style.top = `${r.bottom + 8 > innerHeight - 80 ? Math.max(8, r.top - 70) : r.bottom + 8}px`;
    shadow.appendChild(tip);
  }

  const linkOf = (target) => (target && target.closest ? target.closest("a[href]") : null);
  const check = (a) => PLC.checkUrl(a.href, { linkText: a.textContent });

  document.addEventListener(
    "mouseover",
    (e) => {
      const a = linkOf(e.target);
      clearTimeout(hoverTimer);
      if (!a) return hideTip();
      hoverTimer = setTimeout(async () => {
        await ready;
        if (!settings.enabled) return;
        const result = check(a);
        if (result.level !== "safe" && !allowed(result.domain)) showTip(a, result);
      }, 250);
    },
    true,
  );
  document.addEventListener("mouseout", (e) => {
    if (linkOf(e.target)) {
      clearTimeout(hoverTimer);
      hideTip();
    }
  }, true);

  // ---- Click guard: dangerous links stop and ask.
  function confirmOpen(a, result) {
    hideTip();
    mount();
    const veil = el("div", "veil");
    veil.setAttribute("role", "alertdialog");
    veil.setAttribute("aria-modal", "true");
    const card = el("div", "card");
    card.appendChild(el("h2", null, "This link looks like phishing"));
    card.appendChild(el("div", "to", a.href));
    const list = el("ul");
    result.reasons.forEach((r) => list.appendChild(el("li", null, r)));
    card.appendChild(list);
    const row = el("div", "row");
    const risk = el("button", "risk", "Open anyway");
    const back = el("button", "safe", "Go back (recommended)");
    row.append(risk, back);
    card.appendChild(row);
    veil.appendChild(card);
    shadow.appendChild(veil);
    back.focus();
    const close = () => veil.remove();
    back.addEventListener("click", close);
    veil.addEventListener("keydown", (e) => e.key === "Escape" && close());
    risk.addEventListener("click", () => {
      close();
      sessionAllow.add(result.domain);
      if (a.target === "_blank") window.open(a.href, "_blank", "noopener");
      else location.href = a.href;
    });
  }

  document.addEventListener(
    "click",
    (e) => {
      const a = linkOf(e.target);
      if (!a || !settings.enabled) return;
      const result = check(a);
      if (result.level === "danger" && !allowed(result.domain)) {
        e.preventDefault();
        e.stopImmediatePropagation();
        confirmOpen(a, result);
      }
    },
    true,
  );

  // ---- Look-alike login pages
  let bannerShown = false;
  function checkPage() {
    if (bannerShown || !settings.enabled) return;
    if (!document.querySelector('input[type="password"]')) return;
    const result = PLC.checkLoginPage(location.href);
    if (!result || allowed(result.domain)) return;
    bannerShown = true;
    mount();
    const banner = el("div", "banner");
    const brand = result.brand ? ` like ${result.brand}` : "";
    banner.appendChild(el("span", null, `⚠ Don't enter your password: this page looks${brand}, but the address is ${result.domain}.`));
    const ok = el("button", null, "I trust this site");
    ok.addEventListener("click", () => {
      banner.remove();
      sessionAllow.add(result.domain);
      // Remembered: listed under "Trusted sites" in the popup, where it can be removed.
      const next = Array.from(new Set([...(settings.allow || []), result.domain]));
      try {
        chrome.storage.local.set({ allow: next });
      } catch (_e) {
        /* ignore */
      }
    });
    banner.appendChild(ok);
    shadow.appendChild(banner);
  }
  ready.then(() => {
    checkPage();
    let pending = 0;
    new MutationObserver(() => {
      clearTimeout(pending);
      pending = setTimeout(checkPage, 400);
    }).observe(document.documentElement, { childList: true, subtree: true });
  });

  // Tell the toolbar icon how this page itself looks.
  ready.then(() => {
    try {
      const r = PLC.checkUrl(location.href);
      chrome.runtime.sendMessage({ type: "page-level", level: r.level });
    } catch (_e) {
      /* ignore */
    }
  });
})();
