/*
 * Phishing Link Checker — the rules. Pure functions, no network, no storage.
 *
 * checkUrl(url, { linkText, knownBrands }) -> { level: "safe" | "caution" | "danger", score, reasons[] }
 *
 * Loaded three ways: as a classic content script (sets globalThis.PLC), by the service worker
 * (importScripts) and by the Node tests (module.exports).
 */
(function (root) {
  "use strict";

  // Brands people are most often phished with in India and worldwide: label -> real domains.
  const BRANDS = {
    google: ["google.com", "google.co.in", "gmail.com", "youtube.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.in"],
    paypal: ["paypal.com"],
    facebook: ["facebook.com", "fb.com"],
    instagram: ["instagram.com"],
    whatsapp: ["whatsapp.com"],
    netflix: ["netflix.com"],
    linkedin: ["linkedin.com"],
    github: ["github.com"],
    flipkart: ["flipkart.com"],
    paytm: ["paytm.com"],
    phonepe: ["phonepe.com"],
    sbi: ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
    hdfcbank: ["hdfcbank.com"],
    icicibank: ["icicibank.com"],
    axisbank: ["axisbank.com"],
    kotak: ["kotak.com"],
    irctc: ["irctc.co.in"],
    incometax: ["incometax.gov.in"],
  };

  // Multi-part public suffixes that matter here. Not the full Public Suffix List — documented in the README.
  const MULTI_SUFFIXES = new Set([
    "co.in", "gov.in", "ac.in", "org.in", "net.in", "nic.in", "edu.in", "res.in", "firm.in", "gen.in", "ind.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.sg", "com.my",
  ]);

  // TLDs that are cheap/free and over-represented in phishing reports.
  const RISKY_TLDS = new Set(["zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work", "rest", "support", "cam", "icu", "buzz", "monster"]);

  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc"]);

  const LURE_WORDS = /(login|log-in|signin|sign-in|verify|verification|update|secure|account|wallet|kyc|otp|password|unlock|suspend|refund|reward|bonus)/i;

  function registeredDomain(host) {
    const parts = host.toLowerCase().replace(/\.$/, "").split(".");
    if (parts.length <= 2) return parts.join(".");
    const last2 = parts.slice(-2).join(".");
    return MULTI_SUFFIXES.has(last2) ? parts.slice(-3).join(".") : last2;
  }

  /** The label people read as "the name", e.g. "paypal" in paypal.com or "sbi" in sbi.co.in. */
  function nameLabel(regDomain) {
    return regDomain.split(".")[0];
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let diag = prev[0];
      prev[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const tmp = prev[j];
        prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
        diag = tmp;
      }
    }
    return prev[b.length];
  }

  // Common character swaps used in look-alike names (0 for o, 1 for l, rn for m…).
  function unconfuse(label) {
    return label.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/[1|]/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/@/g, "a");
  }

  function isOfficial(regDomain, brands) {
    for (const domains of Object.values(brands)) if (domains.includes(regDomain)) return true;
    return false;
  }

  /** The brand this domain imitates, or null. */
  function lookalikeOf(regDomain, brands) {
    if (isOfficial(regDomain, brands)) return null;
    const label = nameLabel(regDomain);
    const cleaned = unconfuse(label);
    for (const brand of Object.keys(brands)) {
      if (cleaned === brand) return brand; // paypa1.com
      if (brand.length >= 5 && levenshtein(cleaned, brand) === 1) return brand; // paypai.com, amazom.in
      // brand + extra words in the name: paypal-secure.com, sbi-kyc-update.in
      const parts = cleaned.split("-");
      if (parts.length > 1 && parts.includes(brand)) return brand;
      if (brand.length >= 5 && cleaned.startsWith(brand) && cleaned.length > brand.length) return brand; // paypalsecure.com
    }
    return null;
  }

  function domainInText(text) {
    if (!text) return null;
    const m = String(text).trim().toLowerCase().match(/^(?:https?:\/\/)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/?#\s]|$)/);
    return m ? m[1] : null;
  }

  function checkUrl(raw, options) {
    const opts = options || {};
    const brands = opts.knownBrands || BRANDS;
    const reasons = [];
    let score = 0;
    const add = (points, reason) => {
      score += points;
      reasons.push(reason);
    };

    let url;
    try {
      url = new URL(raw);
    } catch (_e) {
      return { level: "safe", score: 0, reasons: [], skipped: true };
    }
    if (url.protocol === "data:" || url.protocol === "javascript:") {
      return { level: "danger", score: 100, reasons: [`A ${url.protocol.slice(0, -1)}: link can run code or show a fake page.`] };
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return { level: "safe", score: 0, reasons: [], skipped: true };

    const host = url.hostname.toLowerCase();
    const reg = registeredDomain(host);
    const official = isOfficial(reg, brands);

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) add(40, "The link goes to a bare IP address instead of a website name.");
    if (host.split(".").some((p) => p.startsWith("xn--"))) add(45, "The address uses look-alike letters from another alphabet (punycode).");
    if (url.username || url.password) add(45, "The address has an '@' trick: the real site is the part after the '@'.");

    const brand = lookalikeOf(reg, brands);
    if (brand) add(60, `The name looks like ${brand}, but the real site is ${reg} — not an official ${brand} address.`);

    if (!official && !brand) {
      // paypal.com.secure-login.xyz: a brand domain used as a subdomain of something else.
      const sub = host.slice(0, Math.max(0, host.length - reg.length - 1));
      for (const [name, domains] of Object.entries(brands)) {
        if (domains.some((d) => sub === d || sub.endsWith("." + d) || sub.startsWith(d + ".")) || sub.split(/[.-]/).includes(name)) {
          add(45, `"${name}" appears in the address, but the real site is ${reg}.`);
          break;
        }
      }
    }

    const tld = reg.split(".").pop();
    if (RISKY_TLDS.has(tld)) add(15, `The .${tld} ending is often used for throw-away scam sites.`);
    if (!official && host.split(".").length > 4) add(10, "The address has an unusual number of parts.");
    if (!official && LURE_WORDS.test(host)) add(15, "The site name contains words like 'login', 'verify' or 'KYC' to look urgent.");
    if (SHORTENERS.has(reg)) add(10, "This is a short link: you can't see where it really goes.");
    if (url.protocol === "http:" && !official && LURE_WORDS.test(url.pathname)) add(15, "A sign-in style page without HTTPS.");
    if (raw.length > 200) add(5, "The link is unusually long.");

    // Link text that shows one site but points to another: <a href="evil.com">www.sbi.co.in</a>
    const shown = domainInText(opts.linkText);
    if (shown && registeredDomain(shown) !== reg) {
      add(50, `The link says ${shown}, but it really opens ${reg}.`);
    }

    score = Math.min(score, 100);
    const level = score >= 50 ? "danger" : score >= 20 ? "caution" : "safe";
    return { level, score, reasons, host, domain: reg, brand };
  }

  /** For a page that asks for a password: does its own address imitate a brand? */
  function checkLoginPage(href) {
    const r = checkUrl(href);
    return r.brand || r.reasons.some((x) => /punycode|IP address|'@'/.test(x)) ? r : null;
  }

  const api = { checkUrl, checkLoginPage, registeredDomain, lookalikeOf, levenshtein, BRANDS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.PLC = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
