// Run: npm test   (Node's built-in test runner, no dependencies)
const test = require("node:test");
const assert = require("node:assert/strict");
const { checkUrl, checkLoginPage, registeredDomain, lookalikeOf, BRANDS } = require("../src/checker.js");

test("official sites are safe", () => {
  for (const u of [
    "https://www.google.com/search?q=x",
    "https://accounts.google.com/signin",
    "https://www.onlinesbi.sbi/",
    "https://netbanking.hdfcbank.com/netbanking/",
    "https://www.amazon.in/gp/cart",
    "https://github.com/login",
    "https://www.irctc.co.in/nget/train-search",
    "https://en.wikipedia.org/wiki/Phishing",
  ]) {
    assert.equal(checkUrl(u).level, "safe", u);
  }
});

test("registered domain handles Indian and UK suffixes", () => {
  assert.equal(registeredDomain("www.sbi.co.in"), "sbi.co.in");
  assert.equal(registeredDomain("a.b.example.gov.in"), "example.gov.in");
  assert.equal(registeredDomain("mail.google.com"), "google.com");
  assert.equal(registeredDomain("shop.example.co.uk"), "example.co.uk");
});

test("look-alike brand names are danger", () => {
  const cases = {
    "https://paypa1.com/signin": "paypal",
    "https://www.arnazon.in/offer": "amazon",
    "https://hdfcbank-kyc.in/update": "hdfcbank",
    "https://sbi-kyc-update.xyz/": "sbi",
    "https://flipkartt.com/": "flipkart",
    "https://paypalsecure.com/": "paypal",
  };
  for (const [u, brand] of Object.entries(cases)) {
    const r = checkUrl(u);
    assert.equal(r.level, "danger", u);
    assert.equal(r.brand, brand, u);
  }
});

test("a brand used as a subdomain of another site is flagged", () => {
  const r = checkUrl("https://paypal.com.account-verify.top/login");
  assert.equal(r.level, "danger");
  assert.match(r.reasons.join(" "), /real site is account-verify\.top/);
});

test("punycode, bare IPs and the @ trick", () => {
  assert.notEqual(checkUrl("https://xn--pypal-4ve.com/").level, "safe");
  assert.notEqual(checkUrl("http://192.168.10.5/login").level, "safe");
  const at = checkUrl("https://www.google.com@evil.example/");
  assert.notEqual(at.level, "safe");
  assert.match(at.reasons.join(" "), /'@'/);
});

test("link text that shows a different site is danger", () => {
  const r = checkUrl("https://evil-site.example/login", { linkText: "www.onlinesbi.sbi" });
  assert.equal(r.level, "danger");
  assert.match(r.reasons.join(" "), /says onlinesbi\.sbi/);
  // Normal link text is not a domain: no warning.
  assert.equal(checkUrl("https://example.com/", { linkText: "Read more" }).level, "safe");
  // Same site shown and opened: fine.
  assert.equal(checkUrl("https://www.amazon.in/deals", { linkText: "amazon.in" }).level, "safe");
});

test("short links and risky endings are at most a caution on their own", () => {
  assert.equal(checkUrl("https://bit.ly/3abcd").level, "safe");
  assert.equal(checkUrl("https://my-blog.xyz/post").level, "safe");
  assert.equal(checkUrl("https://secure-login-verify.xyz/").level, "caution");
});

test("javascript: and data: links are danger, other schemes are skipped", () => {
  assert.equal(checkUrl("javascript:alert(1)").level, "danger");
  assert.equal(checkUrl("data:text/html,<h1>x</h1>").level, "danger");
  assert.equal(checkUrl("mailto:a@b.com").skipped, true);
  assert.equal(checkUrl("not a url").skipped, true);
});

test("login-page check only fires for imitation pages", () => {
  assert.equal(checkLoginPage("https://accounts.google.com/signin"), null);
  assert.equal(checkLoginPage("https://example.com/login"), null);
  assert.ok(checkLoginPage("https://g00gle.com/signin"));
});

test("every brand's own domains are never a look-alike of anything", () => {
  for (const domains of Object.values(BRANDS)) for (const d of domains) assert.equal(lookalikeOf(d, BRANDS), null, d);
});
