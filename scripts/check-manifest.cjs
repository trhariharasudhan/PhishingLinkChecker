// Sanity checks for the extension package: every file the manifest names exists,
// permissions stay minimal, and no remote code is loaded.
const fs = require("node:fs");
const path = require("node:path");
const root = path.join(__dirname, "..");
const m = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
const errors = [];
const need = (f) => fs.existsSync(path.join(root, f)) || errors.push(`missing ${f}`);
if (m.manifest_version !== 3) errors.push("manifest_version must be 3");
need(m.background.service_worker);
m.content_scripts.forEach((c) => c.js.forEach(need));
need(m.action.default_popup);
Object.values(m.icons).forEach(need);
const allowed = new Set(["storage", "activeTab"]);
(m.permissions || []).forEach((p) => allowed.has(p) || errors.push(`unexpected permission ${p}`));
for (const dir of ["src", "popup"]) {
  for (const f of fs.readdirSync(path.join(root, dir))) {
    const text = fs.readFileSync(path.join(root, dir, f), "utf8");
    if (/https?:\/\/[^"'\s]+\.js\b/.test(text) || /\beval\(|new Function\(/.test(text)) errors.push(`${dir}/${f}: remote or dynamic code`);
    if (/\bfetch\(|XMLHttpRequest|sendBeacon/.test(text)) errors.push(`${dir}/${f}: network call`);
  }
}
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log("manifest OK");
