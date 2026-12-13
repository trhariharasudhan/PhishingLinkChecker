/* Popup: verdict for the current tab, an on/off switch, a "check a link" box and the trusted list. */
const $ = (id) => document.getElementById(id);
const LABEL = { safe: "Looks safe", caution: "Be careful", danger: "Likely phishing" };

function render(target, result) {
  target.textContent = "";
  const v = document.createElement("div");
  v.className = `verdict ${result.level}`;
  v.textContent = result.skipped ? "Not a web page" : LABEL[result.level];
  target.appendChild(v);
  if (result.reasons.length) {
    const ul = document.createElement("ul");
    result.reasons.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = r;
      ul.appendChild(li);
    });
    target.appendChild(ul);
  }
}

chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  const result = globalThis.PLC.checkUrl(tab?.url || "");
  $("verdict").className = `verdict ${result.level}`;
  $("verdict").textContent = result.skipped ? "Not a web page" : LABEL[result.level];
  $("domain").textContent = result.domain || "";
  result.reasons.forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    $("reasons").appendChild(li);
  });
});

function drawAllow(list) {
  $("allow").textContent = "";
  $("allowEmpty").hidden = list.length > 0;
  list.forEach((d) => {
    const li = document.createElement("li");
    li.textContent = d;
    const rm = document.createElement("button");
    rm.textContent = "Remove";
    rm.addEventListener("click", () => {
      const next = list.filter((x) => x !== d);
      chrome.storage.local.set({ allow: next }, () => drawAllow(next));
    });
    li.appendChild(rm);
    $("allow").appendChild(li);
  });
}

chrome.storage.local.get({ enabled: true, allow: [] }, (s) => {
  $("enabled").checked = s.enabled;
  drawAllow(s.allow);
});
$("enabled").addEventListener("change", (e) => chrome.storage.local.set({ enabled: e.target.checked }));
$("test").addEventListener("submit", (e) => {
  e.preventDefault();
  render($("testResult"), globalThis.PLC.checkUrl($("url").value.trim()));
});
