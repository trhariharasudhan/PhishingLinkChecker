// Toolbar badge per tab: "!" red for danger, amber for caution. Nothing is sent anywhere.
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type !== "page-level" || !sender.tab?.id) return;
  const tabId = sender.tab.id;
  const text = msg.level === "danger" ? "!" : msg.level === "caution" ? "?" : "";
  chrome.action.setBadgeText({ tabId, text });
  if (text) chrome.action.setBadgeBackgroundColor({ tabId, color: msg.level === "danger" ? "#b91c1c" : "#b45309" });
});
