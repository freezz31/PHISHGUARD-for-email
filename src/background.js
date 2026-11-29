// PhishGuard \u2014 background service worker: system notifications, toolbar badge, stats.
const DEFAULT_SYSTEM = { phishing: true, suspicious: true, safe: false };
const BADGE = {
  phishing: { text: "!", color: "#c5221f" },
  suspicious: { text: "?", color: "#e37400" },
  safe: { text: "\u2713", color: "#188038" },
};
const TITLE = { phishing: "\u26d4 Phishing detected", suspicious: "\u26a0\ufe0f Suspicious email", safe: "\u2705 Email looks safe" };

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type !== "pg-result") return;
  const tabId = sender.tab?.id;
  const b = BADGE[msg.level];
  if (tabId != null && b) {
    chrome.action.setBadgeText({ tabId, text: b.text });
    chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
  }

  chrome.storage.local.get({ stats: { phishing: 0, suspicious: 0, safe: 0 }, history: [] }, (s) => {
    s.stats[msg.level] = (s.stats[msg.level] || 0) + 1;
    s.history.unshift({ t: Date.now(), level: msg.level, score: msg.score, subject: msg.subject, sender: msg.sender?.email, reason: msg.topReason });
    chrome.storage.local.set({ stats: s.stats, history: s.history.slice(0, 25) });
  });

  chrome.storage.sync.get({ system: DEFAULT_SYSTEM }, ({ system }) => {
    if (!system?.[msg.level]) return;
    const from = msg.sender?.name ? `${msg.sender.name} <${msg.sender.email}>` : msg.sender?.email || "";
    chrome.notifications.create(`pg-${tabId}-${Date.now()}`, {
      type: "basic",
      iconUrl: chrome.runtime.getURL(`icons/${msg.level}-128.png`),
      title: `${TITLE[msg.level]} (${msg.score}/100)`,
      message: (msg.subject || "(no subject)").slice(0, 120),
      contextMessage: msg.level === "safe" ? from : (msg.topReason || from).slice(0, 140),
      priority: msg.level === "phishing" ? 2 : msg.level === "suspicious" ? 1 : 0,
      requireInteraction: msg.level === "phishing",
      silent: msg.level === "safe",
    });
  });
});

chrome.notifications.onClicked.addListener((id) => {
  const tabId = Number(id.split("-")[1]);
  if (!Number.isNaN(tabId)) {
    chrome.tabs.update(tabId, { active: true }, (tab) => {
      if (tab?.windowId != null) chrome.windows.update(tab.windowId, { focused: true });
    });
  }
  chrome.notifications.clear(id);
});
