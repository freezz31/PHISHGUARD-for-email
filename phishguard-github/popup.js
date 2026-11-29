const DEFAULTS = {
  strict: true,
  checkHeaders: true,
  guardLinks: true,
  toast: { phishing: true, suspicious: true, safe: true },
  system: { phishing: true, suspicious: true, safe: false },
  trustedDomains: [],
};
const $ = (id) => document.getElementById(id);
const flash = (t) => { $("saved").textContent = t; setTimeout(() => ($("saved").textContent = ""), 1500); };

chrome.storage.sync.get(DEFAULTS, (s) => {
  for (const k of ["strict", "checkHeaders", "guardLinks"]) {
    $(k).checked = !!s[k];
    $(k).onchange = () => chrome.storage.sync.set({ [k]: $(k).checked });
  }
  for (const group of ["toast", "system"]) {
    for (const lvl of ["phishing", "suspicious", "safe"]) {
      const el = $(`${group}.${lvl}`);
      el.checked = !!s[group][lvl];
      el.onchange = () => {
        chrome.storage.sync.get(DEFAULTS, (cur) => {
          cur[group][lvl] = el.checked;
          chrome.storage.sync.set({ [group]: cur[group] });
        });
      };
    }
  }
  $("trusted").value = (s.trustedDomains || []).join("\n");
  let t;
  $("trusted").oninput = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      const list = $("trusted").value.split(/[\s,]+/).map((d) => d.trim().toLowerCase().replace(/^@/, "")).filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d));
      chrome.storage.sync.set({ trustedDomains: [...new Set(list)] }, () => flash("Saved \u2713"));
    }, 500);
  };
});

const ICON = { phishing: "\u26d4", suspicious: "\u26a0\ufe0f", safe: "\u2705" };
function renderLocal() {
  chrome.storage.local.get({ stats: { phishing: 0, suspicious: 0, safe: 0 }, history: [] }, ({ stats, history }) => {
    for (const k of ["phishing", "suspicious", "safe"]) $("st-" + k).textContent = stats[k] || 0;
    const h = $("hist");
    if (!history.length) { h.innerHTML = "<small>No emails scanned yet.</small>"; return; }
    h.innerHTML = "";
    for (const e of history) {
      const row = document.createElement("div");
      const tx = document.createElement("div");
      tx.className = "tx";
      const b = document.createElement("b"); b.textContent = e.subject || "(no subject)";
      const sm = document.createElement("small"); sm.textContent = `${e.score}/100 \u00b7 ${e.sender || ""}${e.reason ? " \u00b7 " + e.reason : ""}`;
      tx.append(b, sm);
      const lv = document.createElement("span"); lv.className = "lv"; lv.textContent = ICON[e.level] || "";
      row.append(lv, tx);
      h.appendChild(row);
    }
  });
}
$("clear").onclick = () => chrome.storage.local.set({ stats: { phishing: 0, suspicious: 0, safe: 0 }, history: [] }, renderLocal);
renderLocal();
