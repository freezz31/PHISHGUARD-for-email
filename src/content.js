// PhishGuard \u2014 Gmail content script: extracts each opened email, analyzes it, shows banner + toast.
(() => {
  "use strict";
  const A = globalThis.PG_ANALYZER;
  const R = globalThis.PG_RULES;

  const DEFAULTS = {
    strict: true,
    checkHeaders: true,
    toast: { phishing: true, suspicious: true, safe: true },
    system: { phishing: true, suspicious: true, safe: false },
    guardLinks: true,
    trustedDomains: [],
  };
  let settings = structuredClone(DEFAULTS);
  const resultCache = new Map();   // messageKey -> result
  const headerCache = new Map();   // messageKey -> raw headers | null
  const notified = new Set();      // messageKey already announced

  const LEVEL = {
    phishing:   { icon: "\u26d4", title: "Phishing detected", sub: "Do not click links, open attachments or reply." },
    suspicious: { icon: "\u26a0\ufe0f", title: "Suspicious email", sub: "Be careful \u2014 verify the sender through another channel before acting." },
    safe:       { icon: "\u2705", title: "Looks safe", sub: "No phishing indicators found." },
  };

  // ------------------------------------------------------------ settings
  function loadSettings() {
    return new Promise((res) => {
      try {
        chrome.storage.sync.get(DEFAULTS, (s) => { settings = Object.assign(structuredClone(DEFAULTS), s); res(); });
      } catch { res(); }
    });
  }
  chrome.storage?.onChanged?.addListener((changes, area) => {
    if (area !== "sync") return;
    for (const [k, v] of Object.entries(changes)) settings[k] = v.newValue;
    resultCache.clear();
    document.querySelectorAll("div.adn[data-pg-key]").forEach((m) => delete m.dataset.pgKey);
    scheduleScan();
  });

  // ------------------------------------------------------------ helpers
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function messageId(msg) {
    const { perm, legacy } = messageIds(msg);
    if (perm || legacy) return perm || legacy;
    const s = msg.querySelector("span.gD[email]")?.getAttribute("email") || "";
    return "nid|" + s + "|" + (document.querySelector("h2.hP")?.textContent || "");
  }
  // text length (not HTML) so our own link highlighting doesn't trigger a rescan
  const messageKey = (msg, body) => messageId(msg) + "#" + (body.textContent || "").length;
  function messageIds(msg) {
    const el = msg.closest("[data-message-id]") || msg.querySelector("[data-message-id]");
    const legacyEl = msg.closest("[data-legacy-message-id]") || msg.querySelector("[data-legacy-message-id]");
    return {
      perm: (el?.getAttribute("data-message-id") || "").replace(/^#/, ""),     // "msg-f:1784..."
      legacy: legacyEl?.getAttribute("data-legacy-message-id") || "",           // hex id
    };
  }
  function userIndex() {
    const m = location.pathname.match(/\/mail\/u\/(\d+)/);
    return m ? m[1] : "0";
  }
  let ikCache = null;
  function gmailIk() {
    if (ikCache) return ikCache;
    const fromPage = document.documentElement.dataset.pgIk;
    if (fromPage) return (ikCache = fromPage);
    for (const s of document.scripts) {
      const m = s.textContent.match(/GLOBALS=\[(?:[^,\]]*,){9}"([0-9a-f]{8,12})"/);
      if (m) return (ikCache = m[1]);
    }
    return "";
  }

  // Fetch "Show original" to read SPF / DKIM / DMARC and Reply-To headers
  async function fetchRawHeaders(msg) {
    const { perm, legacy } = messageIds(msg);
    const key = perm || legacy;
    if (!key) return null;
    if (headerCache.has(key)) return headerCache.get(key);
    const base = `${location.origin}/mail/u/${userIndex()}/`;
    const ik = gmailIk();
    const urls = [];
    if (perm) urls.push(`${base}?${ik ? "ik=" + ik + "&" : ""}view=om&permmsgid=${encodeURIComponent(perm)}`);
    if (legacy) urls.push(`${base}?${ik ? "ik=" + ik + "&" : ""}view=om&th=${legacy}`);
    let raw = null;
    for (const url of urls) {
      try {
        const res = await fetch(url, { credentials: "include" });
        if (!res.ok) continue;
        const html = (await res.text()).slice(0, 400000);
        const doc = new DOMParser().parseFromString(html, "text/html");
        const pre = doc.querySelector("#raw_message_text, pre.raw_message_text, pre");
        const txt = pre ? pre.textContent : "";
        if (/^(received|delivered-to|return-path|authentication-results|mime-version|from):/im.test(txt)) {
          raw = txt.split(/\r?\n\r?\n/)[0];
          break;
        }
      } catch { /* ignore and try next */ }
    }
    if (raw || ik) headerCache.set(key, raw);
    return raw;
  }

  function bodyText(body) {
    // innerHTML (not innerText) so hidden/collapsed forwarded content is included
    const html = body.innerHTML.replace(/<br\s*\/?>|<\/(div|p|tr|li|blockquote|h\d|table)>/gi, "\n$&");
    return new DOMParser().parseFromString(html, "text/html").body.textContent || "";
  }

  function attachments(msg) {
    const names = new Set();
    msg.querySelectorAll("[download_url]").forEach((el) => {
      const parts = (el.getAttribute("download_url") || "").split(":");
      if (parts[1]) names.add(parts[1]);
    });
    msg.querySelectorAll("span.aV3, .aQH .aQA span[title], div.aQH span.aV3").forEach((el) => {
      const t = (el.textContent || el.getAttribute("title") || "").trim();
      if (t) names.add(t);
    });
    return [...names];
  }

  function gmailWarningText(msg) {
    const zone = msg.closest('[role="list"]')?.parentElement || document.querySelector('[role="main"]');
    if (!zone) return "";
    const t = (zone.innerText || "").toLowerCase();
    return R.GMAIL_WARNINGS.filter((w) => t.includes(w)).join(" | ");
  }

  function extract(msg, body) {
    const senderEl = msg.querySelector("span.gD[email]");
    return {
      sender: { name: senderEl?.getAttribute("name") || senderEl?.textContent || "", email: (senderEl?.getAttribute("email") || "").toLowerCase() },
      subject: document.querySelector("h2.hP")?.textContent || "",
      text: bodyText(body),
      links: [...body.querySelectorAll("a[href]")].map((a) => ({ text: (a.innerText || a.textContent || "").trim(), href: a.getAttribute("href"), el: a })),
      attachments: attachments(msg),
      hasForm: !!body.querySelector("form"),
      hasPasswordInput: !!body.querySelector('input[type="password"]'),
      gmailWarningText: gmailWarningText(msg),
    };
  }

  // ------------------------------------------------------------ scanning
  async function scanMessage(msg) {
    const body = msg.querySelector("div.a3s");
    if (!body) return;
    const key = messageKey(msg, body);
    if (msg.dataset.pgKey === key) return;
    msg.dataset.pgKey = key;

    const data = extract(msg, body);
    renderBanner(msg, body, null); // "Scanning\u2026"
    const rawHeaders = settings.checkHeaders ? await fetchRawHeaders(msg) : null;
    const input = { ...data, links: data.links.map(({ text, href }) => ({ text, href })), rawHeaders, settings };
    const result = A.analyze(input);
    resultCache.set(key, result);
    if (msg.dataset.pgKey !== key) return; // message changed while we were fetching

    renderBanner(msg, body, result);
    if (settings.guardLinks) guardLinks(data.links, result);

    const announceKey = messageId(msg);
    if (!notified.has(announceKey)) {
      notified.add(announceKey);
      if (settings.toast?.[result.level]) showToast(result, data.subject);
      try {
        chrome.runtime.sendMessage({
          type: "pg-result",
          level: result.level,
          score: result.score,
          subject: data.subject,
          sender: result.sender,
          topReason: result.findings.find((f) => f.points > 0)?.message || "",
        });
      } catch { /* extension reloaded */ }
    }
  }

  function scanAll() {
    document.querySelectorAll("div.adn").forEach((m) => scanMessage(m));
  }
  let timer;
  function scheduleScan() { clearTimeout(timer); timer = setTimeout(scanAll, 350); }

  // ------------------------------------------------------------ link guard
  function guardLinks(links, result) {
    for (const l of links) {
      if (!l.el || l.el.dataset.pgGuard) continue;
      const one = A.analyze({ links: [{ text: l.text, href: l.href }], text: "", rawHeaders: "", settings });
      const risky = one.findings.filter((f) => f.category === "Links" && f.points > 0);
      if (!risky.length) continue;
      const pts = risky.reduce((s, f) => s + f.points, 0);
      l.el.dataset.pgGuard = pts >= 30 ? "danger" : "warn";
      l.el.classList.add(pts >= 30 ? "pg-link-danger" : "pg-link-warn");
      l.el.title = "PhishGuard: " + risky.map((f) => f.message).join(" \u2022 ");
      l.el.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopImmediatePropagation();
        confirmLink(l.href, risky, result.level);
      }, true);
    }
  }

  function confirmLink(href, risky, level) {
    document.querySelector(".pg-modal-bg")?.remove();
    const { url } = A.unwrap(href);
    const bg = document.createElement("div");
    bg.className = "pg-modal-bg";
    bg.innerHTML = `
      <div class="pg-modal pg-${level === "safe" ? "suspicious" : level}" role="dialog" aria-modal="true">
        <div class="pg-modal-title">\u26d4 PhishGuard blocked this link</div>
        <div class="pg-modal-url">${esc(url)}</div>
        <ul>${risky.map((f) => `<li>${esc(f.message)}</li>`).join("")}</ul>
        <div class="pg-modal-actions">
          <button class="pg-btn pg-btn-primary" data-act="back">Go back (recommended)</button>
          <button class="pg-btn pg-btn-ghost" data-act="open">Open anyway</button>
        </div>
      </div>`;
    bg.addEventListener("click", (e) => {
      const act = e.target.dataset?.act;
      if (e.target === bg || act === "back") bg.remove();
      if (act === "open") { bg.remove(); window.open(url, "_blank", "noopener,noreferrer"); }
    });
    document.body.appendChild(bg);
  }

  // ------------------------------------------------------------ UI
  function authChips(auth) {
    if (!auth) return `<span class="pg-chip pg-chip-none" title="Headers could not be read">Auth: n/a</span>`;
    return ["spf", "dkim", "dmarc"].map((k) => {
      const v = auth[k] || "none";
      const cls = v === "pass" ? "pass" : v === "fail" || v === "softfail" ? "fail" : "none";
      return `<span class="pg-chip pg-chip-${cls}">${k.toUpperCase()}: ${esc(v)}</span>`;
    }).join("");
  }

  function renderBanner(msg, body, result) {
    let banner = msg.querySelector(":scope .pg-banner");
    if (!banner) {
      banner = document.createElement("div");
      banner.className = "pg-banner";
      (body.parentElement || msg).insertBefore(banner, body);
    }
    if (!result) {
      banner.className = "pg-banner pg-scanning";
      banner.innerHTML = `<div class="pg-head"><span class="pg-icon">\ud83d\udee1\ufe0f</span><div><div class="pg-title">PhishGuard is scanning this email\u2026</div></div></div>`;
      return;
    }
    const L = LEVEL[result.level];
    const risk = result.findings.filter((f) => f.points > 0);
    const notes = result.findings.filter((f) => f.points === 0);
    const senderDomain = (result.sender.email || "").split("@")[1] || "";
    banner.className = `pg-banner pg-${result.level}`;
    banner.innerHTML = `
      <div class="pg-head">
        <span class="pg-icon">${L.icon}</span>
        <div class="pg-headtext">
          <div class="pg-title">${L.title} <span class="pg-score">Risk score ${result.score}/100</span></div>
          <div class="pg-sub">${L.sub}</div>
        </div>
        <div class="pg-meter"><div class="pg-meter-fill" style="width:${result.score}%"></div></div>
      </div>
      <div class="pg-chips">${authChips(result.auth)}${result.forwarded ? '<span class="pg-chip pg-chip-none">Forwarded</span>' : ""}</div>
      ${risk.length || notes.length ? `
      <details class="pg-details" ${result.level === "phishing" ? "open" : ""}>
        <summary>${risk.length ? `Why? ${risk.length} indicator${risk.length > 1 ? "s" : ""} found` : "Details"}</summary>
        <ul class="pg-list">
          ${risk.map((f) => `<li class="pg-sev-${f.severity}"><span class="pg-tag">${esc(f.severity)}</span><span class="pg-cat">${esc(f.category)}</span>${esc(f.message)} <span class="pg-pts">+${f.points}</span></li>`).join("")}
          ${notes.map((f) => `<li class="pg-sev-${f.severity}"><span class="pg-tag">${f.severity === "good" ? "ok" : "note"}</span>${esc(f.message)}</li>`).join("")}
        </ul>
      </details>` : ""}
      <div class="pg-actions">
        <button class="pg-btn pg-btn-ghost" data-act="rescan">Rescan</button>
        ${senderDomain && result.level !== "safe" ? `<button class="pg-btn pg-btn-ghost" data-act="trust" title="Never flag mail from this domain">Trust ${esc(senderDomain)}</button>` : ""}
      </div>`;
    banner.onclick = (e) => {
      const act = e.target.dataset?.act;
      if (act === "rescan") { delete msg.dataset.pgKey; scanMessage(msg); }
      if (act === "trust" && senderDomain) {
        confirmInline(banner, `Trust every email from ${senderDomain}? Only do this if you are sure the domain is legitimate.`, () => {
          const list = [...new Set([...(settings.trustedDomains || []), senderDomain])];
          chrome.storage.sync.set({ trustedDomains: list });
        });
      }
    };
  }

  function confirmInline(banner, text, onYes) {
    banner.querySelector(".pg-confirm")?.remove();
    const box = document.createElement("div");
    box.className = "pg-confirm";
    box.innerHTML = `<span>${esc(text)}</span><button class="pg-btn pg-btn-primary" data-c="y">Yes, trust</button><button class="pg-btn pg-btn-ghost" data-c="n">Cancel</button>`;
    box.addEventListener("click", (e) => {
      e.stopPropagation();
      if (e.target.dataset.c === "y") onYes();
      if (e.target.dataset.c) box.remove();
    });
    banner.appendChild(box);
  }

  let toastWrap;
  function showToast(result, subject) {
    if (!toastWrap || !document.body.contains(toastWrap)) {
      toastWrap = document.createElement("div");
      toastWrap.className = "pg-toasts";
      document.body.appendChild(toastWrap);
    }
    const L = LEVEL[result.level];
    const top = result.findings.find((f) => f.points > 0);
    const t = document.createElement("div");
    t.className = `pg-toast pg-${result.level}`;
    t.setAttribute("role", result.level === "phishing" ? "alert" : "status");
    t.innerHTML = `
      <div class="pg-toast-icon">${L.icon}</div>
      <div class="pg-toast-body">
        <div class="pg-toast-title">${L.title} <span class="pg-score">${result.score}/100</span></div>
        <div class="pg-toast-subject">${esc(subject || result.sender.email || "")}</div>
        <div class="pg-toast-reason">${esc(top ? top.message : L.sub)}</div>
      </div>
      <button class="pg-toast-close" aria-label="Close">\u00d7</button>`;
    t.querySelector(".pg-toast-close").onclick = () => t.remove();
    toastWrap.appendChild(t);
    const ttl = result.level === "phishing" ? 0 : result.level === "suspicious" ? 9000 : 4500;
    if (ttl) setTimeout(() => { t.classList.add("pg-toast-out"); setTimeout(() => t.remove(), 400); }, ttl);
  }

  // ------------------------------------------------------------ boot
  loadSettings().then(() => {
    new MutationObserver(scheduleScan).observe(document.body, { childList: true, subtree: true });
    window.addEventListener("hashchange", scheduleScan);
    scheduleScan();
  });
})();
