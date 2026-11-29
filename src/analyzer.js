// PhishGuard \u2014 analysis engine (no DOM access; testable in Node).
(function (root) {
  "use strict";
  const R = root.PG_RULES;

  // ---------------------------------------------------------------- helpers
  const MULTI_PART_SUFFIXES = new Set([
    "co.id", "ac.id", "go.id", "or.id", "web.id", "my.id", "sch.id", "net.id", "biz.id", "mil.id", "desa.id", "ponpes.id",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.sg", "com.my", "co.jp", "com.br",
    "co.in", "co.kr", "com.cn", "com.hk", "com.tw", "co.nz", "com.ph", "com.vn", "co.th", "in.th", "com.mx", "com.tr",
  ]);

  function hostOf(url) {
    try { return new URL(url).hostname.toLowerCase().replace(/\.$/, ""); } catch { return ""; }
  }

  function registrable(host) {
    if (!host || isIp(host)) return host || "";
    const p = host.split(".");
    if (p.length <= 2) return host;
    const last2 = p.slice(-2).join(".");
    return MULTI_PART_SUFFIXES.has(last2) ? p.slice(-3).join(".") : last2;
  }
  function tldOf(host) { const p = host.split("."); return p[p.length - 1]; }
  function labelOf(host) { // registrable domain without public suffix, e.g. "paypa1-secure"
    const reg = registrable(host);
    const suffixLen = MULTI_PART_SUFFIXES.has(reg.split(".").slice(-2).join(".")) && reg.split(".").length === 3 ? 2 : 1;
    return reg.split(".").slice(0, -suffixLen).join(".");
  }
  function subdomainDepth(host) {
    if (!host || isIp(host)) return 0;
    return Math.max(0, host.split(".").length - registrable(host).split(".").length);
  }
  // go-pay.co.id / tokopedia.co.id: authenticated, restricted-registry domain whose name IS the brand
  function brandAlignedDomain(host) {
    const reg = registrable(host);
    if (!R.RESTRICTED_SUFFIXES.some((sfx) => reg.endsWith("." + sfx))) return null;
    const lbl = labelOf(host).replace(/-/g, "");
    for (const [brand, official] of Object.entries(R.BRANDS)) {
      if (lbl === brand || official.some((o) => labelOf(o).replace(/-/g, "") === lbl)) return brand;
    }
    return null;
  }

  function isIp(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(":") ||
      /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host);
  }
  function domainIn(host, list) {
    return list.some((d) => host === d || host.endsWith("." + d));
  }

  // RFC 3492 punycode decoder (for showing / checking xn-- domains)
  function punyDecodeLabel(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72;
    const out = [];
    let b = input.lastIndexOf("-");
    if (b < 0) b = 0;
    for (let j = 0; j < b; j++) out.push(input.charCodeAt(j));
    const adapt = (delta, numPoints, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    };
    for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
      const oldi = i;
      for (let w = 1, k = base; ; k += base) {
        if (idx >= input.length) return null;
        const c = input.charCodeAt(idx++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base) return null;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      bias = adapt(i - oldi, out.length + 1, oldi === 0);
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }
  function unicodeHost(host) {
    return host.split(".").map((l) => (l.startsWith("xn--") ? punyDecodeLabel(l.slice(4)) || l : l)).join(".");
  }

  // Map look-alike characters (digits, Cyrillic, Greek, accents) to plain Latin
  const CONFUSABLES = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0501": "d", "\u0261": "g",
    "\u04bb": "h", "\u043a": "k", "\u043c": "m", "\u043f": "n", "\u0442": "t", "\u0432": "b", "\u043d": "h", "\u0455": "s", "\u04cf": "l", "\u0578": "n", "\u057d": "u",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03c4": "t", "\u03b9": "i", "\u03ba": "k", "\u03b5": "e",
  };
  function deconfuse(s) {
    s = s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
    let o = "";
    for (const ch of s) o += CONFUSABLES[ch] ?? ch;
    return o.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      prev = cur;
    }
    return prev[n];
  }

  // Which brand (if any) does this text/host refer to?
  function brandsInText(text) {
    const t = " " + deconfuse(text).replace(/[^a-z0-9]+/g, " ") + " ";
    const hits = [];
    for (const brand of Object.keys(R.BRANDS)) {
      if (R.SHORT_BRANDS.has(brand) ? t.includes(" " + brand + " ") : t.includes(brand)) hits.push(brand);
    }
    return hits;
  }

  // Returns {brand, kind} if host impersonates a brand without being an official domain
  function impersonatedBrand(host) {
    if (!host || isIp(host)) return null;
    const uni = unicodeHost(host);
    for (const [brand, official] of Object.entries(R.BRANDS)) {
      if (domainIn(host, official)) return null; // it's genuinely that brand
    }
    const plain = deconfuse(uni);
    const tokens = plain.split(/[.\-_]/);
    for (const [brand, official] of Object.entries(R.BRANDS)) {
      // 1. brand keyword appears in the domain (paypal-secure.com, login.bca.verify.net)
      if (R.SHORT_BRANDS.has(brand) ? tokens.includes(brand) : plain.includes(brand)) {
        const raw = uni.toLowerCase();
        const kind = raw.includes(brand) ? "contains" : "lookalike";
        return { brand, kind };
      }
      // 2. typosquatting of an official label (paypai.com, tokopedla.com, bankrnandiri.co.id)
      const lbl = deconfuse(labelOf(host));
      for (const off of official) {
        const offLbl = labelOf(off);
        if (offLbl.length < 4) continue;
        if (lbl === offLbl) return { brand, kind: "lookalike" }; // gmai1.com, g00gle.net, gmail.co
        if (offLbl.length >= 6 && lbl.length >= 5) {
          const d = levenshtein(lbl, offLbl);
          if (d > 0 && d <= (offLbl.length >= 9 ? 2 : 1)) return { brand, kind: "typosquat" };
        }
      }
    }
    return null;
  }

  // Unwrap Gmail / common redirectors to reach the real destination
  function unwrap(href) {
    const chain = [];
    let cur = href;
    for (let step = 0; step < 4; step++) {
      let u;
      try { u = new URL(cur); } catch { break; }
      const isGoogleWrap = /(^|\.)google\.[a-z.]+$/.test(u.hostname) && u.pathname === "/url";
      let next = null;
      if (isGoogleWrap) next = u.searchParams.get("q") || u.searchParams.get("url");
      else {
        for (const k of ["url", "u", "redirect", "redirect_uri", "redirect_url", "target", "dest", "destination", "next", "to", "goto", "link", "r"]) {
          const v = u.searchParams.get(k);
          if (v && /^https?:\/\//i.test(v)) { next = v; chain.push(u.hostname); break; }
        }
      }
      if (!next) break;
      cur = next;
    }
    return { url: cur, redirectors: chain };
  }

  const looksLikeUrl = (s) => /^(https?:\/\/)?(www\.)?([a-z0-9\u00a1-\uffff-]+\.)+[a-z\u00a1-\uffff]{2,}(:\d+)?([/?#]\S*)?$/i.test(s.trim());

  function wordRegex(w) {
    return new RegExp("(^|[^\\p{L}\\p{N}])" + w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "($|[^\\p{L}\\p{N}])", "iu");
  }
  const WORD_CACHE = new Map();
  const hasWord = (text, w) => {
    if (!WORD_CACHE.has(w)) WORD_CACHE.set(w, wordRegex(w));
    return WORD_CACHE.get(w).test(text);
  };

  const NEGATION = /(jangan|never|do not|don't|dont|tidak pernah|tidak akan|tidak boleh|tidak meminta|never ask|will never|won't|bukan|hindari|waspada|beware|avoid)[^.!?\n]{0,60}$/i;
  function allNegated(hay, w) {
    const re = new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
    let m, any = false;
    while ((m = re.exec(hay))) {
      any = true;
      const after = hay.slice(m.index + m[0].length, m.index + m[0].length + 30);
      const masked = /^[\s:]*([*x\u2022\u00b7]{2,}|ending|berakhiran|akhiran)/i.test(after);
      if (!masked && !NEGATION.test(hay.slice(Math.max(0, m.index - 80), m.index))) return false;
    }
    return any;
  }

  function parseAddress(s) {
    if (!s) return { name: "", email: "" };
    const m = s.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>/);
    if (m) return { name: m[1].trim(), email: m[2].trim().toLowerCase() };
    const e = s.match(/[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,}/i);
    return { name: "", email: e ? e[0].toLowerCase() : "" };
  }
  const domainOfEmail = (e) => (e || "").split("@")[1]?.toLowerCase() || "";

  // ------------------------------------------------------- header parsing
  function parseHeaders(raw) {
    if (!raw) return null;
    const headPart = raw.split(/\r?\n\r?\n/)[0];
    const unfolded = headPart.replace(/\r?\n[ \t]+/g, " ");
    const headers = {};
    for (const line of unfolded.split(/\r?\n/)) {
      const m = line.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
      if (!m) continue;
      const k = m[1].toLowerCase();
      (headers[k] = headers[k] || []).push(m[2]);
    }
    const ar = (headers["authentication-results"] || []).find((v) => /mx\.google\.com|google\.com/i.test(v)) ||
               (headers["authentication-results"] || [])[0] || "";
    const pick = (re) => (ar.match(re) || [])[1]?.toLowerCase() || "none";
    return {
      from: parseAddress((headers["from"] || [])[0]),
      replyTo: parseAddress((headers["reply-to"] || [])[0]),
      returnPath: parseAddress((headers["return-path"] || [])[0]),
      subject: (headers["subject"] || [])[0] || "",
      spf: pick(/\bspf=(\w+)/i),
      dkim: pick(/\bdkim=(\w+)/i),
      dmarc: pick(/\bdmarc=(\w+)/i),
      dmarcPolicy: (ar.match(/\bdmarc=\w+\s*\(p=(\w+)/i) || [])[1]?.toLowerCase() || "",
      receivedSpf: ((headers["received-spf"] || [])[0] || "").split(/\s/)[0].toLowerCase(),
      hasAuthResults: !!ar,
      listUnsubscribe: !!headers["list-unsubscribe"],
    };
  }

  // Forwarded-message headers inside the body ("From: Name <x@y>")
  function parseForwarded(text) {
    const out = [];
    const marker = /(forwarded message|pesan terusan|pesan yang diteruskan|original message|pesan asli|begin forwarded message|mensaje reenviado|message transf[\u00e9e]r[\u00e9e])/i;
    const isForwarded = marker.test(text);
    if (!isForwarded) return { isForwarded, senders: out, replyTos: [] };
    const FROM = /^[ \t>*]*(?:from|dari|de|von|van)\s*:\**\s*(.*?)\s*[<\[(]?(?:mailto:)?([a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,})[>\])]?/gim;
    const RT = /^[ \t>*]*(?:reply-to|balas ke)\s*:\**\s*.*?([a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,})/gim;
    let m;
    while ((m = FROM.exec(text))) out.push({ name: m[1].replace(/["*]/g, "").trim(), email: m[2].toLowerCase() });
    const replyTos = [];
    while ((m = RT.exec(text))) replyTos.push(m[1].toLowerCase());
    return { isForwarded, senders: out, replyTos };
  }

  // ----------------------------------------------------------- analysis
  /**
   * @param {object} input
   *  sender {name,email}, rawHeaders (string|null), text, subject, links [{text,href}],
   *  attachments [string], hasForm, hasPasswordInput, gmailWarningText, settings {strict, trustedDomains}
   */
  function analyze(input) {
    const settings = Object.assign({ strict: true, trustedDomains: [] }, input.settings || {});
    const trusted = (settings.trustedDomains || []).map((d) => d.toLowerCase().trim()).filter(Boolean);
    const findings = [];
    const seenMsg = new Set();
    let score = 0;
    let critical = false;
    const add = (points, severity, category, message) => {
      if (seenMsg.has(message)) return;
      seenMsg.add(message);
      score += points;
      if (severity === "critical") critical = true;
      findings.push({ points, severity, category, message });
    };

    const text = input.text || "";
    const textLc = text.toLowerCase();
    const headers = parseHeaders(input.rawHeaders);
    const sender = headers?.from?.email ? headers.from : (input.sender || { name: "", email: "" });
    if (!sender.name && input.sender?.name) sender.name = input.sender.name;
    const senderDomain = domainOfEmail(sender.email);
    const senderTrusted = senderDomain && domainIn(senderDomain, trusted);
    let senderBrand = null;

    // ---- 0. Gmail's own warning
    const gw = (input.gmailWarningText || "").toLowerCase();
    if (gw && R.GMAIL_WARNINGS.some((w) => gw.includes(w))) {
      add(50, "critical", "Gmail", "Gmail itself flagged this message as dangerous");
    }

    const authPass = !!headers && headers.dmarc === "pass";
    const alignedBrand = authPass && senderDomain && !Object.values(R.BRANDS).some((l) => domainIn(senderDomain, l))
      ? brandAlignedDomain(senderDomain) : null;

    // ---- 1. Sender checks
    function checkSender(s, label) {
      const dom = domainOfEmail(s.email);
      if (!dom || domainIn(dom, trusted)) return null;
      if (label === "Sender" && alignedBrand && dom === senderDomain) {
        findings.push({ points: 0, severity: "good", category: "Sender", message: `${dom} is an authenticated ${alignedBrand} domain (DMARC pass, .${registrable(dom).split(".").slice(1).join(".")} registry)` });
        return null;
      }
      const name = s.name || "";
      let brandHit = null;
      // brand named in display name but domain is not official
      const nameTokens = deconfuse(name).replace(/[^a-z0-9]+/g, " ").trim().split(" ");
      for (const b of brandsInText(name)) {
        // short brands (Dana, Grab, Apple, BRI\u2026) are also names/words: need context ("BRI Support") or the name alone
        if (R.SHORT_BRANDS.has(b) && !(nameTokens.length === 1 || nameTokens.some((t) => R.BRAND_CONTEXT.includes(t)))) continue;
        if (!domainIn(dom, R.BRANDS[b])) {
          brandHit = b;
          if (domainIn(dom, R.FREE_MAIL)) add(35, "high", "Sender", `${label} uses the name "${b}" but sends from a free mailbox (${s.email})`);
          else add(35, "high", "Sender", `${label} display name claims "${b}" but the domain is ${dom}`);
          break;
        }
      }
      const imp = impersonatedBrand(dom);
      if (imp) {
        brandHit = brandHit || imp.brand;
        const kindTxt = imp.kind === "typosquat" ? "is a misspelling of" : imp.kind === "lookalike" ? "uses look-alike characters to imitate" : "imitates";
        add(40, "high", "Sender", `${label} domain ${dom} ${kindTxt} "${imp.brand}"`);
      }
      // display name hides a different email address: "service@paypal.com <x@evil.com>"
      const embedded = name.match(/[a-z0-9._%+'-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
      if (embedded && registrable(embedded[1].toLowerCase()) !== registrable(dom)) {
        add(30, "high", "Sender", `${label} display name shows address @${embedded[1]} but the real sender is ${s.email}`);
      }
      if (dom.includes("xn--")) add(25, "high", "Sender", `${label} domain uses punycode: ${dom} \u2192 ${unicodeHost(dom)}`);
      if (R.SUSPICIOUS_TLDS.includes(tldOf(dom))) add(settings.strict ? 12 : 8, "medium", "Sender", `${label} domain uses a high-risk TLD (.${tldOf(dom)})`);
      if (/\d{5,}/.test(s.email.split("@")[0]) && !domainIn(dom, R.FREE_MAIL)) add(4, "low", "Sender", `${label} address looks auto-generated (${s.email})`);
      if (subdomainDepth(dom) >= 4) add(6, "low", "Sender", `${label} domain has unusually many sub-domains (${dom})`);
      return brandHit;
    }
    senderBrand = checkSender(sender, "Sender");

    // ---- 2. Authentication headers
    if (headers && headers.hasAuthResults && !senderTrusted) {
      const { spf, dkim, dmarc } = headers;
      if (dmarc === "fail") add(senderBrand ? 45 : 35, senderBrand ? "critical" : "high", "Authentication", `DMARC failed \u2014 the sender domain ${senderDomain} did not authorize this message`);
      if (spf === "fail") add(20, "high", "Authentication", "SPF failed \u2014 sent from a server not allowed by the sender's domain");
      else if (spf === "softfail") add(10, "medium", "Authentication", "SPF soft-fail \u2014 sending server is not fully authorized");
      if (dkim === "fail") add(15, "medium", "Authentication", "DKIM signature is invalid \u2014 message may have been altered or forged");
      if (spf !== "pass" && dkim !== "pass" && dmarc !== "pass" && dmarc !== "fail") {
        add(18, "medium", "Authentication", "No valid SPF, DKIM or DMARC \u2014 sender identity cannot be verified");
      }
      if (dmarc === "pass" && spf === "pass" && dkim === "pass") {
        findings.push({ points: 0, severity: "good", category: "Authentication", message: `SPF, DKIM and DMARC all pass for ${senderDomain}` });
      }
      const rt = headers.replyTo.email;
      if (rt && registrable(domainOfEmail(rt)) !== registrable(senderDomain)) {
        const free = domainIn(domainOfEmail(rt), R.FREE_MAIL);
        add(free ? 25 : 15, free ? "high" : "medium", "Sender", `Replies are redirected to a different address: ${rt}`);
      }
    } else if (!headers) {
      findings.push({ points: 0, severity: "info", category: "Authentication", message: "Could not read message headers (SPF/DKIM/DMARC not checked)" });
    }

    // ---- 3. Forwarded mail: judge the ORIGINAL sender too
    const fwd = parseForwarded(text);
    if (fwd.isForwarded) {
      findings.push({ points: 0, severity: "info", category: "Forwarded", message: "Forwarded message \u2014 original sender's authentication can't be verified, content is checked more strictly" });
      for (const s of fwd.senders) {
        const b = checkSender(s, `Original sender (${s.email})`);
        senderBrand = senderBrand || b;
      }
      for (const rt of fwd.replyTos) {
        const origDom = domainOfEmail(fwd.senders[0]?.email);
        if (registrable(domainOfEmail(rt)) !== registrable(origDom)) add(15, "medium", "Sender", `Original message redirects replies to ${rt}`);
      }
    }

    // ---- Official-sender context
    // Mail FROM a brand's own domain (e.g. gopay.co.id) can't normally be spoofed: Gmail enforces DMARC and
    // shows its own warning. Treat it as official unless authentication explicitly failed.
    const senderOfficialBrand = senderDomain && !domainIn(senderDomain, R.FREE_MAIL)
      ? Object.keys(R.BRANDS).find((b) => domainIn(senderDomain, R.BRANDS[b])) || alignedBrand || null : null;
    const authFailed = !!headers && (headers.dmarc === "fail" || (headers.spf === "fail" && headers.dkim !== "pass"));
    const officialSender = !!senderOfficialBrand && !authFailed && !fwd.isForwarded;
    const verifiedOfficial = officialSender && !!headers && headers.dmarc === "pass";
    if (officialSender) {
      findings.push({ points: 0, severity: "good", category: "Sender", message: verifiedOfficial
        ? `Verified official ${senderOfficialBrand} domain (${senderDomain}, DMARC pass)`
        : `Sent from an official ${senderOfficialBrand} domain (${senderDomain})` });
    }

    // ---- 4. Links
    const links = input.links || [];
    const seenUrl = new Set();
    let externalLinks = 0;
    for (const link of links) {
      const raw = (link.href || "").trim();
      if (!raw || raw.startsWith("mailto:") || raw.startsWith("tel:") || raw.startsWith("#")) continue;
      if (/^(javascript|data|vbscript):/i.test(raw)) {
        add(45, "critical", "Links", `Link runs code instead of opening a page (${raw.slice(0, 40)}\u2026)`);
        continue;
      }
      const { url, redirectors } = unwrap(raw);
      if (seenUrl.has(url)) continue;
      seenUrl.add(url);
      let u;
      try { u = new URL(url); } catch { continue; }
      const host = u.hostname.toLowerCase();
      if (!host) continue;
      if (domainIn(host, trusted)) continue;
      const official = Object.values(R.BRANDS).some((l) => domainIn(host, l));
      const tracking = domainIn(host, R.TRACKING_HOSTS) || redirectors.some((r) => domainIn(r, R.TRACKING_HOSTS));
      const ownDomain = authPass && registrable(host) === registrable(senderDomain); // authenticated sender's own (tracking) domain
      const benign = tracking || ownDomain;
      if (!/(^|\.)(google|gmail|googleusercontent|gstatic)\.com$/.test(host)) externalLinks++;
      const shown = (link.text || "").trim();
      const pathLc = (u.pathname + u.search).toLowerCase();
      const disp = host.includes("xn--") ? `${host} (${unicodeHost(host)})` : host;

      // 4a. visible text is a URL/domain that differs from real destination
      if (shown && looksLikeUrl(shown)) {
        const shownHost = hostOf(/^https?:\/\//i.test(shown) ? shown : "https://" + shown);
        if (shownHost && registrable(shownHost) !== registrable(host)) {
          const sameBrand = Object.values(R.BRANDS).some((l) => domainIn(shownHost, l) && domainIn(host, l));
          if (sameBrand || ((tracking || ownDomain) && officialSender)) {
            // normal for marketing mail: visible URL, real link goes through the brand's click tracker
          } else if (tracking) {
            add(10, "medium", "Links", `Link text shows "${shownHost}" but goes through tracking service ${host}`);
          } else {
            add(45, "critical", "Links", `Link text shows "${shownHost}" but actually opens ${disp}`);
          }
        }
      } else if (shown && !official && !tracking) {
        // text mentions a brand ("Log in to PayPal") but goes elsewhere
        const b = brandsInText(shown)[0];
        if (b && !domainIn(host, R.BRANDS[b]) && !(officialSender && b === senderOfficialBrand)) {
          add(20, "high", "Links", `Link labelled "${shown.slice(0, 40)}" mentions ${b} but opens ${disp}`);
        }
      }
      if (u.username || u.password || /^https?:\/\/[^/?#]*@/i.test(url)) add(35, "critical", "Links", `URL hides its real destination with "@": ${disp}`);
      if (isIp(host)) add(30, "high", "Links", `Link points to a raw IP address: ${host}`);
      if (host.includes("xn--")) add(25, "high", "Links", `Link uses a punycode (look-alike) domain: ${disp}`);
      if (!official && !tracking) {
        const imp = impersonatedBrand(host);
        if (imp && officialSender && imp.brand === senderOfficialBrand) {
          findings.push({ points: 0, severity: "info", category: "Links", message: `Link to ${disp} \u2014 not on the known ${imp.brand} domain list, but the email itself is from ${senderDomain}` });
        } else if (imp) {
          const kindTxt = imp.kind === "typosquat" ? "is a misspelling of" : imp.kind === "lookalike" ? "uses look-alike characters to imitate" : "imitates";
          add(35, "high", "Links", `Link domain ${disp} ${kindTxt} "${imp.brand}"`);
        } else {
          const pb = brandsInText(pathLc.replace(/[/?=&_.-]/g, " "))[0];
          if (pb && !(officialSender && pb === senderOfficialBrand) && R.CREDENTIAL_PATH_WORDS.some((w) => pathLc.includes(w))) {
            add(20, "high", "Links", `Login-style URL mentions "${pb}" but is hosted on ${disp}`);
          }
        }
      }
      if (R.SHORTENERS.includes(host)) {
        if (officialSender) add(2, "low", "Links", `Shortened link: ${host}`);
        else add(settings.strict ? 12 : 8, "medium", "Links", `Shortened link hides the destination: ${host}`);
      }
      if (R.SUSPICIOUS_TLDS.includes(tldOf(host)) && !isIp(host)) add(settings.strict ? 12 : 8, "medium", "Links", `Link uses a high-risk TLD: ${disp}`);
      const abused = !tracking && !official && R.ABUSED_HOSTS.find((h) => (host + u.pathname).toLowerCase().includes(h));
      if (abused) {
        const cred = R.CREDENTIAL_PATH_WORDS.some((w) => (host + pathLc).includes(w));
        add(cred ? 25 : 12, cred ? "high" : "medium", "Links", `Link is hosted on a free hosting/form service often abused for phishing (${abused})`);
      }
      if (redirectors.length && !benign && !officialSender) add(10, "medium", "Links", `Link bounces through a redirect (${redirectors.join(" \u2192 ")}) to ${disp}`);
      if (u.port && !["80", "443"].includes(u.port)) add(10, "medium", "Links", `Link uses an unusual port :${u.port} (${host})`);
      if (u.protocol === "http:" && R.CREDENTIAL_PATH_WORDS.some((w) => pathLc.includes(w))) add(10, "medium", "Links", `Login-style page over unencrypted HTTP: ${disp}`);
      if (!benign && !official && subdomainDepth(host) >= 4) add(8, "low", "Links", `Link has unusually many sub-domains: ${disp}`);
      if (!benign && !officialSender && (url.length > 250 || (url.match(/%[0-9a-f]{2}/gi) || []).length > 20)) add(5, "low", "Links", `Link is extremely long or heavily encoded (${host})`);
      const file = u.pathname.split("/").pop().toLowerCase();
      const ext = file.includes(".") ? file.split(".").pop() : "";
      if (R.DANGEROUS_EXT.includes(ext) && ext !== "com") add(35, "critical", "Links", `Link downloads an executable/script file: ${file}`);
      else if (["html", "htm", "shtml"].includes(ext) && !official && /login|sign|verify|account|secure|invoice|doc/i.test(file)) add(12, "medium", "Links", `Link opens a standalone HTML file: ${file}`);
    }

    // ---- 5. Attachments
    for (const name of input.attachments || []) {
      const n = name.toLowerCase().trim();
      const parts = n.split(".");
      const ext = parts.length > 1 ? parts.pop() : "";
      const prev = parts.length > 1 ? parts[parts.length - 1] : "";
      if (R.DANGEROUS_EXT.includes(ext) && ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"].includes(prev)) {
        add(50, "critical", "Attachments", `Attachment uses a fake double extension: ${name}`);
      } else if (R.DANGEROUS_EXT.includes(ext)) {
        add(40, "critical", "Attachments", `Dangerous attachment type (.${ext}): ${name}`);
      } else if (["html", "htm", "shtml", "xhtml"].includes(ext)) {
        add(35, "high", "Attachments", `HTML attachment \u2014 commonly a fake login page: ${name}`);
      } else if (["docm", "xlsm", "pptm", "xlam", "dotm"].includes(ext)) {
        add(25, "high", "Attachments", `Office file with macros: ${name}`);
      } else if (R.RISKY_EXT.includes(ext)) {
        const pw = /(password|kata sandi|sandi)\s*[:=]?\s*\S+/i.test(text);
        add(pw ? 30 : 8, pw ? "high" : "low", "Attachments", pw ? `Password-protected archive (hides content from scanners): ${name}` : `Archive attachment: ${name}`);
      }
      if (/\s{5,}/.test(name) || /[\u202e\u202d]/.test(name)) add(40, "critical", "Attachments", `Attachment name is disguised (hidden characters/padding): ${name.trim()}`);
    }

    // ---- 6. Embedded forms
    if (input.hasPasswordInput) add(50, "critical", "Content", "Email contains a password field \u2014 legitimate services never ask for it inside an email");
    else if (input.hasForm) add(25, "high", "Content", "Email contains a form that submits data");

    // ---- 7. Content language
    // Official senders legitimately talk about bills, OTPs, cashback and deadlines: wording counts far less.
    const contentFactor = verifiedOfficial ? 0.25 : officialSender ? 0.35 : 1;
    let contentGroups = 0;
    const subjectLc = (input.subject || headers?.subject || "").toLowerCase();
    const hay = subjectLc + "\n" + textLc;
    for (const [key, g] of Object.entries(R.CONTENT_SIGNALS)) {
      let hits = g.words.filter((w) => hasWord(hay, w));
      // "Never share your PIN/OTP" / "Jangan berikan kode OTP" is anti-phishing advice, not a request
      if (key === "credentials" || key === "account") {
        const negated = hits.filter((w) => allNegated(hay, w));
        if (negated.length) {
          hits = hits.filter((w) => !negated.includes(w));
          if (key === "credentials") findings.push({ points: 0, severity: "good", category: "Content", message: `Contains a safety warning (e.g. never share your ${negated[0]})` });
        }
      }
      if (hits.length) {
        if (key !== "generic") contentGroups++;
        const pts = Math.round(Math.min(g.points + (hits.length - 1) * 3, g.points * 2) * contentFactor);
        add(pts, key === "generic" ? "low" : "medium", "Content", `${g.label}: \u201c${hits.slice(0, 3).join("\u201d, \u201c")}\u201d`);
      }
    }
    if (contentGroups >= 2 && externalLinks > 0 && !officialSender) {
      add(fwd.isForwarded ? 20 : settings.strict ? 15 : 10, "high", "Content", "Pressure language combined with links \u2014 classic phishing pattern");
    }
    if (senderBrand && contentGroups >= 1 && (externalLinks > 0 || (input.attachments || []).length)) {
      add(15, "high", "Content", `Impersonates "${senderBrand}" and asks you to act`);
    }

    // ---- verdict
    score = Math.max(0, Math.min(100, Math.round(score)));
    const T = settings.strict ? { phish: 50, susp: 20 } : { phish: 65, susp: 30 };
    const highCount = findings.filter((f) => f.severity === "high" || f.severity === "critical").length;
    let level = score >= T.phish ? "phishing" : score >= T.susp ? "suspicious" : "safe";
    if (critical && score >= T.susp) level = "phishing";
    else if (critical || highCount >= 1) level = level === "safe" ? "suspicious" : level;
    if (highCount >= 3) level = "phishing";

    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, good: 5 };
    findings.sort((a, b) => order[a.severity] - order[b.severity] || b.points - a.points);

    return {
      level,
      score,
      findings,
      auth: headers ? { spf: headers.spf, dkim: headers.dkim, dmarc: headers.dmarc } : null,
      sender: { name: sender.name, email: sender.email },
      forwarded: fwd.isForwarded,
    };
  }

  root.PG_ANALYZER = { analyze, parseHeaders, parseForwarded, impersonatedBrand, unwrap, unicodeHost, registrable, brandsInText };
  if (typeof module !== "undefined") module.exports = root.PG_ANALYZER;
})(typeof globalThis !== "undefined" ? globalThis : this);
