// PhishGuard \u2014 detection data. Edit these lists to tune the detector.
(function (root) {
  "use strict";

  // Brand keyword -> official domains (sender and link domains must match one of these)
  const BRANDS = {
    paypal: ["paypal.com", "paypal.me", "paypal-objects.com", "paypalobjects.com"],
    google: ["google.com", "google.co.id", "gmail.com", "youtube.com", "googlemail.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "googlegroups.com", "withgoogle.com", "goo.gl", "g.co"],
    microsoft: ["microsoft.com", "outlook.com", "live.com", "office.com", "office365.com", "microsoftonline.com", "hotmail.com"],
    apple: ["apple.com", "icloud.com", "me.com"],
    amazon: ["amazon.com", "amazon.co.id", "amazon.co.uk", "amazon.sg", "amazonses.com", "amazonaws.com", "media-amazon.com"],
    facebook: ["facebook.com", "facebookmail.com", "meta.com", "fb.com"],
    instagram: ["instagram.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
    netflix: ["netflix.com"],
    linkedin: ["linkedin.com"],
    dropbox: ["dropbox.com"],
    docusign: ["docusign.com", "docusign.net"],
    dhl: ["dhl.com", "dhl.co.id"],
    fedex: ["fedex.com"],
    binance: ["binance.com"],
    bca: ["bca.co.id", "klikbca.com"],
    mandiri: ["bankmandiri.co.id"],
    bri: ["bri.co.id"],
    bni: ["bni.co.id"],
    btn: ["btn.co.id"],
    cimb: ["cimbniaga.co.id", "cimb.com"],
    jenius: ["jenius.com", "btpn.com"],
    shopee: ["shopee.co.id", "shopee.com", "shopeemail.com"],
    tokopedia: ["tokopedia.com", "tokopedia.net"],
    lazada: ["lazada.co.id", "lazada.com"],
    bukalapak: ["bukalapak.com"],
    dana: ["dana.id"],
    gopay: ["gopay.co.id", "go-pay.co.id", "gojek.com", "go-jek.com"],
    gojek: ["gojek.com", "go-jek.com", "gojek.co.id"],
    ovo: ["ovo.id"],
    grab: ["grab.com"],
    telkomsel: ["telkomsel.com"],
    pln: ["pln.co.id"],
    jne: ["jne.co.id"],
    jnt: ["jet.co.id"],
    djp: ["pajak.go.id"],
    bpjs: ["bpjs-kesehatan.go.id", "bpjsketenagakerjaan.go.id"],
  };
  // Brand keywords that are also common words: only matched as a whole token in names/domains
  const SHORT_BRANDS = new Set(["bri", "bni", "btn", "ovo", "dana", "pln", "jne", "jnt", "djp", "dhl", "grab", "apple"]);

  // Words that make a short brand in a display name meaningful ("BRI Support", "Dana Official")
  const BRAND_CONTEXT = ["bank", "support", "team", "official", "resmi", "cs", "customer", "service", "care", "security",
    "keamanan", "indonesia", "id", "promo", "notification", "notifikasi", "info", "admin", "account", "akun", "billing",
    "help", "helpdesk", "layanan", "pelanggan", "verify", "verifikasi", "alert", "no-reply", "noreply"];

  // Registries that require company documents (harder for scammers to register look-alikes).
  // An authenticated domain here whose name equals a brand (go-pay.co.id -> "gopay") is treated as the brand's own.
  const RESTRICTED_SUFFIXES = ["co.id", "go.id", "ac.id", "or.id", "sch.id", "mil.id", "gov.uk", "gov.sg", "gov"];

  const FREE_MAIL = [
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.id", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "icloud.com", "proton.me", "protonmail.com",
    "gmx.com", "mail.com", "yandex.com", "zoho.com",
  ];

  const SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "s.id", "cutt.ly", "rebrand.ly",
    "shorturl.at", "rb.gy", "buff.ly", "t.ly", "v.gd", "bitly.com", "tiny.cc", "lnkd.in", "shorte.st",
    "adf.ly", "qrco.de", "linktr.ee",
  ];

  const SUSPICIOUS_TLDS = [
    "xyz", "top", "click", "icu", "buzz", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "rest", "cam",
    "monster", "quest", "cyou", "sbs", "cfd", "bond", "lol", "support", "live", "online", "site",
    "website", "space", "fun", "work", "shop", "store", "info", "loan", "win", "vip", "country",
  ];

  // Free hosting / form / file services frequently abused to host phishing pages
  // Legitimate email-marketing click trackers and app deep-link services. Brands use these in real
  // emails (e.g. gopay.onelink.me, u123.ct.sendgrid.net) so a brand name in their sub-domain is NOT impersonation.
  const TRACKING_HOSTS = [
    "onelink.me", "app.link", "page.link", "adj.st", "adjust.com", "go.link", "sng.link", "smart.link", "bnc.lt",
    "sendgrid.net", "list-manage.com", "mailchi.mp", "mcusercontent.com", "sparkpostmail.com", "mandrillapp.com",
    "hubspotlinks.com", "hubspotemail.net", "hs-sites.com", "mjt.lu", "createsend1.com", "cmail19.com", "cmail20.com",
    "klclick.com", "klclick1.com", "klclick2.com", "klclick3.com", "awstrack.me", "exct.net", "rs6.net", "braze.com",
    "braze.eu", "appboy.com", "customeriomail.com", "mailgun.org", "emltrk.com", "mlsend.com", "mailerlite.com",
    "ck.page", "convertkit-mail.com", "convertkit-mail2.com", "moengage.com", "clevertap.com", "netcoresmartech.com",
    "pepipost.com", "netcorecloud.net", "insider.com", "useinsider.com", "webengage.com", "salesforce.com",
    "exacttarget.com", "sfmc-content.com", "marketo.com", "mktoweb.com", "eloqua.com", "pardot.com", "iterable.com",
    "links.iterable.com", "sailthru.com", "responsys.net", "postmarkapp.com", "smtp2go.com", "elasticemail.com",
  ];

  const ABUSED_HOSTS = [
    "firebaseapp.com", "web.app", "glitch.me", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "github.io", "weebly.com", "wixsite.com", "webflow.io", "000webhostapp.com", "blogspot.com",
    "sites.google.com", "forms.gle", "docs.google.com/forms", "typeform.com", "jotform.com",
    "formspree.io", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "r2.dev", "ipfs.io",
    "dweb.link", "azurewebsites.net", "herokuapp.com", "onrender.com", "replit.dev", "surge.sh",
    "square.site", "mystrikingly.com", "telegra.ph", "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "dropboxusercontent.com",
  ];

  const DANGEROUS_EXT = [
    "exe", "scr", "pif", "com", "bat", "cmd", "msi", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "ps1", "lnk", "iso", "img", "vhd", "vhdx", "jar", "apk", "dll", "cpl", "reg", "msc", "chm", "xll",
    "appx", "msix", "one", "svg",
  ];
  const RISKY_EXT = ["html", "htm", "shtml", "xhtml", "zip", "rar", "7z", "gz", "tar", "ace", "docm", "xlsm", "pptm", "xlam", "dotm"];

  // Content signal groups (English + Indonesian). Each group scores once.
  const CONTENT_SIGNALS = {
    urgency: {
      points: 10,
      label: "Urgent or threatening language",
      words: [
        "urgent", "immediately", "within 24 hours", "within 48 hours", "act now", "final notice",
        "last warning", "expires today", "account will be closed", "account will be suspended",
        "will be terminated", "will be deleted", "failure to", "as soon as possible",
        "segera", "dalam 24 jam", "dalam 1x24 jam", "batas waktu", "peringatan terakhir",
        "akan diblokir", "akan dinonaktifkan", "akan ditutup", "akan dihapus", "hari ini juga",
      ],
    },
    account: {
      points: 12,
      label: "Account security / verification lure",
      words: [
        "verify your account", "verify your identity", "confirm your identity", "account suspended",
        "account locked", "account has been limited", "unusual activity", "unusual sign-in",
        "suspicious activity", "unauthorized access", "security alert", "reactivate your account",
        "update your information", "restore access", "password expires", "mailbox is full",
        "storage is full", "verifikasi akun", "akun anda diblokir", "akun anda ditangguhkan",
        "akun anda dibatasi", "aktivitas mencurigakan", "konfirmasi data", "perbarui data",
        "pemulihan akun", "validasi akun",
      ],
    },
    credentials: {
      points: 18,
      label: "Asks for credentials, OTP or card details",
      words: [
        "enter your password", "confirm your password", "your password", "login details",
        "sign in to confirm", "one-time password", "otp code", "verification code", "pin number",
        "card number", "cvv", "security code", "social security", "kata sandi", "masukkan password",
        "kode otp", "kode verifikasi", "nomor kartu", "pin anda", "nomor rekening", "mpin",
      ],
    },
    money: {
      points: 10,
      label: "Prize, refund or payment lure",
      words: [
        "you have won", "congratulations", "claim your prize", "claim your reward", "lottery",
        "refund", "tax refund", "gift card", "bitcoin", "crypto", "wire transfer", "payment failed",
        "invoice overdue", "outstanding payment", "unpaid invoice", "inheritance", "investment opportunity",
        "selamat anda", "hadiah", "undian", "pemenang", "klaim hadiah", "cashback", "pengembalian dana",
        "transfer dana", "tagihan tertunggak", "pembayaran gagal",
      ],
    },
    delivery: {
      points: 8,
      label: "Fake delivery / document notice",
      words: [
        "package could not be delivered", "delivery failed", "shipment on hold", "customs fee",
        "redelivery", "shared a document with you", "you have received a document", "view document",
        "secure message", "voicemail", "fax", "paket tertahan", "paket anda tertahan", "biaya bea cukai",
        "pengiriman gagal", "dokumen penting",
      ],
    },
    secrecy: {
      points: 8,
      label: "Requests secrecy or bypassing normal process",
      words: [
        "keep this confidential", "do not share this", "don't tell anyone", "i am in a meeting",
        "are you available", "quick favor", "buy gift cards", "jangan beritahu", "rahasiakan",
      ],
    },
    generic: {
      points: 4,
      label: "Generic greeting (no real name)",
      words: ["dear customer", "dear user", "dear valued", "dear account holder", "dear member", "pelanggan yang terhormat", "nasabah yang terhormat", "pengguna yang terhormat"],
    },
  };

  const CREDENTIAL_PATH_WORDS = ["login", "signin", "sign-in", "logon", "verify", "verification", "account", "secure", "update", "confirm", "wallet", "password", "auth", "session", "recover", "unlock", "billing", "webscr"];

  // Gmail's own warning banners (EN + ID)
  const GMAIL_WARNINGS = [
    "this message seems dangerous", "be careful with this message", "similar messages were used to steal",
    "this message might be dangerous", "pesan ini tampaknya berbahaya",
    "berhati-hatilah dengan pesan ini", "pesan serupa digunakan untuk mencuri",
  ];

  root.PG_RULES = {
    BRANDS, SHORT_BRANDS, BRAND_CONTEXT, RESTRICTED_SUFFIXES, FREE_MAIL, TRACKING_HOSTS, SHORTENERS, SUSPICIOUS_TLDS, ABUSED_HOSTS, DANGEROUS_EXT,
    RISKY_EXT, CONTENT_SIGNALS, CREDENTIAL_PATH_WORDS, GMAIL_WARNINGS,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
