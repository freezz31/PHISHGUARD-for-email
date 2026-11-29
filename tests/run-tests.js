// Run: node tests/run-tests.js
require("../src/rules.js");
const { analyze } = require("../src/analyzer.js");

const H = (from, auth, extra = "") =>
  `Delivered-To: me@gmail.com\nAuthentication-Results: mx.google.com;\n       ${auth}\nFrom: ${from}\n${extra}Subject: test\n\nbody`;
const PASS = "dkim=pass header.i=@x; spf=pass smtp.mailfrom=x; dmarc=pass (p=REJECT) header.from=x";
const FAIL = "dkim=fail header.i=@x; spf=fail smtp.mailfrom=x; dmarc=fail (p=NONE) header.from=x";
const NONE = "spf=neutral smtp.mailfrom=x";

const cases = [
  // ---------------- PHISHING
  { name: "PayPal spoof, DMARC fail, lookalike link", expect: "phishing", input: {
    sender: { name: "PayPal", email: "service@paypal.com" }, rawHeaders: H("PayPal <service@paypal.com>", FAIL),
    text: "Dear customer, your account has been limited. Verify your account within 24 hours.",
    links: [{ text: "Restore access", href: "https://paypa1-secure.test/login" }] } },
  { name: "Bank name from Gmail address + IP link", expect: "phishing", input: {
    sender: { name: "BCA Customer Service", email: "bca.notifikasi@gmail.com" }, rawHeaders: H("BCA Customer Service <bca.notifikasi@gmail.com>", PASS),
    text: "Nasabah yang terhormat, akun anda diblokir. Segera verifikasi akun dan masukkan kode OTP.",
    links: [{ text: "Verifikasi", href: "http://192.0.2.55/bca/login" }] } },
  { name: "Link text mismatch", expect: "phishing", input: {
    sender: { name: "BRI", email: "info@bri-promo.test" }, rawHeaders: H("BRI <info@bri-promo.test>", NONE),
    text: "Klaim hadiah anda", links: [{ text: "https://www.bri.co.id/login", href: "https://www.google.com/url?q=https://bri-login-aman.test/" }] } },
  { name: "@ trick + punycode", expect: "phishing", input: {
    sender: { name: "Shop", email: "promo@shop.test" }, rawHeaders: null, text: "Promo",
    links: [{ text: "Open", href: "https://tokopedia.com@xn--tokopedia-promo-9xb.test/klaim" }] } },
  { name: "Double-extension attachment", expect: "phishing", input: {
    sender: { name: "Finance", email: "finance@vendor.test" }, rawHeaders: H("Finance <finance@vendor.test>", PASS),
    text: "Please see attached invoice.", links: [], attachments: ["Invoice_2026.pdf.exe"] } },
  { name: "HTML attachment + credential wording", expect: "phishing", input: {
    sender: { name: "Microsoft 365", email: "admin@m365-alerts.test" }, rawHeaders: H("Microsoft 365 <admin@m365-alerts.test>", NONE),
    text: "Your password expires today. Open the attached file and confirm your password.", links: [], attachments: ["Secure_Message.html"] } },
  { name: "Forwarded PayPal phish (sent by a friend)", expect: "phishing", input: {
    sender: { name: "Teman", email: "teman@gmail.com" }, rawHeaders: H("Teman <teman@gmail.com>", PASS),
    text: "lihat ini\n---------- Forwarded message ---------\nFrom: PayPal Support <service@paypa1-security.xyz>\nReply-To: pemulihan@akun-verifikasi.top\n\nAkun anda ditangguhkan. Segera verifikasi akun dalam 24 jam.",
    links: [{ text: "https://paypa1-verify.test/login", href: "https://paypa1-verify.test/login" }] } },
  { name: "Typosquat tokopedla", expect: "phishing", input: {
    sender: { name: "Tokopedia", email: "noreply@tokopedla.com" }, rawHeaders: H("Tokopedia <noreply@tokopedla.com>", PASS),
    text: "Selamat anda memenangkan undian, klaim hadiah sekarang", links: [{ text: "Klaim", href: "https://tokopedla.com/klaim" }] } },
  { name: "Password field inside email", expect: "phishing", input: {
    sender: { name: "IT Desk", email: "it@corp-helpdesk.test" }, rawHeaders: null, text: "Mailbox is full.", links: [], hasForm: true, hasPasswordInput: true } },

  // ---------------- SUSPICIOUS
  { name: "Courier notice on .click domain", expect: "suspicious", input: {
    sender: { name: "Info Kurir", email: "notifikasi@kirimcepat-info.click" }, rawHeaders: H("Info Kurir <notifikasi@kirimcepat-info.click>", PASS),
    text: "Paket anda tertahan. Mohon perbarui data alamat.", links: [{ text: "Lacak", href: "https://kirimcepat.test/lacak" }] } },
  { name: "Shortened link + urgency", expect: "suspicious", input: {
    sender: { name: "Promo", email: "promo@tokobaru.test" }, rawHeaders: H("Promo <promo@tokobaru.test>", PASS),
    text: "Diskon berakhir hari ini juga!", links: [{ text: "Belanja", href: "https://bit.ly/abc123" }] } },
  { name: "Unauthenticated sender + generic greeting + link", expect: "suspicious", input: {
    sender: { name: "Support", email: "support@randomsvc.test" }, rawHeaders: H("Support <support@randomsvc.test>", NONE),
    text: "Dear user, please review your settings.", links: [{ text: "Review", href: "https://randomsvc.test/settings" }] } },
  { name: "Reply-To to free mailbox", expect: "suspicious", input: {
    sender: { name: "Pak Budi", email: "budi@perusahaan.test" }, rawHeaders: H("Pak Budi <budi@perusahaan.test>", PASS, "Reply-To: budi.direktur@gmail.com\n"),
    text: "Are you available? I need a quick favor.", links: [] } },

  // ---------------- SAFE
  { name: "Real Google security alert", expect: "safe", input: {
    sender: { name: "Google", email: "no-reply@accounts.google.com" }, rawHeaders: H("Google <no-reply@accounts.google.com>", PASS),
    text: "Security alert. A new sign-in on Windows. If this was you, you don't need to do anything.",
    links: [{ text: "Check activity", href: "https://accounts.google.com/AccountChooser" }] } },
  { name: "Shopee promo (authenticated)", expect: "safe", input: {
    sender: { name: "Shopee", email: "info@shopee.co.id" }, rawHeaders: H("Shopee <info@shopee.co.id>", PASS),
    text: "Cashback 50% hari ini juga! Klaim voucher sekarang.", links: [{ text: "Belanja", href: "https://shopee.co.id/flash_sale" }] } },
  { name: "Friend's meeting email", expect: "safe", input: {
    sender: { name: "Basith", email: "cidanalbasith.r@gmail.com" }, rawHeaders: H("Basith <cidanalbasith.r@gmail.com>", PASS),
    text: "Halo teman-teman, rapat kelompok hari Kamis jam 13.00 di perpustakaan.", links: [] } },
  { name: "Person named Dana", expect: "safe", input: {
    sender: { name: "Dana Smith", email: "dana@university.test" }, rawHeaders: H("Dana Smith <dana@university.test>", PASS),
    text: "Here are the lecture notes.", links: [{ text: "Notes", href: "https://github.com/dana/notes" }] } },
  { name: "GitHub notification", expect: "safe", input: {
    sender: { name: "GitHub", email: "noreply@github.com" }, rawHeaders: H("GitHub <noreply@github.com>", PASS),
    text: "A new pull request was opened.", links: [{ text: "View it on GitHub", href: "https://github.com/x/y/pull/1" }], attachments: [] } },
  { name: "Real GoPay bill (headers unreadable, tracking + deep links, PIN warning)", expect: "safe", input: {
    sender: { name: "GoPay", email: "no-reply@gopay.co.id" }, rawHeaders: null,
    subject: "Tagihan GoPay PayLater kamu sudah terbit",
    text: "Halo Basith, tagihan GoPay PayLater kamu sebesar Rp150.000 jatuh tempo tanggal 28 November. Segera lakukan pembayaran agar terhindar dari denda. " +
          "Pembayaran gagal? Coba lagi lewat aplikasi. Jangan berikan PIN atau kode OTP kamu kepada siapa pun, termasuk pihak yang mengatasnamakan GoPay.",
    links: [
      { text: "Bayar Tagihan GoPay", href: "https://gopay.onelink.me/abcd?pid=email" },
      { text: "www.gopay.co.id", href: "https://u1234.ct.sendgrid.net/ls/click?upn=xyz" },
      { text: "Pusat Bantuan", href: "https://www.gojek.com/help/gopay" },
      { text: "Unsubscribe", href: "https://links.gopay-mail.id/unsub?u=1" },
    ] } },
  { name: "Real GoPay bill (DMARC pass)", expect: "safe", input: {
    sender: { name: "GoPay", email: "no-reply@gopay.co.id" }, rawHeaders: H("GoPay <no-reply@gopay.co.id>", PASS, "List-Unsubscribe: <mailto:u@gopay.co.id>\n"),
    text: "Tagihan kamu sudah terbit. Segera bayar sebelum batas waktu. Kami tidak pernah meminta kode OTP.",
    links: [{ text: "Bayar sekarang", href: "https://gopay.onelink.me/x1" }] } },
  { name: "Real GoPay bill from customers.go-pay.co.id (real-inbox case)", expect: "safe", input: {
    sender: { name: "GoPay", email: "no-reply@customers.go-pay.co.id" }, rawHeaders: H("GoPay <no-reply@customers.go-pay.co.id>", PASS),
    subject: "Tagihan GoPay Later kamu",
    text: "Halo, tagihan kamu sudah terbit. Segera bayar sebelum jatuh tempo. Card number: **** 4821. Jangan berikan kode OTP kepada siapa pun.",
    links: [
      { text: "Bayar sekarang", href: "https://email.customers.go-pay.co.id/c/eJxNj0FuwzAMBF-jnmyQlGTZPfRQIP8gKCq2YkcybKFt-vr6mFvXwNYxNfwUOgJYQ2jJGSKXp7Npvz-_fCjcp" + "a".repeat(260) },
      { text: "www.gopay.co.id", href: "https://email.customers.go-pay.co.id/c/xyz" },
    ] } },
  { name: "Unlisted but brand-aligned .co.id domain (tokopedia.co.id, DMARC pass)", expect: "safe", input: {
    sender: { name: "Tokopedia", email: "noreply@mail.tokopedia.co.id" }, rawHeaders: H("Tokopedia <noreply@mail.tokopedia.co.id>", PASS),
    text: "Pesanan kamu sudah dikirim. Segera konfirmasi penerimaan barang.", links: [{ text: "Lihat pesanan", href: "https://mail.tokopedia.co.id/track?id=1" }] } },
  { name: "Look-alike gopay-promo.com with DMARC pass (attacker-owned)", expect: "phishing", input: {
    sender: { name: "GoPay", email: "info@gopay-promo.com" }, rawHeaders: H("GoPay <info@gopay-promo.com>", PASS),
    text: "Selamat anda mendapat cashback. Klaim hadiah sekarang dan masukkan PIN anda.",
    links: [{ text: "Klaim", href: "https://gopay-promo.com/klaim" }] } },
  { name: "Authenticated attacker domain with link-text mismatch", expect: "phishing", input: {
    sender: { name: "Info", email: "info@evil-sender.test" }, rawHeaders: H("Info <info@evil-sender.test>", PASS),
    text: "Login", links: [{ text: "www.paypal.com", href: "https://evil-sender.test/paypal/login" }] } },
  { name: "go-pay.com (unrestricted TLD) still flagged", expect: "phishing", input: {
    sender: { name: "GoPay", email: "cs@go-pay-verify.com" }, rawHeaders: H("GoPay <cs@go-pay-verify.com>", PASS),
    text: "Akun anda diblokir, segera verifikasi akun.", links: [{ text: "Verifikasi", href: "https://go-pay-verify.com/login" }] } },
  { name: "FAKE GoPay bill from Gmail address", expect: "phishing", input: {
    sender: { name: "GoPay Indonesia", email: "gopay.tagihan@gmail.com" }, rawHeaders: H("GoPay Indonesia <gopay.tagihan@gmail.com>", PASS),
    text: "Tagihan anda tertunggak. Segera bayar dalam 24 jam dan masukkan kode OTP untuk verifikasi akun.",
    links: [{ text: "Bayar Tagihan GoPay", href: "https://gopay-tagihan.test/bayar" }] } },
  { name: "FAKE GoPay with spoofed domain (DMARC fail)", expect: "phishing", input: {
    sender: { name: "GoPay", email: "no-reply@gopay.co.id" }, rawHeaders: H("GoPay <no-reply@gopay.co.id>", FAIL),
    text: "Akun anda diblokir. Segera verifikasi akun dan masukkan PIN anda.",
    links: [{ text: "Verifikasi", href: "https://gopay-verify.test/login" }] } },
  { name: "Lecturer sends PDF", expect: "safe", input: {
    sender: { name: "Dosen", email: "dosen@kampus.ac.id" }, rawHeaders: H("Dosen <dosen@kampus.ac.id>", PASS),
    text: "Terlampir materi minggu ini.", links: [], attachments: ["Materi_Minggu_5.pdf"] } },
];

let pass = 0;
for (const c of cases) {
  const r = analyze({ ...c.input, settings: { strict: true } });
  const ok = r.level === c.expect;
  if (ok) pass++;
  console.log(`${ok ? "\u2714" : "\u2718"} [${c.expect.padEnd(10)} \u2192 ${r.level.padEnd(10)} ${String(r.score).padStart(3)}] ${c.name}`);
  if (!ok || process.argv.includes("-v")) r.findings.forEach((f) => console.log(`      ${f.severity.padEnd(8)} +${f.points}  ${f.message}`));
}
console.log(`\n${pass}/${cases.length} passed`);
process.exit(pass === cases.length ? 0 : 1);
