# 🛡️ PhishGuard for Gmail

**A Chrome extension that detects phishing emails inside Gmail and warns you before you click.**

Every email you open is labelled **Phishing**, **Suspicious** or **Safe**, with a 0–100 risk score and the exact reasons. Built as a Network Security final project, with a focus on phishing that targets Indonesian users (local banks, e-wallets, marketplaces and Indonesian-language lures).

🌐 **Try it online:** https://freezz31.github.io/phishguard-for-gmail/ (paste any email and get a verdict, no install needed)

![Phishing detected](docs/screenshots/phishing.png)

---

## ✨ Features

| | Feature | What it does |
|---|---|---|
| 🚦 | **Three-level verdict** | Phishing / Suspicious / Safe, a risk score and a severity tag on every reason |
| 🔐 | **Header authentication** | Reads SPF, DKIM and DMARC from Gmail's "Show original" |
| 🎭 | **Look-alike domain detection** | `paypa1`, Cyrillic letters, punycode and typosquats like `tokopedla.com` |
| 🔗 | **Link guard** | Risky links are outlined, and clicking them opens a warning dialog first |
| 📎 | **Attachment checks** | `invoice.pdf.exe`, HTML files, macro documents, password-protected archives |
| ↪️ | **Forwarded-email check** | Judges the *original* sender inside a forwarded message |
| 🔔 | **Notifications** | Banner in the email, toast in Gmail and a desktop notification |
| ⚙️ | **Settings popup** | Strict mode, per-level alerts, trusted domains, statistics, recent scans |
| ✅ | **Low false alarms** | Recognises official brand domains, email click-trackers and safety advice ("jangan berikan PIN") |

## 📸 Screenshots

| Safe | Suspicious |
|---|---|
| ![Safe](docs/screenshots/safe.png) | ![Suspicious](docs/screenshots/suspicious.png) |

| Link guard | Forwarded phishing | Popup |
|---|---|---|
| ![Link guard](docs/screenshots/link-guard.png) | ![Forwarded](docs/screenshots/forwarded.png) | ![Popup](docs/screenshots/popup.png) |

## 🚀 Installation

1. Download or clone this repository.
2. Open `chrome://extensions` and switch on **Developer mode**.
3. Click **Load unpacked** and select the folder that contains `manifest.json`.
4. Refresh Gmail and open any email.

Works in Chrome, Edge, Brave and other Chromium-based browsers.

## ⚙️ How it works

![Workflow](docs/screenshots/workflow.png)

1. **Detect** that an email has been opened.
2. **Extract** the sender, subject, body, links and attachments.
3. **Authenticate** using the SPF / DKIM / DMARC headers.
4. **Analyze** with six detection layers: authentication, sender, links, attachments, content and Gmail's own warning.
5. **Score** from 0 to 100. In strict mode (the default), **≥ 50 = Phishing**, **20–49 = Suspicious**, **< 20 = Safe**. Critical findings escalate the verdict.
6. **Notify** with a banner, a toast and a desktop notification.
7. **Decide**: the user reads the reasons and chooses what to do.

![Architecture](docs/screenshots/architecture.png)

## 📁 Project structure

```
├── manifest.json        # Manifest V3 configuration
├── popup.html / .js     # Settings, trusted domains, statistics
├── src/
│   ├── page-ik.js       # Runs in Gmail's page context (account key for "Show original")
│   ├── content.js       # Extracts emails, fetches headers, draws banner/toast/link guard
│   ├── analyzer.js      # Scoring engine (no DOM, unit-tested in Node)
│   ├── rules.js         # Brands, domains, TLDs, shorteners, keywords (EN + ID)
│   ├── background.js    # Desktop notifications, badge, statistics
│   └── ui.css           # Styles
├── icons/
├── tests/run-tests.js   # 28 email scenarios
└── docs/                # Screenshots and the final report
```

## 🧪 Testing

```bash
node tests/run-tests.js      # add -v to print every finding
# or
npm test
```

Current result: **28 / 28 passed** (14 phishing, 4 suspicious, 10 safe).
All phishing links in the tests use reserved addresses (`.test` domains and `192.0.2.x`), so they can't open real websites.

## 🔒 Privacy

Everything runs locally in your browser. No email content is sent to any server. The only network request goes to Gmail itself, to read the message headers.

## ⚠️ Limitations

- Gmail's internal HTML class names are not a public API, so a Gmail redesign may break extraction.
- Domain age and URL reputation are not checked yet.
- Gmail on desktop Chromium only.
- Rule-based detection: it can miss new attack styles or flag unusual legitimate mail.

## 👥 Team

| Name | Student ID | Role |
|---|---|---|
| [Full Name] | [Student ID] | Leader, Fullstack |
| [Full Name] | [Student ID] | Developer |
| [Full Name] | [Student ID] | Tester, Documentation |

Network Security — Final Exam Project, 2026.

## 📄 License

[MIT](LICENSE)
