# 🚀 AuthHunt — Quick Start Guide

> **AuthHunt** is an enterprise-grade admin panel discovery & security reconnaissance tool. It runs entirely on your local machine with a powerful Node.js scanning engine — no cloud dependency, no timeouts, no restrictions.

---

## 📋 Prerequisites

- [Node.js](https://nodejs.org/) v18+ installed
- A `.env` file in the project root with your API key (already configured):
  ```
  OPENROUTER_API_KEY=sk-or-v1-xxxx...
  ```
  > **Note:** AI features use **Pollinations.ai** (free, no key needed) as the primary provider, with OpenRouter as fallback. The scanner works even without an API key.

---

## 🛠️ Installation

**1. Install frontend dependencies:**
```bash
npm install
```

**2. Install server dependencies:**
```bash
cd server
npm install
cd ..
```

---

## 🏃 How to Run

Start both the frontend and the scanning engine with one command:

```bash
npm run dev
```

This launches:
| Service | Port | Description |
|---------|------|-------------|
| **Frontend** (Vite + React) | `8080` | The scanning dashboard UI |
| **Scanning Engine** (Node.js/Express) | `3000` | All scanning, fingerprinting, and attack modules |

Open **http://localhost:8080** in your browser to start scanning.

---

## 🔬 Scanning Pipeline

When you enter a target domain, AuthHunt runs a **6-phase pipeline**:

```
Phase 1 → Technology Fingerprinting    (~1s)
Phase 2 → Baseline Establishment       (~1s)
Phase 3 → AI Wordlist Generation       (~5-15s)
Phase 4 → Admin Path Scanning          (varies)
Phase 5 → Sensitive File Discovery     (~4-10s)
Phase 6 → Deep Intelligence Mining     (~1s)
Phase 7 → AI-Powered Analysis          (~5-10s)
```

### Scan Modes
- **🛡 Admin Panels Only** — Focuses on admin/login path discovery
- **📁 Sensitive Files Only** — Scans for exposed configs, backups, credentials
- **🔀 Full Reconnaissance** — Runs everything (recommended)

---

## 🧬 Technology Fingerprinting

The fingerprinting engine uses **multi-signal evidence-based detection** across HTTP headers, HTML content, cookies, and JavaScript patterns. It identifies:

| Category | Technologies Detected |
|----------|----------------------|
| **Web Servers** | Nginx, Apache, IIS, LiteSpeed, Tomcat, Caddy |
| **CMS** | WordPress, Joomla, Drupal, Magento, Shopify, Wix, Squarespace, Ghost, PrestaShop |
| **Frameworks** | Laravel, Django, Spring Boot, Rails, Next.js, Nuxt.js, Angular, Vue.js, React, Gatsby, Strapi, Express.js |
| **Languages** | PHP, ASP.NET, Node.js |
| **WAF/CDN** | Cloudflare, Akamai, AWS WAF, Sucuri |
| **Panels** | cPanel, Plesk |

Each detection requires **2+ evidence signals** (for CMS) before triggering, preventing false positives. Confidence scores are evidence-weighted.

---

## 🧰 Modules

### 🔍 Scanner (Main Dashboard)
The primary scanning module. Enter a domain, pick a scan mode, and AuthHunt will:
- Fingerprint the technology stack
- Establish a baseline to detect soft-404s
- Generate a technology-aware wordlist using AI
- Scan paths with full redirect chain resolution (up to 6 hops)
- Detect WAFs (Cloudflare, Akamai, AWS, Sucuri, Imperva, ModSecurity, Wordfence, F5)
- Validate results with multi-step confidence scoring
- Scan 187+ sensitive file paths (`.env`, `.git/config`, backups, SQL dumps, etc.)
- Mine JavaScript files for hidden API endpoints
- Generate an AI-powered security analysis report

### ⚔️ Login Intruder
Works like **Burp Suite Intruder** — brute-force login forms with:
- Auto-detection of login forms (username/password fields, CSRF tokens)
- AI-generated context-aware wordlists (target-specific passwords)
- Baseline comparison to detect successful logins
- User-Agent rotation and IP spoofing headers
- Batch execution with rate-limiting protection
- Support for both form-urlencoded and JSON API endpoints

### 🚫 403 Bypasser
Tests **70+ bypass techniques** against forbidden endpoints:
- HTTP method switching (GET, POST, PUT, PATCH, HEAD, OPTIONS, TRACE)
- Path manipulation (`/admin/./`, `/admin..;/`, `/%2e/admin`)
- Header injection (X-Forwarded-For, X-Original-URL, X-Rewrite-URL)
- URL encoding tricks (double encode, unicode, overlong UTF-8)
- User-Agent spoofing (Googlebot, mobile, curl)
- Protocol switching (HTTP/1.0, HTTP/2)

### 🕵️ Deep Intel
Mines intelligence from JavaScript files and HTML:
- Extracts API endpoints from JS files (fetch, axios, XHR patterns)
- Discovers React/Vue/Angular routes
- Finds hidden paths in HTML comments
- Generates backup file variants (`.bak`, `.old`, `.sql.gz`)
- Creates config file probes (226+ variants)

---

## 🌐 Network Resilience

The scanning engine includes several reliability features:

- **HTTPS → HTTP auto-fallback:** If a target doesn't support HTTPS, all modules automatically retry over HTTP
- **Aggressive timeouts:** 4-8 second timeouts per request prevent hanging
- **Socket leak prevention:** All response bodies are consumed to prevent TCP connection pool exhaustion
- **Abort guard on fallback:** Timeout errors don't trigger unnecessary HTTP retries
- **Batch concurrency:** Sensitive files scan in batches of 40 for speed
- **WAF-aware scanning:** Detects rate limiting and adjusts behavior

---

## 📁 Project Structure

```
AuthHunt/
├── src/                          # React frontend
│   ├── hooks/useScan.ts          # Scan pipeline orchestrator
│   ├── store/settings.ts         # User settings (Zustand)
│   └── ...
├── server/                       # Node.js scanning engine
│   └── src/
│       ├── index.ts              # Express server entry point
│       ├── ai-provider.ts        # Multi-provider AI (Pollinations → OpenRouter)
│       └── functions/
│           ├── fingerprint-tech.ts      # Technology fingerprinting
│           ├── establish-baseline.ts    # Soft-404 baseline detection
│           ├── generate-wordlist.ts     # AI-powered wordlist generation
│           ├── scan-paths.ts            # Admin path scanner with redirect chain
│           ├── scan-sensitive-files.ts  # 187+ sensitive file probes
│           ├── deep-intel.ts            # JS mining & intel gathering
│           ├── analyze-results.ts       # AI security analysis
│           ├── login-intruder.ts        # Login brute-force module
│           └── bypass-403.ts            # 70+ bypass techniques
├── .env                          # API keys (OPENROUTER_API_KEY)
└── package.json                  # Scripts: dev, build, api
```

---

## ⚠️ Disclaimer

AuthHunt is a **penetration testing tool** intended for authorized security testing only. Always ensure you have proper authorization before scanning any target. Unauthorized scanning may violate laws and regulations.

---

Happy Hunting! 🕵️‍♂️
