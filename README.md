# AuthHunt

**Baseline-calibrated web reconnaissance, 403 bypass verification, login auditing, and active vulnerability probing.**

AuthHunt maps exposed administration interfaces, configuration leaks, and access-control bypasses against real server baselines rather than naive HTTP 200 status checks. Built with React, TypeScript, Express 5, and Vercel Serverless adapters, it runs locally out of the box and deploys directly as a full-stack application.

> **Authorized testing only.** AuthHunt sends active HTTP probes, override headers, authentication attempts, and injection payloads. Run it only against systems you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).

---

## Workbench Views

| Scanner & 7-Phase Discovery | 403 Access-Control Bypasser |
| :---: | :---: |
| ![Scanner Workbench](docs/screenshots/scanner-workbench.png) | ![403 Bypasser](docs/screenshots/bypass-workbench.png) |
| **Login Intruder (5 Attack Modes)** | **Advanced Security Engine (13 Modules)** |
| ![Login Intruder](docs/screenshots/intruder-workbench.png) | ![Advanced Security Engine](docs/screenshots/advanced-engine.png) |

<details>
<summary>Settings & Appearance Palettes (Ember Slate, Cobalt Glass, Graphite Noir)</summary>

![Settings and Appearance Palettes](docs/screenshots/settings-palettes.png)

</details>

---

## Capabilities

- **7-Phase Discovery Scanner** — Fingerprints servers/frameworks and `robots.txt` hints, calibrates multi-probe soft-404 and catch-all redirect baselines, builds four-tier entropy-filtered wordlists, scans admin endpoints in parallel batches, crawls HTML/JS/sitemaps for routes and backup variants, streams live sensitive-file validation over SSE, and exports findings to multi-page PDF and JSON reports.
- **403 Bypasser** — Tests path normalization quirks, HTTP method overrides, Unicode/deep encoding, IIS Alternate Data Streams, IP/Host/URL override headers, header smuggling/duplication, and User-Agent spoofing across Fast, Balanced, and Deep profiles—filtering results against homepage, 404, and login baselines with stability re-verification.
- **Login Intruder** — Supports Sniper, Pitchfork, Cluster Bomb, Credential Stuffing, and Password Spray modes with HTML/CSRF/JSON endpoint auto-detection, median length & standard-deviation outlier matching, lockout circuit breakers, automatic replay confirmation, adaptive `429` throttling, timing enumeration checks, and cURL/CSV export.
- **Advanced Security Engine** — 13 time-bounded modules streaming live probe logs over plain-text HTTP streams: Deep URL Fuzzer, 403/401 Heuristic Engine, CSRF Token Tracker, WAF Detection & Bypass, Modular Scan Loader, Timestamp Injector, Cookie & Auth Fetcher, CMS Deep Scanner, 429 Rate-Limit Bypasser, CAPTCHA Detection, DPoP/JWT/OAuth Detector, Event Logger, and SQLi & File Disclosure (`injection`).
- **Deterministic Core with Optional Models** — Optional Google Gemini (`gemini-3.6-flash` default), Groq, and NVIDIA NIM keys enrich wordlist generation and report wording through strict JSON schemas and a deterministic CWE guardrail layer (`server/src/lib/ai-triage.ts`). Models never fabricate URLs or override severity classifications, and the entire scanner works with zero keys configured.
- **Desktop-Style Material UI** — Three visual palettes (**Ember Slate**, **Cobalt Glass**, **Graphite Noir**) with Light/Dark/System themes, toggleable backdrop translucency, bounded terminal logs, and PDF/JSON reporting.

---

## Quick Start

```bash
# 1. Install frontend and backend dependencies
npm install
npm --prefix server install

# 2. Create local environment file (optional API keys)
cp .env.example .env

# 3. Run Vite UI (:8080) + Express API (:5000)
npm run dev
```

Open `http://localhost:8080`. Vite automatically forwards `/api/*` requests to `http://localhost:5000/functions/v1/*`.

For Windows build notes, endpoint verification, and troubleshooting, read [QUICKSTART.md](QUICKSTART.md).

---

## Configuration

| Variable | Required | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `PORT` | No | `5000` | Express API listening port (`server/src/index.ts`) |
| `GEMINI_API_KEY` | No | — | Google Gemini API key (primary provider in model cascade) |
| `GROQ_API_KEY` | No | — | Groq API key (second fallback provider) |
| `NVIDIA_API_KEY` | No | — | NVIDIA NIM API key (final fallback provider) |
| `GEMINI_MODEL` | No | `gemini-3.6-flash` | Override Gemini model name |
| `GROQ_MODEL` | No | `llama-3.3-70b-versatile` | Override Groq model name |
| `NVIDIA_MODEL` | No | — | Override NVIDIA NIM model name |
| `VITE_SUPABASE_URL` | No | — | Optional Supabase URL for persisted scan history |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | No | — | Optional Supabase anonymous key for scan history |

Server keys go in `.env` (gitignored). Keys entered in **Settings -> Model providers** remain in browser `localStorage` and are sent only to your configured `/api/*` backend for that request.

---

## Repository Structure

```text
Authunt/
├── api/                    # Vercel serverless route wrappers (maxDuration: 60)
├── docs/                   # Architecture, modules, API reference, deployment, screenshots
├── public/                 # Static frontend assets
├── scripts/                # E2E harnesses, smoke checks (scripts/smoke), legacy helpers
├── server/
│   ├── src/
│   │   ├── advanced/       # 13 calibrated active security modules + shared utilities
│   │   ├── functions/      # Core Express/Fetch API handlers (12 routes)
│   │   ├── lib/            # Wordlists, grounded CWE triage rules
│   │   ├── ai-provider.ts  # Gemini -> Groq -> NVIDIA cascade, cache & circuit breaker
│   │   └── index.ts        # Express 5 server loader and streaming bridge
│   └── package.json
├── src/
│   ├── components/         # Workbench panels (Scanner, Bypass, Intruder, Advanced, Reports)
│   ├── hooks/              # 7-phase scan state machine & bounded terminal streaming
│   ├── lib/                # API client, PDF/JSON exporters, optional Supabase history
│   ├── pages/              # Main workspace controller & Settings
│   ├── store/              # Persisted Zustand settings store
│   └── test/               # Vitest unit/UI/PDF regression suite
├── supabase/               # Legacy Deno edge functions & database migrations
├── backup/                 # Local restore scripts and documented change sets
└── .github/                # CI workflow, PR template, and issue templates
```

---

## Documentation

- [Quick Start Guide](QUICKSTART.md) — First-run setup, port wiring, and Windows `esbuild` build notes
- [Architecture Overview](docs/architecture.md) — Request routing, baseline calibration, model cascade, and UI material tokens
- [Scanner & Engine Modules](docs/modules.md) — Detailed behavior of all 7 scan phases, 403 vectors, 5 intruder modes, and 13 engine checks
- [API Reference](docs/api-reference.md) — Request payloads, JSON schemas, and SSE stream events for all 12 endpoints
- [Deployment Guide](docs/deployment.md) — Local production preview, Vercel deployment, and optional Supabase persistence
- [Test & Verification Scripts](scripts/README.md) — Unit tests, offline E2E harnesses, and live backend smoke checks

---

## Verification

```bash
npx tsc -p tsconfig.app.json --noEmit
npm test
npm run build
```

---

## License

Released under the [MIT License](LICENSE). Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).
