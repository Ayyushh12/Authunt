# Architecture Overview

AuthHunt separates its React desktop-style client from an adapter-agnostic HTTP
handler layer so identical TypeScript scanning logic runs under local Express 5
and Vercel Serverless Functions.

## High-Level Flow

```text
Browser UI (React 18 + Zustand + Tailwind CSS)
  │
  ├── POST /api/<route>  (JSON / SSE / text/plain stream)
  │
  ▼
Vite Dev Proxy (:8080 -> http://localhost:5000/functions/v1/<route>)
  or Vercel Rewrite (/api/(.*) -> /api/<route>.ts)
  │
  ▼
Handler Layer (server/src/functions/*.ts)
  ├── Deterministic HTTP & HTML/TLS Engine
  │     ├── Technology & robots.txt fingerprinting
  │     ├── Multi-probe soft-404 & catch-all baselines
  │     ├── Shannon-entropy wordlist deduplication
  │     ├── 403 vector generation + control verification
  │     ├── Login Intruder stats, replay & lockout guards
  │     └── 13 Advanced Engine modules (server/src/advanced/*.ts)
  │
  └── Optional Model Cascade (server/src/ai-provider.ts)
        ├── Google Gemini (gemini-3.6-flash default)
        ├── Groq (llama-3.3-70b-versatile default)
        ├── NVIDIA NIM fallback
        └── Strict JSON schema validation + 10-minute response cache
```

## Runtime Environments

### Local Development
1. `server/src/index.ts` binds Express 5 on `process.env.PORT || 5000`.
2. At startup, it loads every module under `server/src/functions/` and converts
   Node `IncomingMessage` objects into standard Web `Request` objects so handlers
   use Fetch API primitives (`new Response(stream)`).
3. Streaming responses (`text/event-stream` and `text/plain`) flush chunk-by-chunk
   without response buffering and abort cleanly if the client disconnects.
4. `vite.config.ts` serves the frontend on port `8080` and proxies `/api/*`
   to `http://localhost:5000/functions/v1/*`.

### Production (Vercel)
`vercel.json` routes `/api/(.*)` to serverless handlers inside `api/`. Each
wrapper sets `maxDuration: 60` and delegates directly to the shared handler in
`server/src/functions/`. Unmatched routes fall back to `index.html`.

## False-Positive Control Model

Traditional path scanners trust HTTP status codes (`200`, `401`, `403`). Modern
SPAs, reverse proxies, and WAFs routinely return `200 OK` HTML shells or `302`
redirects to `/` for arbitrary paths. AuthHunt defends against this at every
layer:

1. **Multi-probe calibration (`establish-baseline.ts`)**: Probes randomized
   non-existent paths across manual redirect chains to record first-hop status,
   final status, body SHA hash (first 5 KB), `<title>`, body token signatures,
   and catch-all login redirects.
2. **Evidence scoring (`scan-paths.ts`, `scan-sensitive-files.ts`)**: Matches
   candidate paths against baseline hashes and requires positive content signals
   (for example, SQL dump headers, `.env` `KEY=VALUE` assignments, PHP/form login
   markers, or `WWW-Authenticate` schemes) before reporting a hit.
3. **Control probes & replay confirmation (`bypass-403.ts`, `login-intruder.ts`)**:
   403 bypasses are filtered against homepage, 404, and login page fingerprints
   before passing stability re-verification. Intruder candidates exceeding
   length standard deviations or keyword signals are automatically replayed to
   confirm reproducibility.

## Grounded Language Model Architecture

Optional model integration sits behind `server/src/ai-provider.ts` and
`server/src/lib/ai-triage.ts`:

- **Cascade & Circuit Breaker**: Tries Gemini first, then Groq, then NVIDIA NIM
  using explicit provider API keys (request body or `.env`). Providers hitting
  HTTP 429 or repeated failures enter temporary cooldown.
- **Structured Decoding**: Enforces JSON schema outputs with compatibility fallback
  for providers lacking strict schema enforcement.
- **No Unfounded Claims (`ai-triage.ts`)**: The triage layer locks vulnerability
  classifications to `MODULE_CWE` (`CWE-425`, `CWE-284`, `CWE-352`, `CWE-89`,
  etc.) and strips findings that lack real evidence from the HTTP engine. When no
  keys exist or remote providers fail, deterministic template outputs complete
  the scan without interruption.

## Client UI & State Architecture

- **State & Persistence**: `src/hooks/useScan.ts` manages the 7-phase state
  machine and bounds terminal logs cleanly for long engagements. `src/store/settings.ts`
  persists concurrency, protocol preference, WAF auto-throttle, palette
  (`windows` -> Ember Slate, `apple` -> Cobalt Glass, `monochrome` -> Graphite
  Noir), and optional keys in `localStorage`.
- **Styling Tokens**: Custom CSS variables control charcoal/translucent layered
  chrome, backdrop blur (`transparencyEffects`), Light/Dark/System contrast, and
  accent switches (`#FF6633`, `#0A84FF`, `#34C759`/`#30D158`).
- **Reporting (`src/lib/pdfExport.ts`)**: Generates crisp vector multi-page PDF
  assessments using `jsPDF` alongside structured JSON downloads.
