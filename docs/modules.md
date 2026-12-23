# Scanner & Engine Modules

This reference covers every assessment workflow inside AuthHunt v4.1.

---

## 1. Seven-Phase Discovery Scanner

`useScan.ts` coordinates seven sequential stages when targeting a domain in
**Admin**, **Files**, or **Both** mode:

| Phase | Endpoint | Purpose |
| :--- | :--- | :--- |
| 1. Tech fingerprint | `fingerprint-tech` | Inspects homepage headers, cookies, HTML tags, frameworks, CMS markers, and `robots.txt` `Disallow` paths. |
| 2. Baseline calibration | `establish-baseline` | Sends randomized nonexistent probes (`manual` redirects) to capture soft-404 tokens, body hashes, and catch-all auth redirects. |
| 3. Wordlist synthesis | `generate-wordlist` | Combines detected stack wordlists, custom user lists, optional LLM suggestions, and Shannon-entropy filtering (4 tiers). |
| 4. Endpoint probing | `scan-paths` | Scans normalized candidate paths in batches of 30 (`admin` or `both`), collecting HTTP evidence, titles, and `WWW-Authenticate` schemes. |
| 5. Route & JS crawl | `deep-intel` | Parses scripts, links, HTML comments, `robots.txt`, and `sitemap.xml` to extract API/admin routes plus backup/config variants. |
| 6. Sensitive files | `scan-sensitive-files` | Streams per-path checks over SSE for exposed `.env`, Git/SVN metadata, database dumps, archives, keys, and debug endpoints. |
| 7. Risk summary | `analyze-results` | Compiles severity counts, confidence tiers, validated URLs, and remediation priorities into JSON and PDF exports. |

---

## 2. 403 Bypasser

`bypass-403` tests restricted paths across three depth presets (**Fast**,
**Balanced**, **Deep**) and streams matches over SSE:

- **Header Spoofing & Overrides**: `X-Forwarded-For`, `X-Real-IP`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Custom-IP-Authorization`, `Host` overrides, multi-header
  combinations, duplicate header injection, and `Forwarded` smuggling.
- **Path & Parser Normalization**: Trailing slash/dot mutations (`/%2e/`, `/..;/`,
  `/;`), Unicode overlong/normalization tricks, CRLF injection, mid-path
  injections, API version switching, IIS Alternate Data Streams (`::$DATA`), and
  sub-path fuzzing.
- **Method & Protocol Variations**: HTTP verb switching (`POST`, `PUT`, `TRACE`,
  `HEAD`, `OPTIONS`), lowercase/mixed method-case tests, `X-HTTP-Method-Override`,
  absolute-URI request targets (`GET https://host/path`), Content-Negotiation,
  Cache-Busting headers, Range probes, and alternative User-Agents.
- **Verification Pipeline**: Responses matching homepage, 404, or login baselines
  are discarded, and positive hits undergo stability re-verification before being
  tagged High, Medium, or Low confidence.

---

## 3. Login Intruder

`login-intruder` automates credential testing against HTML login forms and JSON
authentication APIs while limiting collateral impact:

| Mode | Behavior | Best For |
| :--- | :--- | :--- |
| **Sniper** | Iterates a single wordlist against one target field using a fixed counterpart. | Single-account password testing or username discovery |
| **Pitchfork** | Pairs Username[i] with Password[i] 1-to-1 down equal-length lists. | Known user-password pairs |
| **Cluster Bomb** | Tests every Username x Password Cartesian product. | Small username & password sets |
| **Credential Stuffing** | Consumes `username:password` combo lists directly. | Credential leak replay validation |
| **Password Spray** | Tests a single candidate password across many usernames per round. | Finding weak shared passwords without tripping per-user lockouts |

Operational safeguards include automatic CSRF token harvesting & refresh, baseline
statistical profiling (median length & standard deviation), automatic replay
verification on candidate hits, adaptive `429` slowdown, account-lockout pattern
detection (circuit breaker), response-timing enumeration heuristics, and CSV/cURL
exports.

---

## 4. Advanced Security Engine (13 Modules)

Each module in `server/src/advanced/` runs inside a strict wall-clock deadline and
streams live findings to the UI terminal via `/api/advanced-engine`.

| Module ID | UI Name | Budget | What It Checks |
| :--- | :--- | :--- | :--- |
| `fuzzer` | Deep URL Fuzzer | 48s | Crawls `robots.txt`, sitemaps, page links, corpus paths, and probes hidden query parameters against random parameter controls (suppressing query-echo reflections). |
| `403-engine` | 403/401 Heuristic Engine | 45s | Focused path-normalization, header-spoofing, and HTTP method checks on a targeted restricted endpoint. |
| `csrf` | CSRF Token Tracker | 45s | Inspects forms, hidden inputs, meta tokens, `SameSite` flags, and verifies whether requests without tokens succeed or cross-origin requests are accepted. |
| `waf` | WAF Detection & Bypass | 45s | Fingerprints WAF signatures (headers, cookies, block pages) across benign vs SQLi/XSS canary probes and tests normalization bypasses. |
| `nessus` | Modular Scan Loader | 40s | Audits sensitive files, server headers, security headers (`CSP`, `HSTS`, `XFO`), and configuration exposure patterns (`sensitive.ts`). |
| `timestamp` | Timestamp Injector | 45s | Tests cache key poisoning, unkeyed query/header reflections, cache-control leaks, and HTTP request smuggling/desync indicators (`cache.ts`). |
| `cookie` | Cookie & Auth Fetcher | 20s | Audits `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`, domain scope, sensitive session naming) (`cookies.ts`). |
| `cms` | CMS Deep Scanner | 45s | Requires structural proof for WordPress, Drupal, Joomla, Laravel, GraphQL introspection, and actuator/debug endpoints (`cms.ts`). |
| `rate-limit` | 429 Rate-Limit Bypasser | 45s | Probes burst rate limits (`ratelimit.ts`) and tests whether client-IP headers (`X-Forwarded-For`, etc.) reset rate counters. |
| `captcha` | CAPTCHA Detection | 45s | Detects CAPTCHA providers, tests token replay, empty-submission handling, and header spoofing (`captcha.ts`). |
| `jwt` | DPoP/JWT/OAuth Detector | 45s | Extracts JWTs, inspects `alg=none`, weak claims/expirations, JWKS exposure, OAuth `redirect_uri` / state patterns, and DPoP headers (`jwt.ts`). |
| `logger` | Event Logger | 45s | Probes allowed HTTP methods (`OPTIONS`, `PUT`, `DELETE`, `TRACE`) and CORS reflection / wildcard credentials misconfigurations (`logger.ts`). |
| `injection` | SQLi & File Disclosure | 45s | Runs baseline-calibrated error-based, boolean-differential, time-differential SQL probes, and path traversal checks (`injection.ts`). |
