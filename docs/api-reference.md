# API Reference

In local development, Vite proxies `/api/<endpoint>` (`:8080`) to
`http://localhost:5000/functions/v1/<endpoint>`. In Vercel production, requests go
directly to `/api/<endpoint>`. All endpoints support CORS preflight (`OPTIONS`).

---

## Health & Model Providers

### `GET` / `POST /api/ai-health`
Reports configured provider availability (`gemini`, `groq`, `nvidia`).

**Optional `POST` body**
```json
{
  "apiKeys": {
    "geminiApiKey": "optional-override",
    "groqApiKey": "optional-override",
    "nvidiaApiKey": "optional-override"
  }
}
```

---

## 7-Phase Discovery Endpoints

### `POST /api/fingerprint-tech`
Detects technologies, CMS/framework stack, `robots.txt` hints, and working HTTP/HTTPS scheme.

- **Body**: `{ "domain": "example.com" }`
- **Response**: `{ "fingerprint", "adaptiveWordlist", "robotsHints", "protocol", "finalUrl", "html" }`

### `POST /api/establish-baseline`
Probes random non-existent paths to measure soft-404s and catch-all redirects.

- **Body**: `{ "domain": "example.com" }`
- **Response**: `{ "baseline", "isConsistent", "samplesChecked", "consistencyRate", "patterns", "redirectBehavior" }`

### `POST /api/generate-wordlist`
Combines stack wordlists with optional model suggestions and entropy deduplication.

- **Body**:
  ```json
  {
    "domain": "example.com",
    "techFingerprint": {},
    "apiKeys": {}
  }
  ```
- **Response**: `{ "highProbability", "mediumProbability", "lowProbability", "experimentalProbability", "totalPaths", "tiers", "detectedTechnologies", "reasoning", "generationMethod", "stopCondition", "ai" }`

### `POST /api/scan-paths`
Scans normalized candidate paths in batches against the calibrated baseline.

- **Body**: `{ "domain": "example.com", "paths": ["/admin"], "baseline": {}, "source": "ai", "scanMode": "both" }`
- **Response**: `{ "results", "validatedCount", "filteredCount", "wafCount", "networkErrorCount" }`

### `POST /api/deep-intel`
Extracts routes, API endpoints, script references, sitemap/robots entries, and backup/config filenames.

- **Body**: `{ "domain": "example.com", "html": "...", "validatedPaths": ["/admin"] }`
- **Response**: `{ "internalLinks", "robotsPaths", "sitemapPaths", "extractedEndpoints", "apiRoutes", "hiddenPaths", "discoveredPaths", "adminCandidates", "fileCandidates", "backupVariants", "configVariants", "recursiveExpansions", "stats" }`

### `POST /api/scan-sensitive-files` *(SSE Stream)*
Streams live per-path exposure verification for sensitive files and archives.

- **Body**: `{ "domain": "example.com", "customPaths": [], "additionalPaths": [], "discoveredPaths": [] }`
- **Response (`text/event-stream`)**:
  - `progress`: `{ "phase", "message", ... }`
  - `complete`: `{ "results", "origin", "scannedCount", "totalPaths", "foundCount", "summary", "criticalCount", "highCount" }`
  - `error`: `{ "error": "..." }`

### `POST /api/analyze-results`
Produces validated severity summaries and remediation priorities.

- **Body**: `{ "domain", "results", "wordlist", "baseline", "techFingerprint", "sensitiveFiles", "deepIntel", "apiKeys", "scanStats" }`
- **Response**: Risk rating, summary, recommendations, validated URLs, and `ai` metadata block.

---

## Active Assessment Endpoints

### `POST /api/bypass-403` *(SSE Stream)*
Tests HTTP access-control bypass vectors against a restricted path.

- **Body**:
  ```json
  {
    "domain": "example.com",
    "targetPath": "/admin",
    "originalStatus": 403,
    "mode": "balanced",
    "concurrency": 24,
    "timeoutMs": 5000,
    "deadlineMs": 45000
  }
  ```
- **Modes**: `fast`, `balanced`, `deep`
- **Response (`text/event-stream`)**: Progress events, confirmed bypass hits, and final statistics (`totalTested`, `successCount`, `highConfidence`, `falsePositivesFiltered`, `reverified`, `categories`).

### `POST /api/login-intruder` *(SSE Stream)*
Executes automated login testing with auto-detected forms/CSRF/JSON endpoints and lockout safeguards.

- **Body**:
  ```json
  {
    "targetUrl": "https://example.com/login",
    "attackMode": "sniper",
    "username": "admin",
    "payloadMode": "passwords",
    "payloads": ["password", "admin123"],
    "concurrency": 4,
    "delayMs": 150,
    "adaptiveThrottle": true,
    "maxRequests": 2000,
    "deadlineMs": 180000
  }
  ```
- **Attack modes**: `sniper`, `pitchfork`, `cluster-bomb`, `credential-stuffing`, `spray`
- **Response (`text/event-stream`)**: Per-attempt telemetry plus `complete` containing `{ "results", "stats", "stopReason" }` (`confirmedMatchCount`, `lockoutDetected`, `timingEnumerationSuspected`).

### `POST /api/advanced-engine` *(Plain-Text Stream)*
Streams live line-delimited diagnostics from any of the 13 calibrated modules.

- **Body**: `{ "targetUrl": "https://example.com", "featureId": "fuzzer", "options": { "path": "/admin" } }`
- **Supported `featureId` values**: `fuzzer`, `403-engine`, `csrf`, `waf`, `nessus`, `timestamp`, `cookie`, `cms`, `rate-limit`, `captcha`, `jwt`, `logger`, `injection`
- **Response (`text/plain; charset=utf-8`)**: Live line-buffered findings (`[HIGH]`, `[MEDIUM]`, `[LOW]`, `[INFO]`) and execution telemetry.

### `POST /api/advanced-ai`
Provides optional adaptive payload hints (`action: "hints"`) or grounded CWE triage (`action: "triage"`) for Advanced Engine output.

- **Body**: `{ "action": "hints" | "triage", "module": "...", "targetUrl": "https://example.com", "payload": {}, "apiKeys": {} }`
- **Response**: JSON hints or sanitized triage findings with provider metadata.
