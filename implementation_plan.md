# AuthHunt — Full Fix & Production-Ready Implementation Plan

## Problem Summary

AuthHunt is a security reconnaissance platform with a React frontend + Express backend. Currently it has **multiple critical issues** preventing it from working in production:

1. **Broken AI providers** — NVIDIA NIM requires an API key (not free), Pollinations endpoints are unreliable
2. **Duplicate/dead backends** — Two backend directories (`server/` and `backend/`), the `backend/` one imports from paths that don't exist
3. **Hardcoded localhost API** — Frontend hardcodes `http://localhost:5000` making deployment impossible
4. **No database** — Appwrite is configured but unused beyond a ping; no scan history persistence
5. **Deployment architecture** — No strategy for production hosting

---

## Hosting Decision: Vercel Unified Deployment

> [!IMPORTANT]
> **Recommendation: Host BOTH frontend and backend on Vercel** using Vercel Serverless Functions.

### Why Vercel (not Railway/Render standalone)?

| Factor | Vercel (Both) | Railway/Render (Separate) |
|--------|--------------|---------------------------|
| Cost | **Free tier** (100GB bandwidth, 100hr serverless) | Free tier limited (Railway: $5 credit/mo) |
| CORS | **No CORS needed** — same origin | Cross-origin issues, extra config |
| Deployment | **Single `git push`** | Two separate deploys to manage |
| Cold starts | ~250ms (acceptable) | Railway: always-on but burns credits |
| Node.js APIs | ✅ Full Node.js runtime in serverless | ✅ Full Node.js |
| Raw sockets (`http`/`https`) | ✅ Supported in Vercel serverless | ✅ Supported |

The server functions use Node.js `http`/`https` modules for raw socket connections (403 bypass, advanced engine). These **work in Vercel serverless** with the Node.js runtime. The 60-second function timeout is sufficient for all scan operations since they process in batches.

---

## AI Provider Strategy

> [!IMPORTANT]
> Replace broken providers with **working free AI models**.

### New Provider Cascade (Priority Order):

| Priority | Provider | Model | Free Tier | Latency | Why |
|----------|----------|-------|-----------|---------|-----|
| 1 | **Google Gemini** | `gemini-2.0-flash` | 15 RPM / 1M tokens/day | ~1-2s | Best free model, huge context, fast |
| 2 | **Groq** | `llama-3.1-70b-versatile` | 30 RPM / 14.4K tokens/min | ~0.5s | Fastest inference, good quality |
| 3 | **OpenRouter** | `google/gemini-2.0-flash-001` | With API key only | ~2s | Existing key works as fallback |
| 4 | **Pollinations** | `openai` | Unlimited, no key | ~3-5s | Last resort, always available |

### Implementation:
- Google Gemini: Direct API via `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent`
- User provides their own free Gemini API key (free at `aistudio.google.com`)
- Groq: Direct API via `https://api.groq.com/openai/v1/chat/completions` (free key at `console.groq.com`)
- Falls back through the cascade automatically

---

## Database Strategy

> [!IMPORTANT]
> Use **Supabase Free Tier** — already partially configured in the project.

### Why Supabase:
- Already has project ID and keys in `.env.temp`
- PostgreSQL database with 500MB storage (free)
- Built-in auth, real-time, and REST API
- Direct integration with Vercel

### Database Schema (New Tables):

```sql
-- Scan history
CREATE TABLE scan_history (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  domain TEXT NOT NULL,
  scan_mode TEXT NOT NULL DEFAULT 'both',
  status TEXT NOT NULL DEFAULT 'pending',
  risk_level TEXT,
  confidence_score INTEGER,
  found_paths INTEGER DEFAULT 0,
  sensitive_files INTEGER DEFAULT 0,
  tech_stack JSONB,
  analysis JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  duration_ms INTEGER
);

-- Bypass results
CREATE TABLE bypass_results (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  scan_id UUID REFERENCES scan_history(id),
  domain TEXT NOT NULL,
  target_path TEXT NOT NULL,
  results JSONB,
  stats JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
```

---

## Proposed Changes

### Phase 1: Backend Consolidation & Vercel API Routes

#### [DELETE] [backend/](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/backend)
Remove the dead `backend/` directory entirely. It imports from `./api/` which doesn't exist and duplicates the working `server/src/functions/`.

---

#### [NEW] `api/fingerprint-tech.ts` (Vercel serverless function)
#### [NEW] `api/establish-baseline.ts`
#### [NEW] `api/generate-wordlist.ts`
#### [NEW] `api/scan-paths.ts`
#### [NEW] `api/scan-sensitive-files.ts`
#### [NEW] `api/analyze-results.ts`
#### [NEW] `api/bypass-403.ts`
#### [NEW] `api/login-intruder.ts`
#### [NEW] `api/deep-intel.ts`
#### [NEW] `api/advanced-engine.ts`

Convert all 10 server functions from Express handler format to **Vercel Serverless API Routes**. Each function becomes a file in `/api/` that exports a default handler:

```typescript
// Example: api/bypass-403.ts
import type { VercelRequest, VercelResponse } from '@vercel/node';
export default async function handler(req: VercelRequest, res: VercelResponse) {
  // ... existing logic adapted
}
```

The core scanning logic (raw HTTP requests, WAF detection, baseline comparison) stays **identical** — only the wrapper changes from Web Request/Response to Vercel's req/res.

---

### Phase 2: AI Provider Overhaul

#### [MODIFY] [ai-provider.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/ai-provider.ts) → `api/_lib/ai-provider.ts`

Complete rewrite with working free providers:

1. **Google Gemini** (free, 15 RPM) — Primary
2. **Groq** (free, 30 RPM) — Secondary  
3. **OpenRouter** (with key) — Tertiary
4. **Pollinations** (free, unlimited) — Final fallback
5. **Built-in heuristic** — If all AI fails, use rule-based generation

Key improvements:
- Proper JSON extraction from AI responses (strip markdown fences)
- Retry logic with exponential backoff
- Response validation before returning
- Env vars: `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`

---

### Phase 3: Frontend API Client Fix

#### [MODIFY] [api.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/lib/api.ts)

Replace hardcoded `http://localhost:5000/functions/v1` with environment-aware routing:

```typescript
// Production: /api/function-name (Vercel serverless)
// Development: http://localhost:5000/functions/v1/function-name (local Express)
const API_URL = import.meta.env.DEV 
  ? `http://${window.location.hostname}:5000/functions/v1`
  : '/api';
```

This ensures:
- **Dev mode**: Calls local Express server on port 5000
- **Production (Vercel)**: Calls `/api/*` routes (same origin, no CORS)

---

### Phase 4: Database Integration (Supabase)

#### [NEW] `src/lib/supabase.ts`
Supabase client initialization using existing project credentials.

#### [MODIFY] [useScan.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/hooks/useScan.ts)
Add scan history persistence — save completed scans to Supabase automatically.

#### [MODIFY] [App.tsx](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/App.tsx)
Remove Appwrite ping (it's unused). Clean initialization.

#### [DELETE] [appwrite.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/lib/appwrite.ts)
Remove dead Appwrite integration.

---

### Phase 5: Fix All Advanced Modules

#### [MODIFY] [bypass-403.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/functions/bypass-403.ts)
- Already works well with raw `http`/`https` sockets ✅
- Fix: Add proper timeout cleanup to prevent memory leaks
- Fix: Add connection pooling limit for concurrent requests

#### [MODIFY] [login-intruder.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/functions/login-intruder.ts)
- Already works well ✅
- Fix: Uses `fetch()` which works in both Node.js 18+ and Vercel
- Fix: Add proper AbortController cleanup

#### [MODIFY] [advanced-engine.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/functions/advanced-engine.ts)
- Fix: Uses `ReadableStream` from `stream/web` — needs polyfill check for Vercel
- Fix: The streaming response needs adaptation for Vercel (use `res.write()` chunks instead)
- Fix: All 12 modules (fuzzer, 403-engine, CSRF, WAF, nessus, timestamp, cookie, CMS, rate-limit, captcha, JWT, logger) need their response format verified

#### [MODIFY] [scan-paths.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/functions/scan-paths.ts)
- Fix: `AbortSignal.timeout()` not available in all Node.js versions — add polyfill
- Fix: Add proper body consumption on redirects to prevent socket hangs

#### [MODIFY] [fingerprint-tech.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/server/src/functions/fingerprint-tech.ts)
- Fix: `AbortSignal.timeout()` usage needs fallback
- Already works well for technology detection ✅

---

### Phase 6: Environment & Configuration

#### [MODIFY] [.env](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/.env)
Updated env structure:
```env
# AI Providers (get free keys)
GEMINI_API_KEY=          # Free at aistudio.google.com
GROQ_API_KEY=            # Free at console.groq.com  
OPENROUTER_API_KEY=      # Existing key

# Database
VITE_SUPABASE_URL=https://lorvhyxhexlaejyhndfx.supabase.co
VITE_SUPABASE_ANON_KEY=eyJ...
```

#### [NEW] `vercel.json`
Vercel deployment configuration:
```json
{
  "functions": {
    "api/*.ts": {
      "maxDuration": 60,
      "memory": 1024
    }
  }
}
```

#### [MODIFY] [vite.config.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/vite.config.ts)
Add proxy for development mode to forward `/api/*` to local Express server.

---

### Phase 7: Settings UI Update

#### [MODIFY] [settings.ts](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/store/settings.ts)
Add fields for Gemini API key and Groq API key.

#### [MODIFY] [Index.tsx](file:///c:/Users/ayush/Downloads/Projects/Authunt/AuthHunt/src/pages/Index.tsx)
Update Settings tab to show:
- Gemini API Key input (with "Get free key" link)
- Groq API Key input (with "Get free key" link)
- OpenRouter API Key input
- Current AI provider status indicator

---

## Verification Plan

### Automated Tests
```bash
# Build check
npm run build

# Start dev server and run test endpoints
npm run dev
# Then test each API endpoint
curl http://localhost:5000/functions/v1/fingerprint-tech -X POST -H "Content-Type: application/json" -d '{"domain":"example.com"}'
```

### Manual Verification
1. Run `npm run dev` — verify both frontend (port 8080) and backend (port 5000) start
2. Enter `example.com` in scan input → verify full 7-phase pipeline completes
3. Test 403 Bypasser tab → enter a domain and path → verify results appear
4. Test Login Intruder tab → verify form detection and attack execution
5. Test Advanced Engine → verify all 12 modules produce real output
6. Verify AI provider cascade logs show which provider was used
7. Deploy to Vercel → verify production build works with `/api/*` routes

---

## Open Questions

> [!WARNING]
> **API Keys Required**: The user needs to obtain free API keys for best results:
> - **Google Gemini**: Free at [aistudio.google.com](https://aistudio.google.com) (15 requests/minute)
> - **Groq**: Free at [console.groq.com](https://console.groq.com) (30 requests/minute)
> 
> Without these keys, the system falls back to Pollinations (slower, less reliable) or built-in heuristic wordlists (no AI analysis).

> [!IMPORTANT]
> **Supabase Database**: The existing Supabase project credentials in `.env.temp` — should I use those exact credentials, or do you want to create a fresh Supabase project? The existing ones appear to be valid.

> [!NOTE]
> **Scope Confirmation**: This plan covers ~25 files across 7 phases. The core scanning logic (HTTP requests, WAF detection, baseline comparison, path scanning) is **already well-implemented** — the main work is fixing the AI providers, consolidating the backend, and making deployment work. Shall I proceed with all phases?
