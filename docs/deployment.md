# Deployment Guide

AuthHunt supports two primary runtime targets: a local Express 5 API + Vite SPA
setup for interactive assessments on a workstation, and serverless deployment on
Vercel.

---

## 1. Local Production Build & Preview

```bash
npm install
npm --prefix server install
npm run build
```

On Windows, if `esbuild` returns an `EPERM` temporary-directory error during build,
set `TEMP` and `TMP` to `.tmp` inside the repository first:

```powershell
New-Item -ItemType Directory -Force .tmp | Out-Null
$env:TEMP = "$PWD\.tmp"; $env:TMP = "$PWD\.tmp"
npm run build
```

To run the built frontend alongside the API locally:

```bash
# Terminal 1 — API on :5000
npm run api

# Terminal 2 — Built SPA preview on :4173 (proxies /api in dev; use Vite dev :8080 for full proxy)
npm run preview
```

> Note: `vite preview` does not activate Vite's development `server.proxy` rules
> unless reverse-proxied behind Nginx/Caddy. For integrated local work without a
> separate reverse proxy, use `npm run dev` on port `8080`.

---

## 2. Vercel Full-Stack Deployment

`vercel.json` is preconfigured to build the React SPA (`dist/`) and deploy all
12 route handlers in `api/` with `maxDuration: 60` seconds.

```json
{
  "rewrites": [
    { "source": "/api/(.*)", "destination": "/api/$1" },
    { "source": "/((?!api/).*)", "destination": "/index.html" }
  ]
}
```

### Vercel Environment Variables

Configure any desired optional provider keys in the Vercel project dashboard:

- `GEMINI_API_KEY` (optional)
- `GROQ_API_KEY` (optional)
- `NVIDIA_API_KEY` (optional)
- `VITE_SUPABASE_URL` (optional)
- `VITE_SUPABASE_PUBLISHABLE_KEY` (optional)

### Serverless Timeout Behavior

Because Vercel functions cap execution at 60 seconds (`maxDuration: 60` in
`api/*.ts`), long-running tasks automatically bound themselves:

- **Advanced Engine**: Individual modules budget 20s–48s.
- **403 Bypasser**: Defaults to `deadlineMs: 45000`.
- **Login Intruder**: If running large wordlists against remote hosts, deploy the
  Express backend (`server/src/index.ts`) on a long-lived Node host instead of
  serverless workers, where `deadlineMs` (180s+) is not clipped by 60s platform
  limits.

---

## 3. Optional Supabase Scan History Persistence

Scan history persistence in `src/lib/supabase.ts` is optional. If
`VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` are omitted, the scanner
operates normally without failing on missing database config. Schema migrations
for scan history storage live under `supabase/migrations/`.
