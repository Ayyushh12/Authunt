# AuthHunt v4.1 Quick Start

Run the full reconnaissance workbench locally in under two minutes.

## Prerequisites

- Node.js 20+ and npm (or Bun)
- Optional: free API key from [Google AI Studio](https://aistudio.google.com/apikey), [Groq Console](https://console.groq.com/keys), or [NVIDIA NIM](https://build.nvidia.com/) for optional path synthesis and summary drafting

> AuthHunt runs reliably with **no API keys configured**—all technology fingerprinting, baseline calibration, path/file scanning, 403 bypass testing, login auditing, and the 13 Advanced Engine modules operate deterministically offline from any LLM.

## 1. Install Dependencies

```bash
npm install
npm --prefix server install
```

## 2. Configure Environment

Create `.env` from the template:

```bash
cp .env.example .env
```

Minimal working `.env`:

```env
PORT=5000
```

Add one or more optional model provider keys if you want optional wordlist enrichment and summary text:

```env
GEMINI_API_KEY=your_gemini_key
GROQ_API_KEY=your_groq_key
NVIDIA_API_KEY=your_nvidia_key
```

You can also enter or override provider keys inside the app under **Settings -> Model providers**.

## 3. Start the Workbench

Start both the Express API server (`:5000`) and Vite React client (`:8080`):

```bash
npm run dev
```

Or run them in separate terminals:

```bash
# Terminal 1 — Backend API (http://localhost:5000)
npm run api

# Terminal 2 — Frontend UI (http://localhost:8080)
npx vite
```

Open `http://localhost:8080` in your browser. Vite proxies every `/api/*` call from `:8080` to `http://localhost:5000/functions/v1/*`.

## 4. Verify Endpoints

Check backend health:

```bash
curl -s http://localhost:5000/health
```

Expected response:

```json
{"status":"ok","functions":12}
```

Check optional provider status:

```bash
curl -s http://localhost:5000/functions/v1/ai-health
```

## 5. Run a First Assessment

1. In **Scanner**, enter a domain you own or have permission to test (for example, `localhost:3000` or an authorized staging host).
2. Choose **Both** (admin endpoints + sensitive files) and click **Start scan**.
3. Follow real-time telemetry across the 7 phases, inspect validated findings on the right panel, and export a PDF or JSON report from **Reports** when complete.

## Troubleshooting

- **Port `5000` already in use**: Change `PORT=5001` in `.env` and update the proxy target in `vite.config.ts` (or stop the conflicting process).
- **Windows `esbuild` EPERM during `npm run build`**: Point `TEMP` and `TMP` to `.tmp` inside the project before running Vite build commands:
  ```powershell
  New-Item -ItemType Directory -Force .tmp | Out-Null
  $env:TEMP = "$PWD\.tmp"; $env:TMP = "$PWD\.tmp"
  npm run build
  ```
- **Model keys rejected or rate-limited**: AuthHunt automatically falls back along the Gemini -> Groq -> NVIDIA cascade and drops to deterministic rules if all remote providers fail or hit circuit breakers.
