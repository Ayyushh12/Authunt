# Contributing to AuthHunt

Contributions, bug reports, false-positive test cases, and new detection checks
are welcome. Please read this guide before opening a pull request.

## Local Development Setup

### Prerequisites

- Node.js 20+ and npm (or Bun)
- Git

### 1. Install Dependencies

```bash
npm install
npm --prefix server install
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
```

Model provider keys (`GEMINI_API_KEY`, `GROQ_API_KEY`, `NVIDIA_API_KEY`) are
optional. When none are set, AuthHunt runs using its deterministic wordlists,
baselines, and rule-based remediation summaries.

### 3. Start Dev Servers

```bash
npm run dev
```

This starts both the Express API backend (`http://localhost:5000`) and the Vite React
frontend (`http://localhost:8080`) via `concurrently`.

> **Windows build note**: On some Windows setups, `esbuild` rejects temporary
> paths with permission issues. Set `TEMP` and `TMP` to a local `.tmp` directory
> before building:
>
> ```powershell
> New-Item -ItemType Directory -Force .tmp | Out-Null
> $env:TEMP = "$PWD\.tmp"; $env:TMP = "$PWD\.tmp"
> npm run build
> ```

## Verification Checklist

Run the verification suite before submitting changes:

```bash
npx tsc -p tsconfig.app.json --noEmit
npm test
npm run build
```

When linting edited TypeScript/TSX files directly, target those paths with `npx eslint <file>` (or run `npx eslint src` to avoid vendored fixtures).

For end-to-end tests against a running backend or controlled local fixtures, see
[scripts/README.md](scripts/README.md).

## Guidelines for Adding or Editing Detection Modules

1. **Prove against a baseline**: Never emit a finding based solely on HTTP 200.
   Compare response status, body hash, title, redirect target, and length against
   at least two non-existent control probes.
2. **Respect time budgets**: Keep individual HTTP calls bounded with
   `AbortSignal.timeout` and stay inside the module's wall-clock deadline.
3. **Preserve CWE & triage determinism**: Map any new Advanced Engine check in
   `server/src/lib/ai-triage.ts` (`MODULE_CWE`) and `server/src/functions/advanced-engine.ts`
   (`MODULES`) rather than letting an LLM assign severities or invent URLs.
4. **Keep UI strings grounded**: Avoid vague labels or marketing copy in telemetry
   logs, badges, or exported PDF reports. Stick to observed evidence, exact status
   codes, and actionable remediation steps.

## Pull Request Process

1. Fork the repository and create a topic branch (`fix/...` or `feat/...`).
2. Keep changes focused and update relevant docs under `docs/` when adding
   endpoints or modules.
3. Fill out `.github/PULL_REQUEST_TEMPLATE.md` with verification outputs.
