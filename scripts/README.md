# Verification & Test Scripts

AuthHunt separates automated unit/UI tests, offline end-to-end harnesses, and
live backend smoke scripts.

## Automated Test Suite (Vitest)

```bash
npm test
```

Runs `src/test/`:
- `ui-redesign.test.tsx` — Settings palettes, navigation shell, and panel rendering
- `pdf-export.test.ts` — PDF report formatting rules and version markers
- `example.test.ts` — Baseline test runner check

## Offline End-to-End Harnesses (`scripts/e2e-*.ts`)

Root `scripts/e2e-*` harnesses spin up local Node HTTP fixture servers with known
behaviors (custom soft-404s, SSO redirects, Envoy/IIS 403 behaviors, mock login
lockouts, and deliberate SQLi/traversal fixtures) and invoke `server/src/functions/*`
handlers directly in-process—no live internet targets or API server required.

Run with `tsx`:

```bash
npx tsx scripts/e2e-scan-accuracy.ts
npx tsx scripts/e2e-403-bypass.ts
npx tsx scripts/e2e-intruder.ts
npx tsx scripts/e2e-advanced-engine.ts
npx tsx scripts/e2e-recon-accuracy.ts
npx tsx scripts/e2e-ai.ts
node scripts/e2e-live-file-scan.mjs
```

## Live Server Smoke Checks (`scripts/smoke/`)

These quick manual checks hit a running Express API on `localhost:5000` (override
via `API_PORT`):

```bash
# Ensure `npm run api` is running first
node scripts/smoke/test-endpoints.cjs
node scripts/smoke/test-scan.mjs
node scripts/smoke/test-sensitive.mjs
node scripts/smoke/test-403-intruder.mjs
node scripts/smoke/test-advanced.cjs
```

- `scripts/smoke/find-env.cjs` inspects environment loading behavior in `server/`.
- `scripts/legacy/` preserves older setup/mock utilities kept for historical
  reference.
