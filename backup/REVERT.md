# Revert Guide — Security Engine Improvements

This folder is the safety net for the changes made to the 403 bypasser, login
intruder, admin finder, sensitive-file finder, and AI analysis. Nothing here is
imported by the app at runtime.

## Change sets

| Change set | Baseline | Improvement commit |
| --- | --- | --- |
| 403 bypasser + login intruder | `a6d7539` | `3dcd0ac` |
| Scan accuracy (admin/files/AI) | `85d4cca` | `4610eb1` |
| Recon accuracy (tech/wordlist/files) | `e9642ef` | `066c522` |
| 403 accuracy (control probes) | `f1f69a3` | `09226a7` |
| Whole-site recon (crawl/tech/paths) | `2572b67` | `3b4620e` |

## Baseline (403 bypasser & login intruder)

| Item | Value |
| --- | --- |
| Baseline commit | `a6d7539` — *Baseline: AuthHunt v4.1 - before 403 bypasser & login intruder improvements* |
| Improvement commit | `3dcd0ac` — *feat(security): rebuild 403 bypasser and login intruder* |
| Git tag | `baseline-pre-403-login-improvements` |
| Legacy tag | `pre-403-login-improvements` |
| Snapshot folder | `backup/pre-403-login-improvements/` (9 files) |

## Baseline (scan accuracy)

| Item | Value |
| --- | --- |
| Baseline commit | `85d4cca` — *docs(backup): record improvement commit sha in revert guide* |
| Improvement commit | `4610eb1` — *fix(scan): accurate admin/file detection and guarded AI analysis* |
| Git tag | `pre-scan-accuracy` |
| Verification harness | `scripts/e2e-scan-accuracy.ts` |

## Baseline (recon accuracy)

| Item | Value |
| --- | --- |
| Baseline commit | `e9642ef` — *fix(ai): sanitise newline wordlists from the deep-logic engine* |
| Improvement commit | `066c522` — *fix(recon): accurate tech fingerprinting, tech-aware wordlists, broader file detection* |
| Git tag | `pre-recon-accuracy` |
| Verification harness | `scripts/e2e-scan-accuracy.ts` (30 checks) |

To revert **only** the recon-accuracy change after it has been committed:

```powershell
git revert --no-edit 066c522
```

## Baseline (403 accuracy)

| Item | Value |
| --- | --- |
| Baseline commit | `f1f69a3` — *docs(backup): record recon-accuracy change set and revert path* |
| Improvement commit | `09226a7` — *fix(bypass): control-probe calibration, real-world 403 techniques, adversarial harness* |
| Verification harness | `scripts/e2e-403-bypass.ts` (22 checks, 4 mock origins) |

To revert **only** the 403-accuracy change after it has been committed:

```powershell
git revert --no-edit 09226a7
```

## Baseline (whole-site recon)

| Item | Value |
| --- | --- |
| Baseline commit | `2572b67` — *docs(backup): record 403-accuracy change set and harness commands* |
| Improvement commit | `3b4620e` — *feat(scan): whole-site crawl, Wappalyzer signatures, curated recon paths* |
| Verification harness | `scripts/e2e-recon-accuracy.ts` (21 checks, 5 mock origins) |
| New data files | `server/src/lib/recon-data.ts`, `server/src/lib/tech-signatures.ts` |

What this change set adds:

- **Whole-site crawl** in `deep-intel.ts`: `robots.txt`, `sitemap.xml` (plus
  sitemap indexes and WordPress/Ghost alternates), `.well-known/security.txt`,
  a shallow same-origin link crawl (8 pages), and up to 20 JS bundles. It now
  returns `discoveredPaths`, `adminCandidates`, `fileCandidates`, `robotsPaths`
  and `sitemapPaths`, and runs in **all three scan modes** (admin, files, both).
- **Wappalyzer signature layer** in `fingerprint-tech.ts`: 117 technology
  fingerprints derived from `enthec/webappanalyzer`, accepted only with one
  strong signal (header / cookie / generator meta) or two independent weak
  signals (markup + script path). Marketing copy cannot trigger a detection.
- **Curated recon data** in `recon-data.ts`: tiered admin paths, 332 sensitive
  file definitions with content proofs, and technology path sets — built from
  SecLists, nuclei-templates and CMS default layouts.
- **Files mode** now consumes the crawl output as `additionalPaths`, scans
  severity-first, has a baseline time budget, and treats directory listings as
  real findings.
- **Admin scanner** now accepts directory listings (`Index of /`) as evidence
  and refuses to promote a client-rendered SPA shell to an admin panel.

To revert **only** the whole-site recon change after it has been committed:

```powershell
git revert --no-edit 3b4620e
```

To revert everything to the original v4.1 baseline (destructive):

```powershell
git reset --hard a6d7539
```

## Isolated revert without touching other work

`git revert 066c522` is the safest choice for this change set: it preserves
history and leaves the 403 bypasser / login intruder (`3dcd0ac`) and scan
accuracy (`4610eb1`) improvements in place.

`git revert 4610eb1` reverts only the earlier scan-accuracy change.

`git revert 09226a7` reverts only the 403-accuracy change (control probes,
extra techniques, harness) and keeps the earlier 403 engine rebuild.

`git revert 3b4620e` reverts only the whole-site recon change (crawl, signature
layer, curated data, files-mode wiring, recon harness) and keeps all earlier
accuracy work.

The snapshot files are byte-for-byte copies of the baseline versions. They were
verified with SHA-256 before any edits.

## Option 1 — revert everything (recommended)

This discards **all** working-tree changes and returns the repository to the
exact baseline commit:

```powershell
git reset --hard a6d7539
# or:
git checkout baseline-pre-403-login-improvements
```

If the improvements were committed, this is still the correct command. To keep
history instead of erasing it, use:

```powershell
git revert --no-edit 3dcd0ac
```

## Option 2 — revert only these files

Use the snapshot copies. This keeps any other work in the repository untouched:

```powershell
powershell -ExecutionPolicy Bypass -File backup/revert.ps1 -Mode files
```

The script restores:

| Live file | Snapshot |
| --- | --- |
| `server/src/functions/bypass-403.ts` | `server__src__functions__bypass-403.ts` |
| `server/src/functions/login-intruder.ts` | `server__src__functions__login-intruder.ts` |
| `src/components/scan/BypassPanel.tsx` | `src__components__scan__BypassPanel.tsx` |
| `src/components/scan/IntruderPanel.tsx` | `src__components__scan__IntruderPanel.tsx` |
| `src/lib/api.ts` | `src__lib__api.ts` |
| `api/bypass-403.ts` | `api__bypass-403.ts` |
| `api/login-intruder.ts` | `api__login-intruder.ts` |
| `api/advanced-engine.ts` | `api__advanced-engine.ts` |
| `server/src/index.ts` | `server__src__index.ts` |

## Option 3 — inspect before reverting

```powershell
# What changed vs. baseline?
git diff a6d7539 -- server/src/functions/bypass-403.ts server/src/functions/login-intruder.ts

# Which files changed?
git status --short

# Confirm the tag points at the baseline
git rev-parse baseline-pre-403-login-improvements
```

## Revert script usage

```powershell
# Show status / tag / changed files
powershell -ExecutionPolicy Bypass -File backup/revert.ps1 -Mode status

# Restore only the 9 snapshot files (safe, non-destructive to other work)
powershell -ExecutionPolicy Bypass -File backup/revert.ps1 -Mode files

# Hard reset the whole repository to the baseline (destructive)
powershell -ExecutionPolicy Bypass -File backup/revert.ps1 -Mode all -Force
```

## Verification harnesses

Both harnesses run fully offline against ephemeral `127.0.0.1` mock servers, so
they need no network access and no API keys:

```powershell
# 403 accuracy: secure origin, catch-all, login wall, soft-404 (22 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-403-bypass.ts

# Scan accuracy: admin finder, sensitive files, tech fingerprint, wordlists (30 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-scan-accuracy.ts

# Recon accuracy: crawl, Wappalyzer signatures, wordlist data, dir listing (21 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-recon-accuracy.ts
```

A recon-accuracy run must detect WordPress/Next.js/ASP.NET from real structural
signals, must **not** detect a CMS from marketing copy, must find the robots,
sitemap and JS endpoints, must count a directory listing as a finding, and must
**not** report an empty SPA shell as an admin panel.

A 403-accuracy run must show `A found real bypasses`, all technique checks
passing, and **zero** successes for the catch-all, login-wall and soft-404
origins. Any success on those origins means the control-probe calibration
regressed and the scanner is producing false positives.

## Notes

- The Supabase copies under `supabase/functions/` are older and already out of
  sync with the canonical backend. They are intentionally **not** part of this
  change set.
- The canonical backends are `server/src/functions/*.ts`; the `api/*.ts` files
  are thin Vercel wrappers that delegate to them.
- Always run `npm run build` (frontend) and a local smoke test after a revert.
