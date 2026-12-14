# Revert Guide — Security Engine Improvements

This folder is the safety net for the changes made to the 403 bypasser, login
intruder, admin finder, sensitive-file finder, advanced modules, and AI analysis.
Nothing here is imported by the app at runtime.

## Change sets

| Change set | Baseline | Improvement commit |
| --- | --- | --- |
| 403 bypasser + login intruder | `a6d7539` | `3dcd0ac` |
| Scan accuracy (admin/files/AI) | `85d4cca` | `4610eb1` |
| Recon accuracy (tech/wordlist/files) | `e9642ef` | `066c522` |
| 403 accuracy (control probes) | `f1f69a3` | `09226a7` |
| Whole-site recon (crawl/tech/paths) | `2572b67` | `3b4620e` |
| Advanced security engine (12 modules) | `1a52cfe` | `33e999e` |
| AI accuracy layer (provider + triage) | `f620dc5` | `74325c5` → `e85add8` |
| 403 precision (shape-aware controls) | `6af72c3` | `ad86af1` → `df75aef` |
| Payload corpus wiring (advanced modules) | `8166e78` | `3edfcb1` → `7087553` |
| Post-corpus accuracy audit | `3a8c955` | `2880f23` → `e42d369` |
| Modern stack/tech detection | `bdb4b7f` | `6e5590f` |
| Recon/bypass accuracy (versions, mining, middleware) | `6e5590f` | `8bd45eb` |
| Advanced module precision (CAPTCHA/cache/logger) | `8bd45eb` | `45ddc2f` |
| Deep backup discovery + admin SSO/hints | `90edeff` | `b43ba75` + `dcdeb1b` |
| 403 deep techniques (proxy/IIS/method case) | `dcdeb1b` | `bae5fc2` |
| E2E coverage for the deep engines | `bae5fc2` | `7129223` |
| AI reasoning/schema upgrade (v5) | `0f48e5c` | `ec170d8` |
| Sensitive-file scan wiring (both/files) | `12299d0` | `9535116` |
| Live file-scan probe stream (terminal) | `01a2dfe` | `c349c27` |
| Scheme-less host-prefixed wordlist paths | `c349c27` | `fde767b` |
| Bounded terminal logs + committed live harness | `9c78822` | `1c41089` |
| Intruder spray/replay + injection module | `2e2452b` | `462b58b` |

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

## Baseline (403 precision — shape-aware controls)

| Item | Value |
| --- | --- |
| Baseline commit | `6af72c3` — *chore: ignore downloaded reference corpus* |
| Engine commit | `ad86af1` — *feat(bypass): shape-aware 403 controls, curated payloads, stable re-verification* |
| Refinement commit | `df75aef` — *fix(bypass): distinguish volatile from unstable re-verification verdicts* |
| UI commit | `a74f745` — *feat(ui): surface 403 re-verification, unstable rejections and new categories* |
| Advanced log commit | `2811d19` — *feat(advanced): keep merged 403 techniques and re-verification stats in logs* |
| Verification harness | `scripts/e2e-403-bypass.ts` (30 checks, 8 mock origins) |
| New data file | `server/src/lib/403-payloads.ts` |
| Reference corpus | `PayloadsAllTheThings-master/` (gitignored, data only) |

To revert this change set after it has been committed:

```powershell
git revert --no-edit ad86af1 df75aef a74f745 2811d19
```

What this change set fixes and adds:

- **Shape-aware control probes.** Every encoded, case-flipped, unicode,
  semicolon, mid-path, end-path, backup-suffix and route-override payload now
  carries a `pathTransform`. The control request re-applies the same transform
  to a random path. Previously encoded variants were calibrated against a plain
  path, which both invented bypasses on normalizer catch-alls and hid real
  bypasses when the encoded control resolved too. Encoded `X-Original-URL` /
  `X-Rewrite-URL` values use `pathHeaders` for the same reason.
- **Query shape preserved in controls.** URL-based techniques that rely on a
  query parameter (`?_method=GET`, cache busters) keep that query on the random
  control path instead of dropping it, so a query-triggered catch-all is filtered.
- **Curated supplemental payloads** (`server/src/lib/403-payloads.ts`) from
  PayloadsAllTheThings (Reverse Proxy Misconfigurations, Web Cache Deception,
  Virtual Hosts, Insecure Source Code Management), byp4xx, nomore403 and
  HackTricks: expanded IP headers/values (IPv4-mapped IPv6, trailing dot/comma,
  decimal/octal/hex), routing headers, host authority confusion (`@`), method
  override headers plus `_method` query/body tunnelling, method+client-IP combos,
  mid/end path tokens and backup/VCS suffixes.
- **Content-aware confidence.** A 200 that exposes administrative/data language
  is promoted; a marketing/generic page is demoted even when its title changed.
- **Stable re-verification.** High/medium 200 findings are re-requested once
  (cached by response shape). A second response that is 401/403/5xx or has a
  materially different body is rejected, so intermittent edge 200s and rate
  limiter artefacts cannot ship as confident bypasses.
- **Calibration budget is fail-closed.** Once the 240-probe control budget is
  exhausted, an uncalibrated candidate is dropped rather than reported.
- Harness now covers: shape-aware encoded/case/unicode catch-all (0 false
  positives), POST body `_method=GET` tunnelling, IPv4-mapped IPv6 loopback
  spoofing, and an origin that serves admin HTML exactly once (re-verification
  must reject it).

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

## Advanced security engine (12 modules)

| Item | Value |
| --- | --- |
| Baseline commit | `1a52cfe` — *docs(backup): record whole-site recon change set and revert path* |
| Improvement commit | `33e999e` — *feat(advanced): rebuild all 12 advanced modules on a calibrated evidence engine* |
| Git tag | `pre-advanced-engine` |
| Verification harness | `scripts/e2e-advanced-engine.ts` (43 checks, offline mock origin) |
| New shared layer | `server/src/lib/http-calibration.ts` |
| New modules | `server/src/advanced/shared.ts` + 12 module files |

What this change set adds:

- **Calibrated evidence layer** in `server/src/lib/http-calibration.ts`: raw
  `http`/`https` requests (payload characters preserved), gzip/brotli/deflate,
  byte bodies, `set-cookie` arrays, normalised body hashing, token similarity,
  auth/generic-error/soft-404/catch-all detection, and `calibrate()` baselines.
- **Thin dispatcher** in `server/src/functions/advanced-engine.ts`: all 12
  feature IDs map to `server/src/advanced/*.ts`, with path override for the 403
  engine and streamed plain-text output.
- **403 engine** delegates to the canonical `bypass-403` SSE core, so the
  advanced panel and the standalone panel share the same control-probe
  calibration.
- **Sensitive loader** reuses `validateSensitivePayload` from
  `scan-sensitive-files.ts`; a 200 response is never a finding without content
  proof.
- **CMS scanner** reuses `detectTechnologies` from `fingerprint-tech.ts` and
  validates CMS-specific evidence (WordPress users/XML-RPC/backups, Drupal
  CHANGELOG, Joomla README, actuator/phpinfo/server-status, GraphQL schema).
- **Cache engine** only confirms poisoning after the canary persists on a
  same-key replay **and** the replay shows a cache hit/`Age`; reflection alone
  is a warning.
- **JWT engine** only runs active forgery tests after proving an authorization
  boundary, signs a real HS256 confusion token with the server's public key,
  and treats tokens discovered in the response as structural-only.
- **UI** (`AdvancedScan.tsx`, `AdvancedPanel.tsx`): adds medium/low severities,
  parses the highest severity token first, removes `dangerouslySetInnerHTML`,
  fixes stale finding counts, and corrects misleading option labels.

To revert **only** the advanced-engine change after it has been committed:

```powershell
git revert --no-edit 33e999e
```

The baseline tag `pre-advanced-engine` points at `1a52cfe`, the previous HEAD
before this change set.

## Advanced engine UI/UX pass

| Item | Value |
| --- | --- |
| Baseline commit | `344ef01` — *docs(backup): record advanced-engine change set and revert path* |
| Improvement commit | `5219901` — *feat(advanced-ui): align the advanced panel with the evidence contract* |
| Files | `src/components/scan/advanced/AdvancedScan.tsx`, `AdvancedPanel.tsx` |

What this pass changes:

- **Severity contract in the UI**: critical/high/medium/low are shown as
  *Confirmed*, `WARN` as *Needs review*, and `SUCCESS` as a *Verified
  observation*. Counts, filters and search use that split, so an observation is
  never presented as a vulnerability.
- **Findings cards** show the class label, category, timestamp, copy action and
  collapsible raw evidence. Results export as a Markdown report grouped by
  severity plus the raw log.
- **Honest empty states** distinguish idle, running, completed with zero
  confirmed findings, stopped and failed. Each repeats the module's evidence
  rule and known limit.
- **Collapsible setup**: target + options auto-collapse when a run starts and
  stay available through a compact target strip; the terminal keeps real room.
- **Module metadata**: each module exposes its time budget and evidence rule
  from the registry in `AdvancedPanel.tsx`.
- **Accurate controls**: added the real `burst` control for the rate-limit
  module and removed the fake generic *execution mode* selector for modules
  that take no options.
- **Streaming correctness**: log lines are buffered across chunk boundaries, so
  a partial line can no longer be mis-parsed as a finding.
- **Safer terminal**: auto-scroll only follows when the operator is at the
  bottom, with a *Jump to latest* control. A scan no longer steals the terminal
  mid-run; it opens Findings when confirmed results exist and otherwise shows a
  completion toast.
- **Fullscreen**: rendered through `createPortal` to `<body>` (the glass card's
  backdrop filter was clipping it) and hidden until there is output.
- **Layout**: the module list becomes a real side column at `>=900px` instead of
  a clipped horizontal scroller.

Verification after the pass: `npx tsc --noEmit -p tsconfig.app.json`,
`npm run build`, `npm test`, and `scripts/e2e-advanced-engine.ts` (34/34). The
UI was also exercised in the running app against the fuzzer and the cookie
analyzer on a local mock origin.

To revert **only** this UI pass after it has been committed:

```powershell
git revert --no-edit 5219901
```

## Payload corpus wiring (advanced modules)

| Item | Value |
| --- | --- |
| Baseline commit | `8166e78` — *docs(bypass): correct harness origin/check documentation* |
| Corpus + auth commit | `3edfcb1` — *feat(advanced): curated payload corpus for JWT, CSRF, rate-limit and cache tests* |
| Discovery commit | `2aefa02` — *feat(advanced): corpus-driven WAF evasion, CMS paths, file discovery and hidden parameters* |
| Harness commit | `3df4899` — *test(advanced): cover corpus-driven JWT, CSRF, rate-limit, cache, fuzzer and file checks* |
| UI commit | `7087553` — *feat(ui): describe the corpus-driven module behavior and evidence rules* |
| Verification harness | `scripts/e2e-advanced-engine.ts` (43 checks, offline mock origin) |
| New data file | `server/src/lib/payload-corpus.ts` |
| Reference corpus | `PayloadsAllTheThings-master/` (gitignored, data only) |

What this change set adds:

- **Curated corpus, not a bulk import.** `payload-corpus.ts` distils the
  PayloadsAllTheThings folders (plus byp4xx and HackTricks for 403-shaped
  data) into attributed lists for hidden parameters, method override, client-IP
  headers, unkeyed cache headers, cache-deception suffixes and path variants,
  CSRF token placeholders/origins/methods, JWT alg:none variants, weak secrets,
  kid injections and privilege claims, WAF payloads/encoders, and
  SCM/secret/management/CMS discovery paths.
- **JWT**: alg:none casing variants, offline weak-HS256 recovery (curated list
  plus host/product-derived guesses, no online brute force), privilege-claim
  re-signing after a secret is recovered, and kid path-traversal/SQL/command
  probes. x5u/x5c/crit remain observations, and off-origin JWKS is never
  fetched.
- **CSRF**: blank, omitted, duplicated and literal `null` token variants, plus a
  foreign `Origin`/`Referer` check on a proven unsigned success. A missing token
  alone is still a review item, and destructive actions are never submitted.
- **Rate limit**: 20 forwarding/client-IP headers and POST/HEAD/OPTIONS method
  evasion. Every bypass still needs a still-limited control request at the same
  moment.
- **Cache**: 12 unkeyed headers, 12 deception suffixes and 10 cache-key path
  variants, all behind the existing same-key replay + cache-hit requirement.
- **WAF**: 12 payloads with per-kind evidence markers, an encoder corpus, a
  secondary mutation and multipart encapsulation. A reflected payload is never
  called a bypass.
- **CMS / sensitive / wordlist**: WordPress backup-config probes and capped,
  sorted management paths; SCM, secret, management and CMS corpus paths added to
  the loader, `scan-sensitive-files.ts` and the wordlist tiers. The canonical
  content validator still decides what is a finding.
- **Fuzzer**: corpus discovery seeds plus bounded hidden-parameter discovery at
  depth 2+. Each candidate must differ from **two** random-parameter controls, so
  a page that echoes every query key is not reported.
- **UI**: module metadata and config notes now describe the new behavior and
  evidence rules.

To revert **only** this change set after it has been committed:

```powershell
git revert --no-edit 7087553 3df4899 2aefa02 3edfcb1
```

(Revert newest first. The corpus file is introduced by `3edfcb1`, so reverting
that commit also removes `server/src/lib/payload-corpus.ts`.)

## Post-corpus accuracy audit

| Item | Value |
| --- | --- |
| Baseline commit | `3a8c955` — *docs(backup): record payload-corpus change set and revert path* |
| Wordlist commit | `2880f23` — *fix(wordlist): preserve distinct corpus paths during dedupe* |
| Evidence commit | `8ba6c21` — *fix(advanced): correct JWT, CSRF, rate-limit and cache evidence* |
| Budget/path commit | `056f2e2` — *fix(advanced): bound WAF budget and prioritize corpus discovery paths* |
| Classification commit | `e42d369` — *fix(advanced): merge sensitive classifications and validate CMS config paths* |
| Verification harnesses | `scripts/e2e-advanced-engine.ts` (43), `scripts/e2e-403-bypass.ts` (30), `scripts/e2e-ai.ts` (44), `scripts/e2e-recon-accuracy.ts` (21), `scripts/e2e-scan-accuracy.ts` (30) |

What this audit fixes:

- **Wordlist dedupe no longer drops real paths.** The old substring scoring
  collapsed distinct qualifiers and branch names. The replacement uses
  normalised edit similarity and never merges paths whose trailing
  extension/backup qualifier differs, so `/wp-config.php.{bak,old,~,save,swp,txt}`,
  `/.git/refs/heads/{main,master}` and `/graphiql` survive. Verified with a
  probe that now keeps all 33 curated paths.
- **JWT counts are honest.** A re-signed token that returns the same content as
  the original no longer increments the confirmed count or claims privilege
  forgery; the already-proven weak-secret recovery is the single critical
  finding. A different protected response is still critical.
- **CSRF findings are aggregated.** Blank, randomised, omitted and duplicated
  token variants now produce one `[HIGH]` finding per unenforced form, not up
  to eleven. Redirects carrying login or error markers in `Location` are
  treated as rejections.
- **Rate limiting is reported accurately.** A burst with no responses (or fewer
  than half) is inconclusive rather than "no rate limiting". `X-Forwarded-Host`
  was removed from the client-IP corpus. HEAD bypasses must match the baseline
  content type and content length instead of accepting any 2xx.
- **Cache evidence is not inflated.** A deception candidate with only
  `Cache-Control: public` and no cache hit is a single `[WARN]`, not a counted
  `[MEDIUM]`. Path variants are built from the pathname only, and the broken
  literal `?` variant became `%3f`.
- **WAF respects the function budget.** The deadline is checked before every
  request, including variants, so slow payload sets cannot overrun 60s.
- **Fuzzer corpus coverage is guaranteed.** Exact corpus paths are tested before
  crawl results and extension mutations, so the depth cap cannot starve them.
  Hidden-parameter markers already present on the baseline or controls are
  ignored as static text.
- **Sensitive and CMS classifications are accurate.** Duplicate sensitive
  paths keep the highest severity and the richer category; source-map findings
  now count toward exposed/empty-state. WordPress debug log and backups,
  Drupal `settings.php` and Joomla `configuration.php` are validated with
  content proof, so the curated CMS entries are no longer dead.

To revert **only** this audit after it has been committed:

```powershell
git revert --no-edit e42d369 056f2e2 8ba6c21 2880f23
```

(Revert newest first. The changes are independent of the corpus-wiring commits,
so this keeps the curated corpus and the calibrated engines intact.)

## Modern stack and protocol accuracy

| Item | Value |
| --- | --- |
| Baseline for tech overhaul | `bdb4b7f` — *docs(backup): record post-corpus accuracy audit and revert path* |
| Tech overhaul commit | `6e5590f` — *fix(recon): markup-aware tech detection, versions and modern stacks* |
| Accuracy commit | `8bd45eb` — *fix(recon,bypass): version extraction, JS mining, middleware bypass, WAF attribution* |
| Verification harnesses | `scripts/e2e-recon-accuracy.ts` (38), `scripts/e2e-403-bypass.ts` (middleware origin I), `scripts/e2e-advanced-engine.ts` (49) |

What these change sets fix:

- **Tech detection reads structure, not prose.** Weak signals come only from
  tag attributes and inline script/style bodies. Text nodes and
  `<pre>/<code>/<textarea>` documentation are excluded, so marketing copy and
  changelogs cannot invent a framework. Set-Cookie attributes (`Path`,
  `HttpOnly`, …) are not treated as cookie names.
- **Server banners are disambiguated.** `Apache-Coyote` is labelled Tomcat
  (not Apache HTTP Server); PHP is detected from the cookie blob as well as
  `X-Powered-By`; versions are extracted for IIS, ASP.NET, Apache, Tomcat,
  Kestrel, gunicorn, Jetty, Undertow, Passenger, lighttpd and Hono, plus
  Angular `ng-version` and jQuery. Only strict dotted-numeric versions are
  reported.
- **2026-era stacks are recognised.** SvelteKit, Remix, Astro, Qwik, SolidJS,
  Ember, Redwood and edge runtimes (OpenResty, Envoy, Kong, HAProxy, Fly.io,
  Hono, Bun, Deno) plus modern `TECH_PATHS` entries are covered by the
  Wappalyzer-derived signatures.
- **Deep intel mines executable data.** `modulepreload`/`preload` assets are
  crawled, inline `<script>` bodies are parsed as RSC/Nuxt/Remix payloads, and
  `.json` assets, HTML comments, closing-tag fragments and cross-origin links
  are rejected so routes are not invented from markup noise.
- **403 engine covers Next.js middleware bypass.** The
  `x-middleware-subrequest` header (repeated middleware module path,
  CVE-2025-29927) is tested as a real 2025-era auth bypass. It only counts on a
  differential response with real content, so a catch-all origin still scores
  zero.
- **WAF attribution includes bot-management front doors.** DataDome,
  HUMAN/PerimeterX, Kasada, Wallarm and Radware are identified from
  headers/cookies when they replace a classic WAF.

To revert these change sets after they are committed:

```powershell
git revert --no-edit 8bd45eb 6e5590f
```

(Revert newest first. The frontend redesign and the untracked test files are
unrelated to these commits and stay untouched.)

## Advanced module precision (CAPTCHA, cache, logger)

| Item | Value |
| --- | --- |
| Baseline | `8bd45eb` — *fix(recon,bypass): version extraction, JS mining, middleware bypass, WAF attribution* |
| Improvement commit | `45ddc2f` — *fix(advanced): precise CAPTCHA attribution, cache and logger evidence* |
| CMS/GraphQL commit | `0dfb0a6` — *fix(advanced): require structural proof for CMS and GraphQL findings* |
| Verification harness | `scripts/e2e-advanced-engine.ts` (50 checks) |

What this change set fixes:

- **CAPTCHA engines are detected from structure, not prose.** Only script
  sources, widget classes/`data-*` attributes and inline script bodies are
  inspected; meta descriptions, links, comments and `<pre>/<code>` docs are
  ignored. reCAPTCHA v3 is labelled v3 (not v2), the response field matches the
  widget (hCaptcha/Turnstile/Friendly/Altcha), and the test sends the session
  cookie plus Origin/Referer so a session or WAF rejection is not mistaken for
  enforcement. Friendly Captcha, Altcha and MTCaptcha are covered.
- **Cache evidence is not manufactured by a catch-all.** STALE/PRERENDER count
  as cache hits, `s-maxage=0` is not cacheable, and a cached catch-all shell is
  filtered before cache-key confusion is reported.
- **Proxy-header warnings require proof.** `X-Forwarded-Host` is only flagged
  when its canary is actually reflected; repeated open-redirect aliases are
  reported once.
- **Source maps are found on `.mjs` too**, and both the root and target pages
  are inspected.
- **CMS/GraphQL findings need structural proof.** The WordPress user API must
  return the id/slug/name JSON shape, wp-config backups pass the soft-404
  baseline first, and GraphQL introspection needs a `data` envelope with
  `queryType`, so an error page that echoes `__schema` is not reported.

To revert **only** this change set after it has been committed:

```powershell
git revert --no-edit 0dfb0a6 45ddc2f
```

## Deep discovery (backups, admin SSO, 403 routing)

| Item | Value |
| --- | --- |
| Baseline | `90edeff` — *docs(backup): include CMS/GraphQL precision in revert guide* |
| Sensitive/backup commit | `b43ba75` — *feat(sensitive): shared backup-discovery corpus with crawl-derived variants* |
| Admin discovery commit | `dcdeb1b` — *feat(admin): SSO-aware admin discovery and robots/sitemap hint mining* |
| Auth scheme evidence | `8157885` — *feat(admin): record WWW-Authenticate scheme as auth evidence* |
| 403 technique commit | `bae5fc2` — *feat(403): proxy-quirk, IIS ADS, method-case and duplicate-header bypasses* |
| Harness commit | `7129223` — *test(e2e): cover SSO admin discovery, backup variants, Envoy and IIS ADS bypasses* |
| Verification harnesses | `scripts/e2e-scan-accuracy.ts` (41 checks), `scripts/e2e-403-bypass.ts` (all checks) |
| New shared module | `server/src/lib/backup-discovery.ts` |

What this change set adds:

- **Backup discovery is a shared corpus, not a flat list.** `backup-discovery.ts`
  ships curated env/VCS/CI/IDE/cloud/DB/config/log/source-map artifacts, plus
  generators for domain-derived archive names, backup directories, whole
  directory archives, and suffix/extension/editor-swap variants of paths the
  crawler already found (`/assets/app.js` → `/assets/app.js.map`,
  `/assets/app.js.bak`, …). Everything is deduped and priority-capped.
- **Admin and sensitive stay separate.** `/admin/`, `/adminer/`,
  `/phpmyadmin/` and `/pma/` are generated only for the admin finder; the
  sensitive engine filters every admin surface out of static, custom,
  additional and generated path lists.
- **The crawl feeds the file scan.** `useScan` sends `discoveredPaths`, and the
  engine seeds generated backup variants from them (still validated by the same
  content checks, so a 404 or soft-404 is never reported).
- **Admin finder understands SSO.** Redirects to Okta, Auth0, Entra ID, Google,
  Keycloak, Ping, OneLogin, Cloudflare Access, Cognito, Supabase, WorkOS,
  Clerk and GitHub OAuth are attributed, and a login redirect that preserves the
  requested path as a return target is strong evidence. Registration and
  password-reset-only screens are capped.
- **Admin finder mines hints.** robots.txt `Disallow`, sitemap `<loc>` and
  homepage links/JS literals are scanned as intel-sourced admin routes, which
  finds custom back-office paths that no wordlist contains.
- **Auth gates name their scheme.** `WWW-Authenticate: Basic` (htpasswd /
  reverse-proxy gate), NTLM/Negotiate (Windows/IIS), Bearer and Digest are
  recorded as evidence on protected admin routes.
- **The 403 engine gained modern routing families.** Envoy/Traefik/Caddy/
  HAProxy/ALB/Azure/Cloudflare forwarded-path combos, IIS alternate data
  streams (`::$DATA`, `:$DATA`), trailing dot/space, `%u002e`, overlong UTF-8,
  Windows separators, header-name case variants, RFC 7239 `Forwarded` grammar,
  method casing and duplicate trusted-header ordering — each with a matching
  transform id so control probes stay calibrated.

To revert **only** this change set after it has been committed:

```powershell
git revert --no-edit 8157885 7129223 bae5fc2 dcdeb1b b43ba75
```

(Revert newest first. The frontend redesign and the untracked test files are
unrelated to these commits and stay untouched. If the working tree still has
the in-progress `useScan.ts` redesign, revert with `git revert -n` and keep the
unrelated hunks.)

## AI accuracy layer (provider + grounded triage)

| Item | Value |
| --- | --- |
| Baseline commit | `f620dc5` — *docs(backup): record advanced UI/UX pass and its revert path* |
| Commit 1 | `74325c5` — *feat(ai): resilient multi-provider layer with JSON mode, cache and circuit breaker* |
| Commit 2 | `f94d386` — *feat(ai): grounded triage and provider-health endpoints* |
| Commit 3 | `e09930a` — *fix(ai): ground analysis, wordlist, intruder and fuzzer output* |
| Commit 4 | `e85add8` — *feat(ui): surface AI triage, per-path insights and provider health* |
| Verification harness | `scripts/e2e-ai.ts` (44 checks, offline mock Gemini/Groq/failure servers) |
| New shared layer | `server/src/ai-provider.ts`, `server/src/lib/ai-sanitize.ts`, `server/src/lib/ai-triage.ts` |
| New endpoints | `server/src/functions/advanced-ai.ts`, `server/src/functions/ai-health.ts` (+ `api/` wrappers) |

What this change set adds:

- **Structured JSON mode**: every accuracy-critical caller passes `json: true`,
  so Gemini uses `responseMimeType` and Groq uses `response_format`. Gemini
  hidden thinking is disabled for structured tasks (`thinkingBudget: 0`), which
  fixes truncated `{"ok"` responses.
- **Provider resilience**: per-provider timeouts bounded by an overall budget,
  retries with backoff, a circuit breaker that skips a dead provider (e.g. a
  401 NVIDIA key) instead of paying its full timeout, a short response cache and
  in-flight request de-duplication.
- **Shared sanitizers** in `ai-sanitize.ts`: path/credential sanitisation,
  bounded string lists, severity normalisation, and removal of model-invented
  URLs/CVEs that are not present in the machine evidence.
- **Grounded triage** in `ai-triage.ts` + the `advanced-ai` endpoint: the model
  may only explain the supplied finding IDs. It cannot add findings, change
  severity, or invent evidence; invalid or invented items fall back to
  deterministic per-module guidance. The endpoint validates the module, target
  and finding count and runs inside an 18s budget.
- **Provider health** in the `ai-health` endpoint and Settings UI: a live,
  opt-in probe of each configured provider with model and latency.
- **Scan analysis grounding**: `analyze-results.ts` adds `pathInsights` limited
  to validated paths, caps `attackSurfaceScore` to the evidence ceiling,
  de-duplicates recommendations, and returns `ai` provenance metadata.
- **Other callers**: wordlist generation and the login intruder use JSON mode
  and shared sanitizers; the fuzzer requests `{paths:[]}` and validates each
  path. Each response reports whether AI actually contributed.
- **UI**: `AdvancedScan.tsx` shows the triage overview, priority, next steps and
  per-finding impact/verification/fix with retry and degraded states, and
  includes them in copy/export. `ResultsPanel.tsx` renders per-path insights,
  `AnalysisCard.tsx` shows AI-assisted vs evidence-only provenance, and
  `Index.tsx` adds the provider test.

To revert **only** the AI accuracy layer after it has been committed:

```powershell
git revert --no-edit e85add8 e09930a f94d386 74325c5
```

(Revert newest first. The triage/health-endpoint commit is `f94d386`.)

## AI reasoning/schema upgrade (v5)

| Item | Value |
| --- | --- |
| Baseline commit | `0f48e5c` — *docs(backup): include auth-scheme evidence in revert guide* |
| Improvement commit | `ec170d8` — *feat(ai): schema-guided reasoning, grounded triage evidence and 2026 recon prompts* |
| Verification harness | `scripts/e2e-ai.ts` (84 checks, offline mock Gemini/Groq/400/429 servers) |
| New shared module | `server/src/lib/ai-schemas.ts` |
| Upgraded files | `server/src/ai-provider.ts`, `server/src/lib/ai-triage.ts`, `server/src/functions/analyze-results.ts`, `generate-wordlist.ts`, `login-intruder.ts`, `server/src/advanced/fuzzer.ts` |

What this change set adds:

- **Real structured output.** Every AI caller now passes a typed JSON Schema
  (`TRIAGE_SCHEMA`, `ANALYSIS_SCHEMA`, `WORDLIST_SCHEMA`, `CREDENTIAL_SCHEMA`,
  `FUZZER_SCHEMA`). Gemini receives `generationConfig.responseSchema` (converted
  to the supported OpenAPI subset with `propertyOrdering`), Groq receives
  `response_format.json_schema` with `strict: true` for constrained decoding,
  and NVIDIA falls back to JSON object mode. Deterministic validators still
  re-check every field; the schema improves shape, it does not grant trust.
- **Explicit reasoning budgets.** Callers choose `minimal`/`low`/`medium`/`high`.
  Gemini 3.x/4.x use `thinkingLevel` (with 3.8/4 normalisation and Pro-only
  level handling), Gemini 2.5 uses a token budget capped so reasoning cannot
  consume the whole answer, and Groq GPT-OSS uses `reasoning_effort` plus
  `include_reasoning: false`. Output budgets include reasoning headroom.
- **Compatibility retry.** If a provider rejects `responseSchema`,
  `thinkingLevel` or `json_schema` with HTTP 400/422, the request is retried once
  in compatibility mode (plain JSON mode, zero/minimal reasoning) before the
  breaker trips or the next provider is billed.
- **Retry-After and provider order.** A 429's `Retry-After` now drives both the
  retry sleep and the breaker cooldown instead of always using 60s. Callers can
  override provider order (`providers`) and set a deterministic `seed`.
- **Cache-key isolation.** The response cache now keys on the schema, reasoning
  level, seed and provider order, so a deeper request can never receive a
  shallow cached answer.
- **Grounded triage fields.** Each assessment gains a deterministic CWE mapping,
  explicit attack preconditions, an adversarial `falsePositiveRisk` with a
  severity floor, and a verbatim `evidenceQuote` that is accepted only when it
  appears in the finding's message/evidence. A fabricated quote falls back to
  the machine text. WARN findings cannot claim low false-positive risk or high
  confidence.
- **Scan-analysis guardrails.** Model chains and zero-day hypotheses are dropped
  unless a validated endpoint or a critical/high sensitive file anchors them.
  `cmsDetected` must match the fingerprint (fuzzy product-name match), and the
  explanation/summary are stripped of ungrounded URLs and CVEs.
- **2026 recon prompts.** Wordlist generation now targets the modern delivery
  stack (edge/serverless, API gateways, identity providers, feature flags,
  observability, headless CMS, Kubernetes, AI/LLM proxies) and forbids query
  strings, hosts, traversal and version-less CVE paths. The fuzzer receives the
  paths the crawler already proved exist and proposes novel mutations only.
- **Credential coverage.** Login-intruder AI candidates are merged with (not
  substituted for) the deterministic default/target-derived/seasons-and-year
  list, deduplicated and bounded.
- **Harness growth (44 → 84 checks):** schema contracts, Gemini
  `responseSchema`/`thinkingLevel`, Groq strict `json_schema`/reasoning effort,
  cache-key isolation, compat retry after 400, Retry-After cooldown, verified
  evidence quotes, CWE/preconditions/false-positive fields and the new analysis
  and credential guardrails.

To revert **only** this AI v5 upgrade after it has been committed:

```powershell
git revert --no-edit ec170d8
```

(The frontend redesign and the untracked test files are unrelated to this commit
and stay untouched.)

## Sensitive-file scan wiring (both + files-only modes)

| Item | Value |
| --- | --- |
| Baseline commit | `12299d0` — *docs(ai): describe the expanded offline provider mocks* |
| Improvement commit | `9535116` — *fix(scan): wire real file discovery in both and files-only modes* |
| Verification harness | `scripts/e2e-scan-accuracy.ts` (51 checks, adds scenarios H and I) |
| Engine | `server/src/functions/scan-sensitive-files.ts` |
| Frontend | `src/hooks/useScan.ts`, `src/components/scan/ScanInput.tsx` (one-line counter fix) |

What this change set fixes:

- **Canonical origin resolution.** Production sites canonicalise
  `example.com` → `https://www.example.com` (or http → https). The scanner used
  `redirect: 'manual'`, so every file probe hit a 301 and was discarded — the
  scan reported zero files on a reachable target. The handler now resolves the
  same-site canonical origin once (max 4 hops, never following off-site IdP/CDN
  hops) and scans that origin. The `complete` event reports the origin used.
- **Real path discovery is actually consumed.** `customPaths` (user wordlist),
  `additionalPaths` (bundled wordlists + crawl output) and `discoveredPaths`
  (sitemap/robots/links/JS) are all probed directly, not merely used to derive
  backup suffixes. Files-only mode now sends `customPaths` separately (it does
  not run the admin engine, which used to be the only consumer).
- **Correct classification for explicit paths.** A user/crawl `/.env` is
  classified as credentials (not a generic backup), `.sql` as database, `.git`
  as git, etc., so content validation and severity are right. Explicit paths win
  ties inside a severity tier so the wall-clock budget cannot skip the exact
  paths the user asked for.
- **Input hardening.** Full URLs in a wordlist are normalised to same-origin
  paths; admin surfaces are filtered out (admin finder's job); malformed or
  full-URL seeds no longer generate junk `.bak` variants that crowd out the
  900-slot variant budget.
- **Honest live progress.** The scanner streams `tested/total/found` and
  `scannedCount/totalPaths`; files-only mode now drives `scannedPaths` and
  `totalPaths` from those events instead of showing 0 while the scan runs, and
  the "Found" counter includes sensitive files.
- **Rate-limit backoff.** 429/503 responses halve concurrency (floor 6) with a
  short pause instead of silently producing an empty scan.
- **Harness growth (41 → 51 checks):** scenario H proves an apex→canonical 302
  is followed once and still finds `/.env` and `backup.sql`; scenario I proves
  custom `.env` paths (including full URLs) and crawl-discovered `.sql` paths
  are probed directly, classified correctly, and that an ordinary JS asset is
  still rejected.

To revert **only** this file-scan wiring after it has been committed:

```powershell
git revert --no-edit 9535116
```

(The uncommitted frontend redesign remains untouched by that revert.)

## Live file-scan probe stream (terminal)

| Item | Value |
| --- | --- |
| Baseline commit | `01a2dfe` — *docs(backup): record the file-scan wiring change set and revert path* |
| Improvement commit | `c349c27` — *feat(scan): stream per-path file-scan probes to the live terminal* |
| Verification harness | `scripts/e2e-scan-accuracy.ts` (58 checks) |
| Engine | `server/src/functions/scan-sensitive-files.ts` |
| Frontend | `src/hooks/useScan.ts` |

What this change set adds:

- **One `probe` SSE event per attempted path**, emitted as soon as that
  request settles (not at the end of a batch). Each event carries the path,
  HTTP status, MIME type, byte count, a verdict and a human-readable reason.
  Verdicts: `found`, `missing`, `blocked`, `redirect`, `rejected`
  (soft-404/HTML/generic/score-below-threshold), `throttled`, `error`.
- **Live terminal lines** in both `files` and `both` modes:
  `[FILE] /.env → HTTP 200 · text/plain · 86 B — 2 KEY=VALUE assignments detected`,
  `[MISS] /.env.bak → HTTP 404`, `[PROTECTED] /config.php → HTTP 403 — protected`,
  `[REJECT] /about → HTTP 200 · text/html · 94 B — soft-404 page (0.0% length diff, HTML)`.
  An empty result is now explainable instead of appearing as a silent "not found".
- **User and crawl paths are scanned first.** Ranking is
  user/crawl (0) → bundled wordlist (1) → generated corpus (2), then severity.
  A 42 s wall-clock budget can no longer skip the exact files the user supplied.
- **Verdict summary in `complete`** (`found/missing/blocked/redirect/rejected/
  throttled/error`) and a terminal `[SUMMARY]` line, plus a `[HINT]` when an
  empty result is explained by soft-404/HTML pages.
- **Honest counters from the first event:** `scannedPaths`/`totalPaths` update
  on the initial `tested=0` progress event, so files-only mode never sits at
  `0/—` while the scanner is working.
- **Scheme-less host-prefixed entries** (`example.com/.env`,
  `127.0.0.1/app/.env`) have the host stripped before probing, so a wordlist
  pasted from a URL bar no longer turns into `/example.com/.env`. Follow-up
  commit `fde767b`.
- **Harness growth (51 → 58 checks):** asserts one probe per scanned path, that
  the verdict summary totals the scan, that a 403 file is reported as blocked
  (not found), that an HTML page is rejected with a visible reason, that user
  paths appear within the first probe batch, and that scheme-less host-prefixed
  entries are normalised with no host/scheme leaking into probe paths.

To revert **only** this probe-stream change after it has been committed:

```powershell
git revert --no-edit c349c27 fde767b
```

(The earlier file-scan wiring remains in place; only the live telemetry,
priority ranking and summary are removed.)

## Bounded terminal logs + committed live harness

| Item | Value |
| --- | --- |
| Baseline commit | `9c78822` — *docs(backup): record the host-prefixed wordlist fix* |
| Improvement commit | `1c41089` — *perf(scan): bound retained terminal logs* |
| Verification | `scripts/e2e-live-file-scan.mjs` (21 live checks), `scripts/e2e-scan-accuracy.ts` (58 checks) |
| Frontend | `src/hooks/useScan.ts` |

What this change set adds:

- **Bounded log retention.** `addLog` used to append forever and copy the
  whole array on every call. A file scan emits one line per probed path
  (~900), so repeated scans in a long session grew memory without limit.
  State now retains the newest 2,000 lines (the terminal still renders the
  newest 500), which keeps the live view smooth over many runs.
- **Committed live end-to-end harness.** The manual HTTP/SSE script moved
  from `.tmp/` to `scripts/e2e-live-file-scan.mjs`. It boots the real Express
  server, serves a soft-404 SPA origin plus an apex redirect, and asserts:
  one probe event per scanned path, a verdict summary that totals the scan,
  events arriving while the scan is still running, soft-404 shells rejected
  with a reason, a canonical apex origin followed, and files-only custom
  paths (relative, full URL) detected through the canonical origin. It is
  not part of the default offline suite because it binds ports and spawns a
  child server; ports are overridable with `SCAN_LIVE_API_PORT`,
  `SCAN_LIVE_ORIGIN_PORT`, `SCAN_LIVE_APEX_PORT`.

To revert **only** this change after it has been committed:

```powershell
git revert --no-edit 1c41089
```

(The probe stream and file-scan wiring remain in place; only the log cap and
the committed live harness are removed.)

To revert everything to the original v4.1 baseline (destructive):

```powershell
git reset --hard a6d7539
```

## Intruder spray/replay + injection module

| Item | Value |
| --- | --- |
| Baseline commit | `2e2452b` — *test(ui): cover the redesigned workbench and PDF report export* |
| Improvement commit | `462b58b` — *feat(intruder): spray mode, lockout circuit breaker, replay confirmation, timing enumeration and injection module* |
| Verification | `scripts/e2e-intruder.ts` (30 checks), `scripts/e2e-advanced-engine.ts` (56 checks) |
| Files | `server/src/functions/login-intruder.ts`, `server/src/advanced/injection.ts`, `server/src/functions/advanced-engine.ts`, `src/components/scan/IntruderPanel.tsx`, `src/components/scan/advanced/AdvancedPanel.tsx` |

What this change set adds:

- **Password-spray mode.** Spray tries one password across every username
  before moving to the next, which spreads the lockout budget instead of
  exhausting one account. The password set is capped at eight and duplicate
  credential pairs are removed before the run.
- **Lockout circuit breaker.** An `account-locked` verdict stops the attack
  immediately (even when `stopOnSuccess` is off), is counted in
  `stats.lockoutDetected`, and is still reported as a finding.
- **Replay confirmation.** A `login-success`, `mfa-required` or
  `password-change-required` verdict is only marked `confirmed` when a second,
  independent request reproduces it. If the replay does not reproduce the
  signal, the row is suppressed (`match: false`, confidence capped below 50)
  and the reason is kept in `confirmation`. A transport failure keeps the hit
  but marks it unverified.
- **Retry-After handling.** 429 responses are reported, adaptive throttling
  engages, and the next batch waits for the larger of the configured delay or
  the `Retry-After` value (hard-capped at five seconds).
- **Timing username enumeration.** A median-absolute-deviation pass on
  username-focused runs flags two or more slow outliers with baseline-sized
  bodies as `username-enumeration`, labelled as a signal that needs manual
  verification.
- **SQLi/file-disclosure module (`injection`).** A new advanced module tests
  URL parameters and GET form fields. A database error must be absent from the
  untouched baseline and a random-parameter control; file disclosure must
  return a known OS-file marker. Reflected payloads, generic 500 pages and WAF
  blocks do not count. Time-based probes are opt-in and require two delayed
  probes plus a `SLEEP(0)` control.

To revert **only** this change after it has been committed:

```powershell
git revert --no-edit 462b58b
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

`git revert 33e999e` reverts only the advanced-engine rebuild (calibration layer,
12 modules, dispatcher, advanced UI changes, advanced harness) and keeps all
earlier scan/recon/403 work.

`git revert 5219901` reverts only the advanced UI/UX pass (severity contract,
filters, empty states, collapsible setup, line-buffered streaming, auto-scroll,
fullscreen portal) and keeps the calibrated modules intact.

`git revert e85add8 e09930a f94d386 74325c5` reverts only the AI accuracy layer
(provider rewrite, sanitizers, grounded triage, provider health, grounded
callers, AI UI) and keeps all scanner/recon/advanced-engine work intact.

`git revert ec170d8` reverts only the AI v5 reasoning/schema upgrade (structured
output, reasoning routing, compat retry, Retry-After, cache-key isolation,
grounded evidence quotes and the sharper recon prompts) and keeps the earlier
AI accuracy layer intact.

`git revert 7087553 3df4899 2aefa02 3edfcb1` reverts only the payload-corpus
wiring (corpus data file, JWT/CSRF/rate-limit/cache and WAF/CMS/fuzzer/file
wiring, harness checks, UI copy) and keeps the calibrated engines and the 403
precision work intact.

`git revert e42d369 056f2e2 8ba6c21 2880f23` reverts only the post-corpus
accuracy audit (wordlist dedupe, JWT/CSRF/rate-limit/cache evidence, WAF budget,
fuzzer path priority, sensitive/CMS classification) and keeps the curated
corpus and all earlier engines intact.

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

All harnesses run fully offline against ephemeral `127.0.0.1` mock servers, so
they need no network access and no API keys:

```powershell
# 403 accuracy: secure origin, catch-all, login wall, soft-404,
# encoded catch-all, method tunnelling, IPv6 spoof, unstable 200,
# Next.js middleware, Envoy routing quirk, IIS ADS (~60 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-403-bypass.ts

# Scan accuracy: admin finder, SSO hints, sensitive files, backups,
# canonical-host redirects, files-only custom paths, live probes (58 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-scan-accuracy.ts

# Recon accuracy: crawl, Wappalyzer signatures, wordlist data, dir listing (38 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-recon-accuracy.ts

# Advanced engine: 13 modules, false-positive traps + planted true positives (56 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-advanced-engine.ts

# Intruder: success/MFA/lockout/429/CSRF/JSON/spray/timing (30 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-intruder.ts

# AI layer: schemas, reasoning, cascade, breaker, cache, sanitizers, grounding (84 checks)
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; npx tsx scripts/e2e-ai.ts

# Live end-to-end: real Express server + real HTTP origins + SSE (21 checks)
# Not part of the offline suite (binds ports and spawns a child server).
$env:TEMP="<repo>\.tmp"; $env:TMP=$env:TEMP; node scripts/e2e-live-file-scan.mjs
```

The AI harness points the provider base URLs at local mock servers and blanks
the real keys, so it is fully offline. It asserts that schemas and reasoning
levels are transported correctly, identical prompts are cached, a schema or
thinking rejection is retried in compatibility mode, `Retry-After` drives the
cooldown, a failed provider falls through to the next, the breaker skips a
cooling provider, invented URLs/CVEs/IDs/quotes are stripped or replaced, a
provider outage degrades to deterministic guidance, and the scan-analysis
endpoint cannot inflate the risk level, confidence, attack-surface score, CMS,
chains or zero-day hypotheses.

An advanced-engine run must find the planted `.env`, `.git/HEAD`,
`/.azure/credentials`, cache poison, `X-Forwarded-Prefix` poison,
`alg:none`/empty-signature bypass, recovered weak HS256 secret, kid
path-traversal injection, evaluated SSTI, unsigned CSRF form, blank/omitted/
duplicate-token CSRF bypass, empty CAPTCHA token, `X-Forwarded-For` and
`X-Real-IP` rate-limit bypass, debug hidden parameter and WordPress user API,
while **not** reporting the soft-404 shell, static assets, marketing "49",
reflected SSTI, token-enforced forms, enforced CAPTCHA, strict rate limiter,
strict WAF, wildcard CORS, public JWT endpoints, or a page that echoes every
query key. It must also confirm the planted SQL-error and `/etc/passwd`
disclosures while **not** reporting a reflected quote, a reflected traversal or
a clean page as injection.

An intruder run must confirm a real credential with a replay, classify an MFA
gate, stop on a lockout, suppress a one-shot success, respect 429/Retry-After,
work through a rotating CSRF token and a JSON API, ignore a uniform failure
page, spray password-first, and surface a timing enumeration signal.

A recon-accuracy run must detect WordPress/Next.js/ASP.NET from real structural
signals, must **not** detect a CMS from marketing copy, must find the robots,
sitemap and JS endpoints, must count a directory listing as a finding, and must
**not** report an empty SPA shell as an admin panel.

A 403-accuracy run must show `A found real bypasses`, all technique checks
passing, and **zero** successes for the catch-all, login-wall, soft-404,
encoded/case/unicode catch-all and one-off-200 origins. It must also prove the
Next.js middleware, Envoy forwarded-path and IIS `:$DATA` origins are bypassed
while their look-alike 404s are not. Any success on the trap origins means the
control-probe calibration or re-verification regressed and the scanner is
producing false positives.

## Notes

- The Supabase copies under `supabase/functions/` are older and already out of
  sync with the canonical backend. They are intentionally **not** part of this
  change set.
- The canonical backends are `server/src/functions/*.ts`; the `api/*.ts` files
  are thin Vercel wrappers that delegate to them.
- Always run `npm run build` (frontend) and a local smoke test after a revert.
