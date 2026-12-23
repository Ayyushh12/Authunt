# Changelog

All notable changes to AuthHunt are documented in this file.

## [4.1.0] - 2026-12-14

### Added
- **SQLi & File Disclosure module** (`injection` in `server/src/advanced/injection.ts`) covering baseline-calibrated error-based, boolean-differential, time-differential probes, and path traversal checks.
- **Password Spray mode** in Login Intruder (`spray`) alongside `sniper`, `pitchfork`, `cluster-bomb`, and `credential-stuffing`, plus lockout circuit breaker, automatic replay confirmation, and response-timing user enumeration detection.
- **Theme palette system** in Settings (`Ember Slate`, `Cobalt Glass`, `Graphite Noir`) with Light/Dark/System mode and configurable backdrop translucency.
- **UI & PDF export regression tests** (`src/test/ui-redesign.test.tsx`, `src/test/pdf-export.test.ts`) plus offline E2E harnesses under `scripts/`.

### Changed
- **Workbench UI & PDF Report Redesign**: Migrated workbench navigation and controls to Fluent UI icons (`@fluentui/react-icons`), dense multi-panel layouts across Scanner, 403 Bypasser, Login Intruder, Advanced Engine, Wordlists, Reports, and Settings, and redesigned PDF reports using crisp vector framing without decorative dots.
- **Bounded terminal logs**: Capped retained client-side log buffers in `useScan` to keep long reconnaissance sessions responsive.
- **Schema-guided provider cascade** (`server/src/ai-provider.ts`, `server/src/lib/ai-triage.ts`): Structured JSON schema decoding across Gemini (`gemini-3.6-flash` default), Groq, and NVIDIA NIM with deterministic fallback and grounded CWE triage rules.

### Fixed
- **Sensitive file discovery wiring**: Wired real per-path file scanning and live SSE progress logs in both `files` and `both` scan modes; handled scheme-less host-prefixed entries cleanly in custom wordlists.
- **403 Bypasser vector upgrades**: Added proxy normalization quirks, IIS Alternate Data Stream (ADS) vectors, HTTP method-case variants, and duplicate-header checks backed by control-probe verification.
- **SSO & Auth evidence tracking**: Recorded `WWW-Authenticate` schemes cleanly and refined SSO redirect detection, `robots.txt`/`sitemap.xml` path extraction, and CMS/GraphQL structural proof requirements to suppress false positives.
