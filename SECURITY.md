# Security Policy

## Authorized Use Only

AuthHunt is an active security testing tool. Every scanning module, 403 bypass
vector, credential test, and injection probe sends real HTTP traffic to the
target host you specify. Only run AuthHunt against infrastructure you own or
have explicit written authorization to test.

You are solely responsible for complying with applicable laws and engagement
rules of scope.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 4.1.x   | Yes       |
| < 4.1   | No        |

## Reporting a Vulnerability in AuthHunt

If you find a security issue in AuthHunt itself—such as server-side request
forgery (SSRF) edge cases, unsafe handling of fetched response bodies, local
credential exposure, or dependency vulnerabilities—do not open a public GitHub
issue with exploit details.

1. Use GitHub Security Advisories (**Security -> Advisories -> Report a
   vulnerability**) on the repository to open a private report.
2. Include the affected file paths, reproduction steps or proof of concept, and
   the potential impact.
3. Allow reasonable time to investigate, patch, and cut an updated release
   before public disclosure.

## Built-In Operational Guardrails

- **Time budgets & bounded requests**: Every Advanced Engine module enforces
  hard execution deadlines (20s–48s), while Login Intruder defaults to bounded
  `maxRequests` (2000) and `deadlineMs` (180s).
- **Lockout protection**: Login Intruder watches for account lockout signals
  and trips a circuit breaker before exhausting attempts.
- **No model-fabricated findings**: Optional language models (Gemini, Groq,
  NVIDIA NIM) assist with wordlists and summary phrasing only. Findings require
  observed HTTP responses validated against a calibrated target baseline.
- **Client-side keys**: API keys entered in Settings are stored in browser
  `localStorage` and forwarded per request only when provided; server keys stay
  in untracked `.env` files (`.env*` excluding `.env.example`).
