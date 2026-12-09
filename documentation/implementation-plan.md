# Implementation plan and stage status

Status as of 10 December 2026. "Verified" means it was exercised in this environment: by the automated test suite (85 tests, PostgreSQL-backed), by a live end-to-end run through the portal against the local lab target, or by both. "Written, not run" means the code or configuration exists but was not executed here.

## Verification evidence

- **Backend tests**: `pytest`, 85 passed (auth, tenancy and RLS, scope, SSRF, redaction, adapters and parsers, worker isolation, cancellation, rate limiting, evidence integrity, reports, prompt injection, agent task authorization). `ruff check` is clean.
- **Frontend**: `tsc --noEmit` is clean. The `next build` production build succeeds with 28 routes.
- **Live end-to-end run** through the portal proxy against `redteam.lab.vulnerable_app`:
  - register, create project and asset
  - HTTP-file ownership verification
  - scope policy, signed authorization, identities and canaries
  - launch, intrusive approval, 9/9 tasks
  - 16 deduplicated findings, 3 confirmed: BFLA, session valid after logout, synthetic record readable by an unauthorized identity
  - PDF, HTML and JSON reports
  - valid audit chain
- **Portal**: every page was screenshotted with Playwright and showed zero console errors.

## Stage 0: architecture: **complete**
Architecture, threat model, database design, API reference, integration guide, admin guide and deployment guide are all in `documentation/`.

## Stage 1: platform foundation: **complete, verified**
- Organizations, users, memberships, RBAC (owner, admin, analyst, viewer), seeded permissions.
- Sessions: hashed tokens, idle and absolute TTL, CSRF double-submit, lockout, TOTP MFA with session rotation, logout revocation.
- PostgreSQL RLS (`FORCE`) plus application filtering. Cross-tenant requests return 404.
- Projects, assets, ownership verification (DNS TXT, HTTP file, documented authorization with four-eyes).
- Scope policies, HMAC-signed immutable authorizations, revocation.
- Credential vault (AES-256-GCM, HKDF), redaction, hash-chained append-only audit log.
- Trusted-proxy client IP handling, rate limits, body size cap, security headers, token-gated metrics.
