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

## Stage 2: tool execution: **complete for built-in engines; external tools written, not run live**
- `ToolAdapter` contract, registry, health checks, sandboxed CLI executor (argv allowlist, rlimits, process group kill, output cap, scrubbed environment).
- Scope guard, SSRF guard with DNS pinning and redirect re-checks, request budget, AIMD rate controller, cancellation.
- Signed, expiring scanner job envelopes. The scanner plane runs without database access or the master key (verified by test).
- Built-in engines verified live: discovery, web config, exposure, API security, access control and canaries, session invalidation, PostgreSQL audit.
- External adapters (Semgrep, Trivy, Gitleaks, Nuclei, ZAP) are written, with parser unit tests. **Not run live here** because the binaries were not installed. The AWS audit is written but not run, because there was no account. Playwright is installed, and its health check passes.

## Stage 3: AI orchestration: **complete, verified**
- LangGraph flow: plan → policy gate → dispatch → replan after recon → verify (coverage) → remediate → finalize. Supports human approval pauses and stall recovery.
- Chief agent and 11 specialist agents produce typed task proposals. Every proposal passes `policy.evaluate()`.
- Provider-independent LLM gateway (`none`, `anthropic`). Output is schema-validated and constrained to the deterministic plan. Untrusted data is fenced. Credentials never reach the model. Model output is vetted and rejections are audited. The deterministic summary is the record; the AI narrative is advisory.
- Prompt-injection tests run compromised, garbage and honest model stubs against an injected target page. A real Claude model was **not** called in this environment (no API credentials). The gateway is covered by tests through stubs.

## Stage 4: exposure intelligence: **complete, verified**
- Finding normalization, fingerprint deduplication (origin-scoped for site-wide weaknesses, with affected URLs), evidence gate, CVSS v3.1 scoring, risk score, history, occurrences.
- Verification levels (`confirmed`, `validated`, `suspected`, `unverified`) and exposure classes. Canary-based proof of data exposure.
- Attack surface inventory, attack path graph (impact nodes only for validated or confirmed findings), domain views (authentication, API, database, data exposure, cloud).
- Remediation tasks, and a retest that is the only way a finding becomes `fixed`.

## Stage 5: reporting: **complete, verified**
- 20-section report in PDF (ReportLab), HTML (autoescaped Jinja2, strict CSP on download) and JSON. Each has a SHA-256 and downloads are audited.
- Coverage separates *tested with findings*, *tested and passed*, and *not tested* with the reason. Out-of-scope domains are labelled untested.
