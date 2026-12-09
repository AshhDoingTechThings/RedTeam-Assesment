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

## Stage 6: enterprise readiness: **partially complete**
Done:
- Docker Compose with network separation, a hardening anchor, and pinned images.
- Dockerfiles with checksum-verified tool downloads and non-root users.
- Kubernetes manifests: restricted PSS, default-deny NetworkPolicies, scanner egress excluding internal ranges.
- Prometheus metrics, OpenTelemetry hook, Grafana datasource.
- Continuous monitoring schedules.
- `.env.example`; the CLI (`migrate`, `tools`, `verify-audit`, `api`).

## Remaining work

Ordered by priority.

1. **Build and run the containers.** The images, compose stack and k8s manifests have never been built or deployed. Version pins (base images, MinIO tag, tool versions) need confirming on first build. Add CI that builds the images and runs the test suite inside them.
2. **Run the external tools live.** Run Semgrep, Trivy, Gitleaks, Nuclei and ZAP against the lab target and sample repositories in the scanner image. Then refresh the parser fixtures from real output.
3. **Asymmetric job envelopes.** Replace the shared-HMAC `RT_SIGNING_KEY` on scanners with Ed25519: the orchestrator holds the private key, scanners hold only the public key.
4. **Shared rate limiter.** Move the API sliding-window limiter to Redis so limits hold across replicas.
5. **Key rotation.** Add a re-encryption job for `RT_MASTER_KEY` and a key-versioned envelope format.
6. **Backup and DR runbook.** Define RPO/RTO, rehearse restores, and add evidence/database consistency checks after restore.
7. **Live LLM evaluation.** Run the Claude-backed planner against the injection suite with real credentials. Add an eval set covering plan quality and summary faithfulness.
8. **`apps/admin`**: a separate platform-operator console (tenant management, global tool health, abuse review). It does not exist yet; tenant administration currently lives in the main portal.
9. **SSO and SCIM** (OIDC/SAML) for enterprise identity, and API tokens for CI integrations.
10. **Evidence retention**: automatic purge policies per organization, and legal hold.
11. **More engines**: GraphQL introspection and authorization checks, OAuth/OIDC flow checks, GCP and Azure configuration audits, and cloud-native coverage in the attack graph.
12. **Frontend tests**: component and end-to-end tests, Playwright under CI. Screenshots were checked by hand in this pass.
