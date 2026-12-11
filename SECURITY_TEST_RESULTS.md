# Security Test Results

**Run:** 2026-12-10 on a local development machine.
**Command:** `cd services/api && RT_ENVIRONMENT=test RT_DATABASE_URL=postgresql://…/redteam_test pytest -q`
**Result:** **153 passed, 0 failed, 0 skipped.** `ruff check redteam tests` reports no findings.

Every test runs against the real FastAPI app and the real policy, scope, signing and scanner code, on PostgreSQL with row-level security. Targets are the local vulnerable lab and synthetic fixtures only.

| File | Tests | Security properties covered |
|---|---|---|
| `test_security_core.py` | 36 | SSRF: loopback, private, link-local and metadata addresses blocked; metadata blocked even with an approved CIDR; DNS re-check. Scope: host, wildcard, scheme, port, embedded credentials, paths, exclusions, time window, revocation, categories. Tampered authorization snapshots refused. Secret redaction. Envelope encryption bound to AAD. Vault release rules. CVSS. Hash-chained audit log that detects tampering. Spoofed `X-Forwarded-For` ignored. |
| `test_auth_and_tenancy.py` | 12 | Password policy, cookie flags, CSRF, login lockout, server-side logout, MFA and session rotation, RBAC (viewer and analyst limits), cross-tenant 404 everywhere, PostgreSQL RLS, append-only audit log |
| `test_job_signing.py` | 18 | Ed25519 job envelopes. Scanner holds only the public key and cannot forge jobs. Any modified field is rejected. Widened scope is rejected even with a recomputed digest. Replay, expiry and overlong lifetimes are rejected. Key rotation. Production scanner without keys rejects everything. |
| `test_execution.py` | 23 | `Retry-After` honoured and rate halved, persistent 429 stops instead of pushing. Budget exhaustion. Cancellation. Out-of-scope redirects are not followed and credentials are not forwarded. Direct requests to metadata or unlisted hosts are refused. Executor runs only allowlisted binaries with a scrubbed environment and refuses shell tricks; it enforces timeout, cancellation and an output cap. Job credentials are sealed. Tool/category mismatches, unapproved intrusive work and unauthorized categories are refused. Results never contain credentials. Parsers (semgrep, trivy, gitleaks without secret values, nuclei, zap). Missing tools report `not_installed`. The policy blocks out-of-scope and unselected work, and requires approval for intrusive categories. Database audit reads the catalog only. The scanner plane runs jobs without the database or master key. |
| `test_prompt_injection.py` | 6 | A compromised model cannot add tools, targets or categories. The model never sees credentials. Target text is fenced. The model cannot upgrade findings or hide gaps. Invalid output falls back to the deterministic plan. Report HTML is escaped. |
| `test_distributed.py` | 6 | Independent limiters share one budget. The replay guard is shared. Target leases cap concurrency across workers. A cooldown from one worker slows the others. Target rate spans workers. Two API processes enforce one limit. |
| `test_vertical_slice.py` | 8 | Full assessment lifecycle against the lab. Assessments cannot exceed authorized categories. Authorization requires verified ownership. Cancellation stops work. Canaries or assets with internal URLs are never requested. Canary markers are unique per project. |
| `test_modes.py` | 12 | The 12 dual-mode requirements; see [MODE_SECURITY_TEST_REPORT.md](MODE_SECURITY_TEST_REPORT.md) |
| `test_engagements.py` | 7 | Two-axis model, knowledge bound into signed jobs, agent registries, attack paths, operator console and emergency stop, mode catalog |
| `test_evidence.py` | 7 | Evidence tiers and verification manifests (no tier from scanner output alone) |
| `test_public_intel.py` | 10 | Public-intelligence engine. Scope-excluded linked resources are recorded and never requested. Credential-shaped strings are redacted. |
| `test_network_scanner.py` | 5 | nmap adapter: parsing, scope, sensitive-service classification |
| `test_tls_scanner.py` | 3 | testssl adapter: parsing, health reporting when the binary is absent |

## Portal

- `tsc --noEmit`: no errors.
- `next build`: compiled, 27 routes, including `/operator` and the new `/operations/new` mode selection.
- Playwright pass over the new pages (mode cards, both flows, External Discovery launch, operator console, agents, attack paths, reports): **0 console or page errors**.

## Limits of this evidence

- These are local results. They have not yet been reproduced in containers (Phase 5) or in CI (Phase 9).
- No live LLM provider was used. Prompt-injection tests use a scripted adversarial model, as decided for this sprint.
- External tools whose binaries are not installed locally report `not_installed`. Their real-execution status is listed in [TOOL_INTEGRATION_STATUS.md](TOOL_INTEGRATION_STATUS.md).
