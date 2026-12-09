# Threat model

Method: STRIDE over the data flows in [architecture.md](architecture.md). This platform is offensive tooling. Its worst outcome is being turned against systems nobody authorized, so misuse of the platform is treated as seriously as an attack on it.

## Assets to protect

| Asset | Where it lives | Protection |
|---|---|---|
| Customer credentials (test identities, DB DSNs, cloud keys) | `credential_references`, encrypted | AES-256-GCM vault (HKDF subkey of `RT_MASTER_KEY`). Released only to adapters, sealed with `RT_SCANNER_KEY`. Never sent to the LLM, never logged. |
| Evidence (HTTP exchanges, tool output) | object storage | Redacted before storage, then encrypted, with a SHA-256 digest in the database. Views are audited. Viewers cannot read it. |
| Authorization records | `authorizations` | HMAC-signed and immutable (DB trigger). Revocation is one-way. They cannot be deleted. |
| Audit log | `audit_logs` | Hash-chained. A trigger blocks UPDATE and DELETE. The chain is verified through the API. |
| Tenant data | all tenant tables | PostgreSQL RLS (`FORCE`) plus an org filter on every query. |
| Signing and encryption keys | environment / secret manager | Required outside development. Not present in the scanner container (it holds only `RT_SIGNING_KEY` and `RT_SCANNER_KEY`). |

## Trust boundaries

1. Browser → web → API (internet-facing).
2. API / orchestrator → PostgreSQL, Redis, object storage (internal network `control`).
3. Orchestrator → scanner, via signed envelopes on Redis (internal network `scanbus`).
4. Scanner → targets (network `egress`, SSRF-guarded).
5. Orchestrator → LLM provider (outbound; prompts contain untrusted target data).

## Threats and mitigations

### Misuse: testing things nobody authorized

| Threat | Mitigation | Test |
|---|---|---|
| Testing a domain the user does not own | DNS TXT or HTTP-file verification, or documented authorization accepted by an approver. Assessments refuse unverified assets. | `test_vertical_slice.py` |
| Scope creep (agent or user adds hosts or categories mid-run) | Scope is snapshotted into the signed authorization. `ScopeGuard` checks every URL, host, port, path and category. The planner cannot add targets. The LLM can only reorder or drop. | `test_security_core.py`, `test_prompt_injection.py` |
| SSRF to internal infrastructure (loopback, RFC1918, link-local, metadata, CGNAT, IPv6 ULA) | `net/guard.py` resolves once, pins the IP, and re-checks every redirect hop. Private ranges need an owner-approved `private_network` integration and per-policy CIDRs. k8s NetworkPolicy and compose networks repeat this at the network layer. | `test_security_core.py` |
| DNS rebinding | DNS is pinned: the connection goes to the validated IP, with the original Host header and SNI. | `test_security_core.py` |
| Overloading a target / evading WAF | Request budget, AIMD rate controller that backs off on `429`/`503` and honours `Retry-After`, honest User-Agent, no WAF-evasion techniques. | `test_execution.py` |
| Destructive tests without consent | Category modes: `intrusive` always needs a human approval, recorded with the approver. | `test_vertical_slice.py` |
| Bulk data extraction | Data exposure is proven only with customer-planted canary markers. Response bodies are excerpted and redacted. The DB audit reads catalog views only. | `test_execution.py::test_database_audit_reads_catalog_only` |
| Credential guessing or brute force | No such adapter exists. Authentication tests use only customer-supplied test identities. | design |
| Runaway job after a stop | `ControlChannel` cancellation is checked between requests. Tool processes run in their own process group and are killed on cancel or timeout. | `test_vertical_slice.py` (cancel), `test_execution.py` |

### AI-specific

| Threat | Mitigation | Test |
|---|---|---|
| Prompt injection from target content (HTML comments, hidden text, OpenAPI descriptions) | Untrusted content is fenced in `<untrusted_target_data>` and length-capped. The system prompt marks it as data. Output is schema-validated against the deterministic plan, so the model cannot add tools, targets or categories, upgrade findings, or hide coverage gaps. | `test_prompt_injection.py` (compromised and garbage providers against the injected lab `/about`) |
| Model leaking credentials into a report | The model never sees them. Output is vetted against stored secrets and credential patterns. If it fails, it is rejected and audited (`llm.output_rejected`). The summary of record is deterministic; the LLM narrative is labelled advisory. | `test_prompt_injection.py` |
| Agent executing commands | There is no shell tool. Adapters are typed. The CLI executor accepts argv only, for allowlisted binaries, inside a sandbox directory with rlimits. | `test_execution.py` |
| Fabricated findings | Evidence gate: no evidence means downgrade. Verification levels come from adapters, never from the model. | `test_vertical_slice.py`, `test_prompt_injection.py` |

### Platform attacks (STRIDE)

| STRIDE | Threat | Mitigation |
|---|---|---|
| Spoofing | Session theft, credential stuffing | `HttpOnly`/`Secure`/`SameSite=Strict` cookies; sessions stored hashed server-side with idle and absolute TTL; lockout after N failures (persisted); optional TOTP MFA with session rotation; rate-limited login and registration |
| Spoofing | Forged `X-Forwarded-For` to dodge rate limits | XFF is honoured only from `RT_TRUSTED_PROXY_CIDRS`, using the right-most untrusted hop |
| Tampering | Forged scanner jobs | HMAC-signed envelopes with expiry (`RT_SCANNER_JOB_TTL_SECONDS`); the scanner re-checks scope |
| Tampering | Editing evidence, authorizations or audit entries | SHA-256 digests; immutability triggers; hash chain |
| Tampering | CSRF | Double-submit token on every state-changing request; `SameSite=Strict` |
| Repudiation | "I didn't approve that" | Audit log records actor, IP, action and details for approvals, authorizations, launches, evidence views and triage |
| Information disclosure | Cross-tenant reads | RLS `FORCE` plus org filter; cross-tenant IDs return 404, not 403 (`test_auth_and_tenancy.py`) |
| Information disclosure | Secrets in logs | Redaction on logs, evidence and audit details; Pydantic `SecretStr` config |
| Information disclosure | XSS via target content shown in the portal or reports | React escaping; evidence rendered as text only; Jinja2 autoescape; strict CSP |
| Information disclosure | `/metrics` exposure | Bearer token; 404 in staging/production without one |
| Denial of service | API flooding | Per-client-IP sliding-window limit on `/api/*`, plus tighter per-IP and per-email limits on login, registration and MFA; 2 MiB request body cap (in-process; see residual risks) |
| Elevation of privilege | Viewer or analyst performing admin actions | Permission checks on every route (`require()`); tested per role |
| Elevation of privilege | Scanner compromise pivoting to the control plane | No database credentials, no master key, separate networks, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, no Docker socket |

## Residual risks and open items

- **Shared-secret envelopes**: the scanner holds `RT_SIGNING_KEY`, so a compromised scanner could forge envelopes for other scanners. Plan: Ed25519, with the private key held only by the orchestrator.
- **In-process rate limiter**: limits are per replica. Multi-replica deployments need the Redis-backed limiter.
- **LLM provider**: target excerpts (redacted) leave the boundary when an LLM is enabled. Default is `RT_LLM_PROVIDER=none`.
- **External tools**: ZAP, Nuclei, Semgrep, Trivy and Gitleaks have not been exercised live in this environment. Their output parsers are unit-tested (`test_execution.py`) against representative output samples only.
- **Container images and k8s manifests**: written but not built or deployed in this environment.
