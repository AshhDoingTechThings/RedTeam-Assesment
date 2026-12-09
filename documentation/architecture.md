# Architecture

RED TEAM AI runs authorized security assessments against assets that an organization has registered and proven it owns. It records every result as evidence and reports what was verified, what was only suspected, and what was not tested.

## Planes

```
                  ┌──────────────────────────── control plane ────────────────────────────┐
 Browser ──HTTPS──▶ web (Next.js, same-origin /api proxy) ──▶ api (FastAPI)                │
                  │                                              │                         │
                  │                         PostgreSQL (RLS) ◀───┤──▶ object storage (S3)  │
                  │                                              │                         │
                  │                    orchestrator worker (LangGraph, Celery "orchestrator")│
                  │                    scheduler (Celery beat: monitoring, stall recovery) │
                  └──────────────────────────────┬─────────────────────────────────────────┘
                                                 │ signed, expiring job envelopes (Redis "scans" queue)
                  ┌──────────────── execution plane ┴──────────────────────────────────────┐
                  │ scanner worker: typed tool adapters, no database, no master key,       │
                  │ egress-only network, read-only rootfs, all capabilities dropped        │
                  └──────────────────────────────┬─────────────────────────────────────────┘
                                                 ▼  only in-scope, SSRF-checked destinations
                                          authorized targets
```

- **Control plane** (`api`, `orchestrator`, `scheduler`): holds the database, the master key, the scope and authorization records, and the findings register.
- **Execution plane** (`scanner`): receives a job envelope that is HMAC-signed and expires. The envelope carries the tool name, target, category, scope snapshot, request budget and any test credentials, sealed with the scanner key. The scanner verifies the signature and expiry, re-checks scope, and runs only the named adapter. It then returns a normalized result. It cannot reach the database or decrypt anything except its own sealed credentials. `tests/test_execution.py::test_scanner_plane_runs_jobs_without_database_or_master_key` checks this.

Execution modes (`RT_EXECUTION_MODE`):

| Mode | Use | Behaviour |
|---|---|---|
| `inline` | local development, single node | The API runs the graph in a background thread. Tool jobs still pass through the same envelope signing and verification code. |
| `celery` | compose / Kubernetes | The graph runs on the `orchestrator` queue and tool jobs on the `scans` queue. |
| `sync` | tests | Everything runs in the request. |

## Backend modules (`services/api/redteam`)

| Module | Responsibility |
|---|---|
| `api/` | FastAPI app, routers, schemas, dependencies (sessions, CSRF, RBAC `require()`, rate limiting, trusted-proxy client IP) |
| `db/` | SQLAlchemy models, session factory, tenant context (`app.current_org`), set on every transaction |
| `security/` | AES-256-GCM with HKDF subkeys, HMAC signing, password hashing and policy, RBAC, credential vault, redaction |
| `scope/guard.py` | `ScopeGuard`: authorization window, categories, hosts, ports, path prefixes, exclusions |
| `net/` | SSRF guard (blocks loopback, private, link-local, metadata and reserved ranges; pins DNS; re-checks every redirect), `ControlChannel` cancellation, `RequestBudget`, AIMD rate controller that honours `429`/`Retry-After` |
| `policy/` | Test category catalog (passive / safe_active / intrusive) and `evaluate()`, which every task proposal must pass |
| `orchestrator/` | LangGraph flow and the provider-independent LLM gateway |
| `agents/specialists.py` | Chief agent plus specialists: Reconnaissance, Web Security, Authentication, Authorization, API Security, Database Security, Data Exposure, Cloud Security, Code & Supply Chain, Evidence Verification, Remediation |
| `integrations/` | `ToolAdapter` contract, registry, sandboxed CLI executor, native engines, external adapters (ZAP, Nuclei, Semgrep, Trivy, Gitleaks, Playwright) |
| `findings/service.py` | Normalization, fingerprinting and deduplication, evidence gate, CVSS, history |
| `evidence/`, `storage/` | Encrypted evidence objects with SHA-256 integrity, local or S3 backend |
| `reporting/` | Report data builder, HTML (Jinja2, autoescaped), PDF (ReportLab), JSON |
| `audit/log.py` | Hash-chained, append-only audit log and chain verification |
| `services/` | Ownership verification, authorizations, assessment lifecycle, monitoring, RBAC seed |
| `workers/` | Celery app, queues, scanner job execution |
| `lab/vulnerable_app.py` | A deliberately vulnerable local target that runs on loopback only. Used for tests and demos. |

## Assessment flow

1. **Register the target** (asset) inside a project.
2. **Verify ownership** with a DNS TXT record (`_redteam-verification.<host>`), an HTTP file (`/.well-known/redteam-verification.txt`), or a documented authorization that an approver accepts.
3. **Scope policy**: allowed hosts, ports, path prefixes, exclusions, categories, maximum mode, request budget and rate. For private address ranges, an approved `private_network` integration is also required.
4. **Authorization record**: signed and immutable (a database trigger enforces this). It snapshots the scope, has a validity window, and can be revoked exactly once.
5. **Launch**. The LangGraph orchestrator runs:

```
plan ─▶ policy_gate ─▶ dispatch ─▶ (after recon) replan ─▶ dispatch ─▶ verify ─▶ remediate ─▶ finalize
            │                                                     ▲
            └─ intrusive task ─▶ awaiting_approval ─▶ (human decision) ┘
```

   - **plan**: the Chief agent builds a deterministic plan from the selected categories and asset type. If an LLM is configured, it can only reorder or drop tasks and add a rationale. Its output is validated against the deterministic plan, so it cannot add tools, targets or categories.
   - **policy_gate**: `policy.evaluate()` checks scope, category, mode, tool availability and target type. Intrusive tasks need human approval.
   - **dispatch**: builds signed envelopes, runs adapters (inline or on the scanner queue), and ingests results through the evidence gate.
   - **verify**: builds coverage per category: `tested_findings`, `tested_passed`, `not_tested` (with the reason), `failed`.
   - **remediate**: creates remediation tasks for the distinct open findings.
   - **finalize**: the executive summary of record is deterministic. An optional LLM narrative is vetted for credential leakage and attached as advisory.
6. **Monitor**: live activity is read from the audit trail. The emergency stop cancels through `ControlChannel`.
7. **Review findings**. Each finding has a verification level (`confirmed`, `validated`, `suspected`, `unverified`) and an exposure class.
8. **Report**: PDF, HTML or JSON with integrity hashes. Untested areas are listed separately from passed areas.

## Findings and evidence

- **Evidence gate**: a finding can only claim `confirmed` or `validated` if it carries evidence. Otherwise it is downgraded to `suspected` or `unverified`. Adapters cannot upgrade a finding afterwards, and neither can an LLM.
- **Confirmed data exposure** is proven only with **canary resources**: synthetic records the customer plants, identified by a marker. An exposure is `confirmed` only when the canary marker is returned to an identity that must not see it. The platform never extracts unrelated data.
- **Deduplication**: the fingerprint is `(project, finding type, asset, endpoint, dedupe key)`. Site-wide weaknesses such as headers, CORS and cookies use `dedupe_scope="origin"`: one finding per `scheme://host:port`, with the affected URLs listed in `affected_endpoints`.
- **Evidence objects** are redacted (credentials, tokens, cookies, personal data), encrypted with AES-256-GCM, and stored with their SHA-256 digest. Every view is audited. Anyone with `evidence:read` can check integrity.

## AI safety boundaries

- The orchestrator never runs shell commands. Every action is a typed `TaskProposal` that names a registered adapter, and it must pass `policy.evaluate()`.
- CLI tools run through `integrations/executor.py`, which:
  - accepts only an argv list on an allowlist of binaries (no shell)
  - gives each run a fresh sandbox directory and a scrubbed environment
  - applies rlimits (CPU, address space, open files, file size, no core dumps) and a timeout
  - starts each run in its own process group so it can be killed
  - caps output size
- Target content (HTML, API specs, tool output) reaches the model only inside fenced, length-capped `<untrusted_target_data>` blocks with an explicit instruction to treat it as data. Model output is schema-validated. `tests/test_prompt_injection.py` runs a compromised model against an injected lab page.
- The model never receives credentials. Test identities are referenced by id, and secrets are released only to adapters inside sealed envelopes. Model text that contains a stored credential, or anything that looks like one, is rejected and audited as `llm.output_rejected`.

## Frontend (`apps/web`)

- Next.js App Router, React, TypeScript, Tailwind. Charts use Recharts; the attack graph uses React Flow (`@xyflow/react`).
- Same-origin proxy: the Next server rewrites `/api/*` to `API_INTERNAL_URL`, so session cookies stay `HttpOnly`, `SameSite=Strict`, first-party.
- CSRF: double-submit token (`rt_csrf` cookie, sent back as `X-CSRF-Token`) on every state-changing request.
- Security headers (CSP, HSTS, frame-ancestors none, nosniff, referrer policy, permissions policy) come from `next.config.ts`.
- Navigation has 21 sections. Each page reads live API data; none uses static mock data.

## Observability

- `/healthz` (liveness) and `/readyz` (database connectivity).
- `/metrics` (Prometheus). It requires a bearer token (`RT_METRICS_TOKEN`). Without a token it returns 404 in staging and production.
- OpenTelemetry traces go to `RT_OTEL_EXPORTER_ENDPOINT` when it is set.
- Grafana is provisioned with the Prometheus datasource (compose profile `observability`).
