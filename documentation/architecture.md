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
