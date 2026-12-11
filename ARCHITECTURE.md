# Architecture: Engagement Model, Agents and Analysis

This document covers the engagement model added on top of the base platform. The base platform (planes, modules, assessment flow, findings, AI safety boundaries, frontend and observability) is described in [documentation/architecture.md](documentation/architecture.md), and the threat model in [documentation/threat-model.md](documentation/threat-model.md).

```
                       Portal (Next.js, apps/web)
   mode cards ─ External Discovery flow ─ Authorized wizard (+ knowledge step)
   operator console ─ attack paths ─ mode badges everywhere
                               │  same-origin /api proxy, session + CSRF
                               ▼
                       Control plane (FastAPI)
   RBAC per mode ─ AssessmentIn (extra=forbid) ─ /catalog/modes ─ /operator/*
                               │
   ┌───────────────────────────┴──────────────────────────────┐
   │ Orchestrator (LangGraph)                                  │
   │  plan → dispatch → verify → analyze → remediate → finalize│
   │  Chief agent + 11 testing specialists propose typed tasks │
   │  4 analysis agents read stored data only                  │
   └───────────────┬───────────────────────────────────────────┘
                   │ every task
                   ▼
   Policy engine: scope guard · authorization mode · knowledge mode ·
   agent registry · category mode/approval · forbidden params
                   │ allowed
                   ▼
   Job envelope (Ed25519, carries assessment_mode + knowledge_mode,
   sealed identities)  ──►  Scanner worker re-verifies everything
                   │                     │ typed adapters only, IP-pinned,
                   │                     │ rate/budget/cancel enforced
                   ▼                     ▼
   PostgreSQL (RLS per org; checks + immutability triggers on modes)
   Evidence store (redacted, SHA-256 addressed) ─ Audit log (hash chain)
```

## Engagement model

Two independent axes are fixed at creation and enforced at every layer:

- **Authorization mode**: External Discovery or Authorized Adversarial Testing.
- **Knowledge mode**: Black, Grey or White Box.

See [DUAL_MODE_ARCHITECTURE.md](DUAL_MODE_ARCHITECTURE.md). The two modes are described in [BLACK_BOX_MODE.md](BLACK_BOX_MODE.md) and [AUTHORIZED_FULL_MODE.md](AUTHORIZED_FULL_MODE.md).

The scope of an assessment is always a signed snapshot:

- **Authorized Adversarial Testing**: the owner's signed authorization record.
- **External Discovery**: a narrow snapshot that the server synthesizes and signs under a separate HMAC purpose.

`scope/context.py::load_assessment_guard()` is the only way any component obtains a scope guard for an assessment. It verifies the signature and checks that the snapshot's mode matches the assessment's.

## Agents

There is one Chief Security Intelligence Agent and 15 specialists. Each specialist has its own tool registry and permission policy, enforced by the policy engine. See [AGENT_REGISTRY.md](AGENT_REGISTRY.md).

Testing agents propose tasks. Analysis agents (Evidence Verification, Attack Path Intelligence, Risk Analysis, Remediation) have no tools.

## Evidence and analysis

- **Evidence tiers**, from suspected to confirmed business impact: [EVIDENCE_VERIFICATION.md](EVIDENCE_VERIFICATION.md).
- **Attack graph**: confirmed vs hypothetical paths, with risk only from verified evidence. See [ATTACK_PATH_ENGINE.md](ATTACK_PATH_ENGINE.md).
- **Tool adapters** and their real execution status: [TOOL_INTEGRATION_STATUS.md](TOOL_INTEGRATION_STATUS.md).

## Operator console

`GET /api/v1/orgs/{org}/operator/console` (portal `/operator`, polled every 4 s) shows every queued, running or approval-pending engagement with:

- authorization and knowledge mode, plus authorization state (valid, expired, revoked or invalid, with signature status), scope hosts and limits
- the agents involved, running tools and task counts by status
- findings by evidence tier and severity, and the evidence count
- resources: requests used against the budget, scan runs and scan seconds
- pending approvals

It also returns the organization's approval requests and the execution log (audit entries for active engagements).

`POST /api/v1/orgs/{org}/operator/emergency-stop` requires `operator:emergency_stop`. It cancels every active engagement in the organization, raises the control flag that scanners poll between requests, and writes an `operator.emergency_stop` audit entry. Nothing is resumed automatically. Individual engagements can also be cancelled from the console or from the assessment page.

## Where each concern lives

| Concern | Module |
|---|---|
| Modes, knowledge rules, Black Box limits | `redteam/policy/modes.py` |
| Policy decisions per task | `redteam/policy/engine.py` |
| Scope snapshots and guards | `redteam/scope/guard.py`, `redteam/scope/context.py` |
| Assessment creation and limits | `redteam/services/assessments.py` |
| Agents | `redteam/agents/specialists.py` |
| Orchestration | `redteam/orchestrator/graph.py` |
| Signed jobs and the scanner | `redteam/workers/jobs.py`, `redteam/security/signing.py` |
| Evidence tiers and manifests | `redteam/evidence/tiers.py`, `redteam/evidence/verify.py` |
| Attack paths and risk | `redteam/analysis/attack_paths.py` |
| Operator console | `redteam/api/routers/operator.py` |
| Mode-aware reports | `redteam/reporting/builder.py`, `templates/report.html.j2` |
| Schema | `alembic/versions/0005_assessment_modes.py`, `0006_knowledge_and_scope_axes.py` |
