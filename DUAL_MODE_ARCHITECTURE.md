# Assessment Modes: Two Independent Axes

Every assessment is described by two independent settings. Both are fixed when the assessment is created and cannot be changed afterwards. Both are stamped on every task, finding, report and audit entry.

| Axis | Values | Decides |
|---|---|---|
| **Authorization mode** (`authorization_scope`) | `external_discovery`, `authorized_adversarial` | What the platform may *do* to the target |
| **Knowledge mode** (`knowledge_mode`) | `black_box`, `grey_box`, `white_box` | What internal information the agents are *given* |

"Black Box" is a statement about knowledge, not about intrusiveness. An Authorized Adversarial engagement with Black Box knowledge still runs every active and intrusive technique that its signed authorization permits. It simply works from the outside, without identities, source code or integration credentials. The absence of internal knowledge never disables authorized testing.

## Valid combinations

| | Black Box | Grey Box | White Box |
|---|---|---|---|
| **External Discovery** | ✅ (the only option) | ❌ | ❌ |
| **Authorized Adversarial Testing** | ✅ | ✅ | ✅ |

External Discovery is always Black Box: internal knowledge requires an authorized engagement. The rule is enforced in four places:

1. **Request schema**: `AssessmentIn.mode_problems()` returns 422.
2. **Policy engine**: `combination_problems()` refuses every task.
3. **Job signing and the scanner**: `build_job` refuses to sign, and `execute_job` re-checks the signed body.
4. **PostgreSQL**: the `ck_assessments_scope_matches_mode` check constraint.

The legacy `assessment_mode` column (`external_black_box` / `authorized_full`) is kept for backward compatibility. It maps one-to-one onto `authorization_scope`.

## Knowledge levels

| Knowledge | Agents receive | Unlocks categories |
|---|---|---|
| Black Box | Nothing internal | Everything the authorization permits that needs no internal knowledge (recon, web, CORS, exposure, API, unauthenticated session checks, DAST, infrastructure, TLS) |
| Grey Box | Test identities (sealed for scanner workers only) | `authz.access_control`, `data.exposure`, `auth.session_invalidation` |
| White Box | Identities and integration credentials (repositories, databases, cloud accounts) | `code.sast`, `code.secrets`, `code.dependencies`, `db.config_audit`, `cloud.config_audit` |

The source of truth is `CATEGORY_MIN_KNOWLEDGE` in `services/api/redteam/policy/modes.py`. It is served to the portal by `GET /api/v1/catalog/modes`, so the UI never shows a limit that differs from the one the server enforces.

## Enforcement layers

A request has to pass every layer independently. No layer trusts an earlier one.

| Layer | Check | Code |
|---|---|---|
| API schema | `extra="forbid"`; scope/knowledge combination; Black Box requires `asset_id` and acknowledgement | `api/schemas.py` |
| RBAC | `assessment:launch` (Authorized) vs `assessment:launch_black_box` (External Discovery), checked per mode for launch, cancel and retest | `api/routers/assessments.py`, `security/rbac.py` |
| Service | Knowledge validated against categories and identities; External Discovery public-resolution check and launch rate limits | `services/assessments.py` |
| Scope snapshot | Authorized: the signed authorization record. External Discovery: a server-synthesized snapshot HMAC-signed under a **separate purpose** (`black-box-scope-context`), so one can never be replayed as the other | `scope/context.py`, `scope/guard.py` |
| Policy engine | Mode, combination, knowledge, agent permission and forbidden-parameter checks for every proposed task | `policy/engine.py` |
| Job envelope | Ed25519-signed body carries `assessment_mode` and `knowledge_mode` | `workers/jobs.py::build_job` |
| Scanner worker | Re-verifies the signature, the snapshot mode, the knowledge declaration (before unsealing), sealed credentials against knowledge, and Black Box parameters | `workers/jobs.py::execute_job` |
| Database | Check constraints; triggers make the mode, scope, knowledge, authorization, scope context and target of an assessment, and the modes of findings and tasks, immutable | migrations `0005`, `0006` |

The AI orchestrator cannot alter any of these settings. It proposes typed tasks, and the policy engine and scanner decide. An agent cannot grant itself permissions: `agent_permission_problem()` refuses any tool or category outside the agent's registry entry, and unknown agents are refused outright.

## Data model

Migration `0005_assessment_modes` adds:

- `assessments.assessment_mode`, `scope_context` (the signed Black Box snapshot) and `target_host`.
- `authorization_id`, which becomes nullable (External Discovery has no authorization record).
- `assessment_mode` on findings, agent tasks and reports.

Migration `0006_knowledge_and_scope_axes` adds `authorization_scope` and `knowledge_mode`. It backfills existing rows: assessments that used code/db/cloud categories become White Box, those that used identities become Grey Box, and all others become Black Box. The backfill runs under the RLS bypass, so no tenant's rows are skipped.

Black Box finding fingerprints include the mode. A passive indicator therefore never merges with, or overwrites, a verified finding from an authorized engagement on the same endpoint.

## Portal

`/operations/new` opens with two cards: **EXTERNAL BLACK BOX** and **AUTHORIZED FULL RED TEAM**.

- **External Discovery flow** (`components/external-discovery.tsx`): pick or add a public web or API target without verification, review the fixed passive checks and limits, acknowledge, and launch.
- **Authorized wizard**: target → signed authorization → knowledge (Black, Grey or White) → categories (those that need more knowledge are disabled with the reason) → identities (hidden for Black Box) → review.

Mode badges appear on the operations list, assessment detail, findings, finding detail, reports and the operator console.

See also: [BLACK_BOX_MODE.md](BLACK_BOX_MODE.md), [AUTHORIZED_FULL_MODE.md](AUTHORIZED_FULL_MODE.md), [MODE_SECURITY_TEST_REPORT.md](MODE_SECURITY_TEST_REPORT.md).
