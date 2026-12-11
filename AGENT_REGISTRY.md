# Agent Registry

The **Chief Security Intelligence Agent** plans and coordinates the assessment. The platform has 15 specialists: the 12 the specification requires plus Data Exposure, Code & Supply Chain and Public Intelligence. Each specialist has a fixed **tool registry** and a per-category **permission policy**, both defined in `services/api/redteam/agents/specialists.py` and served at `GET /api/v1/catalog/agents` (shown on the portal's *AI Agents* page).

## Rules every agent is bound by

- Agents **propose** typed tasks: an agent, a tool, a category, a target and parameters. They never execute anything themselves. There is no shell, no Docker socket and no raw network access.
- `policy/engine.py::agent_permission_problem()` refuses any proposal whose tool or category is outside that agent's registry entry. **Unknown agents are refused.** There is no bypass, including in tests.
- On top of that, the policy engine applies scope, authorization mode, knowledge mode, category mode and approval rules. An agent cannot grant itself permissions, add targets or widen scope.
- Content from targets reaches any LLM only as fenced, untrusted data. It is never treated as instructions.
- Raw credentials never enter prompts. Identities are sealed for scanner workers and unsealed only inside a verified job.

## Chief Security Intelligence Agent

The Chief plans the assessment from the authorized scope, the knowledge mode and the reconnaissance results. It prioritizes tasks (LLM-assisted when configured, deterministic otherwise), delegates to specialists through the policy engine, tracks state and coordinates the final report. It runs the LangGraph pipeline `plan → dispatch → verify → analyze → remediate → finalize`.

## Testing agents

Knowledge column: **B** means Black Box is enough; **G** means Grey Box is needed; **W** means White Box is needed. **ED** means the category is also allowed in External Discovery.

| # | Agent (`key`) | Tools | Categories (minimum knowledge) |
|---|---|---|---|
| 1 | Reconnaissance (`recon`) | `rt-discovery` | `recon.discovery` (B, ED) |
| 2 | Web Application Security (`web`) | `rt-web-config`, `rt-exposure`, `zap`, `nuclei`, `playwright` | `web.headers` (B, ED), `web.cors` (B), `web.exposure` (B), `web.dast_passive` (B), `web.dast_active` (B), `evidence.screenshot` (B) |
| 3 | API Security (`api`) | `rt-api-security` | `api.security` (B) |
| 4 | Authentication Security (`authn`) | `rt-web-config`, `rt-session-invalidation` | `auth.session` (B), `auth.session_invalidation` (G) |
| 5 | Authorization Security (`authz`) | `rt-access-control` | `authz.access_control` (G) |
| 6 | Database Security (`database`) | `rt-db-audit` | `db.config_audit` (W) |
| 7 | Cloud Security (`cloud`) | `rt-cloud-aws` | `cloud.config_audit` (W) |
| 8 | Infrastructure Security (`infra`) | `nmap`, `testssl` | `infra.network` (B), `public.tls` (B, ED) |
| — | Data Exposure (`exposure`) | `rt-access-control` | `data.exposure` (G) |
| — | Code & Supply Chain (`code`) | `semgrep`, `gitleaks`, `trivy` | `code.sast` (W), `code.secrets` (W), `code.dependencies` (W) |
| — | Public Intelligence (`intel`) | `rt-public-intel` | `public.dns`, `public.tls`, `public.ct`, `public.js_assets`, `public.exposure_indicators`, `intel.advisories` (all B, ED) |

In External Discovery, Reconnaissance always crawls with robots.txt honoured. Infrastructure Security plans nothing there, because `infra.network` is not an External Discovery category.

## Analysis agents

These agents have **no tools**. They work only on stored findings and evidence, so they cannot send traffic.

| # | Agent (`key`) | Responsibility |
|---|---|---|
| 9 | Attack Path Intelligence (`attack_path`) | Builds the attack graph and separates verified from hypothetical paths ([ATTACK_PATH_ENGINE.md](ATTACK_PATH_ENGINE.md)) |
| 10 | Evidence Verification (`verification`) | Re-checks evidence, assigns evidence tiers and coverage; never confirms on a scanner's word alone ([EVIDENCE_VERIFICATION.md](EVIDENCE_VERIFICATION.md)) |
| 11 | Risk Analysis (`risk`) | Prioritizes findings by evidence-based risk; only verified-path membership raises priority |
| 12 | Remediation (`remediation`) | Plans remediation items from verified root causes |

Each analysis step is audited: `evidence.verified`, `attack_paths.analyzed`, `risk.prioritized` and `remediation.planned`.

## Adding an agent

1. Subclass `Agent` with `key`, `name`, `phase`, `kind`, `tools`, `categories` and `plan()`.
2. Add it to `SPECIALISTS` (testing) or `ANALYSTS` (analysis). `AGENT_PERMISSIONS` is derived from these lists.
3. Every tool must be a registered typed adapter, and every category must exist in `policy/catalog.py`.
4. Add a test proving the agent is refused outside its registry (see `tests/test_engagements.py::test_each_agent_has_a_tool_registry_and_permission_policy`).
