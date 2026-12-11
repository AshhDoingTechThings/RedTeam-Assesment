# Attack Path Engine

The Attack Path Intelligence and Risk Analysis agents run in the orchestrator's `analyze` node, after evidence verification. They read stored findings, evidence, attack-surface items, canaries and the signed scope, and nothing else. The engine sends no traffic and calls no tools, and it never produces an attack path from inference alone without labelling it as such.

Code: `services/api/redteam/analysis/attack_paths.py` (`build_attack_graph`, `prioritize_risk`).
API: `GET /api/v1/orgs/{org}/assessments/{id}/attack-graph`.
Portal: the assessment detail page and *Attack Path Graph → Verified vs hypothetical paths*.

## Graph

| Node kind | Built from |
|---|---|
| `attacker` | Always present: the external, unauthenticated attacker |
| `asset` | Assets in the signed scope snapshot |
| `entry_point` | Discovered routes, forms and API operations of this assessment (at most 60) |
| `auth_boundary` | Authentication boundary when a login or protected URL is known or knowledge is above Black Box; authorization boundary when knowledge is above Black Box |
| `api_dependency` | Documented API operations, with whether they declare security |
| `trust` | Browser trust granted to arbitrary origins (credentialed CORS findings) |
| `vulnerability` | Each finding, with its evidence tier, severity, CVSS and whether it is evidence-backed |
| `data_resource` | Synthetic canary resources, or "application data (unspecified)" when a data-reaching finding has no canary |
| `control_failure` | Added only when a verified finding crosses a boundary |

Every edge carries `verified: true|false`. An `accesses` edge to a data resource is verified only by **confirmed**-tier evidence, such as a synthetic canary read by an identity that should be denied.

## Paths

- **Direct**: attacker → entry point → one vulnerability → asset or data. Informational findings do not form paths.
- **Chain**: an *enabler* → an *impact* finding on the same asset.
  - Enablers are findings that give the attacker something usable: an exposed `.git` or `.env`, leaked credentials in public JavaScript, public source maps, a public API specification, advertised sensitive paths, reachable sensitive services, or credentialed any-origin CORS.
  - Impacts are authentication/authorization boundary crossings and data-reaching findings.
  - Hardening gaps (missing CSP, a missing HttpOnly flag, version banners) are reported on their own and **never chained**.

A path is **verified** only when every step has validated-or-stronger evidence (`tier_rank ≥ validated_vulnerability`). Otherwise it is **hypothetical**.

In a chain, each step is judged on its own evidence. **The link between steps is inferred from the finding types, not demonstrated**, so every chain carries `link: "inferred"` and the portal shows *"steps evidenced · link inferred"*.

## Risk score

```
risk(path) = min(10, max_cvss(steps) × criticality_factor(asset) × (1.0 if reaches_data else 0.85))
criticality_factor: low 0.6 · medium 0.8 · high 1.0 · critical 1.2
```

- **Verified paths** get `risk_score` from this formula.
- **Hypothetical paths** get `risk_score = 0`. Their would-be value is reported separately as `speculative_score` and never feeds any total.
- `reaches_data` on a verified path needs confirmed-tier evidence on the data-reaching step.
- A chain never scores above its strongest verified step, because the score uses the maximum CVSS of the steps, not a sum.
- `summary.verified_risk_score` is the maximum over verified paths.

`prioritize_risk()` orders findings by severity and evidence. Membership of a **verified** path raises a finding's priority to that path's score; membership of a hypothetical path never does.

## Summary fields

`nodes`, `edges`, `paths`, `verified_paths`, `hypothetical_paths`, `confirmed_vulnerabilities`, `evidence_backed_vulnerabilities`, `potential_vulnerabilities`, `verified_risk_score`, `knowledge_mode`, `authorization_scope`.

## Behaviour by mode

- **External Discovery** findings are capped at `validated` and never confirmed, so no verified path reaches data. This is tested in `test_attack_paths_separate_verified_from_hypothetical`.
- **Black Box knowledge** creates no authorization boundary, because no identities exist to test one. Authentication boundaries appear only when a login or protected URL is known.

## Verification

- `tests/test_engagements.py::test_attack_paths_separate_verified_from_hypothetical` covers: required node kinds; verified paths only with evidence-backed steps; hypothetical risk always 0; summary risk equal to the maximum verified score; chains marked inferred; hardening findings never chained; chain risk bounded by step CVSS; External Discovery never confirmed; analysis audit entries present.
- Live lab run (Grey Box, 16 findings): 30 verified paths, 5 hypothetical, verified risk 7.73. The hypothetical paths are exactly those that include the one *suspected* finding ("API response contains sensitive-looking fields").
