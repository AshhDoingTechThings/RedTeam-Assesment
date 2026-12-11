# Authorized Adversarial Testing (Authorized Full Red Team)

Portal card: **AUTHORIZED FULL RED TEAM**: *Deep Application Security Assessment.*
Access: ownership verification or documented authorization. Testing: authorized controlled assessment.

## Preconditions

1. **Asset ownership verified**, by HTTP file, DNS TXT or documented authorization (`/assets/{id}/verifications`).
2. **Scope policy**: assets, hosts, ports, path prefixes, excluded paths, categories, rate, budget and concurrency, plus any explicitly approved private-network integration.
3. **Signed authorization**: an HMAC-SHA256-signed (purpose-separated key), time-boxed snapshot of that policy with the signer's statement. It is revocable, and the scope cannot change after signing. Neither the user nor the AI can widen it automatically.

## Knowledge mode

The knowledge mode is chosen in the wizard's **Knowledge** step and is independent of what the authorization permits:

| Knowledge | Given to agents | Typical use |
|---|---|---|
| **Black Box** | Nothing internal | External attacker simulation: every active and intrusive technique the authorization allows, unauthenticated |
| **Grey Box** | Test identities, sealed for scanner workers (never shown to the model) | Authorization (BOLA/BFLA), data-exposure and session-invalidation testing |
| **White Box** | Identities and integration credentials (repositories, databases, cloud accounts) | Code, secrets, dependency, database and cloud configuration review |

A category that needs more knowledge than the engagement has is disabled in the wizard and refused by the policy engine. It is reported as *not tested*, never as passed. Black Box knowledge with identities, or credentials below White Box, is refused at launch, at job signing and by the scanner after the envelope is opened.

## How intrusive work is controlled

- Every category has a mode in the catalogue: `passive`, `safe_active` or `intrusive`.
- **Intrusive tasks pause for explicit human approval.** Nothing is sent until an admin or owner approves, and the decision and its comment are audited.
- Requests are pinned to resolved IPs inside the snapshot's hosts and ports; redirects and links that leave scope are recorded but never followed.
- Rate, concurrency and budget come from the snapshot and are enforced by the scanner and by a Redis limiter shared across workers.
- Proof of access uses **synthetic canaries** that the platform plants itself, never real customer data. Data-exposure checks stop at the canary and do not extract records.
- No credential guessing or brute force, no WAF bypass and no rate-limit evasion.
- Cancellation: the per-assessment **Emergency stop** and the organization-wide **Emergency stop · cancel all** in the Operator Console set a control flag that scanners poll between requests.

## Launch (API)

```http
POST /api/v1/orgs/{org}/assessments
{"assessment_mode": "authorized_full", "authorization_scope": "authorized_adversarial",
 "knowledge_mode": "grey_box", "authorization_id": "<uuid>", "name": "Q4 assessment",
 "categories": ["recon.discovery", "authz.access_control", "data.exposure"], "identity_ids": ["<uuid>", "<uuid>"]}
```

When `knowledge_mode` is omitted it is inferred from the categories and identities, which keeps older clients compatible. The `assessment:launch` permission is required.

## Evidence and verification

Findings carry one of five evidence tiers (`redteam/evidence/tiers.py`; see [EVIDENCE_VERIFICATION.md](EVIDENCE_VERIFICATION.md)):

- suspected
- observed exposure
- validated
- confirmed (synthetic access)
- confirmed (business impact)

A scanner report alone never makes a finding confirmed. Confirmation needs reproduced, stored evidence: for example, a canary read by an identity that should be denied.

## Report

The report contains:

- mode and knowledge labels, e.g. *"Authorized Adversarial Testing · Grey Box"*
- executive summary
- test identities (names and roles only)
- authenticated results and authorization findings
- verified synthetic-data access
- reproduction evidence (redacted, hash-addressed)
- attack paths (verified separately from hypothetical)
- coverage, including untested areas
- remediation

## Retest

**Retest open findings** keeps the original authorization, scope, mode and knowledge. It cannot widen any of them.
