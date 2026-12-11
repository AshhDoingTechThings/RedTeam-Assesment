# Evidence Verification

How the platform decides what a finding actually proves, and how it guarantees the evidence behind it has not
been altered (spec section 5). The rule throughout: **a finding is never "confirmed" because a scanner said so.**

Two subsystems cooperate:

1. The **ingest pipeline** (`services/api/redteam/findings/service.py`) — produces, redacts, hashes and stores
   evidence, and gates the verification level a finding may claim.
2. The **evidence package** (`services/api/redteam/evidence/`) — read-side reasoning: the five-tier confidence
   ladder and a per-finding integrity manifest. Used by reports, the attack-path graph and the operator console.

## 1. Evidence capture and the verification gate (ingest)

Every tool result is normalized to `NormalizedFinding` + `EvidenceItem`. At ingest:

- **Redaction** — `redact_obj()` strips secrets before anything is stored; credential values are never persisted
  (the gitleaks and public-JS paths deliberately drop the matched value, keeping only type and location).
- **Content addressing** — each `EvidenceItem` becomes an `Evidence` row with `sha256`, `size_bytes`,
  `content_type`, `storage_key` and a redacted `preview`; the blob lives in object storage, keyed by its hash.
- **Verification gate** (`verification_gate()`): downgrades unsupported claims —
  - `confirmed`/`validated` with **no evidence attached** → `suspected`;
  - `confirmed` on a synthetic-access type (BOLA/BFLA/synthetic-data) without the **canary marker present** in
    evidence → `suspected`;
  - `suspected` may not carry `high` confidence; `unverified` is forced to `low`.
- **Mode caps** (`apply_mode()`): an External Discovery (Black Box) assessment cannot record `confirmed`, and its
  exposure classes are capped — so passive observation can never masquerade as proven exploitation.

A finding persists with: id, asset, category, severity, confidence, timestamps (`first_seen`/`last_seen`),
`tool_name`/`tool_version`, `reproduction` steps, `endpoint`/`affected_endpoints`, `cwe`, `cvss_vector`,
`risk_score`, and its related `Evidence` rows (each a sanitized request/response or tool output + hash). This
covers the spec's required confirmed-finding fields; the one field no engine yet produces — a demonstrated
`verified_impact` — is discussed below and is reported as absent rather than invented.

## 2. The five-tier evidence ladder (`redteam/evidence/tiers.py`)

`evidence_tier(finding) -> str` places a finding on exactly one tier, derived only from what was proven
(`verification`, `exposure_class`, `type_key`, attached evidence, and an evidence-derived `verified_impact`):

| Tier | Meaning | Requires |
|---|---|---|
| `confirmed_business_impact` | a business consequence was demonstrated | confirmed + evidence + synthetic-access + an explicit **`verified_impact`** signal |
| `confirmed_synthetic_access` | unauthorized access to a synthetic/canary resource was proven | confirmed + evidence + synthetic-access type or `verified_synthetic_data_access`/`confirmed_authorization_failure` exposure class |
| `validated_vulnerability` | reproduced by a controlled check | `validated` + evidence, or `confirmed` + evidence on a non-synthetic type |
| `observed_exposure` | directly observed but exploitability unproven | `configuration_weakness`/`suspected_exposure`, or `validated` with no stored blob |
| `suspected_vulnerability` | indicator only | everything else, incl. **`confirmed` with no evidence** |

Invariants (all covered by `tests/test_evidence.py`):

- A `confirmed` claim **with no evidence** maps to `suspected_vulnerability` — a scanner's self-assertion never
  rises.
- `confirmed` that proved no synthetic access maps only to `validated_vulnerability`.
- **`confirmed_business_impact` is keyed solely on an evidence-derived `verified_impact` string**, never on the
  `business_impact` field (which ingest always fills with generic catalog text). No current engine emits
  `verified_impact`, so **tier 1 does not occur in the lab today** — reports therefore state "no business impact
  demonstrated" rather than overclaiming.

`tier_rank(tier)` gives the ordinal (0 = suspected … 4 = confirmed_business_impact). The attack-path graph treats
tiers `confirmed_synthetic_access`/`confirmed_business_impact` as confirmed edges and the rest as hypothetical.

## 3. Evidence integrity manifest (`redteam/evidence/verify.py`)

- `evidence_manifest(db, finding_id)` builds `{finding_id, algo:"sha256", count, items:[{id,kind,sha256,
  size_bytes,storage_key,tool}], manifest_sha256}`. The manifest hash is **order-independent** (items sorted by
  `sha256`) and covers only metadata — never evidence contents.
- `verify_manifest(db, manifest)` re-reads the finding's evidence and reports `{ok, reason, current}`, detecting
  added, removed or altered evidence items.

This lets a report or the operator console display an integrity digest and later prove the evidence set behind a
finding is unchanged.

## What has been verified

`services/api/tests/test_evidence.py` (7 tests, passing) exercises: the five tiers and their order; suspected /
observed classification; "validated requires evidence"; "confirmed never outranks validated without evidence";
synthetic-access and the `verified_impact`-only promotion to business impact (including that `business_impact`
text does **not** promote); object/attribute access; and manifest order-independence and change-detection.

Run: `cd services/api && RT_TEST_DATABASE_URL=... python -m pytest tests/test_evidence.py -q`
