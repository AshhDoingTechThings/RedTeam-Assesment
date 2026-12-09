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
