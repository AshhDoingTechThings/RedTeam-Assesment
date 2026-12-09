# Production deployment

> **Status**: the Dockerfiles, `docker-compose.yml` and Kubernetes manifests are written and statically checked: compose was parsed and validated as YAML. They were **not built or deployed** in the development environment because Docker was not available there. Expect to fix version pins on the first build. Everything below that runs outside Docker (API, workers in inline mode, portal, migrations, tests) has been run.

## Components

| Service | Image | Networks (compose) | Needs |
|---|---|---|---|
| `web` | `infrastructure/docker/web.Dockerfile` (Next.js standalone) | edge | `API_INTERNAL_URL`, baked in at build |
| `api` | `infrastructure/docker/api.Dockerfile` | control, edge | DB, Redis, S3, all three keys |
| `orchestrator` | api image, `celery worker -Q orchestrator` | control, edge (LLM egress only) | same as api |
| `scheduler` | api image, `celery beat` | control | same as api |
| `scanner` | `infrastructure/docker/scanner.Dockerfile` | scanbus, egress | `RT_REDIS_URL`, `RT_SIGNING_KEY`, `RT_SCANNER_KEY` only. **No database, no master key.** |
| `postgres` | `postgres:17.5` | control | volume |
| `redis` | `redis:7.4.5` with `requirepass` | control, scanbus | |
| `minio` | pinned MinIO, or any S3-compatible store | control | versioned bucket recommended |
| `zap` (profile `zap`) | `zaproxy/zap-stable:2.16.1` | scanbus, egress | `ZAP_API_KEY` |
| `prometheus`, `grafana` (profile `observability`) | pinned | control | `RT_METRICS_TOKEN`, `GRAFANA_ADMIN_PASSWORD` |

Every service uses the hardening anchor:
- `read_only: true`
- `cap_drop: [ALL]`
- `no-new-privileges`
- tmpfs `/tmp`
- non-root user in the images

No container mounts the Docker socket.

## Keys and secrets

Generate each key separately:

```bash
python -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

| Variable | Purpose | Held by |
|---|---|---|
| `RT_MASTER_KEY` | Vault, evidence encryption, MFA secrets (HKDF subkeys per purpose) | api, orchestrator, scheduler |
| `RT_SIGNING_KEY` | Authorization record signatures, scanner job envelopes | control plane + scanner |
| `RT_SCANNER_KEY` | Seals credentials inside envelopes | control plane + scanner |
| `RT_METRICS_TOKEN` | Prometheus bearer token | api, prometheus |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `RT_S3_*` | Data stores | as needed |

In `staging` and `production` the API refuses to start without the three keys; there are no development fallbacks. Load secrets from a secret manager or KMS, never from a committed file. Rotating `RT_MASTER_KEY` needs a re-encryption job, which is not implemented yet. Losing it makes the vault and evidence unreadable.

## Single host (Docker Compose)

```bash
cp .env.example .env                # fill in every key and password; RT_ENVIRONMENT=production
docker compose build                # SCANNER_WITH_BROWSER=true to include Chromium
docker compose up -d postgres redis minio
docker compose --profile tools run --rm migrate     # alembic upgrade head + RBAC seed
docker compose up -d api orchestrator scheduler scanner web
docker compose --profile observability up -d        # optional
docker compose --profile zap up -d zap              # optional
```

- `web` and `api` publish on `127.0.0.1` only. Put a TLS-terminating reverse proxy in front, publish only the portal (`:3000`), and set:
  - `RT_WEB_ORIGIN=https://portal.example.com`
  - `RT_COOKIE_SECURE=true`
  - `RT_TRUSTED_PROXY_CIDRS` to the proxy's address range
- Create the MinIO bucket (`RT_S3_BUCKET`) and enable versioning and object lock if your retention policy needs immutable evidence.

## Kubernetes

Manifests are in `infrastructure/k8s` (kustomize):
- **Namespace**: `redteam`, with Pod Security Standard `restricted` enforced.
- **Workloads**: `api` (Deployment and Service, with an init container that runs migrations), `orchestrator`, `scheduler`, `scanner`, `web`.
- **NetworkPolicies**: default deny. The scanner may reach only Redis and the internet; RFC1918, link-local, CGNAT and the `169.254.169.254` metadata address are excluded. The API and workers reach Postgres, Redis and S3.
- **Images**: `redteam-ai/{api,scanner,web}:0.1.0`. Retag to your registry and pin by digest.

```bash
kubectl create namespace redteam
kubectl -n redteam create secret generic redteam-control --from-env-file=control.env   # DB/Redis/S3 URLs + 3 keys
kubectl -n redteam create secret generic redteam-scanner --from-env-file=scanner.env   # REDIS_URL + SIGNING + SCANNER keys only
kubectl apply -k infrastructure/k8s
```

Not included, so provide your own:
- Ingress with TLS
- Managed PostgreSQL and Redis, or operators for them
- An S3 bucket
- HPA/PDB
- External secret sync (External Secrets / CSI)
- A CNI that enforces NetworkPolicy (Calico, Cilium)

Run the scanner on a separate node pool, ideally with a dedicated egress IP that customers can allowlist and recognise.

## Scaling notes

- **API rate limiting and login lockout counters**: the sliding-window limiter is in-process. With more than one API replica, effective limits multiply. Use sticky routing or implement the Redis limiter before scaling out. Lockout itself is stored in the database and is safe.
- **Orchestrator** workers can scale horizontally. Stall recovery (every 15 min) resumes assessments whose worker died.
- **Scanner** workers scale horizontally. Concurrency per target is bounded by the scope policy, not the worker count.

## Backup and recovery

- **PostgreSQL**: continuous WAL archiving / PITR and daily base backups. Test restores.
- **Evidence bucket**: versioning, with replication or object lock. Back it up together with the database: evidence rows hold SHA-256 digests of the objects, and `GET …/evidence/{id}/verify` detects mismatches after a restore.
- **Keys**: escrow `RT_MASTER_KEY` and `RT_SIGNING_KEY` in your KMS, separately from the data backups.
- **After restore**:
  - run `python -m redteam.cli verify-audit` (verifies every organization's audit chain)
  - spot-check evidence integrity
  - confirm `/readyz`
- A full disaster-recovery runbook with RPO/RTO targets is still to be written.

## Operational checks

| Check | How |
|---|---|
| Liveness / readiness | `GET /healthz`, `GET /readyz` |
| Metrics | Prometheus scrapes `api:8000/metrics` with the bearer token. Exported: `rt_http_requests_total`, `rt_http_request_seconds`, `rt_agent_tasks_total` (by tool and final status). |
| Tool health | `python -m redteam.cli tools` or the Integrations page |
| Audit integrity | `python -m redteam.cli verify-audit`, or **Audit Logs → Verify chain** |
| Tracing | Set `RT_OTEL_EXPORTER_ENDPOINT` (OTLP/HTTP) |

## Hardening checklist

- [ ] `RT_ENVIRONMENT=production`, three distinct random keys from a secret manager
- [ ] TLS everywhere; `RT_COOKIE_SECURE=true`; HSTS at the proxy
- [ ] `RT_TRUSTED_PROXY_CIDRS` set to the real proxy range only
- [ ] Database role is not a superuser and does not own other databases (RLS is bypassed by superusers)
- [ ] Scanner has no route to the control network, cloud metadata or internal ranges (verify with a probe)
- [ ] `RT_ALLOW_PRIVATE_TARGETS_GLOBALLY=false`
- [ ] `RT_METRICS_TOKEN` set; `/metrics` not exposed publicly
- [ ] `RT_LLM_PROVIDER=none` unless your data-processing terms allow sending redacted target excerpts to the provider
- [ ] Owners have MFA enabled
- [ ] Backups and restore drills scheduled
