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
