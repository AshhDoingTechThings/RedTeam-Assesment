# RED TEAM AI

An AI-orchestrated platform for **authorized** security assessments. Organizations register assets and prove they own them, define and sign a scope, and launch assessments. A Chief agent and specialist agents plan the work. Every test runs through typed tool adapters under a policy engine, the scope guard and the SSRF guard. Findings carry evidence and a verification level. Reports separate what was proven, what is only suspected, and what was **not tested**.

> Only test systems you own or are explicitly authorized to test. The platform enforces ownership verification, signed scope and human approval for intrusive tests. It will not guess credentials, bypass WAFs or rate limits, or extract real data.

## Repository layout

| Path | Contents |
|---|---|
| `apps/web` | Next.js portal: 21 sections, assessment wizard, findings, evidence, attack graph, reports |
| `services/api` | FastAPI control plane, LangGraph orchestrator, agents, adapters, scanner worker, reporting, tests, Alembic migrations, local vulnerable lab (`redteam/lab`) |
| `infrastructure` | Dockerfiles, Kubernetes manifests, Prometheus/Grafana config |
| `documentation` | Architecture, threat model, database, API, integrations, admin guide, deployment, stage status |
| `docker-compose.yml`, `.env.example` | Single-host stack and configuration template |

## Quick start (local, without Docker)

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node.js 22+, PostgreSQL 15+ (Redis is optional when running inline).

```bash
# 1. Database (non-superuser role, so row-level security applies)
createuser redteam --pwprompt            # e.g. password "redteam" for local use only
createdb -O redteam redteam
createdb -O redteam redteam_test

# 2. API
cd services/api
uv sync                                  # add --extra browser --extra cloud for Playwright / AWS
export RT_ENVIRONMENT=development RT_DATABASE_URL=postgresql://redteam:redteam@localhost:5432/redteam \
       RT_EXECUTION_MODE=inline RT_REDIS_URL= RT_COOKIE_SECURE=false RT_WEB_ORIGIN=http://localhost:3000 \
       RT_TRUSTED_PROXY_CIDRS='["127.0.0.1/32","::1/128"]'
.venv/bin/python -m redteam.cli migrate  # alembic upgrade head + RBAC seed
.venv/bin/python -m redteam.cli tools    # adapter health
.venv/bin/python -m redteam.cli api --port 8000

# 3. Portal (new terminal)
cd apps/web
npm ci
API_INTERNAL_URL=http://127.0.0.1:8000 npm run dev      # http://localhost:3000
# production build: API_INTERNAL_URL=... npx next build && npx next start
```

Development mode uses fixed, insecure development keys. They are refused when `RT_ENVIRONMENT` is `staging` or `production`.

### Try it against the local lab

The lab is a deliberately vulnerable app that listens only on loopback:

```bash
cd services/api
echo "pending" > /tmp/rt-token.txt
.venv/bin/python -m redteam.lab.vulnerable_app --port 8810 --token-file /tmp/rt-token.txt
```

In the portal:
1. Register and create a project.
2. Under **Integrations**, add a `private_network` integration for `127.0.0.1/32`. Owners approve it automatically; loopback is otherwise blocked.
3. Add a `web_application` asset `http://127.0.0.1:8810` and start **HTTP file** verification. Write the token it shows into `/tmp/rt-token.txt`, then click **Check**.
4. Create a scope policy that allows host `127.0.0.1` with private networking for `127.0.0.1/32`, then sign an authorization.
5. Optionally add bearer identities. The lab accepts `alice-token` (user), `bob-token` (user) and `admin-token` (admin); these are synthetic lab values only. Add a canary for one of alice's notes, with bob set to `deny`. Set the asset attributes `protected_url` (`http://127.0.0.1:8810/account`) and `logout_url` (`http://127.0.0.1:8810/logout`) to enable the session tests.
6. Launch from **Red Team Operations → New operation**, and approve the intrusive task when asked.

## Tests

```bash
cd services/api
RT_TEST_DATABASE_URL=postgresql://redteam:redteam@localhost:5432/redteam_test .venv/bin/pytest -q
.venv/bin/ruff check redteam tests alembic
cd ../../apps/web && npx tsc --noEmit
```

The suite covers:
- auth and tenant isolation (including RLS at the SQL level)
- scope and SSRF
- redaction
- adapters and parsers
- scanner-plane isolation
- cancellation and rate limits
- evidence integrity
- reports
- prompt injection
- agent task authorization

`RT_TEST_DATABASE_URL=sqlite:///...` runs without PostgreSQL; the RLS tests are then skipped.

## Docker Compose

```bash
cp .env.example .env      # set every key and password
docker compose build
docker compose --profile tools run --rm migrate
docker compose up -d
```

See [documentation/deployment.md](documentation/deployment.md). The compose stack and images have **not yet been built** in the development environment; see [stage status](documentation/implementation-plan.md).

## Documentation

- [Architecture](documentation/architecture.md)
- [Threat model](documentation/threat-model.md)
- [Database design](documentation/database.md)
- [API reference](documentation/api.md) (live OpenAPI at `/api/docs`)
- [Integrations and tool adapters](documentation/integrations.md)
- [Administrator guide](documentation/admin-guide.md)
- [Production deployment](documentation/deployment.md)
- [Implementation plan, stage status and remaining work](documentation/implementation-plan.md)
