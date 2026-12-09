# Control-plane image: API, orchestrator worker and scheduler. No scanner binaries are installed here.
# Pin by digest in CI (e.g. python:3.13.5-slim-bookworm@sha256:...) after the first verified build.
FROM ghcr.io/astral-sh/uv:0.8.0 AS uv

FROM python:3.13.5-slim-bookworm AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY services/api/pyproject.toml services/api/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY services/api/ ./
RUN uv sync --frozen --no-dev

FROM python:3.13.5-slim-bookworm
RUN groupadd --system --gid 10001 redteam && useradd --system --uid 10001 --gid redteam --home /app redteam
WORKDIR /app
COPY --from=build --chown=root:root /app /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3)"
CMD ["uvicorn", "redteam.api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
