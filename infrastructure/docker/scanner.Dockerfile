# Scanner execution-plane image. Runs Celery on the `scans` queue only.
# - no database credentials or driver configuration are provided to this container at runtime
# - tools are fetched from their official releases and verified against the vendor checksum file
# - runs as an unprivileged user; the compose/k8s manifests add read-only rootfs, dropped capabilities and egress policy
# - the Docker socket is NEVER mounted
FROM ghcr.io/astral-sh/uv:0.8.0 AS uv

FROM debian:bookworm-20250630-slim AS tools
ARG TRIVY_VERSION=0.64.1
ARG GITLEAKS_VERSION=8.27.2
ARG NUCLEI_VERSION=3.4.7
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eux; \
    arch="$([ "$TARGETARCH" = "arm64" ] && echo ARM64 || echo 64bit)"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${arch}.tar.gz"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    sha256sum -c --ignore-missing "trivy_${TRIVY_VERSION}_checksums.txt"; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${arch}.tar.gz" trivy; \
    garch="$([ "$TARGETARCH" = "arm64" ] && echo arm64 || echo x64)"; \
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${garch}.tar.gz"; \
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    sha256sum -c --ignore-missing "gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_${garch}.tar.gz" gitleaks; \
    narch="$([ "$TARGETARCH" = "arm64" ] && echo arm64 || echo amd64)"; \
    curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${narch}.zip"; \
    curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt"; \
    sha256sum -c --ignore-missing "nuclei_${NUCLEI_VERSION}_checksums.txt"; \
    unzip -o "nuclei_${NUCLEI_VERSION}_linux_${narch}.zip" nuclei; \
    install -m 0755 trivy gitleaks nuclei /usr/local/bin/

FROM python:3.13.5-slim-bookworm AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
ARG SEMGREP_VERSION=1.128.1
ARG WITH_BROWSER=false
WORKDIR /app
COPY services/api/pyproject.toml services/api/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --extra cloud $([ "$WITH_BROWSER" = "true" ] && echo --extra browser)
COPY services/api/ ./
RUN uv sync --frozen --no-dev --extra cloud $([ "$WITH_BROWSER" = "true" ] && echo --extra browser)
# Semgrep is isolated in its own virtualenv so its dependency pins never mix with the platform's.
RUN uv venv /opt/semgrep && VIRTUAL_ENV=/opt/semgrep uv pip install "semgrep==${SEMGREP_VERSION}"

FROM python:3.13.5-slim-bookworm
ARG WITH_BROWSER=false
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10002 scanner && useradd --system --uid 10002 --gid scanner --home /work scanner \
    && mkdir -p /work /opt/nuclei && chown scanner:scanner /work /opt/nuclei
COPY --from=tools /usr/local/bin/trivy /usr/local/bin/gitleaks /usr/local/bin/nuclei /usr/local/bin/
COPY --from=build /opt/semgrep /opt/semgrep
COPY --from=build /app /app
RUN ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && if [ "$WITH_BROWSER" = "true" ]; then /app/.venv/bin/playwright install --with-deps chromium; fi
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/work RT_NUCLEI_HOME=/opt/nuclei \
    RT_REPOSITORY_ROOT=/repos
USER 10002
WORKDIR /work
# Pre-fetch nuclei templates at build time so scans do not pull code at runtime.
RUN HOME=/opt/nuclei nuclei -update-templates -silent || true
CMD ["celery", "-A", "redteam.workers.tasks", "worker", "-Q", "scans", "--concurrency", "2", "--loglevel", "INFO", "--without-gossip", "--without-mingle"]
