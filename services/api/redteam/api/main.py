"""FastAPI application - API gateway of the control plane."""
from __future__ import annotations

import hmac
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text

from redteam.api.deps import client_ip
from redteam.api.routers import assessments, auth, findings, operator, platform, projects
from redteam.config import get_settings
from redteam.coord import limiter, require_redis
from redteam.db.base import session_factory, system_session
from redteam.observability import HTTP_LATENCY, HTTP_REQUESTS, configure_logging, configure_tracing
from redteam.services.seed import seed_rbac

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    with system_session() as db:
        seed_rbac(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    require_redis()  # shared rate limits and replay protection are mandatory outside development
    if settings.environment in ("staging", "production"):
        configure_logging()
    app = FastAPI(title="RED TEAM AI API", version="0.1.0", lifespan=lifespan,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
                  description="Control-plane API for authorized, AI-orchestrated security assessments.")
    app.add_middleware(CORSMiddleware, allow_origins=[settings.web_origin], allow_credentials=True,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-CSRF-Token"])

    @app.middleware("http")
    async def gateway(request: Request, call_next):
        if request.url.path.startswith("/api/"):
            d = limiter.check(f"api:{client_ip(request)}", settings.api_rate_limit_per_minute, 60)
            if not d.allowed:
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": str(d.retry_after)})
        if int(request.headers.get("content-length") or 0) > 2 * 1024 * 1024:
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        started = time.perf_counter()
        response: Response = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        HTTP_REQUESTS.labels(request.method, path, response.status_code).inc()
        HTTP_LATENCY.labels(request.method, path).observe(time.perf_counter() - started)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/docs"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https:")
        else:
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if settings.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    for r in (auth.router, auth.orgs_router, projects.router, assessments.router, findings.router, platform.router,
              operator.router):
        app.include_router(r)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        try:
            db = session_factory()()
            db.execute(text("SELECT 1"))
            db.close()
            return JSONResponse({"status": "ready"})
        except Exception:
            return JSONResponse({"status": "database unavailable"}, status_code=503)

    @app.get("/metrics", include_in_schema=False)
    def metrics(request: Request) -> Response:
        s = get_settings()
        token = s.metrics_token.get_secret_value()
        if token:
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                return Response(status_code=401)
        elif s.environment in ("staging", "production"):
            return Response(status_code=404)
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    configure_tracing(app)
    return app


app = create_app()
