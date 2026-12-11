"""Operator CLI: `python -m redteam.cli <command>`.

  migrate         apply database migrations and seed roles/permissions
  tools           show the integration status of every tool adapter (health checks)
  verify-audit    verify the tamper-evident audit chain of every organization
  api             run the API server (development)
  gen-job-key     create an Ed25519 scanner-job signing key pair (private key written to a 0600 file)
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def _migrate() -> int:
    from alembic import command
    from alembic.config import Config

    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "alembic"))
    command.upgrade(cfg, "head")
    from redteam.db.base import system_session
    from redteam.services.seed import seed_rbac

    with system_session() as db:
        seed_rbac(db)
    print("database migrated and roles seeded")
    return 0


def _tools() -> int:
    from redteam.integrations.registry import get_registry

    rows = []
    for adapter in get_registry().all():
        h = adapter.health_check()
        rows.append({"tool": adapter.metadata.name, "status": h.status, "available": h.available,
                     "version": h.version, "categories": list(adapter.metadata.categories),
                     "detail": h.detail, "install": "" if h.available else adapter.metadata.install_hint})
    print(json.dumps(rows, indent=2))
    return 0


def _verify_audit() -> int:
    from sqlalchemy import select

    from redteam.audit.log import verify_chain
    from redteam.db.base import system_session
    from redteam.db.models import Organization

    ok = True
    with system_session() as db:
        for org_id in [None, *db.execute(select(Organization.id)).scalars()]:
            res = verify_chain(db, org_id)
            ok &= bool(res["valid"])
            print(json.dumps({"org_id": str(org_id) if org_id else "platform", **res}, default=str))
    return 0 if ok else 2


def _api(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("redteam.api.main:create_app", factory=True, host=args.host, port=args.port, proxy_headers=True)
    return 0


def _gen_job_key(args: argparse.Namespace) -> int:
    from redteam.security.signing import generate_keypair

    private, public = generate_keypair()
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"RT_JOB_SIGNING_KEY={private}\nRT_JOB_SIGNING_KEY_ID={args.kid}\n")
    print(json.dumps({"key_id": args.kid, "private_key_file": args.out,
                      "scanner_setting": {"RT_JOB_VERIFY_KEYS": {args.kid: public}}}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate")
    sub.add_parser("tools")
    sub.add_parser("verify-audit")
    api = sub.add_parser("api")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    gk = sub.add_parser("gen-job-key")
    gk.add_argument("--kid", required=True, help="key identifier, e.g. job-2026-12")
    gk.add_argument("--out", required=True, help="new file for the private key (refuses to overwrite)")
    args = parser.parse_args(argv)
    handlers = {"migrate": _migrate, "tools": _tools, "verify-audit": _verify_audit,
                "api": lambda: _api(args), "gen-job-key": lambda: _gen_job_key(args)}
    return handlers[args.cmd]()


if __name__ == "__main__":
    sys.exit(main())
