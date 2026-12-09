"""Idempotent seed of roles and permissions."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.db.models import Permission, Role
from redteam.security.rbac import PERMISSIONS, ROLES


def seed_rbac(db: Session) -> None:
    perms = {p.code: p for p in db.execute(select(Permission)).scalars()}
    for code, desc in PERMISSIONS.items():
        if code not in perms:
            perms[code] = Permission(code=code, description=desc)
            db.add(perms[code])
    db.flush()
    roles = {r.name: r for r in db.execute(select(Role)).scalars()}
    for name, (desc, codes) in ROLES.items():
        role = roles.get(name) or Role(name=name, description=desc)
        if name not in roles:
            db.add(role)
        role.description = desc
        role.permissions = [perms[c] for c in sorted(codes)]
    db.flush()


def get_role(db: Session, name: str) -> Role:
    role = db.execute(select(Role).where(Role.name == name)).scalar_one_or_none()
    if role is None:
        seed_rbac(db)
        role = db.execute(select(Role).where(Role.name == name)).scalar_one()
    return role
