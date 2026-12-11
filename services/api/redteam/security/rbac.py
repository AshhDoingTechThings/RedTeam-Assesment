"""Role-based access control. Roles and permissions are seeded into the database (roles, permissions,
role_permissions tables); this module is the source of truth for the seed and for fast checks."""
from __future__ import annotations

PERMISSIONS: dict[str, str] = {
    "org:read": "View organization", "org:manage": "Manage organization settings and members",
    "project:read": "View projects", "project:write": "Create and edit projects",
    "asset:read": "View assets", "asset:write": "Register and edit assets",
    "verification:write": "Start and check ownership verification",
    "scope:write": "Create scope policies", "authorization:create": "Sign assessment authorization records",
    "authorization:revoke": "Revoke authorization records",
    "identity:write": "Manage test identities and credentials", "integration:write": "Manage integrations",
    "canary:write": "Register canary resources",
    "assessment:read": "View assessments", "assessment:launch": "Launch and cancel Authorized Full assessments",
    "assessment:launch_black_box": "Launch and cancel External Black Box (passive) assessments",
    "assessment:approve": "Approve or reject intrusive tasks",
    "operator:emergency_stop": "Cancel every active assessment of the organization immediately", "assessment:execute": "Execute tools (system)",
    "finding:read": "View findings", "finding:write": "Triage findings",
    "evidence:read": "View and download evidence", "report:read": "View reports",
    "report:generate": "Generate reports", "remediation:write": "Manage remediation tasks",
    "audit:read": "View audit logs", "monitoring:write": "Manage continuous monitoring",
}

_READ = {"org:read", "project:read", "asset:read", "assessment:read", "finding:read", "report:read"}
_ANALYST = _READ | {"evidence:read", "finding:write", "remediation:write", "report:generate", "assessment:launch",
                    "assessment:launch_black_box", "operator:emergency_stop",
                    "canary:write", "verification:write", "asset:write", "project:write"}
_ADMIN = _ANALYST | {"scope:write", "authorization:create", "authorization:revoke", "identity:write",
                     "integration:write", "assessment:approve", "audit:read", "monitoring:write"}
_OWNER = _ADMIN | {"org:manage"}

ROLES: dict[str, tuple[str, set[str]]] = {
    "owner": ("Organization owner: full control including members", _OWNER),
    "admin": ("Security administrator: scope, authorizations, approvals, credentials", _ADMIN),
    "analyst": ("Security analyst: run assessments, triage findings, reports", _ANALYST),
    "viewer": ("Read-only stakeholder (no evidence access)", _READ),
}


def role_permissions(role: str) -> set[str]:
    return ROLES.get(role, ("", set()))[1]
