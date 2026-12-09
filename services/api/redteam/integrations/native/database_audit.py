"""PostgreSQL configuration audit through an owner-authorized connection.

Safety: the session is forced read-only with a short statement timeout; only catalog views and settings are
queried. The engine never selects from user tables, so no customer records can be collected."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

CATALOG_QUERIES: dict[str, str] = {
    "settings": "SELECT name, setting FROM pg_settings WHERE name IN ('ssl','password_encryption',"
                "'log_connections','log_disconnections','server_version')",
    "superusers": "SELECT rolname FROM pg_roles WHERE rolsuper AND rolcanlogin AND left(rolname, 3) <> 'pg_'",
    "public_create": "SELECT has_schema_privilege('public', 'public', 'CREATE') AS public_can_create",
    "tables_without_rls": (
        "SELECT n.nspname AS schema, c.relname AS table FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE c.relkind='r' AND NOT c.relrowsecurity AND n.nspname = ANY(%(schemas)s) "
        "AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname = ANY(%(tenant_cols)s) "
        "AND NOT a.attisdropped) ORDER BY 1,2 LIMIT 200"),
    "public_grants": (
        "SELECT table_schema, table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privileges "
        "FROM information_schema.role_table_grants WHERE grantee='PUBLIC' AND table_schema = ANY(%(schemas)s) "
        "GROUP BY 1,2 ORDER BY 1,2 LIMIT 200"),
    "current_role": "SELECT current_user AS role, (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) AS su",
}
