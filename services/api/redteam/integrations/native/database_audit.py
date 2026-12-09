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


class DatabaseAuditEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-db-audit", display_name="PostgreSQL configuration auditor", categories=("db.config_audit",),
        target_types=("database",), modes=(Mode.passive,), timeout_seconds=120,
        documentation="Connects with an owner-provided DSN (stored in the vault, sealed for the scanner), sets the "
                      "session read-only with a 5s statement timeout and inspects catalog metadata only: superuser "
                      "login roles, PUBLIC schema/table privileges, row-level security on tenant tables, TLS, "
                      "password hashing and connection logging.",
        install_hint="Requires the psycopg driver (bundled).",
    )

    def health_check(self):
        from redteam.integrations.base import HealthStatus

        try:
            import psycopg

            return HealthStatus(available=True, version=f"psycopg {psycopg.__version__}", detail="driver available")
        except ImportError:  # pragma: no cover
            return HealthStatus(available=False, status="not_installed", detail="psycopg missing")

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        import psycopg

        result = ToolResult()
        dsn = ctx.secrets.get("dsn")
        if not dsn:
            result.status = "failed"
            result.error = "no authorized database connection is configured for this asset"
            return result
        parts = urlsplit(dsn)
        try:
            resolved = ctx.guard.check_network_endpoint(parts.hostname or "", parts.port or 5432)
        except ScopeViolation as exc:
            result.status = "blocked"
            result.error = exc.reason
            return result
        ctx.budget.consume()
        schemas = request.params.get("schemas", ["public"])
        tenant_cols = request.params.get("tenant_columns", ["org_id", "tenant_id", "organization_id", "account_id"])
        data: dict[str, Any] = {}
        try:
            with psycopg.connect(dsn, connect_timeout=10, hostaddr=resolved.pinned,
                                 options="-c default_transaction_read_only=on -c statement_timeout=5000") as conn:
                conn.read_only = True
                with conn.cursor() as cur:
                    for key, sql in CATALOG_QUERIES.items():
                        if ctx.cancel_check():
                            result.status = "cancelled"
                            return result
                        params = {"schemas": schemas, "tenant_cols": tenant_cols} if "%(" in sql else None
                        cur.execute(sql, params)
                        cols = [d.name for d in cur.description or []]
                        data[key] = [dict(zip(cols, row, strict=False)) for row in cur.fetchall()]
        except psycopg.Error as exc:
            result.status = "failed"
            result.error = f"database connection failed: {type(exc).__name__}"
            return result
        settings = {r["name"]: r["setting"] for r in data["settings"]}
        endpoint = f"postgresql://{parts.hostname}:{parts.port or 5432}{parts.path}"
        asset_id = request.asset.get("id")
        snapshot = {"settings": settings, "current_role": data["current_role"], "query_set": list(CATALOG_QUERIES)}

        def add(type_key: str, title: str, desc: str, key: str, detail: dict[str, Any]) -> None:
            result.findings.append(NormalizedFinding(
                type_key=type_key, title=title, category="db.config_audit", asset_id=asset_id, endpoint=endpoint,
                description=desc, verification="validated", confidence="high", dedupe_key=key,
                evidence=[EvidenceItem("config_snapshot", {**snapshot, "detail": detail})],
                reproduction=["Connect read-only with the audit role", f"Run catalog query: {key}"]))

        if settings.get("ssl") == "off":
            add("db_tls_disabled", "Database TLS disabled", "The server reports `ssl = off`.", "ssl", {"ssl": "off"})
        else:
            result.checks_passed.append("TLS enabled")
        if settings.get("password_encryption") == "md5":
            add("db_weak_password_hashing", "Database uses MD5 password hashing",
                "`password_encryption` is md5.", "password_encryption", {"password_encryption": "md5"})
        else:
            result.checks_passed.append("password hashing scram-sha-256")
        if settings.get("log_connections") == "off":
            add("db_logging_insufficient", "Database connection logging disabled", "`log_connections` is off.",
                "log_connections", {"log_connections": "off"})
        supers = [r["rolname"] for r in data["superusers"]]
        if supers:
            add("db_superuser_login_role", "Login role with superuser privileges",
                f"{len(supers)} login role(s) have superuser: {', '.join(supers[:10])}.", "superusers",
                {"roles": supers[:10]})
        if data["current_role"] and data["current_role"][0].get("su"):
            result.notes.append("the audit connection itself uses a superuser role; use a least-privilege role")
        if data["public_create"] and data["public_create"][0].get("public_can_create"):
            add("db_public_schema_create", "PUBLIC can create objects in public schema",
                "Any role can CREATE in schema public.", "public_create", {})
        else:
            result.checks_passed.append("PUBLIC cannot create in schema public")
        no_rls = [f"{r['schema']}.{r['table']}" for r in data["tables_without_rls"]]
        if no_rls:
            add("db_rls_disabled", "Tenant table without row-level security",
                f"{len(no_rls)} table(s) with a tenant column have row-level security disabled: "
                f"{', '.join(no_rls[:15])}.", "rls", {"tables": no_rls[:50]})
        else:
            result.checks_passed.append("row-level security enabled on tenant tables")
        grants = [f"{r['table_schema']}.{r['table_name']} ({r['privileges']})" for r in data["public_grants"]]
        if grants:
            add("db_excessive_grants", "Excessive privileges granted to PUBLIC",
                f"PUBLIC holds privileges on {len(grants)} table(s): {', '.join(grants[:10])}.", "public_grants",
                {"grants": grants[:50]})
        result.stats = {"queries": len(CATALOG_QUERIES), "server_version": settings.get("server_version", "")}
        result.tool_version = f"postgres {settings.get('server_version', '')}"
        return result
