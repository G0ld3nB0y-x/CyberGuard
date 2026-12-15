"""PostgreSQL Row-Level Security: tenant isolation enforced by the DATABASE, not only by the app.

Mechanism: for every organization-scoped request the session runs `SET LOCAL ROLE cyberguard_tenant`
(a role WITHOUT superuser / BYPASSRLS) and sets `app.current_org`. Policies on tenant tables only
expose rows whose organization_id equals that setting, so even a forgotten WHERE clause in the
application cannot leak another tenant's rows. If the setting is absent, no rows are visible.
"""
TENANT_ROLE = "cyberguard_tenant"
TENANT_TABLES = ["assets", "asset_authorizations", "scans", "scan_targets", "findings", "score_snapshots", "reports"]  # add every new tenant table

_CHECK = "organization_id = NULLIF(current_setting('app.current_org', true), '')::uuid"


def rls_statements(tables: list[str] | None = None) -> list[str]:
    stmts = [
        # Create the role if we are allowed to; otherwise explain what a DBA must do once (managed databases).
        f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{TENANT_ROLE}') THEN "
        f"BEGIN CREATE ROLE {TENANT_ROLE} NOLOGIN NOBYPASSRLS; "
        f"EXCEPTION WHEN insufficient_privilege THEN "
        f"RAISE EXCEPTION 'CyberGuard needs the role {TENANT_ROLE}. As a database administrator run: "
        f"CREATE ROLE {TENANT_ROLE} NOLOGIN; GRANT {TENANT_ROLE} TO <app_user>; then re-run the migrations.'; "
        f"END; END IF; END $$",
        f"DO $$ BEGIN IF NOT pg_has_role(current_user, '{TENANT_ROLE}', 'MEMBER') "
        f"THEN GRANT {TENANT_ROLE} TO CURRENT_USER; END IF; END $$",
        f"GRANT USAGE ON SCHEMA public TO {TENANT_ROLE}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {TENANT_ROLE}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {TENANT_ROLE}",
    ]
    for table in (tables or TENANT_TABLES):
        stmts += [
            f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
            f"DROP POLICY IF EXISTS tenant_isolation ON {table}",
            f"CREATE POLICY tenant_isolation ON {table} USING ({_CHECK}) WITH CHECK ({_CHECK})",
        ]
    return stmts


def rls_down_statements(tables: list[str] | None = None) -> list[str]:
    out = []
    for table in (tables or TENANT_TABLES):
        out += [f"DROP POLICY IF EXISTS tenant_isolation ON {table}",
                f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"]
    return out
