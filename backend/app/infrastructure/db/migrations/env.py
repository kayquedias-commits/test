"""Alembic migration environment bound to the SQLAlchemy declarative metadata.

The DSN is resolved from ``app.config.Settings`` (env / secrets manager) and
never read from ``alembic.ini``, so credentials stay out of VCS. Alembic runs
a synchronous engine here while the application runtime uses asyncpg, so the
configured async DSN is normalized to the sync ``psycopg`` driver at this
boundary only.
"""

from __future__ import annotations

import logging
import re
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool, text

from app.config import get_settings
from app.infrastructure.db.models import Base

# Import registers every DeclarativeBase subclass on Base.metadata; Alembic
# autogenerate is silently incomplete without the full model registry.
import app.infrastructure.db.models  # noqa: F401

logger = logging.getLogger("alembic.env")

config = context.config

target_metadata = Base.metadata

_ASYNCPG_PREFIX = "postgresql+asyncpg://"
_SYNC_PREFIX = "postgresql+psycopg://"

_ALLOWED_ENVIRONMENTS = frozenset({"development", "staging", "production"})

_AUDIT_TABLE = "audit_logs"
_APPEND_ONLY_FUNCTION = "fn_audit_logs_deny_mutation"
_APPEND_ONLY_TRIGGER = "trg_audit_logs_append_only"

# Assumed: application read-write database role seeded/expected by revision
# 0001; Settings carries no DB_APP_ROLE field, so it is a trusted constant
# here rather than an interpolated environment value.
_APP_DB_ROLE = "fr_app_rw"
_DB_ROLE_IDENT_RE = re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")


def _sync_database_url() -> str:
    """Return the configured DSN with the async driver swapped for psycopg.

    Literal prefix match so a host containing the asyncpg scheme as a
    substring is never rewritten; query parameters (sslmode, sslrootcert)
    are preserved untouched.
    """
    url = str(get_settings().DATABASE_URL)
    if url.startswith(_ASYNCPG_PREFIX):
        return _SYNC_PREFIX + url[len(_ASYNCPG_PREFIX):]
    return url


def _assert_environment_guard() -> None:
    """Fail closed before any connection is opened if ENVIRONMENT is not an allowed value."""
    environment = get_settings().ENVIRONMENT
    if environment not in _ALLOWED_ENVIRONMENTS:
        raise SystemExit(
            f"Migrations blocked: ENVIRONMENT={environment!r} is not one of "
            f"{sorted(_ALLOWED_ENVIRONMENTS)}"
        )


def _post_migrate_privileges(connection) -> None:
    """Re-assert append-only posture on audit_logs inside the migration transaction.

    A superuser-run migration or pg_restore can silently drop the REVOKE
    grants and the guard trigger created by revision 0001; re-running them
    after every ``upgrade head`` closes that window. Errors must propagate —
    a rollback is preferable to a migrated-but-unprotected schema.
    """
    if not _DB_ROLE_IDENT_RE.fullmatch(_APP_DB_ROLE):
        # DDL identifiers cannot be bound as parameters; reject anything the
        # PostgreSQL identifier grammar would not accept.
        raise ValueError("invalid application DB role name configured for privilege re-assertion")

    connection.execute(
        text(
            f"CREATE OR REPLACE FUNCTION {_APPEND_ONLY_FUNCTION}() "
            "RETURNS trigger LANGUAGE plpgsql AS $$ "
            f"BEGIN RAISE EXCEPTION '{_AUDIT_TABLE} is append-only: mutation denied'; "
            "END; $$"
        )
    )

    table_exists = connection.execute(
        text("SELECT 1 FROM pg_tables WHERE tablename = :table_name"),
        {"table_name": _AUDIT_TABLE},
    ).first()
    if table_exists is None:
        logger.info("skipping privilege re-assertion: table %s not present", _AUDIT_TABLE)
        return

    connection.execute(
        text(f"REVOKE UPDATE, DELETE ON {_AUDIT_TABLE} FROM PUBLIC")
    )

    # Conditional on the role existing so developer/Testcontainers databases
    # without the provisioned role do not abort the migration.
    connection.execute(
        text(
            "DO $$ BEGIN "
            f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_APP_DB_ROLE}') THEN "
            f"EXECUTE 'REVOKE UPDATE, DELETE ON {_AUDIT_TABLE} FROM {_APP_DB_ROLE}'; "
            "END IF; END $$"
        )
    )

    # Drop-then-create emulates CREATE OR REPLACE TRIGGER on PostgreSQL < 14.
    connection.execute(
        text(f"DROP TRIGGER IF EXISTS {_APPEND_ONLY_TRIGGER} ON {_AUDIT_TABLE}")
    )
    connection.execute(
        text(
            f"CREATE TRIGGER {_APPEND_ONLY_TRIGGER} "
            f"BEFORE UPDATE OR DELETE ON {_AUDIT_TABLE} "
            "FOR EACH ROW "
            f"EXECUTE FUNCTION {_APPEND_ONLY_FUNCTION}()"
        )
    )
    logger.info("re-asserted append-only privileges on %s", _AUDIT_TABLE)


def run_migrations_offline() -> None:
    """Render migration SQL to stdout without opening a database connection."""
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_block():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against the database in a single transaction."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        echo=False,
    )

    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
                compare_server_default=True,
            )

            # Privilege re-assertion shares the migration transaction: if it
            # fails, the DDL steps roll back with it (PostgreSQL DDL is
            # transactional), never leaving an unprotected migrated schema.
            with context.begin_transaction():
                context.run_migrations()
                _post_migrate_privileges(connection)
    finally:
        connectable.dispose()


_assert_environment_guard()

# Written into Alembic's in-memory config only; never logged.
config.set_main_option("sqlalchemy.url", _sync_database_url())

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
