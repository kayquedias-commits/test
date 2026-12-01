"""SQLAlchemy 2.0 engine/session factory: primary, replica, and audit pools.

Three physically separate sync ``Engine`` objects on the psycopg (v3) driver
enforce the §3.4 bulkhead: audit-log traffic can never borrow a connection from
the business pool. The sync paradigm is deliberate — sync endpoints run on
Starlette's threadpool, so the whole persistence stack stays one model.

Connection-string secrets and the production TLS posture (``sslmode`` /
``sslrootcert``) are validated at boot by ``app.config.Settings``; nothing here
parses credentials out of a DSN or emits one, and driver-error text is redacted
before it reaches a log line or an error context.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from contextlib import contextmanager
from typing import Any, Final, Iterator, Literal, NoReturn

from sqlalchemy import Engine, Session, create_engine, event, text
from sqlalchemy.exc import DisconnectionError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app.config import Settings
from app.domain.errors import DatabaseConnectionError

__all__ = ["Database", "REPLICA_LAG_THRESHOLD_MS"]

_PRIMARY: Final = "primary"
_REPLICA: Final = "replica"
_AUDIT: Final = "audit"

# Allowlist guard for isolation levels: the Literal annotation is erased at
# runtime, and the value is rendered into SET TRANSACTION by the driver.
_ALLOWED_ISOLATION: Final[frozenset[str]] = frozenset(
    {"READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"}
)

# DB-tier latency budget: 10 s on the business pools matches the generation SLA.
# Audit flushes are single-row INSERTs, so a stuck audit statement is killed
# sooner rather than holding one of the five bulkhead slots open.
_BUSINESS_CONNECT_OPTIONS: Final = "-c statement_timeout=10000"
_AUDIT_CONNECT_OPTIONS: Final = "-c statement_timeout=3000"

# Health probes must answer inside the orchestrator's interval, so the 2 s
# budget is scoped to the probe transaction instead of the pooled 10 s cap.
_HEALTH_PROBE_TIMEOUT_MS: Final = 2000
_HEALTH_TIMEOUT_STATEMENT: Final = text(f"SET LOCAL statement_timeout = {_HEALTH_PROBE_TIMEOUT_MS}")

# Assumed: the §3.3 lag threshold has no Settings knob, so it is fixed here.
REPLICA_LAG_THRESHOLD_MS: Final[int] = 500

_HEALTH_QUERY: Final = text("SELECT 1")
# COALESCE keeps a non-replica host at lag 0 instead of NULL.
_LAG_QUERY_MS: Final = text(
    "SELECT COALESCE(EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()), 0) * 1000"
)

# Driver errors interpolate the DSN; strip the credential segment before the
# text is logged or reaches any error payload.
_DSN_CREDENTIALS_RE: Final[re.Pattern[str]] = re.compile(r"://[^@/\s]*@", re.IGNORECASE)

_LOGGER = logging.getLogger(__name__)

_PSYPG_SCHEME: Final = "postgresql+psycopg://"
_ACCEPTED_SCHEMES: Final[tuple[str, ...]] = (_PSYPG_SCHEME, "postgresql://", "postgres://")

def _sanitize_dsn(message: str) -> str:
    """Redact ``user:password`` material from driver/SQLAlchemy error text."""
    return _DSN_CREDENTIALS_RE.sub("://***@", message)

def _as_sync_psycopg_url(url: object) -> str:
    """Return ``url`` as a sync psycopg URL, swapping the scheme prefix only."""
    rendered = str(url).strip()
    if not rendered:
        # Fails closed instead of attempting a connect with a blank DSN.
        raise ValueError("database URL is not configured")
    lowered = rendered.lower()
    for scheme in _ACCEPTED_SCHEMES:
        if lowered.startswith(scheme):
            if scheme is not _PSYPG_SCHEME:
                rendered = _PSYPG_SCHEME + rendered[len(scheme):]
            return rendered
    raise ValueError("database URL must use the postgresql:// scheme")

def _reason_of(exc: BaseException) -> str:
    """Classify a driver/pool failure into the reason code retry logic keys off."""
    if isinstance(exc, PoolTimeoutError):
        return "pool_timeout"
    if isinstance(exc, DisconnectionError):
        return "disconnection"
    if "statement_timeout" in str(exc).lower():
        return "statement_timeout"
    return "operational_error"

class Database:
    """Engine/session factory for the primary, read-replica, and audit pools."""

    def __init__(self, settings: Settings) -> None:
        self._lock = threading.RLock()
        self._engines: dict[str, Engine] = {}
        self._waits: dict[str, int] = {}
        self._limits: dict[str, int] = {}

        primary_url = _as_sync_psycopg_url(settings.DATABASE_URL)
        replica_url = (
            _as_sync_psycopg_url(settings.DATABASE_READ_REPLICA_URL)
            if settings.DATABASE_READ_REPLICA_URL is not None
            else None
        )
        business_pool = {
            "pool_size": settings.DB_POOL_SIZE,
            "max_overflow": settings.DB_MAX_OVERFLOW,
            "pool_recycle": settings.DB_POOL_RECYCLE,
            "pool_timeout": settings.DB_POOL_TIMEOUT,
            "pool_pre_ping": True,
        }
        audit_pool = {
            **business_pool,
            "pool_size": settings.DB_AUDIT_POOL_SIZE,
            # Hard cap: the bulkhead only holds if audit writes cannot burst
            # beyond their own capacity.
            "max_overflow": 0,
        }
        # The audit engine targets the same cluster with the same credentials —
        # the isolation is connection capacity, not a fourth secret to manage.
        self._configs: dict[str, dict[str, Any]] = {
            _PRIMARY: {
                "url": primary_url,
                "pool": business_pool,
                "connect_args": {
                    "options": _BUSINESS_CONNECT_OPTIONS,
                    "application_name": "business_writer",
                },
            },
            _AUDIT: {
                "url": primary_url,
                "pool": audit_pool,
                "connect_args": {
                    "options": _AUDIT_CONNECT_OPTIONS,
                    "application_name": "audit_writer",
                },
            },
        }
        if replica_url is not None:
            self._configs[_REPLICA] = {
                "url": replica_url,
                # Reads are bounded by the same SLA as writes.
                "pool": dict(business_pool),
                "connect_args": {
                    "options": _BUSINESS_CONNECT_OPTIONS,
                    "application_name": "report_reader",
                },
            }
        for name, config in self._configs.items():
            pool_kwargs = config["pool"]
            self._limits[name] = pool_kwargs["pool_size"] + pool_kwargs["max_overflow"]
            self._waits[name] = 0

    @property
    def replica_configured(self) -> bool:
        """True when a read-replica URL was supplied (single-DB deployments: False)."""
        return _REPLICA in self._configs

    def primary(self) -> Session:
        """New session on the primary pool — the only pool any write path uses."""
        return Session(self._engine(_PRIMARY))

    def replica(self) -> Session:
        """Session for read-only queries, with lag-aware fallback to the primary.

        Contract: reads only. Repositories must take write sessions from
        ``primary()`` — writes never travel through a replica. An unreachable
        replica, or lag above ``REPLICA_LAG_THRESHOLD_MS``, degrades to a
        primary session rather than failing the read.
        """
        if not self.replica_configured:
            return self.primary()
        lag_ms = self._replica_lag_ms()
        if lag_ms is None:
            _LOGGER.warning(
                "replica_unavailable: falling_back_to_primary", extra={"engine": _REPLICA}
            )
            return self.primary()
        if lag_ms > REPLICA_LAG_THRESHOLD_MS:
            # Lag and threshold only — never the replica host or DSN.
            _LOGGER.warning(
                "replica_lag_exceeds_threshold: falling_back_to_primary",
                extra={
                    "engine": _REPLICA,
                    "lag_ms": lag_ms,
                    "threshold_ms": REPLICA_LAG_THRESHOLD_MS,
                },
            )
            return self.primary()
        return Session(self._engine(_REPLICA))

    def audit(self) -> Session:
        """Session on the dedicated audit pool (capacity ``DB_AUDIT_POOL_SIZE``).

        Consumed exclusively by the audit-log repository and the outbox flusher;
        business repositories must never take a session from here.
        """
        return Session(self._engine(_AUDIT))

    @contextmanager
    def transaction(
        self,
        session: Session,
        isolation: Literal["READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"] = "REPEATABLE READ",
    ) -> Iterator[Session]:
        """Run one use-case transaction on ``session``, committing or rolling back.

        Generation flows use REPEATABLE READ (deterministic snapshot), approval
        uses READ COMMITTED with ``SELECT ... FOR UPDATE``, and conflict-retry
        flows may request SERIALIZABLE. The session is passed in so the caller
        chooses the pool before the transaction wrapper applies; the outbox
        flusher keeps its own audit transaction separate so an audit failure can
        never roll back business state.
        """
        if isolation not in _ALLOWED_ISOLATION:
            # The offending value may be caller-supplied text; it is not echoed.
            raise ValueError("isolation must be a supported PostgreSQL isolation level")

        pool = self._pool_name(session)
        started = time.monotonic()
        session.connection(execution_options={"isolation_level": isolation})
        try:
            yield session
        except (DisconnectionError, OperationalError, PoolTimeoutError) as exc:
            session.rollback()
            self._raise_connection_error(pool, started, exc)
        except BaseException:
            # SerializationError and every domain error roll back and propagate
            # unchanged — only connectivity failures are remapped.
            session.rollback()
            raise
        else:
            session.commit()

    def check_health(self) -> bool:
        """True when the primary answers SELECT 1 within the 2 s probe budget."""
        try:
            with self._engine(_PRIMARY).connect() as connection:
                with connection.begin():
                    connection.execute(_HEALTH_TIMEOUT_STATEMENT)
                    connection.execute(_HEALTH_QUERY)
        except (SQLAlchemyError, OSError):
            _LOGGER.warning("database_health_check_failed", extra={"engine": _PRIMARY})
            return False
        return True

    def pool_stats(self) -> dict[str, dict[str, int]]:
        """Numeric per-pool counters backing the DB_POOL_UTILIZATION gauge.

        ``size`` is the configured capacity, so a pool that has never been opened
        still reports and a scrape never forces a connection. The payload holds no
        DSN, host, or SQL material — it is safe as metrics label data.
        """
        stats: dict[str, dict[str, int]] = {}
        for name, config in self._configs.items():
            pool_kwargs: dict[str, int] = config["pool"]
            engine = self._engines.get(name)
            if engine is None:
                stats[name] = {
                    "size": pool_kwargs["pool_size"],
                    "checked_out": 0,
                    "overflow": 0,
                    "waits": 0,
                }
                continue
            pool = engine.pool
            stats[name] = {
                "size": pool_kwargs["pool_size"],
                "checked_out": pool.checkedout(),
                "overflow": pool.overflow(),
                "waits": self._waits[name],
            }
        return stats

    def dispose(self) -> None:
        """Release every pooled connection (lifespan shutdown, graceful drain).

        Engines stay registered so a late in-flight request during drain fails
        fast instead of rebuilding a pool, and ``pool_stats`` keeps reporting.
        """
        for engine in list(self._engines.values()):
            engine.dispose()

    def _engine(self, name: str) -> Engine:
        """Return the lazily-created engine for ``name``, built at most once."""
        engine = self._engines.get(name)
        if engine is not None:
            return engine
        with self._lock:
            engine = self._engines.get(name)
            if engine is None:
                config = self._configs[name]
                engine = create_engine(
                    config["url"],
                    **config["pool"],
                    connect_args=config["connect_args"],
                )
                self._watch_pool_saturation(engine, name)
                if name == _AUDIT:
                    primary = self._engine(_PRIMARY)
                    # Guards against a future refactor silently merging pools.
                    if engine is primary or engine.pool is primary.pool:
                        raise RuntimeError("audit pool must be a distinct engine from primary")
                self._engines[name] = engine
            return engine

    def _watch_pool_saturation(self, engine: Engine, name: str) -> None:
        """Count acquisitions taken while the pool was already at capacity.

        SQLAlchemy exposes no public "waits" counter, so a checkout accepted at
        size+overflow is the proxy for a caller that had to queue for a slot.
        """
        limit = self._limits[name]

        @event.listens_for(engine, "checkout")
        def _on_checkout(dbapi_connection, connection_record, connection_proxy) -> None:
            if engine.pool.checkedout() >= limit:
                self._waits[name] += 1

    def _replica_lag_ms(self) -> int | None:
        """Replay lag in milliseconds, or None when the replica cannot answer."""
        try:
            with self._engine(_REPLICA).connect() as connection:
                return int(connection.execute(_LAG_QUERY_MS).scalar_one())
        except SQLAlchemyError:
            return None

    def _pool_name(self, session: Session) -> str:
        """Identify the pool a session is bound to for error and log context."""
        bind = session.get_bind()
        for name, engine in self._engines.items():
            if engine is bind:
                return name
        return "unknown"

    def _raise_connection_error(self, pool: str, started: float, exc: BaseException) -> NoReturn:
        """Map a connectivity failure onto the §3.4 taxonomy without leaking the DSN."""
        reason = _reason_of(exc)
        _LOGGER.error(
            "database_connection_failed",
            extra={
                "engine": pool,
                "reason": reason,
                "detail": _sanitize_dsn(str(exc)),
                "pool_state": self.pool_stats().get(pool, {}),
            },
        )
        raise DatabaseConnectionError(
            "database connection failed",
            # elapsed_ms is an int: the error-context contract forbids floats.
            context={
                "pool": pool,
                "reason": reason,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            },
        ) from exc
