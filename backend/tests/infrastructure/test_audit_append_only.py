"""Integration proof for the immutable, append-only audit trail (§2.5, §3.3, §10).

The guarantee is asserted at three independent strata, so weakening any one of
them fails this suite: the database engine itself (raw ``UPDATE``/``DELETE``/
``TRUNCATE`` against ``audit_logs`` through a connection that bypasses every
Python abstraction), the tamper-evident SHA-256 chain (verified row-by-row with
direct ``SELECT`` rather than through the repository), and the repository/port
surface (a structural guard that no ``update*``/``delete*``/``remove*``/
``truncate*`` callable exists at all).

Outbox behaviour is driven only through ``flush_once()``/``flush_batch()``
seams, so no test can hang, and retries are made due by removing the backoff
jitter instead of sleeping.

Assumed: the container's connecting role owns the schema, so the migration's
``REVOKE`` stratum may not apply and the guard trigger is the stratum under
test; both outcomes are accepted because the assertion is behavioural (the
mutation is refused and the row is unchanged), not exception-class-coupled.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import inspect
import json
import re
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import pytest
from prometheus_client import REGISTRY
from pydantic import TypeAdapter
from sqlalchemy import event, inspect as sa_inspect, text
from sqlalchemy.exc import SQLAlchemyError

import app.infrastructure.db.repositories.audit_log_repository as audit_repo_mod
import app.workers.audit_outbox_worker as worker_mod

pytestmark = pytest.mark.integration

pytest.importorskip("testcontainers.postgres")

AuditLogEntry = audit_repo_mod.AuditLogEntry
AuditAction = audit_repo_mod.AuditAction
AuditEventType = audit_repo_mod.AuditEventType
AuditOutcome = audit_repo_mod.AuditOutcome
DomainError = audit_repo_mod.DomainError
Database = audit_repo_mod.Database
SqlAuditLogRepository = audit_repo_mod.SqlAuditLogRepository
AuditLogRepositoryPort = audit_repo_mod.AuditLogRepository
OutboxFlusher = audit_repo_mod.OutboxFlusher
GENESIS_HASH = audit_repo_mod.GENESIS_HASH
AuditOutboxWorker = worker_mod.AuditOutboxWorker
SqlUnitOfWork = worker_mod.SqlUnitOfWork
Settings = worker_mod.Settings

MAX_PAGE_LIMIT = 200
OUTBOX_DEPTH_SAMPLE = "frg_audit_outbox_depth"
AUDIT_TABLE = "audit_logs"
OUTBOX_TABLE = "audit_outbox"

_FROZEN_INSTANT = dt.datetime(2024, 6, 30, tzinfo=dt.timezone.utc)

# Actions that stay on the batched append path; security-sensitive actions are
# flushed one-by-one and would mask the batching behaviour under test.
_CHAIN_ACTIONS: tuple[Any, ...] = (
    AuditAction.GENERATE,
    AuditAction.VIEW,
    AuditAction.EXPORT,
    AuditAction.APPROVE,
    AuditAction.ANNOTATE,
)

# Guard names come from the pg_trigger catalog, never from caller input, so the
# identifier interpolated below is not injectable.
_TRIGGER_DEFS_SQL = (
    "SELECT tgname, pg_get_triggerdef(oid) AS definition FROM pg_trigger "
    "WHERE NOT tgisinternal AND tgrelid = 'audit_logs'::regclass"
)
_DROP_TRIGGER_SQL = "DROP TRIGGER {name} ON audit_logs"

_MUTATOR_RE = re.compile(
    r"(^|_)(update|delete|remove|truncate|drop|purge|erase|modify|mutate)(_|$)",
    re.IGNORECASE,
)
_AUDIT_LOGS_MUTATION_RE = re.compile(
    r"(?i)\b(update\s+audit_logs\b|delete\s+from\s+audit_logs\b"
    r"|truncate\s+audit_logs\b|drop\s+trigger\b|disable\s+trigger\b)"
)
# The sealed bundle is regulatory evidence: no monetary or identity material may
# ride along in its manifest, and it must carry an explicit integrity verdict.
_PAYLOAD_HYGIENE_RE = re.compile(
    r"(?i)(amount|balance|currency|debit|credit|@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)
_VERDICT_RE = re.compile(
    r'"([a-z_]*(?:verified|valid|integrity|attested)[a-z_]*)"\s*:\s*(true|false)',
    re.IGNORECASE,
)
_DML_RE = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)
_NOISE_RE = re.compile(
    r"(?i)^\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|SET|SHOW)\b|^\s*SELECT\s+1\s*$"
)

_POISON_PREFIX = "tst-poison"
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", ""})

class StatementRecorder:
    """Ordered (statement, params) log covering one instrumentation window."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, Any]] = []

    def record(self, statement: str, params: Any) -> None:
        """Append one DML statement, skipping transaction and catalog noise."""
        normalized = re.sub(r"\s+", " ", statement).strip()
        if _DML_RE.match(normalized) is None or _NOISE_RE.match(normalized):
            return
        self.entries.append((normalized, params))

    def for_table(self, table: str) -> list[tuple[str, Any]]:
        """Entries touching ``table`` — pool routing makes the rest irrelevant."""
        return [entry for entry in self.entries if table in entry[0]]

    def describe(self) -> str:
        """Statement summary for assertion messages; never dumps bound values."""
        return (
            ", ".join(
                f"{statement.split(None, 1)[0].upper()}[{len(statement)}]"
                for statement, _ in self.entries[:12]
            )
            or "no statements"
        )

@contextmanager
def statement_counter(*engines: Any) -> Iterator[StatementRecorder]:
    """Count DML statements emitted through every engine given, for one block."""
    recorder = StatementRecorder()

    def _listener(
        conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, many: bool
    ) -> None:
        recorder.record(statement, parameters)

    for engine in engines:
        event.listen(engine, "before_cursor_execute", _listener)
    try:
        yield recorder
    finally:
        for engine in engines:
            event.remove(engine, "before_cursor_execute", _listener)

def _bound_engines(database: Any) -> list[Any]:
    """Every engine this process can route through, deduplicated."""
    engines: list[Any] = []
    for opener in (database.replica, database.primary):
        session = opener()
        try:
            bind = session.get_bind()
            if not any(bind is seen for seen in engines):
                engines.append(bind)
        finally:
            session.close()
    return engines

def _guard_trigger_names(connection: Any) -> frozenset[str]:
    """Guard trigger names currently attached to ``audit_logs``."""
    return frozenset(
        str(name)
        for name in connection.execute(
            text(
                "SELECT tgname FROM pg_trigger "
                "WHERE NOT tgisinternal AND tgrelid = 'audit_logs'::regclass"
            )
        ).scalars()
    )

@contextmanager
def _with_guards_dropped(engine: Any) -> Iterator[None]:
    """Drop the audit guard triggers, restore them unconditionally, and prove it.

    TEST-ONLY, ephemeral Testcontainers Postgres only (the host guard refuses
    anything else): historical corruption cannot be simulated any other way.
    Restoration runs on the exception path too and is then re-asserted.
    """
    _assert_ephemeral_engine(engine)
    with engine.begin() as connection:
        guards = [
            (str(row[0]), str(row[1]))
            for row in connection.execute(text(_TRIGGER_DEFS_SQL))
        ]
        assert guards, "audit_logs carries no guard trigger: the append-only guard is absent"
        for name, _definition in guards:
            connection.execute(text(_DROP_TRIGGER_SQL.format(name=name)))
    try:
        yield
    finally:
        with engine.begin() as connection:
            for _name, definition in guards:
                create = definition
                if create.startswith("CREATE TRIGGER ") and "IF NOT EXISTS" not in create:
                    create = create.replace(
                        "CREATE TRIGGER ", "CREATE TRIGGER IF NOT EXISTS ", 1
                    )
                connection.execute(text(create))
            restored = _guard_trigger_names(connection)
        assert {name for name, _ in guards} <= restored, (
            "the append-only guard trigger was not restored after tamper simulation "
            f"(expected {sorted(n for n, _ in guards)}, found {sorted(restored)})"
        )

def _assert_ephemeral_engine(engine: Any) -> None:
    """Refuse guard surgery against anything but the local test container."""
    host = (engine.url.host or "").lower()
    if host not in _LOCAL_HOSTS and not host.endswith(".local"):
        raise AssertionError(
            "audit guard trigger surgery is permitted only against the ephemeral "
            f"test container (connecting host: {host!r})"
        )

def _scalar(db_engine: Any, sql: str, **params: Any) -> Any:
    """Run one scalar read on a fresh connection, independent of any repository."""
    with db_engine.connect() as connection:
        return connection.execute(text(sql), params).scalar()

def _rows(db_engine: Any, sql: str, **params: Any) -> list[Any]:
    """Run one multi-row read on a fresh connection."""
    with db_engine.connect() as connection:
        return list(connection.execute(text(sql), params))

def _audit_count(db_engine: Any, correlation_id: str | None = None) -> int:
    """Count immutable-store rows, optionally scoped to one correlation id."""
    if correlation_id is None:
        return int(_scalar(db_engine, f"SELECT COUNT(*) FROM {AUDIT_TABLE}") or 0)
    return int(
        _scalar(
            db_engine,
            f"SELECT COUNT(*) FROM {AUDIT_TABLE} WHERE correlation_id = :c",
            c=correlation_id,
        )
        or 0
    )

def _outbox_count(db_engine: Any, status: str | None = None) -> int:
    """Count outbox rows, optionally scoped to one lifecycle status."""
    sql = f"SELECT COUNT(*) FROM {OUTBOX_TABLE}"
    params: dict[str, Any] = {}
    if status is not None:
        sql += " WHERE status = :s"
        params["s"] = status
    return int(_scalar(db_engine, sql, **params) or 0)

def _outbox_status(db_engine: Any, correlation_id: str) -> str | None:
    """Lifecycle status of one outbox row."""
    return _scalar(
        db_engine,
        f"SELECT status FROM {OUTBOX_TABLE} WHERE correlation_id = :c",
        c=correlation_id,
    )

def _outbox_attempts(db_engine: Any, correlation_id: str) -> int:
    """Retry counter persisted for one outbox row."""
    return int(
        _scalar(
            db_engine,
            f"SELECT attempts FROM {OUTBOX_TABLE} WHERE correlation_id = :c",
            c=correlation_id,
        )
        or 0
    )

def _chain_from(db_engine: Any, prefix: str) -> list[Any]:
    """Immutable-store rows whose correlation id starts with ``prefix``, ordered."""
    return _rows(
        db_engine,
        f"SELECT seq, correlation_id, prev_hash, payload_hash, action FROM {AUDIT_TABLE} "
        "WHERE correlation_id LIKE :prefix ORDER BY seq ASC",
        prefix=f"{prefix}%",
    )

def _outbox_depth_sample() -> float | None:
    """Current value of the outbox-depth gauge, read straight off the registry."""
    return REGISTRY.get_sample_value(OUTBOX_DEPTH_SAMPLE)

def _flusher(database: Any, **kwargs: Any) -> OutboxFlusher:
    """Build a flusher against the container's dedicated audit pool."""
    return OutboxFlusher(database, **kwargs)

def _worker(database: Any, settings: Any, flusher: OutboxFlusher | None = None) -> Any:
    """Build the drain worker around an injected flusher and uow factory."""
    return AuditOutboxWorker(
        flusher=flusher or _flusher(database),
        uow_factory=lambda: SqlUnitOfWork(database),
        settings=settings,
        stop_event=threading.Event(),
    )

def _minimal_entry(**overrides: Any) -> AuditLogEntry:
    """Smallest valid construction-only audit entry."""
    values: dict[str, Any] = {
        "event_type": AuditEventType.SECURITY_EVENT,
        "actor_id": "tst-actor-000",
        "resource_id": "TST-RES-0000",
        "action": AuditAction.VIEW,
        "timestamp_utc": _FROZEN_INSTANT,
        "correlation_id": "tst-minimal-000",
        "outcome": AuditOutcome.SUCCESS,
        "payload": {"detail": "synthetic-event-0000"},
    }
    values.update(overrides)
    return AuditLogEntry(**values)

@pytest.fixture
def db_engine(uow: Any) -> Any:
    """Engine behind the containerized unit of work, reached via the app's role."""
    engine = uow.session.get_bind()
    _assert_ephemeral_engine(engine)
    return engine

@pytest.fixture
def database(uow: Any) -> Any:
    """The pool-owning ``Database`` the unit of work is bound to."""
    resolved = getattr(uow, "_database", None)
    assert isinstance(resolved, Database), "the unit of work is not bound to a Database"
    return resolved

@pytest.fixture
def audit_repo(database: Any) -> SqlAuditLogRepository:
    """The append-only adapter, bound to the dedicated audit bulkhead pool."""
    return SqlAuditLogRepository(database)

@pytest.fixture(autouse=True)
def clean_audit_store(db_engine: Any) -> Iterator[None]:
    """Empty both audit tables before each test on the shared container.

    The immutable store cannot be emptied through a normal connection, so the
    guard triggers come off for exactly this statement and are restored (and
    re-verified) by the same context manager the tamper test relies on.
    """
    with _with_guards_dropped(db_engine):
        with db_engine.begin() as connection:
            connection.execute(text(f"DELETE FROM {AUDIT_TABLE}"))
    with db_engine.begin() as connection:
        connection.execute(text(f"DELETE FROM {OUTBOX_TABLE}"))
        others = [
            name
            for name in sa_inspect(connection).get_table_names(schema="public")
            if name not in {"alembic_version", AUDIT_TABLE, OUTBOX_TABLE}
        ]
        if others:
            quoted = ", ".join(f'"{name}"' for name in sorted(others))
            connection.execute(text(f"TRUNCATE {quoted} RESTART IDENTITY CASCADE"))
    yield

@pytest.fixture
def entry_factory(deterministic_clock: Any) -> Callable[..., tuple[AuditLogEntry, ...]]:
    """Builder for hash-linked ``AuditLogEntry`` chains with ordered timestamps."""

    def make_chain(
        count: int = 1,
        *,
        starting_prev_hash: str = GENESIS_HASH,
        event_type: Any = AuditEventType.REPORT_GENERATED,
        actions: Sequence[Any] = _CHAIN_ACTIONS,
        action: Any = None,
        correlation_prefix: str = "tst-chain",
        index_start: int = 0,
        payload: Any = None,
    ) -> tuple[AuditLogEntry, ...]:
        prev_hash = starting_prev_hash
        entries: list[AuditLogEntry] = []
        for offset in range(count):
            position = index_start + offset
            entries.append(
                AuditLogEntry(
                    event_type=event_type,
                    actor_id=f"tst-actor-{position:03d}",
                    resource_id=f"TST-RES-{position:04d}",
                    action=action or actions[position % len(actions)],
                    timestamp_utc=deterministic_clock(),
                    correlation_id=f"{correlation_prefix}-{position:03d}",
                    outcome=AuditOutcome.SUCCESS,
                    payload=(
                        {"detail": f"synthetic-event-{position:04d}", "step": position}
                        if payload is None
                        else payload
                    ),
                    prev_hash=prev_hash,
                )
            )
            deterministic_clock.advance(1)
            prev_hash = entries[-1].payload_hash
        return tuple(entries)

    return make_chain

def test_append_and_query_roundtrip_preserves_immutability_fields(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given 25 appended entries, When queried, Then fields, order and digests hold."""
    chain = entry_factory(23, correlation_prefix="tst-round")
    # Identical payloads, distinct identities: a content-hash dedupe in the store
    # would let an attacker suppress audit events by replaying an identical body.
    replays = entry_factory(
        2, index_start=90, correlation_prefix="tst-replay", payload={"detail": "replayed"}
    )

    assert audit_repo.append_many(chain + replays) == 25

    page = audit_repo.query(limit=MAX_PAGE_LIMIT)
    assert len(page.items) == 25 and not page.has_more
    assert [entry.correlation_id for entry in page.items] == [
        entry.correlation_id for entry in reversed(chain + replays)
    ], "query() is not newest-first and deterministic (§2.4)"

    stored = {entry.correlation_id: entry for entry in page.items}
    for expected in chain + replays:
        actual = stored[expected.correlation_id]
        assert actual.actor_id == expected.actor_id
        assert actual.resource_id == expected.resource_id
        assert actual.action is expected.action
        assert actual.event_type is expected.event_type
        assert actual.outcome is expected.outcome
        assert actual.timestamp_utc == expected.timestamp_utc
        assert dict(actual.payload) == dict(expected.payload)
        assert actual.payload_hash == expected.payload_hash
        assert actual.payload_hash == actual.compute_payload_hash()

    payloads = _rows(db_engine, f"SELECT payload::text AS p FROM {AUDIT_TABLE}")
    assert not [row for row in payloads if _PAYLOAD_HYGIENE_RE.search(str(row[0]))], (
        "an audit payload carried financial/PII-shaped material into the 7-year store"
    )

def test_query_cursor_pagination_is_bounded_and_deterministic(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given 25 rows, When paged at 10, Then pages, cursors and clamps hold."""
    chain = entry_factory(25, correlation_prefix="tst-page")
    audit_repo.append_many(chain)
    expected_newest_first = [entry.correlation_id for entry in reversed(chain)]

    first = audit_repo.query(limit=10)
    assert len(first.items) == 10 and first.has_more and first.next_cursor is not None
    second = audit_repo.query(cursor=first.next_cursor, limit=10)
    assert len(second.items) == 10 and second.has_more
    third = audit_repo.query(cursor=second.next_cursor, limit=10)
    assert not third.has_more and third.next_cursor is None

    served = [entry.correlation_id for entry in (*first.items, *second.items, *third.items)]
    assert served == expected_newest_first, "cursor paging skipped, repeated or reordered rows"
    assert len(set(served)) == 25, "one correlation id appeared on two pages"

    repeated = audit_repo.query(limit=10)
    assert [entry.correlation_id for entry in repeated.items] == [
        entry.correlation_id for entry in first.items
    ], "identical queries returned different pages (§2.4)"

    assert len(audit_repo.query(limit=MAX_PAGE_LIMIT * 10).items) <= MAX_PAGE_LIMIT, (
        "an oversized limit was not clamped server-side"
    )
    assert len(audit_repo.query(limit=-5).items) <= MAX_PAGE_LIMIT

    oldest_seq = int(_scalar(db_engine, f"SELECT MIN(seq) FROM {AUDIT_TABLE}") or 0)
    assert audit_repo.query(cursor=oldest_seq).items == (), (
        "the keyset cursor is not strict: it re-serves the row it was taken from"
    )

    try:
        junk = audit_repo.query(cursor="not-a-cursor", limit=10)  # type: ignore[arg-type]
    except (DomainError, ValueError, SQLAlchemyError):
        junk = None
    assert junk is None or junk.items == (), "a malformed cursor re-served a page"

def test_query_filters_are_bound_parameters_and_action_allowlisted(
    audit_repo: SqlAuditLogRepository,
    database: Any,
    db_engine: Any,
    entry_factory: Callable[..., Any],
) -> None:
    """Given filters, When queried, Then values bind and unknown actions are refused."""
    chain = entry_factory(25, correlation_prefix="tst-filter")
    audit_repo.append_many(chain)

    # Reads may route to either pool, so every engine is instrumented.
    engines = _bound_engines(database)
    target_actor = chain[7].actor_id
    with statement_counter(*engines) as recorder:
        scoped = audit_repo.query(user_id=target_actor, limit=10)
        windowed = audit_repo.query(
            from_utc=chain[15].timestamp_utc, to_utc=chain[20].timestamp_utc, limit=10
        )
        by_action = audit_repo.query(action=AuditAction.EXPORT, limit=MAX_PAGE_LIMIT)

    audit_reads = recorder.for_table(AUDIT_TABLE)
    assert audit_reads, f"no read reached the audit store: {recorder.describe()}"
    assert all(
        params is not None for _, params in audit_reads
    ), f"an audit read had no bound parameters (CWE-89): {recorder.describe()}"
    assert not any(
        f"'{target_actor}'" in statement for statement, _ in audit_reads
    ), f"the actor filter was inlined as a literal (CWE-89): {recorder.describe()}"

    assert scoped.items and {entry.actor_id for entry in scoped.items} == {target_actor}
    assert [entry.correlation_id for entry in windowed.items] == [
        entry.correlation_id for entry in reversed(chain[15:21])
    ], "the date window did not apply inclusively in newest-first order"
    assert {entry.correlation_id for entry in by_action.items} == {
        entry.correlation_id for entry in chain if entry.action is AuditAction.EXPORT
    }
    assert {
        entry.correlation_id
        for entry in audit_repo.query(resource_id=chain[3].resource_id, limit=5).items
    } == {chain[3].correlation_id}

    try:
        audit_repo.query(action="'; DROP TABLE audit_logs; --", limit=10)
    except DomainError:
        pass
    else:
        raise AssertionError("an action outside the AuditAction allowlist reached the query")

    assert _scalar(db_engine, "SELECT to_regclass('audit_logs')::text") == AUDIT_TABLE, (
        "the injection probe damaged the immutable store"
    )
    assert _audit_count(db_engine) == 25

def test_audit_store_writes_use_the_dedicated_audit_pool(database: Any) -> None:
    """Given the bulkhead, When audit sessions open, Then pools stay disjoint."""
    audit_session = database.audit()
    business_session = database.primary()
    try:
        assert audit_session.get_bind() is not business_session.get_bind(), (
            "audit traffic shares the business pool (§3.4 bulkhead lost)"
        )
        assert database._engine("audit").pool is not database._engine("primary").pool, (
            "the audit engine borrows the business connection pool"
        )
    finally:
        audit_session.close()
        business_session.close()

def test_update_on_audit_logs_is_rejected_at_db_level(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given a stored entry, When UPDATEd by raw SQL, Then the engine refuses it."""
    entry = entry_factory(1, correlation_prefix="tst-immutable-update")[0]
    audit_repo.append(entry)

    read_sql = f"SELECT action, payload::text AS p FROM {AUDIT_TABLE} WHERE correlation_id = :c"
    before = _rows(db_engine, read_sql, c=entry.correlation_id)
    # The WHERE clause must match first: 0 rows affected is not a rejection.
    assert len(before) == 1, "the fixture row never reached the immutable store"

    with pytest.raises(SQLAlchemyError):
        with db_engine.begin() as connection:
            connection.execute(
                text(f"UPDATE {AUDIT_TABLE} SET action = :a WHERE correlation_id = :c"),
                {"a": AuditAction.ARCHIVE.value, "c": entry.correlation_id},
            )

    assert _rows(db_engine, read_sql, c=entry.correlation_id) == before, (
        "an audit row was rewritten below the Python layer (CWE-284)"
    )
    assert audit_repo.verify_chain()

def test_delete_on_audit_logs_is_rejected_at_db_level(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given stored entries, When deleted or truncated, Then the engine refuses both."""
    chain = entry_factory(4, correlation_prefix="tst-immutable-delete")
    audit_repo.append_many(chain)

    with pytest.raises(SQLAlchemyError):
        with db_engine.begin() as connection:
            connection.execute(
                text(f"DELETE FROM {AUDIT_TABLE} WHERE correlation_id = :c"),
                {"c": chain[0].correlation_id},
            )

    with pytest.raises(SQLAlchemyError):
        with db_engine.begin() as connection:
            connection.execute(text(f"TRUNCATE TABLE {AUDIT_TABLE}"))

    assert _audit_count(db_engine) == 4, (
        "audit history was removed below the Python layer: the 7-year retention "
        "guarantee no longer holds (§2.5)"
    )
    assert audit_repo.verify_chain()

def test_repository_surface_has_no_mutators() -> None:
    """Given the port and its adapter, When inspected, Then no mutator exists."""
    for cls in (SqlAuditLogRepository, AuditLogRepositoryPort):
        offenders = [
            name for name in dir(cls) if not name.startswith("__") and _MUTATOR_RE.search(name)
        ]
        assert not offenders, f"{cls.__name__} exposes mutator(s) {offenders} (§3.2)"

    for module in (audit_repo_mod, worker_mod):
        offenders = _AUDIT_LOGS_MUTATION_RE.findall(inspect.getsource(module))
        assert not offenders, (
            f"{module.__name__} carries raw mutation SQL for the immutable store: "
            f"{sorted(set(offenders))}"
        )

    entry = _minimal_entry()
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.action = AuditAction.ARCHIVE  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.payload = {"detail": "overwritten"}  # type: ignore[misc]

def test_hash_chain_verified(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given an appended chain, When verified, Then every stored link holds directly."""
    chain = entry_factory(10, correlation_prefix="tst-chain-ok")
    audit_repo.append_many(chain)

    assert audit_repo.verify_chain(), "a freshly appended chain failed verification"

    stored = _chain_from(db_engine, "tst-chain-ok")
    assert len(stored) == len(chain)
    assert [row[1] for row in stored] == [entry.correlation_id for entry in chain], (
        "rows are not stored in append order"
    )
    assert str(stored[0][2]) == GENESIS_HASH, (
        "the chain is not anchored on the well-known genesis value (CWE-1188)"
    )
    for previous, current in zip(stored, stored[1:]):
        assert str(current[2]) == str(previous[3]), (
            f"{current[1]}.prev_hash does not equal its predecessor's payload_hash"
        )
    for row, expected in zip(stored, chain):
        assert str(row[3]) == expected.payload_hash

    source = inspect.getsource(AuditLogEntry.compute_payload_hash)
    assert "sha256" in source.lower(), "the chain digest is not SHA-256 (CWE-327)"
    assert not re.search(r"(?i)\b(md5|sha1)\b", source), "a weak digest entered the chain"

    reordered = entry_factory(
        1,
        index_start=500,
        correlation_prefix="tst-canonical-b",
        payload={"alpha": "1", "beta": 2},
    )
    original = entry_factory(
        1,
        index_start=501,
        correlation_prefix="tst-canonical-a",
        payload={"beta": 2, "alpha": "1"},
    )
    assert reordered[0].payload_hash == original[0].payload_hash, (
        "payload hashing depends on key insertion order, so the chain is not canonical"
    )

def test_tampered_row_breaks_chain_verification(
    audit_repo: SqlAuditLogRepository, db_engine: Any, entry_factory: Callable[..., Any]
) -> None:
    """Given a doctored historical row, When verified/exported, Then the break shows."""
    chain = entry_factory(5, correlation_prefix="tst-tamper")
    audit_repo.append_many(chain)
    assert audit_repo.verify_chain()

    victim = chain[2]
    # TEST-ONLY: live tampering is refused (tests above), so historical corruption
    # is simulated behind the guard, on the ephemeral container, and reverted.
    with _with_guards_dropped(db_engine):
        with db_engine.begin() as connection:
            connection.execute(
                text(
                    f"UPDATE {AUDIT_TABLE} SET payload = CAST(:p AS jsonb) "
                    "WHERE correlation_id = :c"
                ),
                {"p": json.dumps({"detail": "doctored-by-attacker"}), "c": victim.correlation_id},
            )

    assert not audit_repo.verify_chain(), (
        "a mutated payload left the chain verifying clean: tamper evidence is gone"
    )
    _assert_export_does_not_attest_a_broken_chain(audit_repo)

    with pytest.raises(SQLAlchemyError):
        with db_engine.begin() as connection:
            connection.execute(
                text(f"UPDATE {AUDIT_TABLE} SET action = :a WHERE correlation_id = :c"),
                {"a": AuditAction.ARCHIVE.value, "c": victim.correlation_id},
            )

def _assert_export_does_not_attest_a_broken_chain(repository: Any) -> None:
    """A sealed bundle must refuse or flag a broken chain, never attest it as valid."""
    try:
        bundle = repository.export_sealed()
    except (DomainError, SQLAlchemyError, ValueError):
        return
    body = bundle.decode("utf-8", errors="replace")
    verdicts = _VERDICT_RE.findall(body)
    assert verdicts, (
        "the sealed export carries no chain-integrity verdict, so a broken chain "
        "would be shipped as regulatory evidence (§2.5)"
    )
    assert any(value.lower() == "false" for _, value in verdicts), (
        f"the sealed export attested a broken chain as verified: {[k for k, _ in verdicts]}"
    )
    assert not _PAYLOAD_HYGIENE_RE.search(" ".join(key for key, _ in verdicts)), (
        "the export manifest labels leaked financial or identity vocabulary"
    )

def test_outbox_flush_once_writes_audit_in_a_separate_transaction(
    db_engine: Any,
    database: Any,
    uow: Any,
    entry_factory: Callable[..., Any],
    settings: Any,
) -> None:
    """Given committed outbox rows, When flushed, Then the audit write is its own tx."""
    chain = entry_factory(3, correlation_prefix="tst-outbox")
    for entry in chain:
        uow.write_audit_outbox(entry)
    uow.commit()

    # The business commit is durable while the immutable store is still empty:
    # that gap is the machine-checkable proof of the outbox decoupling.
    assert _audit_count(db_engine) == 0, "the audit row was written inside the business tx"
    assert _outbox_count(db_engine, "pending") == 3

    assert _worker(database, settings, _flusher(database, max_batch=50)).flush_once() == 3

    assert _outbox_count(db_engine, "pending") == 0
    assert _audit_count(db_engine) == 3
    assert [row[1] for row in _chain_from(db_engine, "tst-outbox")] == [
        entry.correlation_id for entry in chain
    ], "the flushed chain does not match the enqueued order"
    assert {
        str(row[0])
        for row in _rows(
            db_engine,
            f"SELECT status FROM {OUTBOX_TABLE} WHERE correlation_id LIKE :p",
            p="tst-outbox%",
        )
    } == {"flushed"}
    assert _outbox_depth_sample() == 0.0, "the depth gauge did not follow the drained queue"

def test_outbox_ordering_preserved(
    db_engine: Any,
    database: Any,
    uow: Any,
    entry_factory: Callable[..., Any],
    settings: Any,
) -> None:
    """Given three business commits, When flushed, Then the chain keeps creation order."""
    correlations: list[str] = []
    for index in range(3):
        entry = entry_factory(1, index_start=index, correlation_prefix="tst-order")[0]
        correlations.append(entry.correlation_id)
        uow.write_audit_outbox(entry)
        uow.commit()

    assert _worker(database, settings, _flusher(database, max_batch=50)).flush_once() == 3

    stored = _chain_from(db_engine, "tst-order")
    assert [row[1] for row in stored] == correlations, (
        "the flush reordered events across business commits, breaking causal order"
    )
    assert str(stored[0][2]) == GENESIS_HASH
    for previous, current in zip(stored, stored[1:]):
        assert str(current[2]) == str(previous[3]), "cross-commit chain linkage is broken"

def test_outbox_dead_letters_after_repeated_failures(
    db_engine: Any,
    database: Any,
    uow: Any,
    entry_factory: Callable[..., Any],
    settings: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a poisoned row, When retried, Then backoff bounds and the batch survives."""

    class _ZeroJitter:
        """Removes backoff jitter so a retry becomes due without any wall-clock wait."""

        @staticmethod
        def uniform(_low: float, _high: float) -> float:
            return 0.0

    monkeypatch.setattr(audit_repo_mod, "random", _ZeroJitter)

    poisoned = entry_factory(1, index_start=0, correlation_prefix=_POISON_PREFIX)[0]
    clean = entry_factory(1, index_start=1, correlation_prefix="tst-clean")[0]
    uow.write_audit_outbox(poisoned)
    uow.write_audit_outbox(clean)
    uow.commit()

    flusher = _flusher(database, max_batch=1, max_attempts=2)
    append_many = SqlAuditLogRepository.append_many

    def failing_append(entries: Sequence[AuditLogEntry]) -> int:
        if any(entry.correlation_id.startswith(_POISON_PREFIX) for entry in entries):
            raise ConnectionError("simulated audit store outage")
        return append_many(flusher._repository, entries)

    # The flusher's store handle is the outage seam; max_batch=1 keeps the poison
    # from failing the clean row that shares its claim.
    monkeypatch.setattr(flusher._repository, "append_many", failing_append)

    depth_readings: list[float | None] = []
    worker = _worker(database, settings, flusher)
    for _ in range(8):
        worker.flush_once()
        depth_readings.append(_outbox_depth_sample())
        if _outbox_count(db_engine, "pending") == 0:
            break

    assert depth_readings[0] == 2.0, "the depth gauge did not report the stalled queue (S-8)"
    assert depth_readings[-1] == 0.0, "the queue never drained: the poison blocked the batch"

    assert _outbox_status(db_engine, poisoned.correlation_id) == "dead", (
        "the poisoned row never dead-lettered"
    )
    assert _outbox_attempts(db_engine, poisoned.correlation_id) == 2, (
        "the retry counter is unbounded (CWE-400)"
    )
    assert _audit_count(db_engine, poisoned.correlation_id) == 0, (
        "a dead-lettered row must not also sit in the immutable store"
    )
    assert _outbox_status(db_engine, clean.correlation_id) == "flushed", (
        "one poisoned row starved the rest of the queue (bulkhead breach)"
    )
    assert _audit_count(db_engine, clean.correlation_id) == 1

    dead_letter_events = _rows(
        db_engine,
        f"SELECT correlation_id FROM {AUDIT_TABLE} WHERE action = :a",
        a=AuditAction.OUTBOX_DEAD_LETTER.value,
    )
    assert dead_letter_events, (
        "losing an audit event was itself not recorded: a silent audit gap (§3.4)"
    )
    assert SqlAuditLogRepository(database).verify_chain(), (
        "the dead-letter audit rows broke the chain"
    )

def test_synchronous_flush_mode_bypasses_outbox(
    db_engine: Any,
    audit_repo: SqlAuditLogRepository,
    entry_factory: Callable[..., Any],
    settings: Any,
) -> None:
    """Given synchronous mode, When a security event lands, Then the outbox stays empty."""
    flush_mode_field = Settings.model_fields["AUDIT_SYNC_FLUSH_MODE"]
    assert {
        repr(option) for option in getattr(flush_mode_field.annotation, "__args__", ())
    } == {"'outbox'", "'synchronous'"}, "the flush mode is not an allowlisted enum (S-7)"

    validator = TypeAdapter(flush_mode_field.annotation)
    assert validator.validate_python("synchronous") == "synchronous"
    for rejected in ("true", "1", "yes", ""):
        with pytest.raises(Exception):
            validator.validate_python(rejected)

    sync_settings = settings.model_copy(update={"AUDIT_SYNC_FLUSH_MODE": "synchronous"})
    assert sync_settings.AUDIT_SYNC_FLUSH_MODE == "synchronous"
    # The other half of the bypass is the drain loop standing down: were it to
    # stop short-circuiting, inline appends and drained rows would race the chain.
    drain_loop = inspect.getsource(AuditOutboxWorker.run_forever)
    assert "AUDIT_SYNC_FLUSH_MODE" in drain_loop and "_SYNC_FLUSH_MODE" in drain_loop, (
        "the outbox worker no longer disables itself in synchronous mode"
    )

    entry = entry_factory(
        1,
        correlation_prefix="tst-sync",
        action=AuditAction.PERMISSION_CHANGE,
        event_type=AuditEventType.PERMISSION_CHANGED,
    )[0]
    assert entry.is_security_sensitive()

    audit_repo.append(entry)

    assert _audit_count(db_engine, entry.correlation_id) == 1, (
        "a security-sensitive event did not land directly in the immutable store (§7.3)"
    )
    assert _outbox_count(db_engine) == 0, "synchronous mode still staged the event in the outbox"
    assert entry.payload_hash == entry.compute_payload_hash()

    with pytest.raises(SQLAlchemyError):
        with db_engine.begin() as connection:
            connection.execute(
                text(f"UPDATE {AUDIT_TABLE} SET action = :a WHERE correlation_id = :c"),
                {"a": AuditAction.VIEW.value, "c": entry.correlation_id},
            )

def test_batched_flush_thresholds(
    db_engine: Any,
    database: Any,
    uow: Any,
    entry_factory: Callable[..., Any],
) -> None:
    """Given pending rows, When flushed, Then batches stay bounded and none strand."""
    chain = entry_factory(60, correlation_prefix="tst-batch")
    for entry in chain:
        uow.write_audit_outbox(entry)
    uow.commit()
    assert _outbox_count(db_engine, "pending") == 60

    flusher = _flusher(database, max_batch=10)
    batch_sizes: list[int] = []
    while True:
        flushed = flusher.flush_batch()
        if not flushed:
            break
        assert 1 <= flushed <= 10, f"batch of {flushed} exceeded the configured ceiling"
        batch_sizes.append(flushed)

    assert sum(batch_sizes) == 60 and len(batch_sizes) == 6
    assert _outbox_count(db_engine, "pending") == 0, (
        "a pending row survived a completed flush cycle"
    )
    assert _audit_count(db_engine) == 60

    for entry in entry_factory(55, index_start=200, correlation_prefix="tst-cap"):
        uow.write_audit_outbox(entry)
    uow.commit()

    # A mis-set max_batch can never exceed the store's own append ceiling.
    assert _flusher(database, max_batch=5000).flush_batch() <= 50
    assert _outbox_count(db_engine, "pending") > 0
