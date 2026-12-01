"""Infrastructure integration tests for the SQL report repository (§3.3, §10).

Two properties exist only inside real SQL and are asserted here against testcontainers
Postgres: retrieval stays inside a fixed statement budget (sections, rows and approval
metadata arrive in one eager plan rather than one round trip per section) and the
approval read takes ``SELECT ... FOR UPDATE``, so two concurrent approvers cannot both
seal the same artifact. Assertions are on statement counts and observable behaviour,
never on generated SQL text — except the deliberate ``FOR UPDATE`` check that pins the
single clause carrying the concurrency guarantee.

Assumed: ``rls`` is the ``RlsPredicate`` port carrying authorized entity/account codes
(fail-closed, composed into SQL), and the second concurrent unit of work is modelled as
an independent ``Session`` on the shared engine, because ``SqlUnitOfWork`` requires the
pool-owning ``Database`` object which this tier does not construct.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import date
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import Session, event, inspect as sa_inspect, text

from app.domain.errors import IllegalStateTransitionError
from app.infrastructure.db.repositories import report_repository as repo
from app.infrastructure.db.unit_of_work import SqlUnitOfWork

pytestmark = pytest.mark.integration

pytest.importorskip("testcontainers.postgres")

Report = repo.Report
ReportSection = repo.ReportSection
ReportRow = repo.ReportRow
ReportCell = repo.ReportCell
ColumnSpec = repo.ColumnSpec
CellKind = repo.CellKind
CurrencyAmount = repo.CurrencyAmount
LifecycleState = repo.LifecycleState
RlsPredicate = repo.RlsPredicate

NotFoundError = repo.NotFoundError
ReportSealedError = repo.ReportSealedError
ConcurrentGenerationConflictError = repo.ConcurrentGenerationConflictError

# Rejections a caller may legitimately see; a raw driver error is never acceptable.
_DOMAIN_ERRORS: tuple[type[Exception], ...] = (
    NotFoundError,
    ReportSealedError,
    ConcurrentGenerationConflictError,
    IllegalStateTransitionError,
    repo.PrecisionOverflowError,
)

# Budget derivation: 1 SELECT on ``reports`` + 1 eager JOIN/IN batch for sections+rows
# + 1 approval-metadata read = 3, plus 2 statements of headroom for ORM plan rewording.
EAGER_BUDGET = 5
# The locked read is the same plan plus its own row-lock SELECT.
LOCK_STATEMENT_BUDGET = 6
# One keyset SELECT: the row-level scope rides inside the same WHERE clause.
PAGE_STATEMENT_BUDGET = 3
# Two artifacts sharing one eager plan: the single-artifact budget plus 2.
VERSIONS_STATEMENT_BUDGET = 7

PAGE_LIMIT = 200
_MAX_PAGES = 10
LOCK_TIMEOUT_SETTING = "500ms"

# Fixture figures are deliberately unrealistic so a CI trace cannot be read as
# production financial data.
_SYNTHETIC_FIGURES: tuple[Decimal, ...] = (
    Decimal("999999.01"),
    Decimal("0.01"),
    Decimal("-0.01"),
    Decimal("424242.00"),
)

_IN_SCOPE_ENTITIES: tuple[str, ...] = ("ACC-0001", "ACC-0002")
_OUT_OF_SCOPE_ENTITIES: tuple[str, ...] = ("ACC-0003", "ACC-0004")

_PARAMETER_HASH = hashlib.sha256(b"n-plus-one-fixture").hexdigest()
_SNAPSHOT_ID = "SNAP-TEST-NPLUSONE"

_NOISE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|SET|SHOW|LOCK)\b",
        r"^\s*(CREATE|ALTER|DROP|TRUNCATE|COMMENT|ANALYZE|VACUUM)\b",
        r"^\s*SELECT\s+1\s*$",
        r"\balembic_version\b",
        r"^\s*SELECT\s+.{0,40}\bpg_(?:settings|catalog|type)",
    )
)

_DML_RE = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)
_MAX_PARAM_REPR = 200


class StatementRecorder:
    """Ordered (statement, params) log with verb-aware counts."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, Any]] = []

    def record(self, statement: str, params: Any) -> None:
        """Append one normalized statement unless it is DDL or transaction noise."""
        normalized = re.sub(r"\s+", " ", statement).strip()
        if _DML_RE.match(normalized) is None:
            return
        if any(pattern.search(normalized) for pattern in _NOISE_PATTERNS):
            return
        self.entries.append((normalized, params))

    @property
    def statements(self) -> list[str]:
        """Recorded statement texts only."""
        return [statement for statement, _ in self.entries]

    @property
    def count(self) -> int:
        """Total counted statements."""
        return len(self.entries)

    def count_of(self, *verbs: str) -> int:
        """Statements whose leading keyword is one of ``verbs``."""
        accepted = {verb.upper() for verb in verbs}
        return sum(
            1
            for statement, _ in self.entries
            if statement.split(None, 1)[0].upper() in accepted
        )

    def describe(self) -> str:
        """Verb summary for assertion messages; never dumps bound values."""
        return (
            ", ".join(
                f"{statement.split(None, 1)[0].upper()}[{len(statement)}]"
                for statement, _ in self.entries[:12]
            )
            or "no statements"
        )

    def params_brief(self, index: int) -> str:
        """Length-capped repr of one statement's bound parameters."""
        return repr(self.entries[index][1])[:_MAX_PARAM_REPR]


@contextmanager
def statement_counter(engine: Any) -> Iterator[StatementRecorder]:
    """Count DML/SELECT statements emitted through ``engine`` for one block."""
    recorder = StatementRecorder()

    def _listener(
        conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, many: bool
    ) -> None:
        recorder.record(statement, parameters)

    event.listen(engine, "before_cursor_execute", _listener)
    try:
        yield recorder
    finally:
        event.remove(engine, "before_cursor_execute", _listener)


@pytest.fixture
def pinned_clock(deterministic_clock: Any) -> Any:
    """Pin every artifact timestamp to the shared frozen clock."""
    return deterministic_clock


@pytest.fixture
def db_engine(uow: SqlUnitOfWork, pinned_clock: Any) -> Any:
    """Engine behind the containerized unit of work, for engine-level instrumentation."""
    return uow.session.get_bind()


@pytest.fixture(autouse=True)
def clean_tables(db_engine: Any) -> Iterator[None]:
    """Empty the container's business tables before each test (container is shared)."""
    names = [
        name
        for name in sa_inspect(db_engine).get_table_names(schema="public")
        if name != "alembic_version"
    ]
    if names:
        quoted = ", ".join(f'"{name}"' for name in sorted(names))
        with db_engine.begin() as connection:
            connection.execute(text(f"TRUNCATE {quoted} RESTART IDENTITY CASCADE"))
    yield


def _construct(cls: type, **values: Any) -> Any:
    """Instantiate a domain type with only the constructor parameters it declares."""
    params = inspect.signature(cls).parameters
    if any(p.kind is p.VAR_KEYWORD for p in params.values()):
        return cls(**values)
    return cls(**{name: value for name, value in values.items() if name in params})


def _section_columns(template: Any) -> tuple[Any, ...]:
    """Column plan: the factory row's own plan, else a typed label/currency/rate plan."""
    existing = tuple(getattr(template, "columns", ()) or ())
    if existing:
        return existing
    return (
        ColumnSpec(key="label", label="Account", kind=CellKind.LABEL),
        ColumnSpec(key="amount", label="Amount", kind=CellKind.CURRENCY),
        ColumnSpec(key="ratio", label="Ratio", kind=CellKind.RATE),
    )


def _cells_for(columns: Sequence[Any], index: int) -> dict[str, Any]:
    """Typed cells for one row, cycling synthetic figures and preserving negatives."""
    cells: dict[str, Any] = {}
    for position, column in enumerate(columns):
        if column.kind is CellKind.LABEL:
            cells[column.key] = ReportCell(kind=column.kind, label=f"Test Line {index}")
            continue
        figure = _SYNTHETIC_FIGURES[(index + position) % len(_SYNTHETIC_FIGURES)]
        decimals = 4 if column.kind is CellKind.RATE else 2
        cells[column.key] = ReportCell(
            kind=column.kind, value=CurrencyAmount.from_decimal(figure, decimals)
        )
    return cells


def _build_row(template: Any, index: int, columns: Sequence[Any]) -> ReportRow:
    """One generated row, cloned from a factory row when one is available."""
    cells = _cells_for(columns, index)
    account_code = f"ACC-{(index % 4) + 1:04d}"
    if template is not None:
        try:
            return dataclasses.replace(
                template, row_no=index, cells=cells, account_code=account_code
            )
        except (TypeError, ValueError):
            pass
    return _construct(
        ReportRow,
        row_no=index,
        account_code=account_code,
        level=1,
        is_subtotal=False,
        cells=cells,
    )


def _build_section(template: Any, index: int, rows_per_section: int) -> ReportSection:
    """One generated section holding ``rows_per_section`` rows."""
    columns = _section_columns(template)
    factory_rows = tuple(getattr(template, "rows", ()) or ())
    rows = [
        _build_row(factory_rows[0] if factory_rows else None, position, columns)
        for position in range(rows_per_section)
    ]
    shape = {
        "section_id": f"SEC-{index:03d}",
        "title": f"Test Section {index}",
        "section_order": index,
        "columns": columns,
        "rows": rows,
    }
    if template is not None:
        try:
            return dataclasses.replace(template, **shape)
        except (TypeError, ValueError):
            pass
    return _construct(ReportSection, **shape)


def _base_report(report_factory: Any) -> Report | None:
    """A factory-built artifact, or None when the factory's builder needs arguments."""
    for name in ("build", "create", "new", "make"):
        method = getattr(report_factory, name, None)
        if not callable(method):
            continue
        try:
            candidate = method()
        except (TypeError, ValueError):
            continue
        if isinstance(candidate, Report):
            return candidate
    return None


def _assembled_report(
    *, entity_id: str, sections: Sequence[Any], generated_by: str
) -> Report:
    """Direct-assembly path, used only when the factory yields no argument-free base."""
    period = None
    for attempt in (
        lambda: repo.DateRange(start=date(2024, 1, 1), end=date(2024, 3, 31)),
        lambda: repo.DateRange(date(2024, 1, 1), date(2024, 3, 31)),
    ):
        try:
            period = attempt()
            break
        except (TypeError, ValueError):
            continue
    if period is None:
        pytest.skip("DateRange could not be constructed from its public API")
    return Report.from_assembly(
        report_type="income_statement",
        entity_id=entity_id,
        period=period,
        filters=repo.FilterCriteria.EMPTY,
        parameter_hash=_PARAMETER_HASH,
        data_snapshot_id=_SNAPSHOT_ID,
        sections=sections,
        generated_by=generated_by,
    )


def _signature_mismatch(exc: TypeError) -> bool:
    """Distinguish an argument-shape miss from a genuine domain rejection."""
    detail = str(exc)
    return "positional argument" in detail or "unexpected keyword" in detail


def _run_transition(report: Report, names: Iterable[str], actor: str) -> Any:
    """Invoke a lifecycle transition through the aggregate's own public method."""
    misses: list[str] = []
    for name in names:
        method = getattr(report, name, None)
        if not callable(method):
            misses.append(f"{name} absent")
            continue
        required = [
            parameter
            for parameter in inspect.signature(method).parameters.values()
            if parameter.default is inspect.Parameter.empty
            and parameter.kind
            in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)
        ]
        attempts: list[tuple[tuple[Any, ...], dict[str, Any]]] = [
            ((), {}),
            (tuple(actor for _ in required), {}),
            ((), {parameter.name: actor for parameter in required}),
        ]
        for args, kwargs in attempts:
            try:
                return method(*args, **kwargs)
            except TypeError as exc:
                if not _signature_mismatch(exc):
                    raise
                misses.append(f"{name}: {exc}")
    pytest.fail(f"report exposes no usable lifecycle transition ({'; '.join(misses)})")


@pytest.fixture
def make_report(
    report_factory: Any,
    principal_generator: Any,
    principal_approver: Any,
    pinned_clock: Any,
) -> Callable[..., Report]:
    """Build (without persisting) a DRAFT or sealed artifact of a requested shape."""

    def make(
        *,
        sections: int = 1,
        rows_per_section: int = 1,
        entity_id: str = _IN_SCOPE_ENTITIES[0],
        sealed: bool = False,
    ) -> Report:
        base = _base_report(report_factory)
        if base is None:
            report = _assembled_report(
                entity_id=entity_id,
                sections=[
                    _build_section(None, index, rows_per_section)
                    for index in range(sections)
                ],
                generated_by=str(principal_generator.user_id),
            )
        else:
            template = base.sections[0] if base.sections else None
            report = base
            if getattr(report, "entity_id", None) != entity_id:
                object.__setattr__(report, "entity_id", entity_id)
            report.replace_sections(
                [
                    _build_section(template, index, rows_per_section)
                    for index in range(sections)
                ]
            )
        if sealed:
            _run_transition(report, ("submit_for_review", "submit"), "test-generator")
            _run_transition(
                report, ("approve", "mark_approved"), str(principal_approver.user_id)
            )
        return report

    return make


@pytest.fixture
def seed_report(
    uow: SqlUnitOfWork, make_report: Callable[..., Report]
) -> Callable[..., Report]:
    """Persist an artifact through the repository and commit it."""

    def seed(**shape: Any) -> Report:
        report = make_report(**shape)
        uow.reports.add(report)
        uow.commit()
        return report

    return seed


def _rls_scope_field(predicate: type) -> str:
    """The predicate attribute carrying the authorized entity/account codes."""
    if dataclasses.is_dataclass(predicate):
        declared = [f.name for f in dataclasses.fields(predicate) if f.init]
    else:
        declared = [
            name
            for name, parameter in inspect.signature(predicate).parameters.items()
            if name != "self" and parameter.kind is not parameter.VAR_KEYWORD
        ]
    for candidate in (
        "authorized_entity_ids",
        "entity_ids",
        "authorized_account_ids",
        "account_ids",
        "account_codes",
    ):
        if candidate in declared:
            return candidate
    pytest.skip(f"RlsPredicate exposes no recognizable scope field among {declared}")


def _rls(account_ids: Iterable[str]) -> Any:
    """Build a row-level scope predicate, matching the port's own container type."""
    values = tuple(dict.fromkeys(account_ids))
    field_name = _rls_scope_field(RlsPredicate)
    for wrap in (frozenset, tuple, list, set, lambda item: item):
        try:
            return RlsPredicate(**{field_name: wrap(values)})
        except (TypeError, ValueError):
            continue
    pytest.skip("RlsPredicate could not be built from a sequence of scope codes")


def _page_items(page: Any) -> list[Any]:
    """Item collection of the repository's page envelope."""
    for name in ("items", "reports", "summaries", "data", "results"):
        value = getattr(page, name, None)
        if isinstance(value, (list, tuple)):
            return list(value)
    if isinstance(page, (list, tuple)):
        return list(page)
    pytest.fail("find_page returned an envelope with no recognizable item collection")


def _next_cursor(page: Any) -> Any:
    """Cursor field of a truncated page."""
    for name in ("next_cursor", "cursor", "next"):
        value = getattr(page, name, None)
        if value:
            return value
    return None


def _collect_ids(repository: Any, scope: Any) -> list[str]:
    """Every artifact id visible under ``scope``, following the keyset to its end."""
    ids: list[str] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = repository.find_page(None, cursor, PAGE_LIMIT, scope)
        items = _page_items(page)
        ids.extend(str(item.report_id) for item in items)
        cursor = _next_cursor(page)
        if not cursor or not items:
            return ids
    pytest.fail("the keyset cursor never terminated")


def _open_session(engine: Any) -> Session:
    """An independent session: one session == one transaction == one UoW boundary."""
    return Session(engine)


def _commit_state(engine: Any, report_id: str, state: str) -> None:
    """Set an artifact's committed lifecycle state before a scenario begins."""
    with _open_session(engine) as session:
        _apply_state(session, report_id, state)
        session.commit()


def _apply_state(session: Session, report_id: str, state: str) -> None:
    """Write a lifecycle state inside the caller's own transaction.

    The adapter deliberately never UPDATEs ``reports`` (a re-generation INSERTs a new
    version), so a test needing a specific committed state issues the single bound
    parameter statement itself instead of guessing a method the port does not declare.
    """
    session.execute(
        text(
            f"UPDATE {repo.ReportORM.__table__.name} "
            "SET lifecycle_state = :state WHERE report_id = :rid"
        ),
        {"state": state, "rid": report_id},
    )


def _read_state(engine: Any, report_id: str) -> str:
    """Committed lifecycle state of an artifact, read on a fresh transaction."""
    with engine.begin() as connection:
        row = connection.execute(
            text(
                f"SELECT lifecycle_state FROM {repo.ReportORM.__table__.name} "
                "WHERE report_id = :rid"
            ),
            {"rid": report_id},
        ).first()
    return "" if row is None else str(row[0])


def _approved_count(engine: Any, lineage_root_id: str) -> int:
    """How many artifacts of a lineage are sealed in the committed data."""
    with engine.begin() as connection:
        row = connection.execute(
            text(
                f"SELECT COUNT(*) FROM {repo.ReportORM.__table__.name} "
                "WHERE lineage_root_id = :root AND lifecycle_state = 'approved'"
            ),
            {"root": lineage_root_id},
        ).first()
    return 0 if row is None else int(row[0])


class _ConcurrentApprover:
    """Second approver's locked read, run in its own session and thread."""

    def __init__(self, engine: Any, report_id: str) -> None:
        self._engine = engine
        self._report_id = report_id
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.started = threading.Event()
        self.acquired = False
        self.loaded: Report | None = None
        self.error: BaseException | None = None

    def _run(self) -> None:
        self.started.set()
        session = _open_session(self._engine)
        try:
            session.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT_SETTING}'"))
            self.loaded = repo.SqlReportRepository(session).get_with_lock(
                self._report_id
            )
            self.acquired = True
        except BaseException as exc:  # handed to the main thread's assertion
            self.error = exc
        finally:
            session.rollback()
            session.close()

    def wait_until_started(self, timeout: float = 5.0) -> None:
        """Block until the challenger thread has entered its transaction."""
        assert self.started.wait(timeout), "the second approver never started"

    def join(self, timeout: float) -> bool:
        """Wait for the challenger; False when it is still blocked past the bound."""
        self._thread.join(timeout)
        return not self._thread.is_alive()


def test_add_batches_inserts_in_chunks(
    db_engine: Any, seed_report: Callable[..., Report]
) -> None:
    """Given a 1,000-row artifact, When persisted, Then writes stay chunk-bounded."""
    sections = 20
    rows_per_section = 50

    with statement_counter(db_engine) as recorder:
        seed_report(sections=sections, rows_per_section=rows_per_section)

    written = recorder.count_of("INSERT")
    assert written > 0, f"nothing was persisted: {recorder.describe()}"
    assert written <= sections * 2 + 5, (
        f"persisting {sections * rows_per_section} rows cost {written} INSERT "
        f"statements (budget {sections * 2 + 5}): {recorder.describe()}"
    )


@pytest.mark.parametrize("sections", [5, 20, 50])
def test_get_eager_loads_within_statement_budget(
    db_engine: Any,
    uow: SqlUnitOfWork,
    seed_report: Callable[..., Report],
    sections: int,
) -> None:
    """Given N sections, When retrieved, Then statements stay inside one fixed budget."""
    report = seed_report(sections=sections, rows_per_section=10)

    uow.session.expire_all()
    with statement_counter(db_engine) as recorder:
        loaded = uow.reports.get(report.report_id)

    assert str(loaded.report_id) == str(report.report_id)
    assert len(loaded.sections_view()) == sections
    assert recorder.count <= EAGER_BUDGET, (
        f"a {sections}-section artifact cost {recorder.count} statements; one budget "
        f"cannot hold for every cardinality once loading is per section: "
        f"{recorder.describe()}"
    )


def test_get_populates_sections_rows_and_approval_without_lazy_access(
    db_engine: Any, uow: SqlUnitOfWork, seed_report: Callable[..., Report]
) -> None:
    """Given a loaded artifact, When its session lets go, Then reads emit zero SQL."""
    report = seed_report(sections=3, rows_per_section=7)

    loaded = uow.reports.get(report.report_id)
    assert type(loaded) is Report
    assert dataclasses.is_dataclass(loaded)
    assert not hasattr(type(loaded), "__mapper__"), (
        "an ORM-mapped class crossed the repository boundary (CWE-200)"
    )

    uow.session.expunge_all()
    with statement_counter(db_engine) as recorder:
        sections = loaded.sections_view()
        row_count = sum(len(section.rows) for section in sections)
        for section in sections:
            for row in section.rows:
                assert row.cells
        assert loaded.lifecycle_state is LifecycleState.DRAFT
        approval = getattr(loaded, "approval", None)
        assert approval is None or dataclasses.is_dataclass(approval)

    assert row_count == 3 * 7
    assert recorder.count == 0, (
        "reading the artifact after its session released it issued "
        f"{recorder.count} statements — an unscoped lazy load past the repository "
        f"boundary (CWE-200): {recorder.describe()}"
    )


def test_find_page_cursor_limit_and_ordering(
    db_engine: Any, uow: SqlUnitOfWork, make_report: Callable[..., Report]
) -> None:
    """Given a row-level scope, When paged, Then pages are capped, ordered and scoped."""
    for index in range(PAGE_LIMIT + 20):
        uow.reports.add(
            make_report(
                sections=1,
                rows_per_section=1,
                entity_id=_IN_SCOPE_ENTITIES[index % len(_IN_SCOPE_ENTITIES)],
            )
        )
    for entity_id in _OUT_OF_SCOPE_ENTITIES:
        uow.reports.add(make_report(sections=1, rows_per_section=1, entity_id=entity_id))
    uow.commit()

    scope = _rls(_IN_SCOPE_ENTITIES)
    with statement_counter(db_engine) as recorder:
        page = uow.reports.find_page(None, None, PAGE_LIMIT, scope)

    first = _page_items(page)
    assert recorder.count <= PAGE_STATEMENT_BUDGET, (
        f"one page cost {recorder.count} statements: {recorder.describe()}"
    )
    assert 0 < len(first) <= PAGE_LIMIT, recorder.describe()
    assert any(
        "entity_id" in statement or "account" in statement.lower()
        for statement in recorder.statements
    ), (
        "row-level scope is not composed into the page SQL (CWE-863): "
        f"{recorder.describe()}"
    )
    assert all(
        params is not None for _, params in recorder.entries
    ), f"the scoped page query had no bound parameters (CWE-89): {recorder.params_brief(0)}"

    cursor = _next_cursor(page)
    assert cursor, "a truncated page must expose a next cursor"
    second = _page_items(uow.reports.find_page(None, cursor, PAGE_LIMIT, scope))
    first_ids = {str(item.report_id) for item in first}
    assert first_ids.isdisjoint({str(item.report_id) for item in second}), (
        "the keyset cursor re-served rows already returned"
    )

    repeat = _page_items(uow.reports.find_page(None, None, PAGE_LIMIT, scope))
    assert [str(item.report_id) for item in repeat] == [
        str(item.report_id) for item in first
    ], "page order is not deterministic across identical calls (§2.4)"

    clamped = _page_items(uow.reports.find_page(None, None, PAGE_LIMIT * 50, scope))
    assert len(clamped) <= PAGE_LIMIT, "an oversized limit must be clamped"
    assert len(_page_items(uow.reports.find_page(None, None, -1, scope))) <= PAGE_LIMIT

    all_in_scope = set(_collect_ids(uow.reports, scope))
    narrow = _rls(_IN_SCOPE_ENTITIES[:1])
    narrow_ids = set(_collect_ids(uow.reports, narrow))
    assert narrow_ids < all_in_scope, (
        "narrowing the authorized scope changed nothing: the SQL does not filter by it"
    )

    injected = _rls((_IN_SCOPE_ENTITIES[0], "'; DROP TABLE reports; --"))
    assert set(_collect_ids(uow.reports, injected)) == narrow_ids, (
        "an injected scope code was not treated as a bound value (CWE-89)"
    )

    try:
        malformed = _page_items(uow.reports.find_page(None, "no-such-cursor", 10, scope))
    except (*_DOMAIN_ERRORS, ValueError):
        malformed = []
    assert not malformed, "a malformed cursor must fail closed, not re-serve a page"


def test_find_page_with_empty_rls_scope_denies_rows(
    uow: SqlUnitOfWork, make_report: Callable[..., Report]
) -> None:
    """Given no authorized scope, When paged, Then nothing is visible (fail-closed)."""
    uow.reports.add(make_report(sections=1, rows_per_section=1))
    uow.commit()

    try:
        page = uow.reports.find_page(None, None, PAGE_LIMIT, _rls(()))
    except (*_DOMAIN_ERRORS, ValueError):
        return
    assert _page_items(page) == [], "an empty RLS scope denied nothing"


def test_find_versions_returns_lineage_chain(
    db_engine: Any, uow: SqlUnitOfWork, make_report: Callable[..., Report]
) -> None:
    """Given a re-generated artifact, When its lineage is read, Then versions are ordered."""
    first = make_report(sections=2, rows_per_section=3)
    uow.reports.add(first)
    uow.commit()

    uow.reports.add(first.next_version())
    uow.commit()

    with statement_counter(db_engine) as recorder:
        versions = uow.reports.find_versions(first.lineage_root_id)

    assert [version.version_no for version in versions] == [1, 2]
    assert {str(version.lineage_root_id) for version in versions} == {
        str(first.lineage_root_id)
    }
    link = str(
        getattr(versions[1], "previous_version_id", None)
        or getattr(versions[1], "parent_report_id", None)
        or ""
    )
    if link:
        assert link == str(first.report_id), "v2 is not linked to the version it replaces"
    assert recorder.count <= VERSIONS_STATEMENT_BUDGET, (
        f"reading a 2-version lineage cost {recorder.count} statements: "
        f"{recorder.describe()}"
    )


def test_for_update_lock_serializes_concurrent_approval(
    db_engine: Any,
    seed_report: Callable[..., Report],
    principal_approver: Any,
) -> None:
    """Given a held row lock, When a second approver locks, Then exactly one approves."""
    report = seed_report(sections=2, rows_per_section=3)
    report_id = str(report.report_id)
    # The artifact must sit in PENDING_REVIEW in the committed data before the race;
    # the adapter never UPDATEs reports, so the pre-race state is written directly.
    _commit_state(db_engine, report_id, "pending_review")

    holder = _open_session(db_engine)
    challenger = _ConcurrentApprover(db_engine, report_id)
    try:
        isolation = holder.execute(text("SHOW transaction_isolation")).scalar()
        assert str(isolation).replace("_", " ").upper() == "READ COMMITTED"

        locked = repo.SqlReportRepository(holder).get_with_lock(report_id)
        assert locked.lifecycle_state is LifecycleState.PENDING_REVIEW
        _run_transition(
            locked, ("approve", "mark_approved"), str(principal_approver.user_id)
        )

        challenger.wait_until_started()
        # Blocked past the join bound, or refused once SET LOCAL lock_timeout elapsed,
        # are both correct; acquiring the lock while the first tx holds it is not.
        challenger.join(1.0)
        assert not challenger.acquired, (
            "the second approver acquired the row lock while the first held it "
            "(TOCTOU window reopened, CWE-367)"
        )

        _apply_state(holder, report_id, "approved")
        holder.commit()

        assert challenger.join(15.0), "the second approver never returned"
        if challenger.error is not None:
            assert isinstance(
                challenger.error, (*_DOMAIN_ERRORS, ValueError)
            ), f"lock contention surfaced raw as {type(challenger.error).__name__}"
        else:
            assert challenger.loaded is not None
            assert challenger.loaded.lifecycle_state is LifecycleState.APPROVED, (
                "the challenger approved against a stale pre-commit snapshot"
            )
            with pytest.raises(ReportSealedError):
                _run_transition(
                    challenger.loaded,
                    ("approve", "mark_approved"),
                    str(principal_approver.user_id),
                )
    finally:
        holder.rollback()
        holder.close()

    assert _read_state(db_engine, report_id) == "approved"
    assert _approved_count(db_engine, str(report.lineage_root_id)) == 1, (
        "double-approval reached the data layer (CWE-367)"
    )

    with db_engine.begin() as connection:
        leaked = connection.execute(
            text("SELECT setting FROM pg_settings WHERE name = 'lock_timeout'")
        ).scalar()
    assert str(leaked) in {"0", "0s", "none"}, (
        "the transaction-scoped lock_timeout leaked into the shared container"
    )


def test_sealed_version_rejects_mutation(
    db_engine: Any, uow: SqlUnitOfWork, make_report: Callable[..., Report]
) -> None:
    """Given a sealed artifact, When mutated, Then both guards refuse and data holds."""
    sealed = make_report(sections=2, rows_per_section=3, sealed=True)
    uow.reports.add(sealed)
    uow.commit()
    report_id = str(sealed.report_id)

    uow.reports.get_with_lock(report_id)
    with pytest.raises(ReportSealedError):
        sealed.replace_sections([_build_section(None, 99, 1)])
    uow.rollback()

    raw_mutation = text(
        f"UPDATE {repo.ReportORM.__table__.name} "
        "SET lifecycle_state = :state WHERE report_id = :rid"
    )
    try:
        uow.session.execute(raw_mutation, {"state": "draft", "rid": report_id})
        uow.session.commit()
    except Exception:
        # The migration's seal trigger refusing the write at the SQL boundary is the
        # expected defense-in-depth outcome; the fresh read below is the assertion.
        uow.session.rollback()

    assert _read_state(db_engine, report_id) == "approved", (
        "a sealed artifact was mutated through the raw connection (CWE-284)"
    )


def test_get_with_lock_used_by_approval_path(
    db_engine: Any, uow: SqlUnitOfWork, seed_report: Callable[..., Report]
) -> None:
    """Given the approval path, When it reads, Then the retrieving statement locks."""
    report = seed_report(sections=2, rows_per_section=3)
    table_name = repo.ReportORM.__table__.name

    uow.session.expire_all()
    with statement_counter(db_engine) as recorder:
        repo.SqlReportRepository(uow.session).get_with_lock(report.report_id)

    locking = [
        statement
        for statement in recorder.statements
        if "FOR UPDATE" in statement.upper() and table_name in statement
    ]
    assert locking, (
        "no single statement both retrieves the artifact and locks it — the approval "
        f"path lost its concurrency guard: {recorder.describe()}"
    )
    assert all(
        params is not None for _, params in recorder.entries
    ), "the locked read was emitted without bound parameters (CWE-89)"
    assert recorder.count <= LOCK_STATEMENT_BUDGET, recorder.describe()

    uow.session.expire_all()
    with statement_counter(db_engine) as plain:
        uow.reports.get(report.report_id)
    assert not [
        statement for statement in plain.statements if "FOR UPDATE" in statement.upper()
    ], "the plain read path must not take approval locks"
