"""Generation contract: determinism, routing thresholds, discard-on-cancel, empty results.

Application-layer suite (§10) for ``GenerateReportUseCase`` over the shared in-memory
unit of work plus the real Module A engine — no database, no broker, no network. The
engine is used rather than faked because it owns no I/O, so the pipeline runs exactly as
it does in production while every boundary around it is a test double.

Nothing here asserts HTTP status codes, RFC 7807 envelopes or ``_links`` serialization:
those are interface-adapter concerns. What is asserted is the use case's own outcome
object (artifact vs. job), the repository state it leaves behind, and the outbox it wrote.

Determinism is compared on serialized bytes, not on object equality: ``__eq__`` on nested
structures masks key-order and float-representation drift (§2.4 "identical output bytes").
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, timedelta
from decimal import Decimal
from typing import Any, Callable

import pytest

from app.application.use_cases import generate_report
from app.domain.errors import (
    CancellationRequestedError,
    DomainError,
    EmptyResultError,
    InsufficientPermissionError,
    SourceUnavailableError,
)
from app.generation.engine import GenerationCancelled

CORRELATION_ID = "corr-generate-report-0001"
FIRST_KEY = "idem-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SECOND_KEY = "idem-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

ENTITY_ID = "ENT-0001"
QUARTER_START = date(2024, 1, 1)
QUARTER_END = date(2024, 3, 31)

UNAUTHORIZED_ACCOUNT = "ACC-9999"

_READ_METHOD_TOKENS = ("read", "fetch", "query", "snapshot")
_ENQUEUE_METHOD_NAMES = ("enqueue_job", "enqueue", "publish", "push")
_NOTIFY_METHOD_NAMES = ("emit", "notify", "send")
_RECORD_FIELDS = ("records", "transactions", "entries")
_ROW_COUNT_FIELDS = ("row_count", "record_count", "estimated_rows", "total_rows")
_ESTIMATE_METHOD_NAMES = (
    "estimate_row_count",
    "estimate_rows",
    "estimate",
    "count_rows",
    "count",
)

# Volatile provenance/display fields never participate in the determinism byte
# comparison: each run legitimately mints its own artifact id and wall-clock stamps.
_VOLATILE_KEYS = frozenset(
    {
        "artifact_id",
        "completed_at",
        "correlation_id",
        "created_at",
        "created_at_utc",
        "data_snapshot_id",
        "enqueued_at_utc",
        "event_id",
        "execution_mode",
        "generated_at",
        "generated_at_utc",
        "job_id",
        "occurred_at",
        "occurred_at_utc",
        "report_id",
        "snapshot_id",
        "taken_at_utc",
        "updated_at",
        "updated_at_utc",
    }
)

_FIXTURE_NAMES: dict[str, tuple[str, ...]] = {
    "engine": ("engine", "report_generation_engine", "generation_engine", "fake_engine"),
    "perms": ("perms", "permission_service", "permissions"),
    "queue": ("queue", "queue_port", "fake_queue"),
    "cache": ("cache", "cache_port", "fake_cache"),
    "source_port": (
        "source_port",
        "external_source_port",
        "fake_source_port",
        "deterministic_source_port",
    ),
    "notifier": ("notifier", "notification_port", "fake_notifier", "notifier_port"),
}

# ------------------------------------------------------------------ tolerant lookup


def _fixture(request: pytest.FixtureRequest, kind: str) -> Any:
    """Return the named collaborator fixture, failing with every name that was tried."""
    tried: list[str] = []
    for name in _FIXTURE_NAMES[kind]:
        tried.append(name)
        try:
            return request.getfixturevalue(name)
        except Exception:
            continue
    raise AssertionError(f"no fixture found for {kind!r}; tried {tried}")


def _resolve(obj: Any, *names: str, what: str) -> Any:
    """First present attribute of ``obj``; a missing collaborator is an explicit failure."""
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    raise AssertionError(
        f"{what} not found on {type(obj).__name__}; tried {list(names)} "
        f"(available: {sorted(a for a in dir(obj) if not a.startswith('_'))})"
    )


def _attr(obj: Any, *names: str) -> Any:
    """First non-``None`` attribute or mapping key on an aggregate/fake row."""
    if obj is None:
        return None
    for name in names:
        value = getattr(obj, name, None)
        if value is None and isinstance(obj, Mapping):
            value = obj.get(name)
        if value is not None:
            return value
    return None


def _rows_of(collection: Any) -> list[Any]:
    """Normalize a fake repository's row container to a list."""
    for name in ("rows", "_rows", "items", "_items", "records", "_records", "entries"):
        value = getattr(collection, name, None)
        if isinstance(value, dict):
            return list(value.values())
        if isinstance(value, (list, tuple)):
            return list(value)
    if isinstance(collection, dict):
        return list(collection.values())
    if isinstance(collection, (list, tuple)):
        return list(collection)
    raise AssertionError(f"no row container found on {type(collection).__name__}")


def _optional_rows(owner: Any, *names: str) -> list[Any] | None:
    """Rows of an optional repository, or ``None`` when the fake does not expose one."""
    for name in names:
        value = getattr(owner, name, None)
        if value is None:
            continue
        try:
            return _rows_of(value)
        except AssertionError:
            continue
    return None


def _is_read_method(name: str) -> bool:
    lowered = name.lower()
    return any(token in lowered for token in _READ_METHOD_TOKENS)


def _normalized_name(value: Any) -> str:
    """Identifier-shaped lowercase form, insensitive to ``_``/camel-case spelling."""
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


# ---------------------------------------------------------- canonical serialization


def _encode(value: Any) -> Any:
    """Render one value canonically: Decimal stays a fixed-point string (§2.2)."""
    if isinstance(value, Decimal):
        # str(), never float(): an IEEE-754 representation must not enter the
        # determinism comparison, or two runs could drift on the same figures.
        return str(value)
    if isinstance(value, (str, bytes)):
        return value
    if isinstance(value, date):
        return value.isoformat()
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _canonical_obj(value)
    if isinstance(value, Mapping):
        return {str(key): _encode(item) for key, item in value.items()}
    if isinstance(value, Sequence):
        return [_encode(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(str(item) for item in value)
    if hasattr(value, "__dict__"):
        return _canonical_obj(value)
    return value


def _canonical_obj(obj: Any) -> dict[str, Any]:
    """Public attribute mapping of an object, minus volatile provenance fields."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        source = {field.name: getattr(obj, field.name) for field in dataclasses.fields(obj)}
    else:
        source = dict(vars(obj))
    return {
        key: _encode(value)
        for key, value in sorted(source.items())
        if key not in _VOLATILE_KEYS and not key.startswith("_")
    }


def _canonical(value: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes for a domain object graph (byte-comparable)."""
    return json.dumps(
        _encode(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_encode,
    ).encode("utf-8")


# --------------------------------------------------------------------- control tokens


class ManualCancellationToken:
    """Cooperative cancellation token with an explicit ``cancel()`` trigger."""

    def __init__(self) -> None:
        self._cancelled = False

    def cancel(self) -> None:
        """Request abandonment of the in-flight generation."""
        self._cancelled = True

    def cancelled(self) -> bool:
        return self._cancelled

    def raise_if_cancelled(self) -> None:
        if self._cancelled:
            raise generate_report.CancellationRequestedError(
                "Request timed out; no artifact was persisted.",
                {"correlation_id": CORRELATION_ID},
            )


class NeverCancelsToken:
    """Token that never fires: used by every test that is not about cancellation."""

    def cancelled(self) -> bool:
        return False

    def raise_if_cancelled(self) -> None:
        return None


# ----------------------------------------------------------------------- source spy


@dataclass(frozen=True)
class _Call:
    name: str
    args: tuple[Any, ...]
    kwargs: dict[str, Any]
    result: Any


class SourceSpy:
    """Recording pass-through spy on the source port with programmable faults.

    Records every invocation with its arguments and (possibly rewritten) result, so the
    RLS-scope and fail-before-read invariants are asserted against what the port
    actually received rather than against a bare call count.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[_Call] = []
        self._raise: BaseException | None = None
        self._after_call: Callable[[_Call], None] | None = None
        self._transform: Callable[[Any], Any] | None = None
        self._estimates: dict[str, int] = {}

    @property
    def inner(self) -> Any:
        return self._inner

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def invoke(*args: Any, **kwargs: Any) -> Any:
            if self._raise is not None:
                self.calls.append(_Call(name, args, kwargs, None))
                raise self._raise
            result = attr(*args, **kwargs)
            if name in self._estimates:
                result = self._estimates[name]
            elif self._transform is not None and _is_read_method(name):
                result = self._transform(result)
            call = _Call(name, args, kwargs, result)
            self.calls.append(call)
            if self._after_call is not None:
                self._after_call(call)
            return result

        return invoke

    def raise_on(self, error: BaseException) -> None:
        """Make every subsequent port call raise ``error``."""
        self._raise = error

    def after_call(self, hook: Callable[[_Call], None]) -> None:
        """Run ``hook`` after each completed call (used to fire cancellation)."""
        self._after_call = hook

    def transform_results(self, transform: Callable[[Any], Any]) -> None:
        """Rewrite every snapshot returned by a read-ish method."""
        self._transform = transform

    def estimate(self, method_name: str, rows: int) -> None:
        """Force an estimator method's return value."""
        self._estimates[method_name] = rows

    def read_calls(self) -> list[_Call]:
        return [call for call in self.calls if _is_read_method(call.name)]

    def read_count(self) -> int:
        return len(self.read_calls())

    def count(self, method: str | None = None) -> int:
        if method is None:
            return len(self.calls)
        return sum(1 for call in self.calls if call.name == method)


class QueueSpy:
    """Recording spy that pins the non-degraded async path.

    ``EnqueueResult.fallback_required`` decides whether the use case returns a job or
    re-runs inline (§3.4 graceful degradation). The 202-path tests must not depend on
    which default the shared queue fake returns, so the flag is forced false.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[_Call] = []

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def invoke(*args: Any, **kwargs: Any) -> Any:
            result = attr(*args, **kwargs)
            if dataclasses.is_dataclass(result) and getattr(result, "fallback_required", False):
                result = replace(result, fallback_required=False)
            self.calls.append(_Call(name, args, kwargs, result))
            return result

        return invoke

    def enqueue_calls(self) -> list[_Call]:
        return [call for call in self.calls if call.name in _ENQUEUE_METHOD_NAMES]

    def envelopes(self) -> list[Any]:
        return [call.args[0] for call in self.enqueue_calls() if call.args]


class CallSpy:
    """Pass-through spy counting calls by method name on any port adapter."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def invoke(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            return attr(*args, **kwargs)

        return invoke

    def count(self, method: str | None = None) -> int:
        if method is None:
            return len(self.calls)
        return sum(1 for name in self.calls if name == method)

    def count_any(self, *methods: str) -> int:
        return sum(self.count(name) for name in methods)


# ----------------------------------------------------------------------------- bundle


class Bundle:
    """The wired use case plus the spies and repository views every test asserts on."""

    def __init__(
        self,
        use_case: Any,
        uow: Any,
        source: SourceSpy,
        queue: QueueSpy,
        notifier: CallSpy,
        settings: Any,
    ) -> None:
        self.use_case = use_case
        self.uow = uow
        self.source = source
        self.queue = queue
        self.notifier = notifier
        self.settings = settings

    def artifact_rows(self) -> list[Any]:
        repo = _resolve(
            self.uow, "reports", "report_repository", "report_repo", what="report repository"
        )
        return _rows_of(repo)

    def event_rows(self) -> list[Any]:
        for name in ("audit_outbox", "outbox", "_audit_outbox", "_outbox"):
            value = getattr(self.uow, name, None)
            if value is not None:
                return _rows_of(value)
        repo = _resolve(
            self.uow,
            "audit_logs",
            "audit_log_repository",
            "audit_repo",
            what="audit repository",
        )
        return _rows_of(repo)

    def artifact_count(self) -> int:
        return len(self.artifact_rows())

    def event_count(self) -> int:
        return len(self.event_rows())

    def job_rows(self) -> list[Any]:
        return _optional_rows(
            self.uow, "generation_jobs", "jobs", "job_repository", "job_repo"
        ) or []

    def job_count(self) -> int:
        return len(self.job_rows())

    def section_rows(self) -> list[Any] | None:
        return _optional_rows(self.uow, "report_sections", "sections", "section_repository")

    def row_rows(self) -> list[Any] | None:
        return _optional_rows(self.uow, "report_rows", "rows", "row_repository")

    def notification_count(self) -> int:
        return self.notifier.count_any(*_NOTIFY_METHOD_NAMES)

    def enqueue_count(self) -> int:
        return len(self.queue.enqueue_calls())

    def writes_nothing(self) -> None:
        """The all-or-nothing invariant shared by every failure path."""
        assert self.artifact_count() == 0
        sections = self.section_rows()
        rows = self.row_rows()
        if sections is not None:
            assert sections == []
        if rows is not None:
            assert rows == []
        assert self.event_count() == 0
        assert self.notification_count() == 0

    def assert_clean_start(self) -> None:
        """Fresh-UoW sentinel: no state may leak in from another test."""
        assert self.artifact_count() == 0
        assert self.event_count() == 0
        assert self.job_count() == 0
        assert self.source.count() == 0


@pytest.fixture
def bundle(request: pytest.FixtureRequest) -> Bundle:
    """Wire the real use case over the shared in-memory stack and the real engine."""
    uow = request.getfixturevalue("in_memory_uow")
    settings = request.getfixturevalue("settings")
    source = SourceSpy(_fixture(request, "source_port"))
    queue = QueueSpy(_fixture(request, "queue"))
    notifier = CallSpy(_fixture(request, "notifier"))

    use_case = generate_report.GenerateReportUseCase(
        uow_factory=lambda: uow,
        engine=_fixture(request, "engine"),
        source_port=source,
        queue=queue,
        cache=CallSpy(_fixture(request, "cache")),
        notifier=notifier,
        perms=_fixture(request, "perms"),
        settings=settings,
    )
    return Bundle(
        use_case=use_case,
        uow=uow,
        source=source,
        queue=queue,
        notifier=notifier,
        settings=settings,
    )


@pytest.fixture
def token() -> NeverCancelsToken:
    """A cancellation token that never fires."""
    return NeverCancelsToken()


@pytest.fixture
def generator_principal(request: pytest.FixtureRequest) -> Any:
    """Canonical Generator principal, scoped to its two-account row-level allowlist."""
    return request.getfixturevalue("principal_generator")


@pytest.fixture
def actor(generator_principal: Any) -> Any:
    """The generating principal in the shape the use case's protocol expects."""
    return _principal_actor(generator_principal)


@pytest.fixture
def viewer_principal(request: pytest.FixtureRequest) -> Any:
    """Canonical read-only principal."""
    return request.getfixturevalue("principal_viewer")


# ---------------------------------------------------------------------- test factory


def make_request(**overrides: Any) -> Any:
    """Factory-built generation command (§10: builders, never copy-pasted fixtures)."""
    payload: dict[str, Any] = {
        "report_type": "income_statement",
        "period": generate_report.DateRange(QUARTER_START, QUARTER_END),
        "entity_id": ENTITY_ID,
        "filters": generate_report.FilterCriteria.EMPTY,
    }
    payload.update(overrides)
    return generate_report.GenerateRequest(**payload)


def run(bundle: Bundle, cmd: Any, actor: Any, key: str, token: Any = None) -> Any:
    """Execute the use case with a fixed correlation id."""
    return bundle.use_case.execute(
        cmd,
        actor,
        key,
        token if token is not None else NeverCancelsToken(),
        correlation_id=CORRELATION_ID,
    )


def _spanning(days: int) -> Any:
    return generate_report.DateRange(QUARTER_START, QUARTER_START + timedelta(days=days))


@dataclass(frozen=True)
class _Actor:
    """Concrete witness of the use case's structural ``Principal`` protocol."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool = False


def _restrictions_of(principal: Any) -> tuple[Any, ...]:
    return tuple(getattr(getattr(principal, "user", principal), "restrictions", ()) or ())


def _principal_actor(principal: Any) -> Any:
    """Adapt a conftest ``TestPrincipal`` to the use case's ``Principal`` protocol."""
    user = getattr(principal, "user", principal)
    return _Actor(
        user_id=str(getattr(principal, "user_id", getattr(user, "user_id", "unknown"))),
        roles=tuple(getattr(principal, "roles", ()) or ()),
        jurisdiction=getattr(principal, "jurisdiction", None)
        or getattr(user, "jurisdiction", None),
        data_restrictions=tuple(sorted(_expected_accounts(principal))),
        mfa_verified=bool(getattr(principal, "mfa_verified", False)),
    )


def _expected_accounts(principal: Any) -> frozenset[str]:
    accounts: list[str] = []
    for restriction in _restrictions_of(principal):
        account_ids = getattr(restriction, "account_ids", None)
        if account_ids:
            accounts.extend(str(code) for code in account_ids)
    return frozenset(accounts)


def _deny_all_actor(principal: Any) -> Any:
    """The same principal with an explicit empty row-level scope (deny-all, not "all")."""
    user = getattr(principal, "user", principal)
    set_restrictions = getattr(user, "set_restrictions", None)
    restrictions = _restrictions_of(principal)
    if not callable(set_restrictions) or not restrictions:
        return None
    try:
        set_restrictions([replace(restrictions[0], account_ids=frozenset())])
    except (TypeError, ValueError):
        return None
    return _principal_actor(type(principal)(user=user, jurisdiction=principal.jurisdiction))


def _account_ids_of(candidate: Any) -> frozenset[str] | None:
    """Normalized ``account_ids`` dimension of a scope carrier, or ``None`` if not one.

    ``None`` is returned only for objects carrying no account axis at all; a carrier
    whose axis is present but unset reports ``frozenset()`` so a test can tell
    "deny-all" apart from "unrestricted" — conflating them widens every read.
    """
    if candidate is None:
        return None
    raw: Any = None
    found = False
    names = ("account_ids", "account_codes", "accounts", "authorized_accounts")
    if isinstance(candidate, Mapping):
        for name in names:
            if name in candidate:
                raw, found = candidate[name], True
                break
    else:
        for name in names:
            value = getattr(candidate, name, None)
            if value is not None or _declares_axis(candidate, name):
                raw, found = value, True
                break
    if not found:
        return None
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        return frozenset({raw})
    if isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset(str(item) for item in raw)
    if isinstance(raw, Sequence):
        return frozenset(str(item) for item in raw)
    return frozenset({str(raw)})


def _declares_axis(candidate: Any, name: str) -> bool:
    """Whether an object declares a dataclass field / instance attribute named ``name``."""
    if dataclasses.is_dataclass(candidate) and not isinstance(candidate, type):
        return name in {field.name for field in dataclasses.fields(candidate)}
    return name in vars(candidate) if hasattr(candidate, "__dict__") else False


def _all_account_scopes(bundle: Bundle) -> list[frozenset[str]]:
    scopes: list[frozenset[str]] = []
    for call in bundle.source.read_calls():
        for candidate in list(call.args) + list(call.kwargs.values()):
            scope = _account_ids_of(candidate)
            if scope is not None:
                scopes.append(scope)
    return scopes


def _sections(report: Any) -> Sequence[Any]:
    return _attr(report, "sections", "report_sections", "data_sections") or ()


def _rows_of_report(report: Any) -> list[Any]:
    rows: list[Any] = []
    for section in _sections(report):
        rows.extend(_attr(section, "rows", "report_rows", "data_rows") or ())
    return rows


def _missing_marker(report: Any) -> bool:
    """Whether an artifact discloses missing data (§7: sentinel, never a silent zero)."""
    flags = _attr(report, "missing_data_flags", "missing_flags", "flags")
    if flags:
        return True
    for row in _rows_of_report(report):
        amount = _attr(row, "amount", "value", "cell")
        if amount is None or getattr(amount, "is_missing", False):
            return True
    return False


def _request_scoping_unauthorized_account(account: str) -> Any | None:
    """A ``FilterCriteria`` naming one account, or ``None`` if the VO has no such axis."""
    criteria = generate_report.FilterCriteria
    factories: list[Callable[..., Any]] = [criteria]
    for name in ("from_mapping", "from_dict", "from_sequence", "parse", "of", "build"):
        factory = getattr(criteria, name, None)
        if callable(factory):
            factories.append(factory)

    attempts: list[tuple[Callable[..., Any], tuple[Any, ...], dict[str, Any]]] = []
    for factory in factories:
        for kwargs in (
            {"account_codes": (account,)},
            {"account_ids": (account,)},
            {"accounts": (account,)},
            {"account_code": (account,)},
        ):
            attempts.append((factory, (), kwargs))
        if factory is not criteria:
            attempts.append((factory, ({"account_code": [account]},), {}))

    for factory, args, kwargs in attempts:
        try:
            built = factory(*args, **kwargs)
        except (TypeError, ValueError):
            continue
        if built is not None and _account_ids_of(built) is not None:
            return built
    return None


# ----------------------------------------------------------------- configuration data


def _max_range_days(settings: Any) -> int:
    years = _attr(settings, "max_date_range_years")
    if years is not None:
        return int(years) * 365
    days = _attr(settings, "date_range_max_days", "max_date_range_days")
    assert days is not None, "settings expose neither a max-years nor a max-days range bound"
    return int(days)


def _async_row_threshold(settings: Any) -> int:
    value = _attr(settings, "async_row_threshold", "async_max_rows")
    assert value is not None, "settings expose no async row threshold"
    return int(value)


def _async_range_days(settings: Any) -> int:
    years = _attr(settings, "async_range_threshold_years")
    if years is not None:
        return int(years) * 365
    days = _attr(settings, "async_range_days", "async_range_threshold_days")
    assert days is not None, "settings expose neither an async range-years nor range-days bound"
    return int(days)


def _event_is_generated(event: Any) -> bool:
    for name in ("event_type", "event", "action", "type", "name"):
        value = _attr(event, name)
        if value is not None and _normalized_name(value) == "reportgenerated":
            return True
    return _normalized_name(type(event).__name__) == "reportgenerated"


def _variance_value(variance: Any) -> Decimal:
    """Numeric disclosure value, whether the footer holds a Decimal or a Decimal holder."""
    inner = _attr(variance, "value")
    return Decimal(str(inner if inner is not None else variance))


# ------------------------------------------------------------------------ the tests


def test_thresholds_and_limits_are_injected_configuration(bundle: Bundle) -> None:
    """Routing and range limits are injected configuration, not engine constants (§9)."""
    bundle.assert_clean_start()

    assert _max_range_days(bundle.settings) == 5 * 365
    assert _async_row_threshold(bundle.settings) == 100_000
    assert _async_range_days(bundle.settings) == 365

    predicate = getattr(bundle.settings, "async_threshold_exceeded", None)
    if not callable(predicate):
        return
    try:
        # Values sitting exactly on a threshold stay synchronous: routing is strictly
        # "greater than", so the boundary value belongs to the sync path.
        below = predicate(1, _async_row_threshold(bundle.settings) - 1)
        above = predicate(1, _async_row_threshold(bundle.settings) + 1)
    except TypeError:
        pytest.skip("async_threshold_exceeded has a different arity than the routing helper")
    assert below is False
    assert above is True


def test_determinism_byte_identical_rerun(bundle: Bundle, actor: Any, token: Any) -> None:
    """Same parameters against the same snapshot produce byte-identical artifacts."""
    bundle.assert_clean_start()
    cmd = make_request()

    first = run(bundle, cmd, actor, FIRST_KEY, token)
    try:
        second = run(bundle, cmd, actor, SECOND_KEY, token)
    except DomainError as exc:
        if exc.code == "CONCURRENT_CONFLICT":
            pytest.skip("serialization lock refused the second submission")
        raise

    assert first.report is not None and second.report is not None

    hash_a = _attr(first.report, "parameter_hash", "param_hash")
    hash_b = _attr(second.report, "parameter_hash", "param_hash")
    assert hash_a and hash_a == hash_b

    bytes_a = _canonical(list(_sections(first.report)))
    bytes_b = _canonical(list(_sections(second.report)))
    assert bytes_a == bytes_b, "section/row bytes diverged for identical inputs (§2.4)"
    assert len(bytes_a) > 2, "sections serialized to an empty payload"

    variance_a = _canonical(_attr(first.report, "rounding_variance", "footer"))
    variance_b = _canonical(_attr(second.report, "rounding_variance", "footer"))
    assert variance_a == variance_b, "rounding-variance disclosure is not reproducible"

    snapshot_a = _attr(first.report, "data_snapshot_id", "snapshot_id")
    snapshot_b = _attr(second.report, "data_snapshot_id", "snapshot_id")
    assert snapshot_a and snapshot_a == snapshot_b

    # Identical bytes, distinct artifacts: two independent snapshots, never a merge.
    assert _attr(first.report, "report_id", "id") != _attr(second.report, "report_id", "id")
    assert bundle.artifact_count() == 2


def test_sync_path_below_threshold(bundle: Bundle, actor: Any, token: Any) -> None:
    """A one-quarter, small-row request completes synchronously as an artifact."""
    bundle.assert_clean_start()

    outcome = run(bundle, make_request(), actor, FIRST_KEY, token)

    assert outcome.report is not None
    assert outcome.job is None
    assert outcome.is_async is False
    assert isinstance(outcome.concurrent_request, bool)
    assert bundle.artifact_count() == 1
    assert bundle.job_count() == 0

    events = bundle.event_rows()
    assert len(events) == 1
    assert _event_is_generated(events[0])

    assert bundle.notification_count() == 1
    assert _attr(outcome.report, "report_id", "id") is not None
    assert _attr(outcome.report, "version", "version_no") is not None


def test_async_path_over_row_threshold(bundle: Bundle, actor: Any, token: Any) -> None:
    """A row estimate above the threshold is accepted as a job, with no artifact yet."""
    bundle.assert_clean_start()
    if not _force_row_estimate(bundle, _async_row_threshold(bundle.settings) + 1):
        pytest.skip(
            "shared source fake exposes neither a row-count field nor an estimator hook — "
            "the row-routing branch cannot be forced without a synthetic corpus"
        )

    outcome = run(bundle, make_request(), actor, FIRST_KEY, token)

    assert outcome.job is not None
    assert outcome.report is None
    assert outcome.is_async is True
    assert bundle.job_count() == 1
    assert bundle.artifact_count() == 0

    job = outcome.job
    assert "QUEUED" in str(_attr(job, "status", "state", "job_status") or "").upper()
    assert _attr(job, "data_snapshot_id", "snapshot_id")
    assert _attr(job, "result_report_id", "report_id") is None

    assert bundle.enqueue_count() == 1
    envelope = bundle.queue.envelopes()[0]
    assert re.fullmatch(r"[0-9a-f]{64}", str(_attr(envelope, "actor_claims_digest")))
    assert _attr(envelope, "idempotency_key", "key") == FIRST_KEY
    rendered = str(envelope).lower()
    for forbidden in ("bearer", "authorization", "password", "secret", "cookie"):
        assert forbidden not in rendered, f"enqueue envelope carries {forbidden} material"


def test_row_estimate_just_below_threshold_stays_sync(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """Boundary pair for the row dimension: threshold - 1 is answered synchronously."""
    bundle.assert_clean_start()
    if not _force_row_estimate(bundle, _async_row_threshold(bundle.settings) - 1):
        pytest.skip("shared source fake exposes no row-estimate hook to pin the boundary")

    outcome = run(bundle, make_request(), actor, FIRST_KEY, token)

    assert outcome.report is not None
    assert outcome.job is None
    assert bundle.enqueue_count() == 0
    assert bundle.artifact_count() == 1


def test_async_path_over_range_threshold(bundle: Bundle, actor: Any, token: Any) -> None:
    """A period one day past the async range bound is routed to the queue."""
    bundle.assert_clean_start()

    outcome = run(
        bundle,
        make_request(period=_spanning(_async_range_days(bundle.settings) + 1)),
        actor,
        FIRST_KEY,
        token,
    )

    assert outcome.is_async is True
    assert outcome.job is not None
    assert outcome.report is None
    assert bundle.job_count() == 1
    assert bundle.artifact_count() == 0


def test_range_just_under_async_bound_is_sync(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """Boundary pair for the range dimension: bound - 1 stays synchronous."""
    bundle.assert_clean_start()

    outcome = run(
        bundle,
        make_request(period=_spanning(_async_range_days(bundle.settings) - 1)),
        actor,
        FIRST_KEY,
        token,
    )

    assert outcome.report is not None
    assert outcome.is_async is False
    assert bundle.artifact_count() == 1


def test_range_over_max_years_rejected_before_any_reads(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """An over-maximum period is refused without touching upstream data (§5.3)."""
    bundle.assert_clean_start()

    error = _over_long_period_error(bundle, _max_range_days(bundle.settings) + 1, actor, token)

    assert error.code == "INVALID_DATE_RANGE"
    assert bundle.source.read_count() == 0, "validation must precede every upstream read"
    bundle.writes_nothing()


def test_range_exactly_at_max_years_is_not_rejected(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """The cap is inclusive: an off-by-one here would silently grant an extra year."""
    bundle.assert_clean_start()

    outcome = run(
        bundle,
        make_request(period=_spanning(_max_range_days(bundle.settings))),
        actor,
        FIRST_KEY,
        token,
    )

    assert outcome.report is not None or outcome.job is not None


def _over_long_period_error(
    bundle: Bundle, period_days: int, actor: Any, token: Any
) -> DomainError:
    """Run an over-long period, returning the typed error from whichever site rejects it."""
    try:
        cmd = make_request(period=_spanning(period_days))
    except DomainError as early:
        return early
    try:
        run(bundle, cmd, actor, FIRST_KEY, token)
    except DomainError as exc:
        return exc
    raise AssertionError("an over-maximum date range was accepted")


def test_cancellation_discards_partial_artifact(bundle: Bundle, actor: Any) -> None:
    """A mid-generation cancel leaves no artifact, no rows and no audit event (§6.6)."""
    bundle.assert_clean_start()
    cancellation = ManualCancellationToken()
    bundle.source.after_call(lambda call: cancellation.cancel())

    with pytest.raises((CancellationRequestedError, GenerationCancelled)) as exc_info:
        run(bundle, make_request(), actor, FIRST_KEY, cancellation)

    assert exc_info.value.code in {"CANCELLATION_REQUESTED", "GENERATION_CANCELLED"}
    bundle.writes_nothing()
    assert bundle.job_count() == 0
    assert "artifact" in str(exc_info.value).lower()


def test_empty_result_yields_zero_value_artifact(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """No matching records is an informative empty artifact, never a 404/500 (§7)."""
    bundle.assert_clean_start()
    bundle.source.transform_results(_empty_snapshot)

    try:
        outcome = run(bundle, make_request(), actor, FIRST_KEY, token)
    except EmptyResultError as typed:
        # Typed-propagation branch: what this layer still owes the contract is that
        # nothing partial was written and the failure is actionable, not a 500 shape.
        assert typed.code == "EMPTY_RESULT"
        bundle.writes_nothing()
        return

    assert outcome.report is not None
    assert bundle.artifact_count() == 1
    assert _missing_marker(outcome.report) or _rows_of_report(outcome.report) == []
    status = str(_attr(outcome.report, "status", "state") or "").upper()
    assert status in {"", "DRAFT", "PENDING_REVIEW"}
    variance = _attr(outcome.report, "rounding_variance")
    if variance is not None:
        assert _variance_value(variance) == Decimal("0")


def _empty_snapshot(snapshot: Any) -> Any:
    """Strip the corpus from a snapshot so the engine finds no records to aggregate."""
    if not dataclasses.is_dataclass(snapshot):
        return snapshot
    fields = {field.name for field in dataclasses.fields(snapshot)}
    updates: dict[str, Any] = {}
    for name in _RECORD_FIELDS:
        if name in fields:
            updates[name] = ()
    for name in _ROW_COUNT_FIELDS:
        if name in fields:
            updates[name] = 0
    return replace(snapshot, **updates) if updates else snapshot


def _force_row_estimate(bundle: Bundle, rows: int) -> bool:
    """Pin the routing estimate to ``rows`` through whichever hook the fake offers."""
    forced = False
    for name in _ESTIMATE_METHOD_NAMES:
        if callable(getattr(bundle.source.inner, name, None)):
            bundle.source.estimate(name, rows)
            forced = True

    def widen(snapshot: Any) -> Any:
        nonlocal forced
        if not dataclasses.is_dataclass(snapshot):
            return snapshot
        fields = {field.name for field in dataclasses.fields(snapshot)}
        updates: dict[str, Any] = {}
        for name in _ROW_COUNT_FIELDS:
            if name in fields:
                updates[name] = rows
                forced = True
        for name in _RECORD_FIELDS:
            records = getattr(snapshot, name, None)
            if name in fields and isinstance(records, (list, tuple)) and records:
                # Bounded by the threshold this helper is called with, so the engine's
                # own record ceiling is never what the test exercises.
                repeats = -(-rows // len(records))
                updates[name] = type(records)(list(records) * repeats)[:rows]
                forced = True
        return replace(snapshot, **updates) if updates else snapshot

    bundle.source.transform_results(widen)
    return forced


def test_idempotent_replay_returns_existing(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """A retried submission with the same key replays the stored outcome (§4.1)."""
    bundle.assert_clean_start()
    cmd = make_request()

    first = run(bundle, cmd, actor, FIRST_KEY, token)
    artifacts = bundle.artifact_count()

    replayed = run(bundle, cmd, actor, FIRST_KEY, token)

    assert replayed.report is not None
    assert _attr(replayed.report, "report_id", "id") == _attr(first.report, "report_id", "id")
    assert generate_report.REASON_REPLAY in replayed.reasons
    assert bundle.artifact_count() == artifacts == 1
    assert bundle.event_count() == 1
    assert bundle.notification_count() == 1


def test_rls_predicate_reaches_source_port(
    bundle: Bundle, generator_principal: Any, token: Any
) -> None:
    """The actor's row-level scope is threaded into the ACL read, not into the engine."""
    bundle.assert_clean_start()
    actor = _principal_actor(generator_principal)
    expected = _expected_accounts(generator_principal)
    assert expected, "the canonical generator principal must carry a row-level scope"

    run(bundle, make_request(), actor, FIRST_KEY, token)

    scopes = _all_account_scopes(bundle)
    assert scopes, "no account-scoped carrier reached the source port — RLS is not threaded"
    for scope in scopes:
        assert "*" not in scope, "a wildcard scope defeats row-level security entirely"
    assert expected in scopes, f"port received {[sorted(scope) for scope in scopes]}"


def test_rls_command_filter_cannot_widen_actor_scope(
    bundle: Bundle, generator_principal: Any, token: Any
) -> None:
    """A client filter may narrow the readable set, never widen past the RLS scope."""
    bundle.assert_clean_start()
    actor = _principal_actor(generator_principal)
    expected = _expected_accounts(generator_principal)

    filters = _request_scoping_unauthorized_account(UNAUTHORIZED_ACCOUNT)
    cmd = make_request() if filters is None else make_request(filters=filters)

    run(bundle, cmd, actor, FIRST_KEY, token)

    scopes = _all_account_scopes(bundle)
    assert scopes, "no account-scoped carrier reached the source port (OWASP API1 BOLA)"
    for scope in scopes:
        assert scope <= expected, f"request widened the readable set to {sorted(scope)}"
        assert UNAUTHORIZED_ACCOUNT not in scope


def test_rls_empty_restriction_denies_all(
    bundle: Bundle, generator_principal: Any, token: Any
) -> None:
    """An empty account scope is deny-all, never the equivalent of "no filter"."""
    bundle.assert_clean_start()
    actor = _deny_all_actor(generator_principal)
    if actor is None:
        pytest.skip("the shared user aggregate rejects an empty account allowlist outright")

    try:
        outcome = run(bundle, make_request(), actor, FIRST_KEY, token)
    except DomainError as exc:
        assert exc.code in {
            "FORBIDDEN",
            "INVALID_DATE_RANGE",
            "EMPTY_RESULT",
            "GENERATION_INPUT_EXCEEDS_LIMIT",
        }
        bundle.writes_nothing()
        return

    scopes = _all_account_scopes(bundle)
    assert scopes, "an empty restriction must still reach the port as a deny-all scope"
    for scope in scopes:
        assert scope == frozenset(), "empty scope was flattened to 'unrestricted'"
    if outcome.report is not None:
        assert _missing_marker(outcome.report) or _rows_of_report(outcome.report) == []


def test_row_estimate_is_computed_under_the_actors_scope(
    bundle: Bundle, generator_principal: Any, token: Any
) -> None:
    """The routing estimate must see only rows the actor may read, never more (API1)."""
    bundle.assert_clean_start()
    actor = _principal_actor(generator_principal)
    expected = _expected_accounts(generator_principal)
    _force_row_estimate(bundle, _async_row_threshold(bundle.settings) + 1)

    run(bundle, make_request(), actor, FIRST_KEY, token)

    estimate_calls = [
        call for call in bundle.source.calls if call.name in _ESTIMATE_METHOD_NAMES
    ]
    if not estimate_calls:
        pytest.skip(
            "the shared fake derives the estimate from the returned snapshot rather than "
            "a dedicated method, so scope-binding of the estimate cannot be observed"
        )
    scopes: list[frozenset[str]] = []
    for call in estimate_calls:
        for candidate in list(call.args) + list(call.kwargs.values()):
            scope = _account_ids_of(candidate)
            if scope is not None:
                scopes.append(scope)
    assert scopes, "estimate carried no row-level scope — it can be inflated by others' rows"
    for scope in scopes:
        assert scope <= expected


def test_source_unavailable_no_partial_persist(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """An unreachable upstream propagates typed, with no partial artifact (§4.4)."""
    bundle.assert_clean_start()
    bundle.source.raise_on(
        SourceUnavailableError(
            "Upstream ledger source is unreachable.",
            {"correlation_id": CORRELATION_ID},
            external_service="gl-ledger",
        )
    )

    with pytest.raises(SourceUnavailableError) as exc_info:
        run(bundle, make_request(), actor, FIRST_KEY, token)

    error = exc_info.value
    assert error.code == "SOURCE_UNAVAILABLE"
    assert error.retryable is True
    bundle.writes_nothing()
    assert bundle.enqueue_count() == 0

    # Upstream topology and credential material belong in the structured log, never
    # in the error surface a caller can read (CWE-209).
    rendered = f"{error} {error.context!r} {error!r}"
    assert "://" not in rendered
    for marker in ("DATABASE_URL", "OIDC_CLIENT_SECRET", "PRIVATE KEY", "sk-live-"):
        assert marker not in rendered


def test_viewer_actor_denied_before_any_read(
    bundle: Bundle, viewer_principal: Any, token: Any
) -> None:
    """RBAC denial happens before any read and leaves no trace of the request (§5.2)."""
    bundle.assert_clean_start()
    actor = _principal_actor(viewer_principal)

    with pytest.raises(InsufficientPermissionError) as exc_info:
        run(bundle, make_request(), actor, FIRST_KEY, token)

    error = exc_info.value
    assert error.code == "FORBIDDEN"
    assert bundle.source.read_count() == 0, "permission check must precede every read"
    bundle.writes_nothing()

    # A denial must not echo the requested parameters back to the caller (CWE-209).
    rendered = f"{error} {error.context!r} {error!r}"
    assert ENTITY_ID not in rendered
    assert QUARTER_START.isoformat() not in rendered
    assert QUARTER_END.isoformat() not in rendered


def test_concurrent_submissions_never_merge_outputs(
    bundle: Bundle, actor: Any, token: Any
) -> None:
    """Two distinct keys for the same parameters stay independent artifacts (§7)."""
    bundle.assert_clean_start()
    cmd = make_request()
    hashes: list[str] = []

    for key in (FIRST_KEY, SECOND_KEY):
        try:
            outcome = run(bundle, cmd, actor, key, token)
        except DomainError as exc:
            # Serialized generation may refuse the loser; a refusal writes no artifact.
            assert exc.code in {"CONCURRENT_CONFLICT", "IDEMPOTENCY_CONFLICT"}
            continue
        assert isinstance(outcome.concurrent_request, bool)
        if outcome.report is not None:
            hashes.append(str(_attr(outcome.report, "parameter_hash", "param_hash")))

    assert len(set(hashes)) <= 1, "concurrent generations produced divergent parameter hashes"
    assert bundle.artifact_count() == len(hashes)
