"""Infrastructure tests for the ACL seam, the reference GL adapter and the breaker.

Three invariants are protected here: upstream amounts become fixed-point
``CurrencyAmount`` values with no IEEE-754 step anywhere in the parse path
(section 2.2), upstream schema drift dies inside ``AclMapper`` without polluting
domain records or leaking payload values into logs (sections 3.2, 5.3), and a slow
or failing upstream folds into a bounded breaker/retry outcome instead of an
open-ended wait against the 10 s p95 SLA (sections 3.4, 4.5).

Mapper and state-machine tests are pure unit; adapter and gauge tests carry the
``integration`` marker. Nothing here sleeps on a wall clock, opens a socket or
touches a database: the breaker's timers and the retry's sleeps are injected.
"""

from __future__ import annotations

import dataclasses
import inspect
import logging
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Callable

import pytest

from app.domain.entities.financial_record import (
    AccountBalance,
    AccountNode,
    FinancialTransaction,
)
from app.domain.entities.user import DataRestriction
from app.domain.errors import (
    DatabaseConnectionError,
    DomainError,
    ExternalServiceTimeoutError,
    InfrastructureError,
    InsufficientPermissionError,
    InvalidDateRangeError,
)
from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.period_boundary import PeriodBoundary
from app.infrastructure.data_sources.acl_mapper import AclMapper
from app.infrastructure.data_sources.circuit_breaker import (
    BreakerOpenError,
    CircuitBreaker,
    db_retry,
    retry_with_backoff,
)
from app.infrastructure.data_sources.mock_gl_source import (
    MOCK_SOURCE_NAME,
    MockGlSource,
    UnavailableGLSource,
)
from app.infrastructure.observability.metrics import BREAKER_STATE

# A malformed wire value must be refused, never coerced. Both taxonomy roots count:
# translation faults surface either as DomainError (bad literal, precision bound)
# or InfrastructureError (incomplete source record); the entity validators raise
# ValueError/TypeError for the same class of rejection.
_TYPED_ERRORS: tuple[type[BaseException], ...] = (
    DomainError,
    InfrastructureError,
    ValueError,
    TypeError,
)

_CANONICAL_CODE_RE = re.compile(r"[A-Za-z0-9._\-]{1,64}")

# Float bound comparisons against a jittering schedule need one ulp of slack.
_JITTER_TOL = 1e-9

# Secret-shaped and PII-shaped material planted in raw payloads: none of it may
# reach a mapped record or a rendered log line (CWE-200, CWE-532).
_PLANTED_SECRETS: tuple[str, ...] = (
    "sk-live-abc123",
    "secret-xyz",
    "hunter2",
    "123-45-6789",
    "user@corp.test",
)

_Q2_START = datetime(2024, 6, 1, tzinfo=timezone.utc)
_Q2_END = datetime(2024, 7, 1, tzinfo=timezone.utc)

# Same-name candidates as the adapter's own entry-point probe, so these tests follow
# production resolution order instead of assuming one spelling.
_TRANSACTION_NAMES = (
    "to_transaction",
    "map_transaction",
    "map_financial_transaction",
    "map_record",
    "map_row",
)
_BALANCE_NAMES = ("to_balance", "map_balance", "map_account_balance")
_TREE_NAMES = ("to_account_tree", "map_account_tree", "map_hierarchy")


class _FakeClock:
    """Monotonic float clock seam for breaker and retry timing assertions."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _StubRandom:
    """``random.Random`` stand-in whose jitter is a fixed quantile.

    ``uniform`` is the only call the retry loop makes; pinning the quantile keeps the
    backoff schedule assertable without removing the jitter bounds check.
    """

    def __init__(self, quantile: float = 0.5) -> None:
        self.quantile = quantile

    def uniform(self, low: float, high: float) -> float:
        return low + (high - low) * self.quantile


class _LogSpy:
    """Records structured-log calls so logged field names are assertable.

    The event token and its context are kept apart (as the logging convention
    requires), which is what lets a test assert that an untrusted field name can
    only ever travel as context and never inside the event string (CWE-117).
    """

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.events: list[tuple[str, dict[str, object]]] = []

    @property
    def text(self) -> str:
        return "\n".join(self.messages)

    def reports_for(self, event: str) -> list[tuple[str, dict[str, object]]]:
        """Return every captured call whose event token contains ``event``."""
        return [pair for pair in self.events if event in pair[0]]

    def __getattr__(self, level: str) -> Callable[..., None]:
        def _record(event: object, **context: object) -> None:
            rendered = [f"{key}={value}" for key, value in sorted(context.items())]
            self.messages.append(" ".join([f"{level}:{event}", *rendered]))
            self.events.append((f"{level}:{event}", context))

        return _record


class _NoopToken:
    """Cancellation token that never fires; the port's contract is a Protocol."""

    is_cancelled = False

    def raise_if_cancelled(self) -> None:
        return None


def _construct(cls: type, **candidates: Any) -> Any:
    """Instantiate ``cls`` with the widest constructor surface it declares.

    The mapper's keyword surface is an infrastructure detail; dropping unsupported
    keywords one at a time keeps these tests coupled to behaviour, not signature.
    """
    attempts = [dict(candidates)]
    for drop in range(len(candidates)):
        attempts.append(dict(list(attempts[-1].items())[: len(candidates) - drop - 1]))
    attempts.append({})
    last_error: Exception | None = None
    for kwargs in attempts:
        try:
            return cls(**kwargs)
        except TypeError as exc:
            last_error = exc
    raise AssertionError(f"{cls.__name__} could not be constructed: {last_error}")


def _mapper(**overrides: Any) -> tuple[AclMapper, _LogSpy]:
    """Build a mapper plus the log spy standing in for its logger."""
    mapper = _construct(AclMapper, **overrides)
    spy = _LogSpy()
    try:
        mapper._log = spy  # noqa: SLF001 - the logger is the only drift observable
    except Exception:
        object.__setattr__(mapper, "_log", spy)
    return mapper, spy


def _signals(spy: _LogSpy, caplog: pytest.LogCaptureFixture) -> str:
    """Collected log text from either the instance seam or the stdlib logger."""
    caplog.set_level(logging.DEBUG)
    return f"{spy.text}\n{caplog.text}"


def _entry_point(obj: Any, names: tuple[str, ...]) -> Callable[..., Any]:
    """Resolve the translation callable, mirroring the adapter's probe order."""
    for name in names:
        candidate = getattr(obj, name, None)
        if callable(candidate):
            return candidate
    raise AssertionError(f"no translation entry point among {names}")


def _positional_arity(method: Callable[..., Any]) -> int:
    """Count positional parameters a bound method actually accepts."""
    kinds = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    return sum(1 for p in inspect.signature(method).parameters.values() if p.kind in kinds)


def _call_translate(method: Callable[..., Any], raw: Any, boundary: PeriodBoundary) -> Any:
    """Invoke a row translator with or without the caller-supplied boundary."""
    return method(raw, boundary) if _positional_arity(method) >= 2 else method(raw)


def _transaction(mapper: AclMapper, raw: dict[str, Any], boundary: PeriodBoundary) -> Any:
    """Translate one ledger row through the ACL's transaction entry point."""
    return _call_translate(_entry_point(mapper, _TRANSACTION_NAMES), raw, boundary)


def _balance(mapper: AclMapper, raw: dict[str, Any], boundary: PeriodBoundary) -> Any:
    """Translate one balance row through the ACL's balance entry point."""
    return _call_translate(_entry_point(mapper, _BALANCE_NAMES), raw, boundary)


def _tree(mapper: AclMapper, rows: list[dict[str, Any]]) -> list[Any]:
    """Translate account-hierarchy rows; the wire container shape is upstream-set."""
    method = _entry_point(mapper, _TREE_NAMES)
    try:
        result = method(rows)
    except TypeError:
        result = method({"accounts": rows})
    return list(result)


def _attempt(call: Callable[[], Any]) -> tuple[Any, BaseException | None]:
    """Run ``call`` once, returning either its result or the rejection raised."""
    try:
        return call(), None
    except BaseException as exc:  # noqa: BLE001 - the classification is the assertion
        if not isinstance(exc, _TYPED_ERRORS):
            raise
        return None, exc


def _boundary(**overrides: Any) -> PeriodBoundary:
    """Q2-2024 fiscal window; edges are UTC-only per section 2.4."""
    kwargs: dict[str, Any] = {
        "start_utc": _Q2_START,
        "end_utc": _Q2_END,
        "fiscal_label": "FY2024 Q2",
        "calendar_id": "US-GAAP",
        "cutoff_tz": "UTC",
    }
    kwargs.update(overrides)
    return PeriodBoundary(**kwargs)


def _row(**overrides: Any) -> dict[str, Any]:
    """Minimal upstream GL row: decimal-string amount and explicit period edges."""
    row: dict[str, Any] = {
        "account_code": "1001",
        "amount": "12345.678",
        "posted_at": "2024-06-15T12:00:00Z",
        "journal_ref": "JE:2024:0007",
        "department": "Finance",
        "cost_center": "CC-FIN-01",
        "period_start": _Q2_START.isoformat(),
        "period_end": _Q2_END.isoformat(),
        "calendar_id": "US-GAAP",
        "fiscal_label": "FY2024 Q2",
        "cutoff_tz": "UTC",
    }
    row.update(overrides)
    return row


def _balance_row(**overrides: Any) -> dict[str, Any]:
    """Minimal upstream balance row: the window travels with the record."""
    row: dict[str, Any] = {
        "account_code": "1000",
        "balance": "12345.678",
        "period_start": _Q2_START.isoformat(),
        "period_end": _Q2_END.isoformat(),
        "calendar_id": "US-GAAP",
        "fiscal_label": "FY2024 Q2",
        "cutoff_tz": "UTC",
    }
    row.update(overrides)
    return row


def _unrestricted() -> DataRestriction:
    """A principal with no account-level row restriction."""
    return DataRestriction(jurisdiction="US", account_ids=None)


def _scoped(*account_ids: str) -> DataRestriction:
    """A principal whose row-level scope is exactly ``account_ids``."""
    return DataRestriction(jurisdiction="US", account_ids=frozenset(account_ids))


def _utc(text: str) -> datetime:
    """Parse a wire instant the way the boundary rule expects it: to UTC."""
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed = datetime.fromisoformat(normalized)
    return parsed.astimezone(timezone.utc)


def _timeout() -> ExternalServiceTimeoutError:
    """One upstream fault classified as retriable by the breaker taxonomy."""
    return ExternalServiceTimeoutError(
        "upstream read timed out",
        context={"service_name": MOCK_SOURCE_NAME, "elapsed_ms": 5000},
        external_service=MOCK_SOURCE_NAME,
    )


def _raise_timeout() -> None:
    """Stub upstream that always fails with a retriable timeout."""
    raise _timeout()


def _raise_date_range() -> None:
    """Stub caller-side validation fault: classified as non-retriable."""
    raise InvalidDateRangeError("inverted period", context={"reason": "x"})


def _breaker(**config: Any) -> tuple[CircuitBreaker, _FakeClock]:
    """Breaker on a fresh injected clock with section 3.4 defaults."""
    config.setdefault("threshold", 5)
    config.setdefault("window_s", 30.0)
    config.setdefault("probe_s", 60.0)
    config.setdefault("successes_to_close", 3)
    clock = _FakeClock()
    return CircuitBreaker("gl_source", clock=clock, **config), clock


def _trip(breaker: CircuitBreaker, clock: _FakeClock, step: float = 1.0) -> None:
    """Drive exactly ``threshold`` consecutive in-window failures."""
    for _ in range(breaker.config.threshold):
        clock.advance(step)
        try:
            breaker.call(_raise_timeout)
        except ExternalServiceTimeoutError:
            continue


def _assert_jittered(delay: float, ideal: float) -> None:
    """Assert one recorded sleep sits inside the +/-20% jitter envelope."""
    assert delay >= ideal * (0.8 - _JITTER_TOL)
    assert delay <= ideal * (1.2 + _JITTER_TOL)


def _canonical(records: tuple[Any, ...]) -> list[tuple[Any, ...]]:
    """Order-preserving projection used to compare two snapshots record by record."""
    return [
        (
            record.account_code,
            getattr(record, "journal_ref", ""),
            record.amount.to_decimal_str(),
            record.amount.is_missing,
        )
        for record in records
    ]


# --------------------------------------------------------------- decimal fidelity


def test_transaction_amount_is_decimal_string_without_float_drift() -> None:
    """A decimal-string wire amount reaches the domain as an unrounded Decimal."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _transaction(mapper, _row(amount="12345.678"), _boundary())

    assert isinstance(result, FinancialTransaction)
    assert isinstance(result.amount, CurrencyAmount)
    assert isinstance(result.amount.value, Decimal)
    assert not isinstance(result.amount.value, float)
    assert result.amount.value == Decimal("12345.678")
    # The ACL rounds nothing: quantization is a per-report concern.
    assert result.amount.to_decimal_str() == "12345.678"


def test_balance_amount_is_decimal_string_without_float_drift() -> None:
    """The balance path applies the same fixed-point parse as transactions."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _balance(mapper, _balance_row(balance="12345.678"), _boundary())

    assert isinstance(result, AccountBalance)
    assert isinstance(result.amount.value, Decimal)
    assert not isinstance(result.amount.value, float)
    assert result.amount.value == Decimal("12345.678")
    assert result.as_of.canonical_key() == _boundary().canonical_key()


@pytest.mark.parametrize("hostile", [12345.678, True, False])
def test_float_or_boolean_typed_wire_amount_is_refused(hostile: Any) -> None:
    """A JSON number or boolean in an amount field is a contract failure, not a cast."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result, error = _attempt(
        lambda: _transaction(mapper, _row(amount=hostile), _boundary())
    )

    assert result is None
    assert isinstance(error, _TYPED_ERRORS)


def test_string_decimal_accumulation_has_no_binary_expansion() -> None:
    """0.1 + 0.2 through the ACL foots to exactly 0.3; a float path fails here."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    first = _balance(mapper, _balance_row(balance="0.1"), _boundary())
    second = _balance(mapper, _balance_row(balance="0.2"), _boundary())

    total = first.amount.add(second.amount)

    assert isinstance(total.value, Decimal)
    assert total.value == Decimal("0.3")
    assert total.scale(2).value == Decimal("0.30")


@pytest.mark.parametrize(
    ("wire_literal", "expected"),
    [
        ("-500.00", Decimal("-500.00")),
        ("(1,234.56)", Decimal("-1234.56")),
        ("1,234.56", Decimal("1234.56")),
        ("$250.00", Decimal("250.00")),
        ("USD 250.00", Decimal("250.00")),
        ("+75.25", Decimal("75.25")),
        ("0.00", Decimal("0.00")),
    ],
)
def test_sign_grouping_and_currency_markup_preserved(
    wire_literal: str, expected: Decimal
) -> None:
    """Accounting notations parse to exactly the signed Decimal the ledger stated."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _transaction(mapper, _row(amount=wire_literal), _boundary())

    assert result.amount.value == expected
    assert not isinstance(result.amount.value, float)


def test_negative_zero_keeps_its_magnitude_and_never_flips_sign() -> None:
    """A signed zero stays zero rather than becoming non-zero in aggregation."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _transaction(mapper, _row(amount="-0.00"), _boundary())

    assert result.amount.abs().value == Decimal("0.00")
    assert result.amount.to_decimal_str().lstrip("-") == "0.00"


@pytest.mark.parametrize(
    "hostile_literal",
    [
        "abc",
        "Infinity",
        "-Infinity",
        "1,2,3",
        "12,34,56",
        "1e5",
        "0x10",
        "1; DROP TABLE reports",
        "123456789012345678901234567890.00",
        b"100.00",
    ],
)
def test_malformed_amount_rejected_not_coerced(hostile_literal: Any) -> None:
    """Unparseable or hostile amount literals are refused; never mapped, never zero."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result, error = _attempt(
        lambda: _transaction(mapper, _row(amount=hostile_literal), _boundary())
    )

    assert result is None, "a malformed amount must not produce a mapped record"
    assert isinstance(error, _TYPED_ERRORS)
    assert error is not None


@pytest.mark.parametrize("null_token", [None, "", "   ", "-", "null", "NaN", "N/A", "—"])
def test_null_amount_becomes_the_missing_sentinel_never_zero(null_token: Any) -> None:
    """Present-but-null amounts are sentinel state; a coerced zero is a defect."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _transaction(mapper, _row(amount=null_token), _boundary())

    assert result.amount.is_missing is True
    assert result.amount != CurrencyAmount.zero(2)
    assert result.amount.to_decimal_str() == ""


def test_absent_amount_is_rejected_or_missing_but_never_zero() -> None:
    """A missing amount field is either a typed error or the sentinel, not zero."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    raw = _row()
    del raw["amount"]
    result, error = _attempt(lambda: _transaction(mapper, raw, _boundary()))

    if error is not None:
        assert isinstance(error, _TYPED_ERRORS)
    else:
        assert result is not None and result.amount.is_missing is True


@pytest.mark.parametrize(
    ("canonical", "alias"),
    [
        ("account_code", "acct"),
        ("amount", "amt"),
        ("journal_ref", "je_reference"),
        ("posted_at", "posted_date"),
    ],
)
def test_known_upstream_aliases_are_not_reported_as_unknown(
    canonical: str, alias: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Tolerant-reader aliases map cleanly and never read as schema drift."""
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    raw = _row()
    raw[alias] = raw.pop(canonical)

    result = _transaction(mapper, raw, _boundary())

    assert isinstance(result, FinancialTransaction)
    assert f"field_name={alias}" not in _signals(spy, caplog)


# ------------------------------------------------- schema drift and value leakage


def test_unknown_fields_logged_by_name_and_dropped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Additive upstream fields are reported by name and never reach domain fields."""
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    raw = _row()
    raw.update({"xx_futures_hedge_ref": "HED-99", "__proto__": 1, "constructor": 2})

    result = _transaction(mapper, raw, _boundary())
    signals = _signals(spy, caplog)

    mapped_fields = {field.name for field in dataclasses.fields(result)}
    assert not ({"xx_futures_hedge_ref", "__proto__", "constructor"} & mapped_fields)
    assert not any(hasattr(result, key) for key in ("xx_futures_hedge_ref", "__proto__"))
    assert "xx_futures_hedge_ref" in signals
    assert "HED-99" not in signals


def test_hostile_field_names_cannot_forge_a_log_record(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An injected newline or escape stays in structured context, never the event.

    Upstream field names are untrusted; the guard is that they travel as a context
    value only, so one embedded newline cannot split a report into two log records
    or smuggle control bytes into the event token (CWE-117).
    """
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    raw = _row()
    raw.update(
        {
            "evil\nfield": "PLANTED-A",
            "ansi\x1bfield": "PLANTED-B",
            "evil\rfield": "PLANTED-C",
        }
    )

    result = _transaction(mapper, raw, _boundary())

    assert isinstance(result, FinancialTransaction)
    assert not any(hasattr(result, key) for key in raw if key not in _row())
    reports = spy.reports_for("unknown_field")
    if reports:
        assert len(reports) == 3, "exactly one report per hostile key: no split lines"
        for event_token, context in reports:
            for control in ("\n", "\r", "\x1b"):
                assert control not in event_token
            assert context.get("field_name") in raw
        assert not any("PLANTED-" in token for token, _ in reports)


def test_credential_and_pii_material_never_reaches_records_or_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Secret/PII-shaped upstream fields are discarded from output and log lines."""
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    transaction_raw = _row()
    transaction_raw.update(
        {
            "credential": _PLANTED_SECRETS[0],
            "api_key": _PLANTED_SECRETS[1],
            "password": _PLANTED_SECRETS[2],
            "ssn": _PLANTED_SECRETS[3],
            "email": _PLANTED_SECRETS[4],
        }
    )
    balance_raw = _balance_row(
        **{"credential": _PLANTED_SECRETS[0], "ssn": _PLANTED_SECRETS[3]}
    )

    transaction = _transaction(mapper, transaction_raw, _boundary())
    balance = _balance(mapper, balance_raw, _boundary())
    signals = _signals(spy, caplog)

    for rendered in (repr(transaction), str(transaction), repr(balance), str(balance)):
        for secret in _PLANTED_SECRETS:
            assert secret not in rendered
    for secret in _PLANTED_SECRETS:
        assert secret not in signals
    assert {field.name for field in dataclasses.fields(transaction)} == {
        "account_code",
        "period",
        "amount",
        "department",
        "cost_center",
        "journal_ref",
    }


def test_typed_error_does_not_reflect_the_rejected_literal() -> None:
    """Rejection messages name the problem without echoing payload material."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    marker = "hunter2"
    _, error = _attempt(
        lambda: _transaction(
            mapper, _row(amount=f"999{marker}999; DROP TABLE reports"), _boundary()
        )
    )

    assert error is not None
    assert marker not in str(error)
    assert marker not in repr(error)
    assert "DROP TABLE" not in str(error)


# ------------------------------------------------ account codes and hierarchy


@pytest.mark.parametrize(
    "wire_code",
    [
        "1000-GL-40",
        " gl/4000 ",
        "1000\u200bGL",
        "1000; SELECT * FROM reports",
        "1000--",
        "ACC-0001",
        "gl.4000",
    ],
)
def test_account_code_never_carries_injection_or_invisible_characters(
    wire_code: str,
) -> None:
    """Either a canonical code survives the ACL or the row is refused outright."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result, error = _attempt(
        lambda: _transaction(mapper, _row(account_code=wire_code), _boundary())
    )

    if error is not None:
        assert isinstance(error, _TYPED_ERRORS)
        assert wire_code not in str(error)
        return
    assert result is not None
    assert _CANONICAL_CODE_RE.fullmatch(result.account_code) is not None
    for forbidden in (";", " ", "*", "'", "\u200b", "\n"):
        assert forbidden not in result.account_code
    assert "select" not in result.account_code.lower()


def test_account_tree_links_parents_and_levels() -> None:
    """Hierarchy rows become parent-linked nodes with normal-balance and depth."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    nodes = _tree(
        mapper,
        [
            {"code": "1000", "name": "Mock Assets", "balance_side": "debit"},
            {"code": "2000", "name": "Mock Liabilities", "balance_side": "cr"},
            {"code": "1001", "name": "Mock Cash", "parent": "1000", "normal_balance": "D"},
        ],
    )

    by_code = {node.code: node for node in nodes}
    assert set(by_code) == {"1000", "1001", "2000"}
    assert all(isinstance(node, AccountNode) for node in nodes)
    assert by_code["1000"].parent is None
    assert by_code["1000"].level == 1
    assert by_code["1001"].parent == "1000"
    assert by_code["1001"].level == by_code["1000"].level + 1
    assert by_code["2000"].normal_balance == "credit"
    assert by_code["1001"].normal_balance == "debit"
    assert all(node.normal_balance in ("debit", "credit") for node in nodes)


def test_self_parent_and_cycles_are_cut_not_looped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Malformed parent edges become roots and are reported; nothing recurses."""
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    nodes = _tree(
        mapper,
        [
            {"code": "4000", "name": "Mock Revenue", "parent": "4000", "balance_side": "credit"},
            {"code": "7001", "name": "Mock Marketing", "parent": "7002", "balance_side": "debit"},
            {"code": "7002", "name": "Mock Travel", "parent": "7001", "balance_side": "debit"},
            {"code": "8000", "name": "Orphan Node", "parent": "9999", "balance_side": "debit"},
        ],
    )

    codes = [node.code for node in nodes]
    assert len(codes) == len(set(codes)), "one node per account code"
    assert all(node.parent != node.code for node in nodes)
    assert all(node.level <= 20 for node in nodes)
    known = set(codes)
    assert all(node.parent is None or node.parent in known for node in nodes)
    assert "cycle" in _signals(spy, caplog).lower()


def test_unusable_normal_balance_defaults_with_a_warning_not_a_crash(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A missing debit/credit side is defaulted and reported, never left unset."""
    mapper, spy = _mapper(source_id="acl-test", allow_lossy_float=False)
    nodes = _tree(mapper, [{"code": "6001", "name": "Mock Salaries"}])

    assert nodes[0].normal_balance in ("debit", "credit")
    assert "balance" in _signals(spy, caplog).lower()


# ----------------------------------------------------- period boundary alignment


@pytest.mark.parametrize(
    "posted_at",
    [
        "2024-06-30T23:59:59Z",
        "2024-06-01T00:00:00Z",
        "2024-06-15T12:00:00+00:00",
        "2024-06-15T08:00:00-04:00",
    ],
)
def test_in_window_instants_map_to_the_supplied_utc_boundary(posted_at: str) -> None:
    """Offsets are converted, never re-interpreted: the caller's window governs."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    boundary = _boundary()

    result = _transaction(mapper, _row(posted_at=posted_at), boundary)

    assert isinstance(result, FinancialTransaction)
    assert result.period == boundary
    assert result.period.start_utc.tzinfo is timezone.utc
    assert result.period.end_utc.tzinfo is timezone.utc


@pytest.mark.parametrize(
    "posted_at",
    ["2024-06-30T21:00:00-04:00", "2024-07-01T00:00:01Z", "2024-05-31T23:59:59Z"],
)
def test_entry_past_the_utc_cutoff_is_never_mapped_into_the_period(posted_at: str) -> None:
    """The ACL's period decision must agree with the boundary's own UTC rule.

    A -04:00 instant that converts past the cutoff must not survive; whichever
    mechanism refuses it (raise or drop), a mapped record may only exist when
    ``PeriodBoundary.contains`` also places the instant inside the window.
    """
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    boundary = _boundary()
    result, error = _attempt(
        lambda: _transaction(mapper, _row(posted_at=posted_at), boundary)
    )

    assert error is None or isinstance(error, _TYPED_ERRORS)
    if result is not None:
        assert boundary.contains(_utc(posted_at)), (
            "an entry outside the UTC cutoff was mapped into the fiscal period"
        )


@pytest.mark.parametrize("posted_at", ["2024-06-15T12:00:00", 1718452800, "not-a-date"])
def test_naive_or_conventionless_instant_is_never_read_as_local_time(
    posted_at: Any,
) -> None:
    """Naive, epoch or unparseable instants are refused or dropped, never assumed."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    boundary = _boundary()
    result, error = _attempt(
        lambda: _transaction(mapper, _row(posted_at=posted_at), boundary)
    )

    if error is not None:
        assert isinstance(error, _TYPED_ERRORS)
        return
    if result is not None:
        assert result.period == boundary


def test_balance_window_comes_from_the_records_own_edges() -> None:
    """Balance records carry their period; the ACL never derives or defaults it."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    result = _balance(mapper, _balance_row(), _boundary())

    assert result.as_of.canonical_key() == _boundary().canonical_key()


def test_balance_without_period_edges_is_incomplete_source_data() -> None:
    """A balance row with no usable window is a typed incomplete-data rejection."""
    mapper, _ = _mapper(source_id="acl-test", allow_lossy_float=False)
    raw = _balance_row()
    del raw["period_end"]
    result, error = _attempt(lambda: _balance(mapper, raw, _boundary()))

    assert result is None
    assert isinstance(error, _TYPED_ERRORS)


# ----------------------------------------------------- reference GL adapter


@pytest.mark.integration
def test_mock_source_is_deterministic(deterministic_clock: Any) -> None:
    """Identical inputs replay the same snapshot id and byte-identical records."""
    first = MockGlSource(
        seed="acl-determinism", records_per_account=6, clock=deterministic_clock
    )
    second = MockGlSource(
        seed="acl-determinism", records_per_account=6, clock=deterministic_clock
    )

    snapshot_a = first.read_balances(_boundary(), None, _unrestricted(), _NoopToken())
    snapshot_b = second.read_balances(_boundary(), None, _unrestricted(), _NoopToken())

    assert snapshot_a.snapshot_id == snapshot_b.snapshot_id
    assert "mock" in snapshot_a.snapshot_id
    assert snapshot_a.source_id == MOCK_SOURCE_NAME
    assert snapshot_a.row_count == len(snapshot_a.records)
    assert _canonical(snapshot_a.records) == _canonical(snapshot_b.records)
    assert all(not isinstance(r.amount.value, float) for r in snapshot_a.records)


@pytest.mark.integration
def test_mock_source_honors_rls_restrictions(deterministic_clock: Any) -> None:
    """Row-level scope applies inside the adapter; out-of-scope rows are absent."""
    source = MockGlSource(seed="acl-rls", records_per_account=4, clock=deterministic_clock)

    restricted = source.read_balances(_boundary(), None, _scoped("1001", "1002"), _NoopToken())
    unrestricted = source.read_balances(_boundary(), None, _unrestricted(), _NoopToken())

    codes = {record.account_code for record in restricted.records}
    assert codes and codes <= {"1001", "1002"}
    assert "5001" not in codes
    assert restricted.row_count == len(restricted.records)
    assert len({r.account_code for r in unrestricted.records}) > len(codes)


@pytest.mark.integration
def test_deny_all_restriction_never_reads_as_unrestricted(deterministic_clock: Any) -> None:
    """An empty account set denies; it must not degrade into an unscoped read."""
    source = MockGlSource(seed="acl-deny", records_per_account=3, clock=deterministic_clock)
    baseline = source.read_balances(_boundary(), None, _scoped("1001"), _NoopToken())

    result, error = _attempt(
        lambda: source.read_balances(_boundary(), None, _scoped(), _NoopToken())
    )

    assert baseline.records, "the scoped read makes the deny-all assertion meaningful"
    if error is not None:
        assert isinstance(error, (InsufficientPermissionError, DomainError))
    else:
        assert result is not None and result.records == ()


@pytest.mark.integration
def test_mock_source_rejects_a_malformed_requested_account_code(
    deterministic_clock: Any,
) -> None:
    """Requested codes are allowlisted before any read; nothing is reflected back."""
    source = MockGlSource(seed="acl-codes", records_per_account=2, clock=deterministic_clock)

    result, error = _attempt(
        lambda: source.read_balances(
            _boundary(), ["1001'; DROP TABLE reports; --"], _unrestricted(), _NoopToken()
        )
    )

    assert result is None
    assert isinstance(error, DomainError)
    assert error is not None and "DROP TABLE" not in str(error)


@pytest.mark.integration
def test_requested_accounts_are_a_request_not_a_grant(deterministic_clock: Any) -> None:
    """Effective scope is accounts INTERSECT restrictions, never a union."""
    source = MockGlSource(
        seed="acl-intersect", records_per_account=3, clock=deterministic_clock
    )
    snapshot = source.read_balances(
        _boundary(), ["1001", "5001"], _scoped("1001"), _NoopToken()
    )

    assert {record.account_code for record in snapshot.records} == {"1001"}
    assert {node.code for node in snapshot.account_tree} <= {"1000", "1001"}
    assert snapshot.is_partial is False


@pytest.mark.integration
def test_unavailable_source_raises_typed_error(deterministic_clock: Any) -> None:
    """The degradation variant fails as a typed upstream fault, never empty rows."""
    unavailable = UnavailableGLSource(clock=deterministic_clock)

    result, error = _attempt(
        lambda: unavailable.read_balances(_boundary(), None, _unrestricted(), _NoopToken())
    )
    assert result is None
    assert isinstance(error, InfrastructureError)
    assert not isinstance(error, BreakerOpenError)

    timing = UnavailableGLSource(failure_mode="timeout", clock=deterministic_clock)
    with pytest.raises(ExternalServiceTimeoutError) as raised:
        timing.read_balances(_boundary(), None, _unrestricted(), _NoopToken())
    assert raised.value.external_service == MOCK_SOURCE_NAME

    health = unavailable.health()
    assert health.state == "down"
    assert ":" not in health.detail_code and "//" not in health.detail_code

    freshness = unavailable.freshness()
    assert freshness.is_stale is True
    assert freshness.last_snapshot_at_utc is None
    assert freshness.header_value == "stale (< 15min)"

    with pytest.raises(ValueError):
        UnavailableGLSource(failure_mode="latency")


# ------------------------------------------------------ breaker state machine


def test_opens_after_five_consecutive_failures_in_window() -> None:
    """Five consecutive in-window faults open the circuit; the sixth never dials out."""
    breaker, clock = _breaker()
    calls = 0

    def failing() -> None:
        nonlocal calls
        calls += 1
        clock.advance(1.0)
        raise _timeout()

    for _ in range(5):
        with pytest.raises(ExternalServiceTimeoutError):
            breaker.call(failing)

    assert breaker.state == "open"
    assert breaker.failure_count == 5
    assert calls == 5

    with pytest.raises(BreakerOpenError) as raised:
        breaker.call(failing)

    assert calls == 5, "fail-fast: an open circuit performs zero upstream calls"
    assert raised.value.code == "BREAKER_OPEN"
    assert raised.value.retryable is False
    assert "gl_source" not in str(raised.value)


def test_interleaved_success_resets_the_consecutive_counter() -> None:
    """Consecutive-failure semantics, not lifetime counts: one success clears the run."""
    breaker, clock = _breaker()
    outcomes = [False] * 4 + [True] + [False] * 4

    for should_fail in outcomes:
        clock.advance(1.0)
        try:
            breaker.call(_raise_timeout if should_fail else lambda: "ok")
        except ExternalServiceTimeoutError:
            continue

    assert breaker.state == "closed"
    assert breaker.failure_count == 4


def test_failures_outside_window_do_not_trip() -> None:
    """Failures older than the window age out; the counter is not a lifetime total."""
    breaker, clock = _breaker(window_s=30.0)

    for _ in range(5):
        clock.advance(10.0)
        try:
            breaker.call(_raise_timeout)
        except ExternalServiceTimeoutError:
            continue

    assert breaker.state == "closed"
    assert breaker.failure_count < breaker.config.threshold


def test_domain_errors_never_open_the_breaker() -> None:
    """One caller's bad request must not deny service to every other worker."""
    breaker, clock = _breaker()

    for _ in range(8):
        clock.advance(1.0)
        with pytest.raises(InvalidDateRangeError):
            breaker.call(_raise_date_range)

    assert breaker.state == "closed"
    assert breaker.failure_count == 0


def test_open_state_fail_fast_then_half_open_probe_then_close() -> None:
    """Every state edge is asserted with its side-effect budget, not just the label."""
    breaker, clock = _breaker()
    probe_calls: list[str] = []
    _trip(breaker, clock, step=1.0)
    assert breaker.state == "open"

    clock.advance(59.0)
    with pytest.raises(BreakerOpenError):
        breaker.call(lambda: probe_calls.append("too-early"))
    assert probe_calls == [], "59s is not yet a probe window"

    def failing_probe() -> str:
        probe_calls.append("probe-fail")
        raise _timeout()

    clock.advance(1.0)
    with pytest.raises(ExternalServiceTimeoutError):
        breaker.call(failing_probe)
    assert probe_calls == ["probe-fail"]
    assert breaker.state == "open", "a failed probe re-opens the circuit"

    def succeeding() -> str:
        probe_calls.append("probe-ok")
        return "ok"

    clock.advance(60.0)
    assert breaker.call(succeeding) == "ok"
    assert breaker.state == "half_open"
    breaker.call(succeeding)
    assert breaker.state == "half_open"
    breaker.call(succeeding)

    assert breaker.state == "closed"
    assert breaker.failure_count == 0
    assert probe_calls == ["probe-fail", "probe-ok", "probe-ok", "probe-ok"]


def test_half_open_admits_exactly_one_probe() -> None:
    """Concurrent callers cannot stampede a half-open circuit (probe-storm guard)."""
    breaker, clock = _breaker()
    admitted: list[int] = []
    _trip(breaker, clock, step=1.0)
    clock.advance(60.0)

    def while_probing() -> str:
        admitted.append(1)
        with pytest.raises(BreakerOpenError):
            breaker.call(lambda: admitted.append(2))
        return "probe"

    assert breaker.call(while_probing) == "probe"
    assert admitted == [1], "exactly one caller reaches the upstream during a probe"
    assert 2 not in admitted


def test_breaker_name_is_validated_before_log_or_metric_use() -> None:
    """Names become log fields and Prometheus labels, so they are allowlisted."""
    clock = _FakeClock()
    for hostile in ("evil\nname", "gl-source", "x" * 80, "not_registered", "", "GL_SOURCE"):
        with pytest.raises(ValueError):
            CircuitBreaker(hostile, clock=clock)


# --------------------------------------------------------- retry with backoff


@pytest.mark.parametrize("quantile", [0.0, 0.5, 1.0])
def test_retry_with_backoff_schedule_and_cap(quantile: float) -> None:
    """Delays follow base x factor with jitter inside bounds, capped at 30 s total."""
    clock = _FakeClock()
    delays: list[float] = []
    calls: list[int] = []

    def always_failing() -> None:
        calls.append(1)
        raise _timeout()

    with pytest.raises(ExternalServiceTimeoutError):
        retry_with_backoff(
            always_failing,
            base=1.0,
            factor=2.0,
            max_retries=5,
            total_cap_s=30.0,
            jitter=0.20,
            sleep=delays.append,
            rng=_StubRandom(quantile),
            clock=clock,
        )

    assert len(calls) == len(delays) + 1
    assert len(delays) <= 5
    for index, delay in enumerate(delays):
        _assert_jittered(delay, 1.0 * (2.0**index))
    assert sum(delays) <= 30.0


def test_retry_storm_is_aborted_at_the_total_cap() -> None:
    """A schedule that would overshoot the cap aborts with the last typed fault."""
    delays: list[float] = []
    calls: list[int] = []

    def always_failing() -> None:
        calls.append(1)
        raise _timeout()

    with pytest.raises(ExternalServiceTimeoutError):
        retry_with_backoff(
            always_failing,
            base=8.0,
            factor=2.0,
            max_retries=5,
            total_cap_s=30.0,
            jitter=0.20,
            sleep=delays.append,
            rng=_StubRandom(1.0),
        )

    assert sum(delays) <= 30.0
    assert len(calls) == len(delays) + 1
    assert len(calls) < 6, "the cap stops the loop before its retry budget is spent"


def test_retry_deadline_composes_with_the_cap() -> None:
    """A handed-down request deadline stops retries before the first sleep."""
    clock = _FakeClock()
    delays: list[float] = []
    calls: list[int] = []

    def always_failing() -> None:
        calls.append(1)
        raise _timeout()

    with pytest.raises(ExternalServiceTimeoutError):
        retry_with_backoff(
            always_failing,
            base=1.0,
            factor=2.0,
            max_retries=5,
            total_cap_s=30.0,
            jitter=0.20,
            sleep=delays.append,
            rng=_StubRandom(0.5),
            deadline=clock() + 0.5,
            clock=clock,
        )

    assert delays == []
    assert calls == [1]


@pytest.mark.parametrize(
    "fault",
    [
        lambda: InvalidDateRangeError("inverted period", context={"reason": "x"}),
        lambda: InsufficientPermissionError("denied", context={"action": "read"}),
        BreakerOpenError,
    ],
)
def test_non_retriable_errors_not_retried(fault: Callable[[], BaseException]) -> None:
    """Logical faults pass through on the first call with zero sleeps recorded."""
    delays: list[float] = []
    calls: list[int] = []

    def failing() -> None:
        calls.append(1)
        raise fault()

    with pytest.raises((DomainError, BreakerOpenError)):
        retry_with_backoff(
            failing,
            base=1.0,
            factor=2.0,
            max_retries=5,
            total_cap_s=30.0,
            jitter=0.20,
            sleep=delays.append,
            rng=_StubRandom(0.5),
        )

    assert calls == [1]
    assert delays == []


def test_db_retry_uses_the_database_schedule() -> None:
    """Database faults retry three times on a 200 ms base, not the ERP schedule."""
    delays: list[float] = []
    calls: list[int] = []

    def always_failing() -> None:
        calls.append(1)
        raise DatabaseConnectionError("connection lost")

    with pytest.raises(DatabaseConnectionError):
        db_retry(always_failing, sleep=delays.append, rng=_StubRandom(0.5))

    assert len(calls) <= 4
    assert len(delays) <= 3
    for index, delay in enumerate(delays):
        _assert_jittered(delay, 0.2 * (2.0**index))


def test_retry_returns_the_value_after_a_transient_fault() -> None:
    """A retried success returns the payload and records only the elapsed sleeps."""
    delays: list[float] = []
    attempts: list[int] = []

    def flaky() -> str:
        attempts.append(1)
        if len(attempts) < 3:
            raise _timeout()
        return "snapshot"

    result = retry_with_backoff(
        flaky,
        base=1.0,
        factor=2.0,
        max_retries=5,
        total_cap_s=30.0,
        jitter=0.20,
        sleep=delays.append,
        rng=_StubRandom(0.5),
    )

    assert result == "snapshot"
    assert len(delays) == 2


# ------------------------------------------------------------- observability hook


def _gauge(breaker_name: str) -> float:
    """Read one breaker's gauge value; the client exposes no public getter."""
    return BREAKER_STATE.labels(name=breaker_name)._value.get()  # noqa: SLF001


@pytest.mark.integration
def test_breaker_state_gauge_updated() -> None:
    """The Prometheus gauge tracks each transition on the documented encoding."""
    breaker = CircuitBreaker("erp_gl", clock=_FakeClock())
    assert breaker.state == "closed"
    assert _gauge("erp_gl") == 0.0

    _trip(breaker, breaker._clock, step=1.0)  # noqa: SLF001 - shared injected seam
    assert breaker.state == "open"
    assert _gauge("erp_gl") == 2.0

    breaker._clock.advance(60.0)  # noqa: SLF001
    with pytest.raises(ExternalServiceTimeoutError):
        breaker.call(_raise_timeout)
    assert _gauge("erp_gl") == 2.0

    breaker._clock.advance(60.0)  # noqa: SLF001
    for _ in range(2):
        breaker.call(lambda: "ok")
        assert _gauge("erp_gl") == 1.0
    breaker.call(lambda: "ok")

    assert breaker.state == "closed"
    assert _gauge("erp_gl") == 0.0
