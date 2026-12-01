"""Pure-domain regression net for the fixed-point monetary invariant (sections 2.2, 12.5).

Zero I/O: no database, no network, no framework imports. This suite is the executable
specification for banker's rounding, float rejection, sentinel semantics and sign
preservation -- every downstream report artifact inherits correctness from it.
"""

from __future__ import annotations

import builtins
import dataclasses
from decimal import Context, Decimal, ROUND_HALF_EVEN

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.domain.errors import DomainError, PrecisionOverflowError
from app.domain.value_objects.currency_amount import EM_DASH, NA_DISPLAY, CurrencyAmount

_ORACLE_CONTEXT = Context(prec=38)
_TWO_DP = Decimal("0.01")
_FOUR_DP = Decimal("0.0001")

# Hypothesis inputs are 3 dp / 5 dp values: each lands exactly on a rounding boundary
# for the 2 dp / 4 dp targets, so the properties explore half-cases densely.
_CURRENCY_INPUTS = st.integers(min_value=-(10**12), max_value=10**12).map(
    lambda n: Decimal(n).scaleb(-3)
)
_RATE_INPUTS = st.integers(min_value=-(10**9), max_value=10**9).map(
    lambda n: Decimal(n).scaleb(-5)
)


def _amount(text: str) -> CurrencyAmount:
    """Test-data builder: 2 dp currency figure from a plain decimal literal."""
    return CurrencyAmount.from_str(text, 2)


def _rate(text: str) -> CurrencyAmount:
    """Test-data builder: 4 dp rate/ratio figure from a plain decimal literal."""
    return CurrencyAmount.from_str(text, 4)


class _NoFloat(float):
    """Float subclass refusing construction, to prove no float path is taken.

    A stub function would break __post_init__'s isinstance(value, float) check, which
    resolves the builtin name at call time; a subclass keeps ``float`` usable as a type.
    """

    def __new__(cls, *args, **kwargs):
        raise AssertionError("float() called inside CurrencyAmount path")


class _Floatish(float):
    """Float subclass used to show the guard is isinstance-based, not type-based."""


@pytest.fixture(autouse=True)
def no_io_guard(request):
    """Fail hard if this pure-domain suite ever pulls in an I/O-bound fixture."""
    forbidden = {
        "app",
        "client",
        "db",
        "db_session",
        "redis",
        "session",
        "test_client",
    }
    leaked = forbidden.intersection(request.fixturenames)
    assert not leaked, f"domain test pulled in I/O fixtures: {sorted(leaked)}"


@settings(max_examples=1000, deadline=None)
@given(_CURRENCY_INPUTS)
def test_bankers_rounding_property(value: Decimal) -> None:
    """scale() to 2 dp is exactly Decimal.quantize(ROUND_HALF_EVEN) for any input."""
    # Given an arbitrary 3 dp Decimal, when scaled through the value object...
    scaled = CurrencyAmount.from_decimal(value, 2).scale()
    # ...then it matches the stdlib oracle and carries the true rounding residue.
    assert scaled.value == value.quantize(
        _TWO_DP, rounding=ROUND_HALF_EVEN, context=_ORACLE_CONTEXT
    )
    assert scaled.accumulated_variance() == scaled.value - value


@settings(max_examples=1000, deadline=None)
@given(_RATE_INPUTS)
def test_rate_rounding_property_4dp(value: Decimal) -> None:
    """scale(4) for rate/ratio figures matches quantize(0.0001, ROUND_HALF_EVEN)."""
    scaled = CurrencyAmount.from_decimal(value, 4).scale(4)

    assert scaled.value == value.quantize(
        _FOUR_DP, rounding=ROUND_HALF_EVEN, context=_ORACLE_CONTEXT
    )
    assert scaled.precision == 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0.125", "0.12"),
        ("0.135", "0.14"),
        ("2.675", "2.68"),
        ("-0.125", "-0.12"),
        ("-0.135", "-0.14"),
        ("0.005", "0.00"),
        ("0.015", "0.02"),
        ("999999999.995", "1000000000.00"),
    ],
    ids=[
        "half_to_even_down",
        "half_to_even_up",
        "float_trap_2_675",
        "negative_half_to_even_down",
        "negative_half_to_even_up",
        "boundary_rounds_to_zero",
        "boundary_rounds_to_two",
        "large_magnitude_carry",
    ],
)
def test_bankers_rounding_half_cases(raw: str, expected: str) -> None:
    """Named regression cases: half-to-even, never half-up or away-from-zero."""
    assert str(_amount(raw).scale().value) == expected


def test_scale_residue_recorded() -> None:
    """The discarded rounding component is recorded, never silently dropped."""
    scaled = _amount("0.125").scale()

    assert scaled.value == Decimal("0.12")
    assert str(scaled.accumulated_variance()) == "-0.005"


def test_scale_to_rate_precision_4dp() -> None:
    """Rate figures quantize to 4 dp with the same half-to-even discipline."""
    assert _rate("1.23455").scale(4).value == Decimal("1.2346")
    assert _rate("1.23445").scale(4).value == Decimal("1.2344")


def test_scale_never_uses_float_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """No float conversion may occur anywhere in the arithmetic or rendering path."""
    monkeypatch.setattr(builtins, "float", _NoFloat)

    a = CurrencyAmount.from_str("99.99", 2)
    cents = CurrencyAmount.from_cents(9999)
    rate = CurrencyAmount.from_decimal(Decimal("3.14159"), 4)

    assert a.scale(2).value == Decimal("99.99")
    assert a.scale(4).value == Decimal("99.9900")
    assert a.add(cents).value == Decimal("199.98")
    assert a.negate().value == Decimal("-99.99")
    assert a.abs().value == Decimal("99.99")
    assert a.to_accounting_str() == "$99.99"
    assert a.to_display_str(negative_convention="minus") == "99.99"
    assert a.to_decimal_str() == "99.99"
    assert a.to_dict()["value"] == "99.99"
    assert a.accumulated_variance() == Decimal(0)
    assert rate.scale(4).value == Decimal("3.1416")
    assert a == cents
    assert rate < a
    assert hash(a) == hash(cents)

    assert isinstance(a.value, Decimal)


@pytest.mark.parametrize(
    "float_value",
    [1.1, 0.1 + 0.2, float("nan"), float("inf"), float("-inf")],
    ids=["one_tenth", "float_sum", "nan", "positive_infinity", "negative_infinity"],
)
def test_float_input_rejected(float_value: float) -> None:
    """IEEE-754 floats are a hard TypeError at direct construction (sections 2.2, 12.5)."""
    with pytest.raises(TypeError):
        CurrencyAmount(float_value, 2)


def test_float_rejected_on_every_factory_path() -> None:
    """No factory accepts a float, a float subclass, or a non-Decimal numeric."""
    with pytest.raises(TypeError):
        CurrencyAmount.from_str(1.1, 2)
    with pytest.raises(TypeError):
        CurrencyAmount.from_cents(1.0)
    with pytest.raises(TypeError):
        CurrencyAmount.from_decimal(1.1, 2)
    with pytest.raises(TypeError):
        CurrencyAmount.from_decimal(_Floatish(1.1), 2)
    with pytest.raises(TypeError):
        CurrencyAmount(_Floatish(1.1), 2)
    with pytest.raises(TypeError):
        CurrencyAmount.from_cents(True)
    with pytest.raises(TypeError):
        CurrencyAmount(Decimal("1.00"), 2.0)


@pytest.mark.parametrize(
    "token",
    [1.1, 11, None, True, ["1.10"], {"value": "1.10"}],
    ids=["float", "int", "null", "boolean", "list", "object"],
)
def test_wire_numeric_tokens_must_be_strings(token: object) -> None:
    """JSON numbers/booleans/null are refused at the boundary (CWE-502 gate)."""
    with pytest.raises(DomainError) as excinfo:
        CurrencyAmount.from_wire(token)

    assert excinfo.value.code == "INVALID_DECIMAL_LITERAL"


def test_missing_sentinel_is_never_zero() -> None:
    """MISSING is structurally distinct from a genuine zero balance."""
    zero = CurrencyAmount.zero(2)

    assert CurrencyAmount.MISSING.is_missing is True
    assert zero.is_missing is False
    assert CurrencyAmount.MISSING != zero
    assert CurrencyAmount.MISSING != _amount("0.00")
    assert not (CurrencyAmount.MISSING == Decimal("0.00"))
    assert CurrencyAmount.missing() is CurrencyAmount.MISSING
    assert hash(CurrencyAmount.MISSING) != hash(zero)


def test_missing_propagates_instead_of_coercing_to_zero() -> None:
    """Arithmetic on MISSING yields the sentinel; it never contributes a zero value."""
    zero = CurrencyAmount.zero(2)

    summed = _amount("100.00").add(CurrencyAmount.MISSING)
    assert summed.is_missing is True
    assert summed != zero

    for derived in (
        CurrencyAmount.MISSING.add(_amount("100.00")),
        CurrencyAmount.MISSING.negate(),
        CurrencyAmount.MISSING.abs(),
        CurrencyAmount.MISSING.scale(),
        CurrencyAmount.MISSING.scale(4),
    ):
        assert derived.is_missing is True
        assert derived != zero


def test_missing_renders_sentinel_not_zero() -> None:
    """Display and wire projections carry absence, never ``$0.00`` or ``0``."""
    assert CurrencyAmount.MISSING.to_accounting_str() == EM_DASH
    assert CurrencyAmount.MISSING.to_accounting_str() == "\u2014"
    assert CurrencyAmount.MISSING.to_display_str() == EM_DASH
    assert CurrencyAmount.MISSING.to_display_str(negative_convention="minus") == EM_DASH
    assert CurrencyAmount.MISSING.to_decimal_str() == ""
    assert CurrencyAmount.MISSING.to_dict() == {"missing": True, "display": EM_DASH}
    assert NA_DISPLAY == "N/A"


def test_negative_sign_preserved_through_add() -> None:
    """Sign survives aggregation: -500.00 + 200.00 == -300.00."""
    total = _amount("-500.00").add(_amount("200.00"))

    assert total.value == Decimal("-300.00")
    assert total.precision == 2
    assert total.to_accounting_str() == "($300.00)"


def test_negative_sign_survives_repeated_accumulation() -> None:
    """A running total keeps its sign until it genuinely reaches zero."""
    total = _amount("-1000.00")
    step = _amount("200.00")

    for _ in range(3):
        total = total.add(step)
    assert total.value == Decimal("-400.00")
    assert total.to_accounting_str() == "($400.00)"

    total = total.add(step).add(step)
    assert total.value == Decimal("0.00")
    assert total.to_accounting_str() == "0.00"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1234.56", "$1,234.56"),
        ("-1234.56", "($1,234.56)"),
        ("1234567.89", "$1,234,567.89"),
        ("-1234567.89", "($1,234,567.89)"),
        ("-0.01", "($0.01)"),
        ("0.00", "0.00"),
    ],
    ids=[
        "positive",
        "negative_parentheses",
        "positive_thousands",
        "negative_thousands",
        "small_negative",
        "genuine_zero",
    ],
)
def test_to_accounting_str(raw: str, expected: str) -> None:
    """Accounting convention: grouped digits, negatives parenthesized, unsigned zero."""
    assert _amount(raw).to_accounting_str() == expected


def test_to_display_str_negative_conventions() -> None:
    """Both negative conventions are locale-independent and preserve sign."""
    amount = _amount("-1234.56")

    assert amount.to_display_str() == "($1,234.56)"
    assert amount.to_display_str(negative_convention="minus") == "-1,234.56"
    assert _amount("1234.56").to_display_str(negative_convention="minus") == "1,234.56"
    assert _amount("0.00").to_display_str(negative_convention="minus") == "0.00"


def test_to_display_str_rejects_unknown_convention() -> None:
    """Rendering conventions are an allowlist, not free-form configuration."""
    with pytest.raises(PrecisionOverflowError):
        _amount("-1.00").to_display_str(negative_convention="red")


def test_accumulated_variance_matches_manual_sum() -> None:
    """Footer disclosure: sum of per-figure residues == scaled-sum minus raw-sum, exactly."""
    raws = [_amount(s) for s in ("1.111", "2.222", "3.335", "-4.444", "0.125")]
    scaled = [amount.scale() for amount in raws]

    manual_variance = sum(item.value for item in scaled) - sum(
        amount.value for amount in raws
    )
    reported_variance = sum(item.accumulated_variance() for item in scaled)

    assert manual_variance != Decimal(0)
    assert reported_variance == manual_variance
    assert reported_variance == Decimal("0.001")
    for raw, item in zip(raws, scaled):
        assert item.accumulated_variance() == item.value - raw.value


def test_from_cents_exactness() -> None:
    """Integer cents divide exactly; no IEEE-754 residue such as 0.010000000000000000208."""
    assert str(CurrencyAmount.from_cents(1).value) == "0.01"
    assert str(CurrencyAmount.from_cents(123456).value) == "1234.56"
    assert CurrencyAmount.from_cents(123456).to_accounting_str() == "$1,234.56"
    assert CurrencyAmount.from_cents(-1).value == Decimal("-0.01")
    assert CurrencyAmount.from_cents(-1).to_accounting_str() == "($0.01)"
    assert CurrencyAmount.from_cents(0) == CurrencyAmount.zero(2)


def test_operations_are_pure_and_instance_is_immutable() -> None:
    """Value-object contract: frozen state, and operations return fresh instances."""
    amount = _amount("100.00")
    other = _amount("250.00")

    with pytest.raises(dataclasses.FrozenInstanceError):
        amount.value = Decimal("999.00")  # type: ignore[misc]

    result = amount.add(other)
    assert amount.value == Decimal("100.00")
    assert result.value == Decimal("350.00")
    assert result is not amount
    assert amount.negate() is not amount


def test_value_equality_across_construction_paths() -> None:
    """Equality is value-based and constructor-independent; precision is part of it."""
    from_str_amount = _amount("100.00")

    assert from_str_amount == CurrencyAmount.from_cents(10000)
    assert hash(from_str_amount) == hash(CurrencyAmount.from_cents(10000))
    # Trailing zeros carry no value, so they compare equal by normalized digits.
    assert from_str_amount == _amount("100.000")
    assert from_str_amount != CurrencyAmount.from_decimal(Decimal("100.00"), 4)
    assert from_str_amount != "100.00"


def test_total_order_places_missing_last() -> None:
    """Deterministic sort tie-breaks, with missing data sorted after every amount."""
    assert _amount("1.00") < _amount("2.00")
    assert _amount("999.00") < CurrencyAmount.MISSING
    assert CurrencyAmount.MISSING > _amount("999.00")

    ordered = sorted([_amount("2.00"), CurrencyAmount.MISSING, _amount("-2.00")])
    assert ordered[0].value == Decimal("-2.00")
    assert ordered[-1].is_missing is True


def test_no_identity_fields_on_value_object() -> None:
    """A value object is defined by its attributes alone: no id or timestamp."""
    amount = _amount("10.00")

    assert not hasattr(amount, "id")
    assert not hasattr(amount, "created_at")
    assert amount.precision == 2


def test_from_wire_string_token_matches_string_factory() -> None:
    """The wire path re-runs full literal validation and yields a value-equal amount."""
    assert CurrencyAmount.from_wire("12.34") == _amount("12.34")
    assert CurrencyAmount.from_wire("12.34", 2).to_decimal_str() == "12.34"


@pytest.mark.parametrize(
    "raw",
    ["1e5", "1E+5", "NaN", "Infinity", "1_000", "1,234.56", "", "   ", "0x1A", "5%"],
)
def test_non_plain_literals_are_refused(raw: str) -> None:
    """Allowlisted grammar only: exponent, grouping and non-finite forms never parse."""
    with pytest.raises(DomainError) as excinfo:
        CurrencyAmount.from_str(raw, 2)

    assert excinfo.value.code == "INVALID_DECIMAL_LITERAL"


def test_oversized_literal_rejected_without_parsing() -> None:
    """Literal length is capped so parser cost stays bounded (CWE-400)."""
    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount.from_str("9" * 100, 2)


def test_unsupported_rounding_mode_is_rejected() -> None:
    """scale() accepts only the named rounding modes; configuration is not echoed."""
    with pytest.raises(PrecisionOverflowError):
        _amount("1.11").scale(2, rounding="ROUND_HALF_CUCKOO")


@pytest.mark.parametrize("bad_precision", [-1, 9])
def test_out_of_bounds_precision_rejected(bad_precision: int) -> None:
    """Decimal-place counts outside the 0..8 standard are validation errors."""
    with pytest.raises(PrecisionOverflowError):
        _amount("1.11").scale(bad_precision)

    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount.zero(bad_precision)


@pytest.mark.parametrize("raw", ["1.123456789", "0.000000001", "-0.0000000001"])
def test_value_scale_beyond_standard_rejected(raw: str) -> None:
    """Construction rejects figures carrying more precision than the 8 dp maximum."""
    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount(Decimal(raw), 2)


@pytest.mark.parametrize("raw", ["NaN", "Infinity", "-Infinity", "sNaN"])
def test_non_finite_decimal_rejected(raw: str) -> None:
    """NaN/Infinity cannot enter through construction or from_decimal."""
    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount(Decimal(raw), 2)
    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount.from_decimal(Decimal(raw), 2)


def test_magnitude_beyond_precision_bound_rejected() -> None:
    """Values above the NUMERIC(38,12)-equivalent bound are refused, not truncated."""
    with pytest.raises(PrecisionOverflowError):
        CurrencyAmount.from_decimal(Decimal("1E+27"), 2)


def test_to_dict_projection() -> None:
    """API projection stringifies the amount and reports the rounding variance."""
    projected = _amount("1234.56").to_dict()

    assert projected["value"] == "1234.56"
    assert projected["precision"] == 2
    assert projected["missing"] is False
    assert projected["display"] == "$1,234.56"
    assert projected["variance"] == "0"

    scaled = _amount("0.125").scale().to_dict()
    assert scaled["value"] == "0.12"
    assert scaled["variance"] == "-0.005"
