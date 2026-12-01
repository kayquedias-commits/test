"""Fixed-point monetary value object: the single enforcement point for Module A's
numeric invariants (sections 2.2, 12.5).

Currency carries 2 decimal places and rates/ratios 4, quantized with banker's rounding;
missing data is explicit sentinel state that never equals zero; negatives keep their
sign and render in accounting parentheses; IEEE-754 floats cannot enter through any
construction path; figures travel as strings so precision survives every boundary.
Standard library only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

import decimal
import re
from dataclasses import dataclass, field
from decimal import Decimal
from functools import total_ordering
from typing import Any

from app.domain.errors import DomainError, PrecisionOverflowError

__all__ = ["CurrencyAmount", "EM_DASH", "NA_DISPLAY"]

EM_DASH = "\u2014"
NA_DISPLAY = "N/A"

_MAX_DP = 8
_MAX_MAGNITUDE_EXPONENT = 26
_MAX_CENTS = 10**26
_MAX_LITERAL_CHARS = 64

# Mirrors NUMERIC(38,12) at rest. Arithmetic names this context explicitly so results
# never depend on a thread's default context (determinism, section 2.4).
_CONTEXT = decimal.Context(prec=38, rounding=decimal.ROUND_HALF_EVEN)
_CENT_SCALE = Decimal("0.01")

# Allowlist, not blocklist (section 5.3): plain decimal literals only, so exponent
# notation, underscores, grouping glyphs, NaN and Infinity never reach Decimal().
_LITERAL_RE = re.compile(r"[+-]?(?:\d{1,25}(?:\.\d{1,25})?|\.\d{1,25})")

_ROUNDING_MODES: dict[str, str] = {
    "ROUND_HALF_EVEN": decimal.ROUND_HALF_EVEN,
    "ROUND_HALF_UP": decimal.ROUND_HALF_UP,
    "ROUND_DOWN": decimal.ROUND_DOWN,
    "ROUND_UP": decimal.ROUND_UP,
    "ROUND_CEILING": decimal.ROUND_CEILING,
    "ROUND_FLOOR": decimal.ROUND_FLOOR,
}

_NEGATIVE_CONVENTIONS: frozenset[str] = frozenset({"parentheses", "minus"})


@total_ordering
@dataclass(frozen=True, slots=True, eq=False)
class CurrencyAmount:
    """Immutable, identity-free amount: unscaled value plus its quantization target.

    ``residue`` holds the ``scaled - unscaled`` rounding component and is written only by
    :meth:`scale`; keeping it as a single Decimal (never a collection) bounds per-figure
    aggregation memory at O(1).
    """

    value: Decimal
    precision: int = 2
    is_missing: bool = False
    residue: Decimal = field(default=Decimal(0), compare=False)

    def __post_init__(self) -> None:
        """Re-check every construction invariant without mutating the instance."""
        # isinstance, not `type(value) is float`: a float subclass must not slip past
        # the fixed-point invariant (sections 2.2, 12.5).
        if isinstance(self.value, float):
            raise TypeError(
                "float input rejected; use from_str, from_cents or from_decimal"
            )
        if not isinstance(self.value, Decimal):
            raise TypeError("value must be a Decimal")
        if not self.value.is_finite():
            raise PrecisionOverflowError("Non-finite numeric value")
        _validate_precision(self.precision)
        if -self.value.as_tuple().exponent > _MAX_DP:
            raise PrecisionOverflowError("Value scale exceeds allowed decimal places")
        if self.value.adjusted() > _MAX_MAGNITUDE_EXPONENT:
            raise PrecisionOverflowError("Value exceeds precision bound")

    @classmethod
    def from_str(cls, s: str, precision: int) -> CurrencyAmount:
        """Build from a plain decimal literal; other notations are refused."""
        if not isinstance(s, str):
            raise TypeError("numeric literals must be strings")
        if len(s) > _MAX_LITERAL_CHARS:
            # Caps parser cost against hostile input (CWE-400).
            raise PrecisionOverflowError("Numeric literal exceeds allowed length")
        literal = s.strip()
        if _LITERAL_RE.fullmatch(literal) is None:
            # Static message: the literal may double as an account number, never echoed.
            raise DomainError(
                message="Invalid numeric literal",
                code="INVALID_DECIMAL_LITERAL",
            )
        parsed = Decimal(literal)
        if not parsed.is_finite():
            raise PrecisionOverflowError("Non-finite numeric value")
        return cls(parsed, precision)

    @classmethod
    def from_cents(cls, cents: int) -> CurrencyAmount:
        """Build an exact 2 dp amount from integer cents; no string parsing."""
        if isinstance(cents, bool) or not isinstance(cents, int):
            raise TypeError("cents must be an integer")
        if abs(cents) > _MAX_CENTS:
            raise PrecisionOverflowError("Value exceeds precision bound")
        scaled = _CONTEXT.multiply(Decimal(cents), _CENT_SCALE)
        return cls(scaled.quantize(_CENT_SCALE, context=_CONTEXT), 2)

    @classmethod
    def from_decimal(cls, d: Decimal, precision: int) -> CurrencyAmount:
        """Wrap an already-parsed Decimal, e.g. a NUMERIC(38,12) column value."""
        if not isinstance(d, Decimal):
            raise TypeError("value must be a Decimal")
        if not d.is_finite():
            raise PrecisionOverflowError("Non-finite numeric value")
        return cls(d, precision)

    @classmethod
    def zero(cls, precision: int = 2) -> CurrencyAmount:
        """Genuine zero at ``precision``; structurally distinct from MISSING."""
        _validate_precision(precision)
        return cls(Decimal((0, (0,), -precision)), precision)

    @classmethod
    def missing(cls) -> CurrencyAmount:
        """The missing-data sentinel; never a coerced zero."""
        return CurrencyAmount.MISSING

    @classmethod
    def from_wire(cls, token: object, precision: int = 2) -> CurrencyAmount:
        """Rehydrate a wire token, re-running full :meth:`from_str` validation."""
        if not isinstance(token, str):
            # JSON numbers, booleans and null are refused outright: parsing them as
            # numerics reintroduces float drift at the boundary (CWE-502).
            raise DomainError(
                message="Wire numeric values must be JSON strings",
                code="INVALID_DECIMAL_LITERAL",
            )
        return cls.from_str(token, precision)

    def to_decimal_str(self) -> str:
        """Canonical wire token: fixed-point string, never a JSON number."""
        if self.is_missing:
            # Absence is carried by to_dict()'s "missing" flag, not a numeric stand-in.
            return ""
        return format(self.value, "f")

    def to_dict(self) -> dict[str, Any]:
        """API projection: stringified amount, precision, display and variance."""
        if self.is_missing:
            # display is the fixed literal constant, never derived from report content.
            return {"missing": True, "display": EM_DASH}
        return {
            "value": self.to_decimal_str(),
            "precision": self.precision,
            "missing": False,
            "display": self.to_accounting_str(),
            "variance": format(self.residue, "f"),
        }

    def add(self, other: CurrencyAmount) -> CurrencyAmount:
        """Full-precision sum, deliberately unrounded so variance accumulates honestly.

        A missing operand propagates the sentinel instead of contributing zero; the
        calling use case owns recording the missing-data event in report metadata.
        """
        if self.is_missing or other.is_missing:
            return CurrencyAmount.MISSING
        return CurrencyAmount(
            _CONTEXT.add(self.value, other.value),
            max(self.precision, other.precision),
        )

    def negate(self) -> CurrencyAmount:
        """Sign-reversed copy; sign is never normalized away anywhere in this type."""
        if self.is_missing:
            return CurrencyAmount.MISSING
        return self._with_value(self.value.copy_negate())

    def abs(self) -> CurrencyAmount:
        """Magnitude copy."""
        if self.is_missing:
            return CurrencyAmount.MISSING
        return self._with_value(self.value.copy_abs())

    def scale(
        self,
        precision: int | None = None,
        rounding: str = "ROUND_HALF_EVEN",
    ) -> CurrencyAmount:
        """Quantize to ``precision`` dp and record the resulting rounding residue.

        Accumulation loops far beyond 100k additions should call this periodically to
        bound the internal scale of a running total.
        """
        if self.is_missing:
            return CurrencyAmount.MISSING
        mode = _ROUNDING_MODES.get(rounding) if isinstance(rounding, str) else None
        if mode is None:
            # Static message: caller-supplied configuration is not echoed (CWE-209).
            raise PrecisionOverflowError("Invalid rounding mode")
        dp = self.precision if precision is None else precision
        _validate_precision(dp)
        try:
            quantized = self.value.quantize(
                _scale_exponent(dp), rounding=mode, context=_CONTEXT
            )
        except decimal.InvalidOperation as exc:
            raise PrecisionOverflowError("Value exceeds precision bound") from exc
        return CurrencyAmount(
            quantized,
            dp,
            False,
            residue=_CONTEXT.subtract(quantized, self.value),
        )

    def accumulated_variance(self) -> Decimal:
        """Per-figure rounding residue (``scaled - unscaled``) for the footer total."""
        return self.residue

    def to_accounting_str(self) -> str:
        """Grouped rendering with negatives in accounting parentheses, e.g. ``($1,234.56)``."""
        if self.is_missing:
            return EM_DASH
        quantized = self._for_display()
        body = _grouped_digits(quantized)
        if quantized.is_zero():
            # Genuine zero carries neither sign nor currency token.
            return body
        return f"(${body})" if quantized.is_signed() else f"${body}"

    def to_display_str(self, negative_convention: str = "parentheses") -> str:
        """Locale-independent display string; negatives per the chosen convention."""
        if self.is_missing:
            return EM_DASH
        if negative_convention not in _NEGATIVE_CONVENTIONS:
            raise PrecisionOverflowError("Invalid negative convention")
        if negative_convention == "minus":
            quantized = self._for_display()
            body = _grouped_digits(quantized)
            prefix = "-" if quantized.is_signed() and not quantized.is_zero() else ""
            return f"{prefix}{body}"
        return self.to_accounting_str()

    def __eq__(self, other: object) -> bool:
        """Value equality on (value, precision); MISSING is never value-equal."""
        if not isinstance(other, CurrencyAmount):
            return NotImplemented
        return self._identity_key() == other._identity_key()

    def __lt__(self, other: object) -> bool:
        """Total order for deterministic sort tie-breaks; MISSING sorts last."""
        if not isinstance(other, CurrencyAmount):
            return NotImplemented
        return self._sort_key() < other._sort_key()

    def __hash__(self) -> int:
        """Hash on the string projection so digests match across processes."""
        return hash(self._identity_key())

    def _with_value(self, value: Decimal) -> CurrencyAmount:
        return CurrencyAmount(value, self.precision, False, self.residue)

    def _for_display(self) -> Decimal:
        return self.value.quantize(
            _scale_exponent(self.precision),
            rounding=decimal.ROUND_HALF_EVEN,
            context=_CONTEXT,
        )

    def _identity_key(self) -> tuple:
        if self.is_missing:
            return ("missing",)
        return ("value", format(self.value.normalize(_CONTEXT), "f"), self.precision)

    def _sort_key(self) -> tuple:
        if self.is_missing:
            return (1, Decimal(0))
        return (0, self.value)

# Class-level singleton: assignment to the class is unaffected by slots=True, which
# constrains instances only. Its key is ("missing",), so MISSING != zero() by structure.
CurrencyAmount.MISSING = CurrencyAmount(Decimal(0), 2, True)


def _validate_precision(precision: int) -> None:
    """Reject non-integer or out-of-bound decimal-place counts."""
    if isinstance(precision, bool) or not isinstance(precision, int):
        raise TypeError("precision must be an integer")
    if not 0 <= precision <= _MAX_DP:
        raise PrecisionOverflowError("Precision exceeds allowed decimal places")


def _scale_exponent(dp: int) -> Decimal:
    """Exact 10**-dp quantization token for the shared context."""
    return Decimal(1).scaleb(-dp, _CONTEXT)


def _grouped_thousands(int_digits: str) -> str:
    """Insert ASCII thousands separators without consulting locale settings."""
    groups: list[str] = []
    while len(int_digits) > 3:
        groups.append(int_digits[-3:])
        int_digits = int_digits[:-3]
    groups.append(int_digits)
    return ",".join(reversed(groups))


def _grouped_digits(value: Decimal) -> str:
    """Absolute fixed-point digits with grouping, e.g. ``1,234.56``."""
    digits = format(value.copy_abs(), "f")
    int_part, _, frac = digits.partition(".")
    return f"{_grouped_thousands(int_part)}.{frac}" if frac else _grouped_thousands(int_part)
