"""Frozen per-document precision semantics (sections 2.2, 9).

Precision is configuration-as-data, but a report document must apply it
uniformly across every figure (section 7). Exactly one immutable instance is
bound per document via :meth:`PrecisionConfig.for_report`, so an admin editing
the global default mid-generation cannot alter an in-flight artifact
(determinism, section 5). Values are ``Decimal``-scaled only; no IEEE-754.
"""

from __future__ import annotations

import decimal
from dataclasses import dataclass, field
from typing import Literal, Mapping

from app.domain.errors import PrecisionOverflowError

__all__ = ["PrecisionConfig"]

# Upper bound doubles as a resource guard: an unbounded dp would allocate a
# proportional quantizer per row and has no accounting meaning (section 5.3).
_MAX_DP = 8

# Allowlist, never attribute lookup on the decimal module: a crafted mode
# string must produce a domain error, not reach module internals.
_ROUNDING_MAP: dict[str, int] = {
    "ROUND_HALF_EVEN": decimal.ROUND_HALF_EVEN,
    "ROUND_HALF_UP": decimal.ROUND_HALF_UP,
    "ROUND_DOWN": decimal.ROUND_DOWN,
    "ROUND_CEILING": decimal.ROUND_CEILING,
    "ROUND_FLOOR": decimal.ROUND_FLOOR,
}

_NEGATIVE_CONVENTIONS: frozenset[str] = frozenset({"parentheses", "minus"})

_FIELDS: frozenset[str] = frozenset(
    {"currency_dp", "rate_dp", "rounding", "negative_convention"}
)

_DP_FIELDS: tuple[str, ...] = ("currency_dp", "rate_dp")

_TOKEN_FIELDS: tuple[str, ...] = ("rounding", "negative_convention")

_Kinds = Literal["currency", "rate"]

def _quantizer_for(dp: int) -> decimal.Decimal:
    """Build the fixed-point quantizer for ``dp`` decimal places."""
    return decimal.Decimal(1).scaleb(-dp)

@dataclass(frozen=True, slots=True)
class PrecisionConfig:
    """Immutable precision standard for a single report document."""

    currency_dp: int = 2
    rate_dp: int = 4
    rounding: Literal[
        "ROUND_HALF_EVEN",
        "ROUND_HALF_UP",
        "ROUND_DOWN",
        "ROUND_CEILING",
        "ROUND_FLOOR",
    ] = "ROUND_HALF_EVEN"
    negative_convention: Literal["parentheses", "minus"] = "parentheses"

    # Precomputed so per-row scaling allocates nothing on the aggregation hot
    # path; excluded from equality/repr, which stay over the four semantic
    # fields only.
    _currency_quantizer: decimal.Decimal = field(init=False, repr=False, compare=False)
    _rate_quantizer: decimal.Decimal = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Enforce every invariant at construction; invalid configs cannot exist."""
        # Allowlists first: a malformed token must be rejected before it can
        # reach canonical_key() and threaten delimiter-collision-freedom.
        if self.rounding not in _ROUNDING_MAP:
            raise PrecisionOverflowError(
                "Unsupported rounding mode",
                {"field": "rounding", "allowed": sorted(_ROUNDING_MAP)},
            )
        if self.negative_convention not in _NEGATIVE_CONVENTIONS:
            raise PrecisionOverflowError(
                "Unsupported negative convention",
                {"field": "negative_convention", "allowed": sorted(_NEGATIVE_CONVENTIONS)},
            )
        for name, dp in (("currency_dp", self.currency_dp), ("rate_dp", self.rate_dp)):
            # bool is an int subclass: True must not silently become dp=1.
            if type(dp) is not int:
                raise PrecisionOverflowError(
                    "Integer decimal places required",
                    {"field": name, "expected_type": "int"},
                )
            if dp < 0 or dp > _MAX_DP:
                # A negative dp would build a degenerate quantizer and silently
                # drop every decimal place from the report.
                raise PrecisionOverflowError(
                    "Decimal places out of bounds",
                    {"field": name, "dp": dp, "min_dp": 0, "max_dp": _MAX_DP},
                )
        # Only legal write path on a frozen dataclass, and only inside
        # construction, before the instance escapes to any caller.
        object.__setattr__(self, "_currency_quantizer", _quantizer_for(self.currency_dp))
        object.__setattr__(self, "_rate_quantizer", _quantizer_for(self.rate_dp))

    @classmethod
    def DEFAULT(cls) -> PrecisionConfig:
        """Jurisdictional standard: 2/4 dp, banker's rounding, parentheses."""
        return cls()

    @classmethod
    def for_report(cls) -> PrecisionConfig:
        """Bind one instance per document; the engine calls this once, never per row."""
        return cls.DEFAULT()

    def validate_precision(self, value_dp: int) -> None:
        """Reject a figure whose own precision exceeds the document's ``rate_dp``."""
        if type(value_dp) is not int:
            raise PrecisionOverflowError(
                "Integer decimal places required",
                {"field": "value_dp", "expected_type": "int"},
            )
        if value_dp < 0 or value_dp > self.rate_dp:
            raise PrecisionOverflowError(
                "Value precision exceeds configured maximum",
                {"value_dp": value_dp, "max_dp": self.rate_dp},
            )

    def rounding_mode(self) -> int:
        """Map the configured mode to its ``decimal`` constant via the allowlist."""
        mode = _ROUNDING_MAP.get(self.rounding)
        if mode is None:
            raise PrecisionOverflowError(
                "Unsupported rounding mode",
                {"field": "rounding", "allowed": sorted(_ROUNDING_MAP)},
            )
        return mode

    def quantizer(self, kind: _Kinds) -> decimal.Decimal:
        """Return the precomputed quantizer for ``currency`` or ``rate`` figures."""
        quantizer = {
            "currency": self._currency_quantizer,
            "rate": self._rate_quantizer,
        }.get(kind)
        if quantizer is None:
            raise PrecisionOverflowError(
                "Unknown precision kind",
                {"field": "kind", "allowed": ["currency", "rate"]},
            )
        return quantizer

    def canonical_key(self) -> str:
        """Identity component for ``parameter_hash``; a precision change reseals the artifact.

        ``/`` is collision-free because no allowlisted token contains it.
        """
        return (
            f"{self.currency_dp}/{self.rate_dp}"
            f"/{self.rounding}/{self.negative_convention}"
        )

    def to_dict(self) -> dict[str, object]:
        """Persisted ``precision_config`` JSONB / ``report_metadata`` projection."""
        return {
            "currency_dp": self.currency_dp,
            "rate_dp": self.rate_dp,
            "rounding": self.rounding,
            "negative_convention": self.negative_convention,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PrecisionConfig:
        """Reconstitute from persisted JSONB; repository reconstitution only.

        Not an HTTP input path: request bodies construct the VO through the
        normal constructor so API validation and these invariants stay identical.
        """
        unexpected = sorted(set(data) - _FIELDS)
        if unexpected:
            raise PrecisionOverflowError(
                "Unexpected precision_config keys", {"unexpected": unexpected}
            )
        missing = sorted(_FIELDS - set(data))
        if missing:
            raise PrecisionOverflowError(
                "Missing precision_config keys", {"missing": missing}
            )
        for name in _DP_FIELDS:
            if type(data[name]) is not int:
                raise PrecisionOverflowError(
                    "Integer decimal places required",
                    {"field": name, "expected_type": "int"},
                )
        for name in _TOKEN_FIELDS:
            if type(data[name]) is not str:
                raise PrecisionOverflowError(
                    "Precision token must be a string",
                    {"field": name, "expected_type": "str"},
                )
        # Always through __init__ so __post_init__ re-validates DB-fed data.
        return cls(
            currency_dp=data["currency_dp"],  # type: ignore[arg-type]
            rate_dp=data["rate_dp"],  # type: ignore[arg-type]
            rounding=data["rounding"],  # type: ignore[arg-type]
            negative_convention=data["negative_convention"],  # type: ignore[arg-type]
        )
