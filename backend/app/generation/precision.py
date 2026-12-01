"""Single rounding authority for Module A (sections 2.2, 7).

Applies a document's frozen precision uniformly across every figure and
computes the exact total rounding variance disclosed in the report footer.
Rounding is physically executed only by ``CurrencyAmount.scale``; this module
merely orchestrates it, so every rounding decision in an artifact is traceable
through exactly these two files. Decimal-only, stdlib-only, and silent: no
financial value is ever logged here (section 8.1).
"""

from __future__ import annotations

import decimal
from decimal import Decimal
from typing import Iterable, Sequence

from app.domain.errors import DomainError, PrecisionOverflowError
from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.precision_config import PrecisionConfig

__all__ = ["apply_precision", "apply_precision_rates", "rounding_variance"]

# Resource guard matching the 512 MB worker budget: a runaway upstream
# aggregation must fail closed rather than OOM-kill a generation worker.
_MAX_PRECISION_INPUT = 1_000_000

# Named explicitly so folds never depend on a thread's ambient decimal context
# (determinism, section 2.4); mirrors the context CurrencyAmount uses internally.
_CONTEXT = decimal.Context(prec=38, rounding=decimal.ROUND_HALF_EVEN)


def apply_precision(
    values: Iterable[CurrencyAmount], config: PrecisionConfig
) -> list[CurrencyAmount]:
    """Scale every present currency figure to ``config.currency_dp`` with the
    document's rounding mode.

    Output is index-aligned with the input; MISSING sentinels pass through
    untouched -- never rounded, never coerced to zero.
    """
    return _apply(values, config, "currency")


def apply_precision_rates(
    values: Iterable[CurrencyAmount], config: PrecisionConfig
) -> list[CurrencyAmount]:
    """Scale every present rate/ratio figure to ``config.rate_dp``.

    Same index-alignment and MISSING pass-through contract as
    :func:`apply_precision`.
    """
    return _apply(values, config, "rate")


def rounding_variance(
    unrounded: Sequence[Decimal],
    rounded: Sequence[CurrencyAmount],
    config: PrecisionConfig,
) -> Decimal:
    """Exact total rounding difference for the footer: sum(unrounded) - sum(rounded).

    Computed in exact arithmetic at the unrounded precision, sign-preserved
    (negative means the rounded total exceeds the unrounded one); the result
    carries full precision and is never pre-truncated to the report dp.
    MISSING positions contribute zero to both folds; neither input is mutated.
    """
    _ensure_frozen(config)
    if len(unrounded) != len(rounded):
        raise DomainError(
            message="Variance sequences are not index-aligned",
            code="VARIANCE_ALIGNMENT_MISMATCH",
            context={"unrounded_len": len(unrounded), "rounded_len": len(rounded)},
        )
    exact = Decimal(0)
    scaled = Decimal(0)
    for index, (raw, scaled_amount) in enumerate(zip(unrounded, rounded)):
        if not isinstance(raw, Decimal) or not raw.is_finite():
            raise DomainError(
                message="Variance input must be a finite Decimal",
                code="PRECISION_TYPE_VIOLATION",
                context={"index": index},
            )
        if not isinstance(scaled_amount, CurrencyAmount):
            raise DomainError(
                message="Variance input must be a CurrencyAmount",
                code="PRECISION_TYPE_VIOLATION",
                context={"index": index},
            )
        if scaled_amount.is_missing:
            # Skip the pair on both sides: absence contributes zero exactly
            # twice, so sentinels cannot perturb the variance figure.
            continue
        exact = _CONTEXT.add(exact, raw)
        scaled = _CONTEXT.add(scaled, scaled_amount.value)
    return _CONTEXT.subtract(exact, scaled)


def _apply(
    values: Iterable[CurrencyAmount], config: PrecisionConfig, kind: str
) -> list[CurrencyAmount]:
    """Shared currency/rate scaling engine; fail-fast, single pass, positional."""
    _ensure_frozen(config)
    items = _snapshot(values)
    dp = config.currency_dp if kind == "currency" else config.rate_dp
    result: list[CurrencyAmount] = []
    for index, item in enumerate(items):
        if not isinstance(item, CurrencyAmount):
            # Never duck-type or coerce: a leaked float would inherit binary
            # drift the moment it is converted (CWE-843).
            raise DomainError(
                message="Precision input must be a CurrencyAmount",
                code="PRECISION_TYPE_VIOLATION",
                context={"index": index},
            )
        if item.is_missing:
            result.append(CurrencyAmount.MISSING)
            continue
        # The jurisdictional-standard gate is delegated to the config VO: a
        # figure carrying more dp than the document ceiling raises
        # PrecisionOverflowError before any quantization happens (section 5.3).
        config.validate_precision(_value_dp(item.value))
        result.append(item.scale(dp, config.rounding))
    return result


def _ensure_frozen(config: object) -> None:
    """Reject anything that is not the frozen per-document config snapshot.

    Runs before any element is read so a partially rounded output list is
    never constructed (uniformity invariant, section 7)."""
    if not isinstance(config, PrecisionConfig) or not config.__dataclass_params__.frozen:
        raise DomainError(
            message="Precision configuration is not frozen",
            code="PRECISION_CONFIG_NOT_FROZEN",
        )


def _snapshot(values: Iterable[CurrencyAmount]) -> list[CurrencyAmount]:
    """Materialize the iterable once (generator-safe determinism) with a size cap."""
    items = list(values)
    if len(items) > _MAX_PRECISION_INPUT:
        raise DomainError(
            message="Precision input exceeds element limit",
            code="PRECISION_INPUT_TOO_LARGE",
            context={"limit": _MAX_PRECISION_INPUT},
        )
    return items


def _value_dp(value: Decimal) -> int:
    """Decimal places a value actually carries; positive exponents read as 0."""
    return max(0, -value.as_tuple().exponent)
