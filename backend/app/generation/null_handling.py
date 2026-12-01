"""Missing-data policy for the generation engine (Module A, sections 2.2, 2.4, 7).

Resolves raw amounts into sentinel-preserving cells and assembles the machine-readable
``missing_data_flags[]`` metadata block. Missingness is defined solely by
``CurrencyAmount``'s sentinel: a genuine zero is never missing and a missing cell never
carries an amount, so no value can be silently coerced to zero anywhere downstream.
Flag output is value-sorted and de-duplicated, keeping generation byte-deterministic.
Standard library plus the domain value object only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from app.domain.value_objects.currency_amount import EM_DASH, NA_DISPLAY, CurrencyAmount

__all__ = [
    "CellValue",
    "MissingDataFlag",
    "NullHandlingError",
    "MISSING_DISPLAY",
    "EXPORT_MISSING_DISPLAY",
    "DEFAULT_MAX_FLAGS",
    "resolve_cell",
    "missing_flags",
]

# Re-exported rather than duplicated: one edit to the value object's tokens moves
# every rendering path with it (section 2.2).
MISSING_DISPLAY = EM_DASH
EXPORT_MISSING_DISPLAY = NA_DISPLAY

Reason = Literal["no_source_record", "null_upstream", "outside_snapshot"]

_VALID_REASONS: frozenset[str] = frozenset(
    {"no_source_record", "null_upstream", "outside_snapshot"}
)
_DEFAULT_REASON: str = "no_source_record"

# Coordinates land in DB columns and in the response body; unbounded strings would
# propagate into exports and inflate response size (CWE-770).
_MAX_KEY_LEN = 256
_MAX_ROWS = 500_000
DEFAULT_MAX_FLAGS = 10_000

logger = logging.getLogger(__name__)


class NullHandlingError(ValueError):
    """Raised when a cell or flag violates the missing-data invariants."""

    code: str = "NULL_HANDLING_ERROR"

    def __init__(self, message: str, code: str = "NULL_HANDLING_ERROR") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class CellValue:
    """Assembly-local cell: either an amount or the sentinel, never both, never neither."""

    is_missing: bool
    display: str | None
    amount: CurrencyAmount | None

    def __post_init__(self) -> None:
        """Enforce the missing/amount XOR so a bad construction cannot pass a flag through."""
        if self.is_missing:
            if self.amount is not None or self.display != MISSING_DISPLAY:
                _reject("Missing cell must carry no amount and the canonical display token")
        elif self.amount is None or self.display is not None:
            _reject("Present cell must carry an amount and defer its display to the formatter")

    @property
    def export_display(self) -> str | None:
        """Token for CSV/Excel contexts, where the em-dash is replaced by ASCII."""
        return EXPORT_MISSING_DISPLAY if self.is_missing else None


@dataclass(frozen=True, slots=True)
class MissingDataFlag:
    """Coordinate of one null cell plus why it is null, for report metadata."""

    section_id: str
    row_key: str
    column_key: str
    reason: Reason

    def __post_init__(self) -> None:
        """Validate the coordinate: bounded non-empty strings and an allowlisted reason."""
        for key_name, key_value in (
            ("section_id", self.section_id),
            ("row_key", self.row_key),
            ("column_key", self.column_key),
        ):
            if not isinstance(key_value, str) or not key_value:
                _reject(f"{key_name} must be a non-empty string", "INVALID_MISSING_COORDINATE")
            if len(key_value) > _MAX_KEY_LEN:
                _reject(f"{key_name} exceeds allowed length", "INVALID_MISSING_COORDINATE")
        # An unrecognized-but-present reason fails loudly instead of laundering a
        # crafted discriminator into audit metadata (CWE-20).
        if self.reason not in _VALID_REASONS:
            _reject("Unknown missing-data reason", "INVALID_MISSING_REASON")

    def to_dict(self) -> dict[str, str]:
        """Metadata projection consumed by the report footer and footnote icons."""
        return {
            "section_id": self.section_id,
            "row_key": self.row_key,
            "column_key": self.column_key,
            "reason": self.reason,
        }


def resolve_cell(raw: CurrencyAmount | None) -> CellValue:
    """Resolve one raw amount into a cell, preserving the missing sentinel.

    Missingness is decided by identity against ``None`` and by the sentinel's
    ``is_missing`` attribute only; equality or truthiness would flag ``zero()`` as
    missing and silently erase a real balance.
    """
    if raw is None or raw.is_missing:
        return CellValue(True, MISSING_DISPLAY, None)
    return CellValue(False, None, raw)


def missing_flags(
    rows: Sequence[tuple[str, str, Mapping[str, CellValue]]],
    reason: str | None = None,
    max_flags: int = DEFAULT_MAX_FLAGS,
) -> list[MissingDataFlag]:
    """Collect, de-duplicate and canonically order the null cells in assembled ``rows``.

    Each entry of ``rows`` is a ``(section_id, row_key, {column_key: CellValue})``
    triple produced by report assembly. ``reason`` is the assembly-supplied
    discriminator; ``None`` means unspecified and classifies as ``no_source_record``.
    Every row must already have passed row-level-security filtering at the repository
    boundary: this function performs no authorization of its own and every coordinate
    it emits is treated as disclosed to the requesting principal.
    """
    resolved_reason = _resolve_reason(reason)
    effective_max = _validated_max_flags(max_flags)

    if rows is None:
        _reject("Rows sequence is required", "MISSING_DATA_ROWS_OVERFLOW")
    if len(rows) > _MAX_ROWS:
        # Converts an OOM in the generation worker into an auditable domain error.
        _reject("Row count exceeds missing-data scan bound", "MISSING_DATA_ROWS_OVERFLOW")

    unique: dict[tuple[str, str, str], MissingDataFlag] = {}
    for section_id, row_key, cells in rows:
        if not isinstance(cells, Mapping):
            _reject("Cell mapping is required", "INVALID_MISSING_COORDINATE")
        for column_key, cell in cells.items():
            if not isinstance(cell, CellValue) or not cell.is_missing:
                continue
            flag = MissingDataFlag(section_id, row_key, column_key, resolved_reason)
            # Keyed on the value triple, never on the dataclass hash, so de-duplication
            # cannot silently degrade to identity (CWE-362).
            unique.setdefault(
                (flag.section_id, flag.row_key, flag.column_key), flag
            )
            if len(unique) > effective_max:
                # Overflow raises rather than truncating: a truncated list would hide
                # data-availability gaps from the auditor.
                _reject(
                    "Missing-data flags exceed allowed count",
                    "MISSING_DATA_FLAGS_OVERFLOW",
                )

    # Explicit total order as the last step: output bytes cannot depend on
    # dict-iteration or assembly interleaving order (section 2.4).
    return sorted(unique.values(), key=_flag_sort_key)


def _flag_sort_key(flag: MissingDataFlag) -> tuple[str, str, str]:
    return (flag.section_id, flag.row_key, flag.column_key)


def _resolve_reason(reason: str | None) -> str:
    """Map the assembly discriminator, defaulting only when genuinely unspecified."""
    if reason is None:
        return _DEFAULT_REASON
    if reason not in _VALID_REASONS:
        _reject("Unknown missing-data reason", "INVALID_MISSING_REASON")
    return reason


def _validated_max_flags(max_flags: int) -> int:
    if isinstance(max_flags, bool) or not isinstance(max_flags, int) or max_flags < 0:
        _reject("max_flags must be a non-negative integer", "INVALID_MAX_FLAGS")
    return max_flags


def _reject(message: str, code: str = "NULL_HANDLING_ERROR") -> None:
    """Log an ERROR line carrying only the static message, then raise the domain error."""
    # Messages are always literals: coordinates may double as account identifiers and
    # must not reach the log (CWE-532).
    logger.error("null_handling invariant violation: %s (code=%s)", message, code)
    raise NullHandlingError(message, code)
