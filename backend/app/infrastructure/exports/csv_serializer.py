"""Streaming CSV export adapter (in-process; no external service dependency).

Because this path holds no outbound call, it stays available when the PDF/signature
service is degraded and serves as the mandated CSV fallback (sections 3.4, 6.8).

Wire preconditions owned by the consuming HTTP adapter, not by this module: it must
send ``Content-Disposition: attachment; filename=...`` and
``X-Content-Type-Options: nosniff`` alongside :attr:`CsvSerializer.content_type`.

Byte framing contract (so a sealing digest and the stream always agree): an optional
single UTF-8 BOM, then the header row, then one data row per input row, with
``line_terminator`` after *every* row including the last. Output is deterministic:
identical rows and columns produce identical bytes — no timestamps, randomness or
re-ordering is introduced here (provenance belongs in the artifact footer).
"""

from __future__ import annotations

import csv
import io
import os
import threading
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Iterator, Literal, Mapping, Sequence

from app.domain.value_objects.currency_amount import EM_DASH, CurrencyAmount
from app.domain.value_objects.export_format import ExportFormat

__all__ = [
    "CsvSerializer",
    "ExportColumn",
    "ExportTooLargeError",
    "Row",
]

_UTF8_BOM = b"\xef\xbb\xbf"
_COLUMN_KINDS: tuple[str, ...] = ("text", "currency", "rate", "date")
_ALIGNMENTS: tuple[str, ...] = ("left", "right")
_NEGATIVE_CONVENTIONS: frozenset[str] = frozenset({"parentheses", "minus"})
_LINE_TERMINATORS: tuple[str, ...] = ("\r\n", "\n")

# Per-worker memory ceiling (section 7.3); overridable per deployment so ops can
# tighten it during close-cycle peaks without a redeploy.
_DEFAULT_MAX_BYTES = 512 * 1024 * 1024
_ENV_MAX_BYTES_KEY = "CSV_EXPORT_MAX_BYTES"

# Leading glyphs a spreadsheet would evaluate as a formula (CWE-1236).
_FORMULA_LEAD_CHARS = frozenset("=+@\t\r\n")
_FORMULA_OPERATOR_CHARS = frozenset("+-*@")
_DEFAULT_NUMERIC_PRECISION: dict[str, int] = {"currency": 2, "rate": 4}

# Read-model row keyed by ExportColumn.key, hydrated by the repository/artifact loader.
Row = Mapping[str, object]


def _resolve_max_bytes() -> int:
    """Read the deployment-configured streaming cap once, at import."""
    raw = os.environ.get(_ENV_MAX_BYTES_KEY)
    if raw is None:
        return _DEFAULT_MAX_BYTES
    try:
        parsed = int(raw)
    except ValueError:
        return _DEFAULT_MAX_BYTES
    return parsed if parsed > 0 else _DEFAULT_MAX_BYTES


# Resolved a single time: re-reading per stream would let mid-process environment
# mutation change emitted byte counts, breaking reproducibility.
_MAX_BYTES = _resolve_max_bytes()


class ExportTooLargeError(Exception):
    """Stream exceeded ``max_bytes``; fails loud instead of truncating.

    A silently truncated financial export is worse than a failed one (section 7.3,
    SOX change control). Stands in for the infrastructure-exception taxonomy member,
    whose base module sits outside this adapter's import contract; the exposed message
    is static — no byte totals, row counts, entity names or periods leak to the client.
    """

    code = "EXPORT_TOO_LARGE"

    def __init__(self, message: str = "Report exceeds maximum export size.") -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True, slots=True)
class ExportColumn:
    """One output column: row key, on-screen label, rendering kind and precision."""

    key: str
    header: str
    kind: Literal["text", "currency", "rate", "date"]
    precision: int | None = None
    align: Literal["left", "right"] = "left"

    def __post_init__(self) -> None:
        """Runtime-verify the closed value sets; type hints are not enforced."""
        if not isinstance(self.key, str) or not self.key:
            raise ValueError("column key must be a non-empty string")
        if not isinstance(self.header, str) or not self.header:
            raise ValueError("column header must be a non-empty string")
        if self.kind not in _COLUMN_KINDS:
            raise ValueError("column kind must be one of text, currency, rate, date")
        if self.align not in _ALIGNMENTS:
            raise ValueError("column align must be left or right")
        if self.precision is not None and (
            isinstance(self.precision, bool)
            or not isinstance(self.precision, int)
            or not 0 <= self.precision <= 8
        ):
            raise ValueError("column precision must be an integer between 0 and 8")


class CsvSerializer:
    """Renders an assembled row stream as RFC 4180 CSV bytes, one row at a time.

    Numeric formatting is delegated to :class:`CurrencyAmount`, so the fixed-point,
    single-rounding-authority guarantee is inherited rather than re-implemented here.
    """

    def __init__(
        self,
        *,
        columns: Sequence[ExportColumn],
        negative_convention: Literal["parentheses", "minus"] = "parentheses",
        missing_token: str = EM_DASH,
        bom: bool = True,
        line_terminator: str = "\r\n",
        max_bytes: int | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Bind column metadata and the export's formatting/framing policy."""
        self._columns = tuple(columns)
        if not self._columns:
            raise ValueError("at least one export column is required")
        if negative_convention not in _NEGATIVE_CONVENTIONS:
            raise ValueError("negative convention must be parentheses or minus")
        if line_terminator not in _LINE_TERMINATORS:
            raise ValueError("line terminator must be CRLF or LF")
        self.negative_convention = negative_convention
        # Never blank, never zero: absence stays distinguishable (section 7).
        self._missing_token = missing_token or EM_DASH
        self._bom = bom
        self._line_terminator = line_terminator
        self._max_bytes = _MAX_BYTES if max_bytes is None else max_bytes
        self._cancel_event = cancel_event

    @property
    def content_type(self) -> str:
        """Authoritative response Content-Type, sourced from the format fact table."""
        return ExportFormat.CSV.mime_type

    @property
    def needs_bom(self) -> bool:
        """Whether the byte stream is BOM-prefixed (Excel UTF-8 compatibility)."""
        return bool(self._bom and ExportFormat.CSV.needs_bom)

    @property
    def max_bytes(self) -> int:
        """Streaming ceiling enforced before each chunk leaves the generator."""
        return self._max_bytes

    def header_row(self) -> list[str]:
        """Header labels, in column order — the on-screen parity contract."""
        return [column.header for column in self._columns]

    def stream(self, rows_iter: Iterator[Row]) -> Iterator[bytes]:
        """Yield BOM, header row, then one encoded chunk per row (constant memory).

        The size ceiling is checked *before* yielding, so an oversized row's bytes
        never reach the wire; a cancellation event stops the stream cleanly so the
        caller can discard the partial response.
        """
        written = 0
        if self.needs_bom:
            # Raw bytes, outside the text writer: the BOM appears exactly once.
            yield _UTF8_BOM
        chunk = self._encode_row(self.header_row())
        written += len(chunk)
        self._check_capacity(written)
        yield chunk

        for row in rows_iter:
            if self._cancel_event is not None and self._cancel_event.is_set():
                return
            cells = [
                self._render_cell(_cell_value(row, column.key), column)
                for column in self._columns
            ]
            chunk = self._encode_row(cells)
            written += len(chunk)
            self._check_capacity(written)
            yield chunk

    def _check_capacity(self, written: int) -> None:
        """Refuse the stream once the accumulated size passes the configured cap."""
        if written > self._max_bytes:
            raise ExportTooLargeError()

    def _encode_row(self, cells: Sequence[str]) -> bytes:
        """Encode one row via stdlib csv so RFC 4180 quoting is never hand-rolled."""
        buffer = io.StringIO()
        writer = csv.writer(
            buffer,
            lineterminator=self._line_terminator,
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writerow(list(cells))
        return buffer.getvalue().encode("utf-8")

    def _render_cell(self, value: object, column: ExportColumn) -> str:
        """Project one domain value onto its CSV field string."""
        if value is None:
            return self._missing_token
        if isinstance(value, CurrencyAmount) and value.is_missing:
            return self._missing_token

        if column.kind in ("currency", "rate"):
            rendered = self._render_numeric(value, column)
        elif column.kind == "date":
            rendered = self._render_date(value)
        else:
            rendered = self._render_text(value)

        # Guard the fully rendered string, and only non-numeric kinds, so legitimate
        # "($1,234.56)" / "-1,234.56" accounting renderings survive untouched.
        if column.kind in ("text", "date"):
            return _defuse_formula(rendered)
        return rendered

    def _render_numeric(self, value: object, column: ExportColumn) -> str:
        """Format a fixed-point amount; the value object owns all rounding."""
        precision = self._numeric_precision(column)
        if isinstance(value, CurrencyAmount):
            amount = (
                value
                if value.precision == precision
                # Re-scale display only: no rounding decision is made here, the VO's
                # display path quantizes with the shared banker's-rounding context.
                else CurrencyAmount.from_decimal(value.value, precision)
            )
            return amount.to_display_str(self.negative_convention)
        if isinstance(value, Decimal):
            return CurrencyAmount.from_decimal(
                value, precision
            ).to_display_str(self.negative_convention)
        if isinstance(value, str):
            return CurrencyAmount.from_str(
                value, precision
            ).to_display_str(self.negative_convention)
        # IEEE-754 floats and ints are architectural violations at this boundary; they
        # are refused, never coerced via str() (sections 2.2, 12.5).
        raise TypeError("numeric export cells must be fixed-point values")

    def _render_date(self, value: object) -> str:
        """Emit ISO-8601 instants or fiscal labels exactly as supplied (section 2.4)."""
        if isinstance(value, str):
            return value
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        raise TypeError("date export cells must be ISO strings or date/datetime values")

    def _render_text(self, value: object) -> str:
        """Pass text through unchanged so Unicode names survive end-to-end."""
        if isinstance(value, str):
            return value
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, (Decimal, CurrencyAmount)):
            raise TypeError("numeric value supplied for a text export column")
        return str(value)

    def _numeric_precision(self, column: ExportColumn) -> int:
        """Resolve the display scale for a numeric column."""
        if column.precision is not None:
            return column.precision
        return _DEFAULT_NUMERIC_PRECISION[column.kind]


def _cell_value(row: Row, key: str) -> Any:
    """Fetch one cell from a read-model row mapping."""
    try:
        return row.get(key)
    except AttributeError as exc:
        raise TypeError("export rows must be mappings keyed by column key") from exc


def _defuse_formula(rendered: str) -> str:
    """Neutralize spreadsheet formula leads (CWE-1236) on the rendered field.

    The ``'`` is prepended to the field *value* before ``csv.writer`` sees it, so the
    emitted field is quoted (``"'=cmd..."``) and every parser shows literal text.
    A hyphen is prefixed only for the ``-<digit><operator>`` shape; blanket-prefixing
    every hyphen would corrupt legitimate hyphenated names.
    """
    if not rendered:
        return rendered
    lead = rendered[0]
    if lead in _FORMULA_LEAD_CHARS:
        return "'" + rendered
    if (
        lead == "-"
        and len(rendered) > 2
        and rendered[1].isdigit()
        and rendered[2] in _FORMULA_OPERATOR_CHARS
    ):
        return "'" + rendered
    return rendered
