"""Streaming XLSX export adapter (in-process; no external service dependency).

Carries the CSV adapter's column ordering, headers and accounting conventions into a
real workbook (section 6.8), the difference being *typed* numeric cells: a finance
consumer can sort and ``SUM`` them without re-typing strings. Because this path holds
no outbound call it stays available when the PDF/signature service is degraded and
serves as the mandated XLSX fallback (sections 3.4, 6.8).

Framework isolation (section 3.1): this is the only module permitted to import
``openpyxl``, and therefore the mechanical enforcement point for the fixed-point
invariant (sections 2.2, 12.5). The domain holds no floats to begin with, so the
``float`` refusal in :meth:`XlsxSerializer._cell_for` is defense in depth -- it stops
an upstream mapping bug before it reaches a board-consumed artifact.

Wire preconditions owned by the consuming HTTP adapter, not by this module: it must
send ``Content-Disposition: attachment; filename=...`` and
``X-Content-Type-Options: nosniff`` alongside :attr:`XlsxSerializer.content_type`.

Determinism (section 2.4): identical rows and columns produce identical *logical*
content -- cell values, number formats and ``properties.created``. Raw zip bytes are
not asserted equal, because entry ordering and compression are openpyxl internals.
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Iterator, Literal, Mapping, Sequence

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter

from app.domain.errors import InfrastructureError, PrecisionOverflowError
from app.domain.value_objects.currency_amount import EM_DASH, CurrencyAmount
from app.domain.value_objects.export_format import ExportFormat
from app.domain.value_objects.precision_config import PrecisionConfig

__all__ = [
    "ExportTooLargeError",
    "Row",
    "XlsxColumn",
    "XlsxSerializer",
]

_COLUMN_KINDS: tuple[str, ...] = ("text", "currency", "rate", "date")
_NEGATIVE_CONVENTIONS: frozenset[str] = frozenset({"parentheses", "minus"})

# Per-worker memory ceiling (section 7.3).
_DEFAULT_MAX_BYTES = 512 * 1024 * 1024
_DEFAULT_CHUNK_SIZE = 256 * 1024
# Past this many buffered bytes the spool rolls to disk, keeping process RSS inside
# the worker budget while openpyxl finalizes the zip central directory.
_SPOOL_MEMORY_LIMIT = 64 * 1024 * 1024
_TMPDIR_ENV_KEY = "FINREP_TMPDIR"

# Excel's own ceilings, applied as operational guards rather than as the sheet's
# purpose: a wider shape signals misconfiguration or a hostile parameter set.
_MAX_COLUMNS = 500
_MAX_FORMAT_LENGTH = 255
_MIN_WIDTH = 4
_MAX_WIDTH = 255
_MAX_COLUMN_PRECISION = 6

# Opaque identifiers only; never an entity name or jurisdiction, which would surface
# in browser downloads and proxy logs alongside the traversal risk (CWE-22, CWE-200).
_REPORT_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Leading glyphs a spreadsheet evaluates as a formula (CWE-1236).
_FORMULA_LEAD_CHARS = frozenset("=+@\t\r\n")
_FORMULA_OPERATOR_CHARS = frozenset("+-*@")

# Retrieval or execution vectors that must never appear in an exported literal.
_FORMULA_BODY_RE = re.compile(r"(?i)(?:HYPERLINK\s*\(|RTD\s*\(|WEBSERVICE\s*\(|MSOXMLMF)")
# External workbook links reach out to the referenced host the moment the file opens.
_EXTERNAL_REF_RE = re.compile(r"\[(?:https?|file|smb)://", re.IGNORECASE)

# A worksheet row's share of the zip stream is compressed and heavily templated, so the
# uncompressed-character estimate is compared against this multiple of the cap. Final
# accounting is exact, against the spooled file's own length (see ``stream``).
_ROW_SIZE_PROBE_CHARS = 48
_CAP_CHECK_ROW_INTERVAL = 512

# OOXML docProps identity: an application-level constant, never the generating user.
_APP_STAMP = "FinancialReportApp"

# Read-model row keyed by XlsxColumn.key, hydrated by the repository/artifact loader
# after row-level-security predicates have already been applied (section 5.2).
Row = Mapping[str, object]

def _resolve_tmp_dir() -> str | None:
    """Return the configured export scratch directory, rejecting a shared one.

    ``None`` means "system temp". Financial bytes must not land in a world-readable
    directory, so a permissive ``FINREP_TMPDIR`` fails closed at first use.
    """
    configured = os.environ.get(_TMPDIR_ENV_KEY)
    if not configured:
        return None
    mode = os.stat(configured).st_mode
    if mode & 0o077:
        raise ValueError("configured export temp directory must not be group/world accessible")
    return configured

class ExportTooLargeError(InfrastructureError):
    """Stream exceeded ``max_bytes``; fails loud instead of truncating.

    A silently truncated financial export is worse than a failed one (section 7.3,
    SOX change control). The message is static -- no byte totals, row counts, entity
    names or periods leak to the client; context carries opaque ids only.
    """

    code = "EXPORT_TOO_LARGE"

    def __init__(
        self,
        message: str = "Report exceeds maximum export size.",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, self.code, context, retryable=False)

@dataclass(frozen=True, slots=True)
class XlsxColumn:
    """One output column: row key, on-screen label, cell kind, format and width."""

    key: str
    header: str
    kind: Literal["text", "currency", "rate", "date"]
    precision: int | None = None
    width: int | None = None

    def __post_init__(self) -> None:
        """Runtime-verify the closed value sets; type hints are not enforced."""
        if not isinstance(self.key, str) or not self.key:
            raise ValueError("column key must be a non-empty string")
        if not isinstance(self.header, str) or not self.header:
            raise ValueError("column header must be a non-empty string")
        if self.kind not in _COLUMN_KINDS:
            raise ValueError("column kind must be one of text, currency, rate, date")
        if self.precision is not None and (
            isinstance(self.precision, bool)
            or not isinstance(self.precision, int)
            or not 0 <= self.precision <= _MAX_COLUMN_PRECISION
        ):
            raise ValueError("column precision must be an integer between 0 and 6")
        if self.width is not None and (
            isinstance(self.width, bool)
            or not isinstance(self.width, int)
            or not _MIN_WIDTH <= self.width <= _MAX_WIDTH
        ):
            raise ValueError("column width must be an integer between 4 and 255")

class XlsxSerializer:
    """Renders an assembled row stream as an OOXML workbook, one row at a time.

    All configuration is constructor-injected and every number format is resolved once,
    so one instance serves exactly one report document -- the uniform-precision
    guarantee of section 5 -- and holds no mutable state between calls, making it safe
    for concurrent use across worker threads.
    """

    def __init__(
        self,
        *,
        columns: Sequence[XlsxColumn],
        precision: PrecisionConfig,
        report_id: str,
        version: int,
        generated_at_utc: datetime,
        negative_convention: Literal["parentheses", "minus"] | None = None,
        missing_token: str = EM_DASH,
        freeze_header: bool = True,
        freeze_first_column: bool = False,
        empty_state_message: str = "No records match the selected filters.",
        chunk_size: int = _DEFAULT_CHUNK_SIZE,
        max_bytes: int = _DEFAULT_MAX_BYTES,
    ) -> None:
        """Bind column metadata, precision policy and artifact identity."""
        self._columns = tuple(columns)
        if not self._columns or len(self._columns) > _MAX_COLUMNS:
            raise ValueError("column count must be between 1 and 500")
        if not isinstance(precision, PrecisionConfig):
            raise ValueError("precision must be a PrecisionConfig")
        # Allowlist before interpolation: '../x', separators, NUL and shell metachars
        # never reach the emitted filename (CWE-22).
        if not isinstance(report_id, str) or _REPORT_ID_RE.fullmatch(report_id) is None:
            raise ValueError("Invalid report identifier: contains disallowed characters")
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            raise ValueError("artifact version must be a non-negative integer")
        if negative_convention is not None and negative_convention not in _NEGATIVE_CONVENTIONS:
            raise PrecisionOverflowError(
                "Unsupported negative convention",
                {"field": "negative_convention", "allowed": sorted(_NEGATIVE_CONVENTIONS)},
            )
        if not isinstance(missing_token, str) or not missing_token:
            raise ValueError("missing token must be a non-empty string")
        # The sentinel is embedded inside a number format: these characters would
        # terminate its quoted section or split the format into further sections.
        if any(char in missing_token for char in ('"', ";", "\n", "\r", "\x00")):
            raise ValueError("missing token cannot be used in a number format")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk size must be a positive integer")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max bytes must be a positive integer")

        self._precision = precision
        # None defers to the document's own convention: one report, one policy.
        self._negative_convention = negative_convention or precision.negative_convention
        self._missing_token = missing_token
        self._freeze_header = freeze_header
        self._freeze_first_column = freeze_first_column
        self._empty_state_message = empty_state_message
        self._chunk_size = chunk_size
        self._max_bytes = max_bytes
        self._report_id = report_id
        self._version = version
        self._generated_at = _as_naive_utc(generated_at_utc)

        # Resolved once per document: uniform dp across every figure (section 7) and no
        # format construction on the per-row hot path.
        self._formats: dict[str, str] = {
            column.key: self._number_format(column) for column in self._columns
        }
        self._bold = Font(bold=True)

    @property
    def content_type(self) -> str:
        """Authoritative response Content-Type, sourced from the format fact table."""
        return ExportFormat.XLSX.mime_type

    @property
    def file_name(self) -> str:
        """``Content-Disposition`` filename: opaque artifact identity only."""
        name = f"report_{self._report_id}_v{self._version}.{ExportFormat.XLSX.file_extension}"
        return os.path.basename(name)

    @property
    def max_bytes(self) -> int:
        """Streaming ceiling applied during construction and after finalization."""
        return self._max_bytes

    def header_row(self) -> list[str]:
        """Header labels, in column order -- the on-screen parity contract."""
        return [column.header for column in self._columns]

    def stream(self, rows_iter: Iterator[Row]) -> Iterator[bytes]:
        """Yield the workbook in fixed-size blocks, holding one row at a time in RAM.

        Write-only mode keeps just the current row live; the finished workbook lands in
        a spooled temporary file because openpyxl cannot emit an incremental byte stream
        -- the zip central directory is written last. The file is therefore finalized,
        measured against ``max_bytes``, then re-read in ``chunk_size`` blocks. Cleanup is
        unconditional, including on ``GeneratorExit`` from a client disconnect, so a
        long-lived worker never leaks a handle (section 3.4 fault isolation).
        """
        workbook = Workbook(write_only=True)
        worksheet = workbook.create_sheet(title="Report")
        self._configure_sheet(workbook, worksheet)

        spool: tempfile.SpooledTemporaryFile | None = None
        try:
            worksheet.append(self._header_cells(worksheet))

            data_rows = 0
            probe_chars = 0
            for row in rows_iter:
                cells = [
                    self._cell_for(_cell_value(row, column.key), column, worksheet)
                    for column in self._columns
                ]
                worksheet.append(cells)
                data_rows += 1
                probe_chars += sum(len(_probe_text(cell.value)) for cell in cells)
                if data_rows % _CAP_CHECK_ROW_INTERVAL == 0 and (
                    probe_chars * _ROW_SIZE_PROBE_CHARS > self._max_bytes
                ):
                    # Fast-fail before the save below can materialize the whole sheet.
                    raise ExportTooLargeError(context={"report_id": self._report_id})

            if data_rows == 0:
                # Header plus the artifact's own empty-state annotation: absence stays
                # informative and is never a fabricated zero-value row (section 7).
                worksheet.append([self._text_cell(self._empty_state_message, worksheet)])

            spool = tempfile.SpooledTemporaryFile(
                mode="w+b",
                prefix="finrep_export_",
                suffix=".xlsx",
                max_size=_SPOOL_MEMORY_LIMIT,
                dir=_resolve_tmp_dir(),
            )
            workbook.save(spool)

            if spool.tell() > self._max_bytes:
                raise ExportTooLargeError(context={"report_id": self._report_id})

            spool.seek(0)
            while True:
                block = spool.read(self._chunk_size)
                if not block:
                    break
                yield block
        finally:
            # Order matters: closing the workbook lets openpyxl release its write-only
            # buffers before the scratch file disappears, and a failure there must never
            # skip the close that returns the descriptor.
            try:
                workbook.close()
            except Exception:  # cleanup must never be aborted
                pass
            if spool is not None:
                spool.close()

    def _configure_sheet(self, workbook: Workbook, worksheet: Any) -> None:
        """Apply frozen panes, column widths and artifact-pinned metadata.

        Everything here runs before the first ``append``: write-only mode cannot revisit
        a row once it has been emitted.
        """
        if self._freeze_first_column:
            worksheet.freeze_panes = "B2"
        elif self._freeze_header:
            worksheet.freeze_panes = "A2"
        else:
            worksheet.freeze_panes = None

        for index, column in enumerate(self._columns, start=1):
            width = column.width
            if width is None:
                width = max(len(column.header), _MIN_WIDTH)
            worksheet.column_dimensions[get_column_letter(index)].width = width

        # Pinned to the artifact's own generation instant rather than the server clock:
        # repeated exports stay logically stable (section 2.4) and docProps leaks neither
        # host time nor operator identity (data minimization).
        properties = workbook.properties
        properties.created = self._generated_at
        properties.modified = self._generated_at
        properties.creator = _APP_STAMP
        properties.lastModifiedBy = _APP_STAMP
        properties.title = _APP_STAMP
        properties.description = ""
        extended = getattr(workbook, "extended_properties", None)
        if extended is not None:
            # Suppresses the openpyxl library fingerprint in docProps/app.xml.
            extended.application = _APP_STAMP
            extended.appVersion = ""

    def _header_cells(self, worksheet: Any) -> list[WriteOnlyCell]:
        """Build the bold header row; supplied labels still pass the formula guard."""
        return [
            self._text_cell(column.header, worksheet, bold=True)
            for column in self._columns
        ]

    def _text_cell(
        self, text: str, worksheet: Any = None, *, bold: bool = False
    ) -> WriteOnlyCell:
        """Build a forced-string cell, neutralizing spreadsheet formula injection."""
        if "\x00" in text:
            # NUL truncates the XML element, enabling spill into adjacent cells.
            raise ValueError("null byte in exported text")
        if _EXTERNAL_REF_RE.search(text) is not None:
            raise ValueError("External workbook reference rejected")
        if _FORMULA_BODY_RE.search(text) is not None:
            raise ValueError("Formula reference rejected")

        cell = WriteOnlyCell(worksheet, value=None)
        cell.value = text
        # Set after the value: assignment re-infers 'f' from a leading '=', and an
        # explicit 's' is the actual control -- Excel then renders the literal.
        cell.data_type = "s"
        cell.number_format = "@"
        if bold:
            cell.font = self._bold
        return _defuse_formula(cell)

    def _cell_for(self, value: object, column: XlsxColumn, worksheet: Any) -> WriteOnlyCell:
        """Project one domain value onto a typed, formatted write-only cell."""
        # isinstance, not `type(value) is float`: a float subclass must not slip past
        # the fixed-point invariant (sections 2.2, 12.5).
        if isinstance(value, float):
            # Static message: the offending value may itself be confidential figures.
            raise PrecisionOverflowError(
                "Float values cannot be exported", {"field": column.key}
            )

        if value is None or (isinstance(value, CurrencyAmount) and value.is_missing):
            # Never 0, never blank: a text sentinel keeps a downstream SUM() honest.
            return self._text_cell(self._missing_token, worksheet)

        if column.kind in ("currency", "rate"):
            return self._numeric_cell(value, column, worksheet)
        if column.kind == "date":
            return self._date_cell(value, column, worksheet)
        return self._text_cell(_as_text(value), worksheet)

    def _numeric_cell(self, value: object, column: XlsxColumn, worksheet: Any) -> WriteOnlyCell:
        """Write a Decimal/int cell with the document's accounting format.

        Deliberately free of string quoting: a legitimate ``-1234.50`` must stay numeric,
        or sorting and ``SUM()`` in the consumed workbook break.
        """
        raw = value.value if isinstance(value, CurrencyAmount) else value
        if isinstance(raw, bool) or not isinstance(raw, (Decimal, int)):
            raise TypeError("numeric export cells must be fixed-point values")
        if isinstance(raw, int):
            raw = Decimal(raw)

        dp = self._numeric_precision(column)
        if -raw.as_tuple().exponent > dp:
            raise PrecisionOverflowError(
                "Value precision exceeds configured maximum",
                {"field": column.key, "max_dp": dp},
            )

        cell = WriteOnlyCell(worksheet, value=None)
        cell.number_format = self._formats[column.key]
        cell.value = raw
        cell.data_type = "n"
        return cell

    def _date_cell(self, value: object, column: XlsxColumn, worksheet: Any) -> WriteOnlyCell:
        """Emit dates as typed date cells; fiscal labels supplied as text pass through."""
        if isinstance(value, str):
            return self._text_cell(value, worksheet)
        normalized = _as_naive_utc(value) if isinstance(value, datetime) else value
        if not isinstance(normalized, date):
            raise TypeError("date export cells must be ISO strings or date/datetime values")

        cell = WriteOnlyCell(worksheet, value=None)
        # Format before value: openpyxl only binds a typed date cell when the number
        # format is already a date format, otherwise it stores the ISO string.
        cell.number_format = self._formats[column.key]
        cell.value = normalized
        return cell

    def _number_format(self, column: XlsxColumn) -> str:
        """Render this document's numeric-display policy as an Excel format string.

        The policy lives in :class:`PrecisionConfig`; this method only translates it
        into format syntax, so precision is never re-decided at the output boundary.
        """
        if column.kind == "currency":
            grouped = _grouped_format(self._numeric_precision(column))
            if self._negative_convention == "minus":
                number_format = f"{grouped};-{grouped}"
            else:
                number_format = (
                    f'_(* {grouped}_);_(* ({grouped});'
                    f'_(* "{self._missing_token}"_) ;@'
                )
        elif column.kind == "rate":
            number_format = _plain_format(self._numeric_precision(column))
        elif column.kind == "date":
            number_format = "yyyy-mm-dd"
        else:
            number_format = "@"

        if len(number_format) > _MAX_FORMAT_LENGTH:
            raise PrecisionOverflowError(
                "Number format exceeds allowed length", {"field": column.key}
            )
        return number_format

    def _numeric_precision(self, column: XlsxColumn) -> int:
        """Resolve the display scale: per-column override, else the document default."""
        if column.precision is not None:
            return column.precision
        if column.kind == "rate":
            return self._precision.rate_dp
        return self._precision.currency_dp

def _defuse_formula(cell: WriteOnlyCell) -> WriteOnlyCell:
    """Neutralize spreadsheet formula leads on a string cell (CWE-1236).

    Only string cells reach this helper, so accounting renderings and negative numerics
    are unaffected. A hyphen is prefixed only for the ``-<digit><operator>`` shape;
    blanket-prefixing every hyphen would corrupt legitimate hyphenated entity names.
    """
    text = cell.value
    if not isinstance(text, str) or not text:
        return cell
    lead = text[0]
    if lead in _FORMULA_LEAD_CHARS or (
        lead == "-"
        and len(text) > 2
        and text[1].isdigit()
        and text[2] in _FORMULA_OPERATOR_CHARS
    ):
        cell.value = f"'{text}"
        cell.data_type = "s"
    return cell

def _probe_text(value: object) -> str:
    """Size proxy for a cell value; never raises on the non-string kinds."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)

def _cell_value(row: Row, key: str) -> Any:
    """Fetch one cell from a read-model row mapping."""
    try:
        return row.get(key)
    except AttributeError as exc:
        raise TypeError("export rows must be mappings keyed by column key") from exc

def _as_text(value: object) -> str:
    """Project a text cell's value; numerics never masquerade as text labels."""
    if isinstance(value, str):
        return value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (Decimal, CurrencyAmount)):
        raise TypeError("numeric value supplied for a text export column")
    return str(value)

def _as_naive_utc(value: datetime) -> datetime:
    """Normalize an instant to naive UTC, the form OOXML core properties store."""
    if not isinstance(value, datetime):
        raise ValueError("artifact timestamp must be a datetime")
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)

def _grouped_format(dp: int) -> str:
    """Thousands-grouped fixed-point body, e.g. ``#,##0.00``."""
    return f"#,##0{('.' + '0' * dp) if dp else ''}"

def _plain_format(dp: int) -> str:
    """Ungrouped fixed-point body, e.g. ``0.0000`` for rates and ratios."""
    return f"0{('.' + '0' * dp) if dp else ''}"
