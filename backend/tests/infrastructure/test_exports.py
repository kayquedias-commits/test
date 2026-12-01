"""Infrastructure integration tests for the in-process CSV and XLSX export serializers.

Pure serializers: no database, Redis or queue is required, and every artifact is
materialized in memory only. Assertions are made where a consumer observes the file --
raw CSV bytes plus a ``csv.reader`` re-parse, and an ``openpyxl`` read-back of the
workbook -- so a serializer refactor cannot pass by coincidence (sections 6.8, 10).
"""

from __future__ import annotations

import csv
import io
import os
import tempfile
import zipfile
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Iterator

import pytest
from openpyxl import load_workbook

from app.domain.value_objects.currency_amount import EM_DASH, CurrencyAmount
from app.domain.value_objects.export_format import ExportFormat
from app.domain.value_objects.precision_config import PrecisionConfig
from app.infrastructure.exports.csv_serializer import (
    CsvSerializer,
    ExportColumn,
)
from app.infrastructure.exports.csv_serializer import (
    ExportTooLargeError as CsvExportTooLargeError,
)
from app.infrastructure.exports.csv_serializer import (
    _DEFAULT_MAX_BYTES as CSV_DEFAULT_MAX_BYTES,
)
from app.infrastructure.exports.csv_serializer import (
    _ENV_MAX_BYTES_KEY as CSV_MAX_BYTES_ENV_KEY,
)
from app.infrastructure.exports.xlsx_serializer import XlsxColumn
from app.infrastructure.exports.xlsx_serializer import (
    ExportTooLargeError as XlsxExportTooLargeError,
)
from app.infrastructure.exports.xlsx_serializer import XlsxSerializer
from app.infrastructure.exports.xlsx_serializer import (
    _DEFAULT_MAX_BYTES as XLSX_DEFAULT_MAX_BYTES,
)

UTF8_BOM = b"\xef\xbb\xbf"
WORKER_MEMORY_CAP_BYTES = 512 * 1024 * 1024

EXPORT_REPORT_ID = "RPT-EXPORT-0001"
EXPORT_GENERATED_AT = datetime(2024, 6, 30, tzinfo=timezone.utc)

UNICODE_ENTITY_LABEL = "Müller & Söhne — €1,234"
COMMA_QUOTE_TEXT = 'value,"with,commas","and"quotes'
NEWLINE_TEXT = "line1\nline2"
HTML_TEXT = "<img onerror=alert(1) src=x>"
HOMOGLYPH_FORMULA = "\uff1dcmd|'/C calc'!A0"

# The serializer's documented neutralization policy, restated independently here: a
# text field whose lead a spreadsheet would evaluate must arrive apostrophe-escaped
# (CWE-1236). A silent policy change in the adapter breaks these tests on purpose.
FORMULA_LEAD_CHARS = ("=", "+", "@", "\t", "\r", "\n")
FORMULA_OPERATOR_CHARS = ("+", "-", "*", "@")

# Figures and names the fixtures place in the document; a failure path may quote none.
FORBIDDEN_ERROR_FRAGMENTS = (
    "98765",
    "1234.56",
    "Müller",
    "Söhne",
    "($98,765.43)",
    "0.00",
)

COLUMN_KEYS: tuple[str, ...] = (
    "account_name",
    "debit",
    "credit",
    "balance",
    "memo",
    "entity_label",
    "description",
    "notes",
)

COLUMN_HEADERS: tuple[str, ...] = (
    "Account Name",
    "Debit",
    "Credit",
    "Balance",
    "Memo",
    "Entity",
    "Description",
    "Notes",
)

CSV_COLUMNS: tuple[ExportColumn, ...] = (
    ExportColumn(key="account_name", header="Account Name", kind="text"),
    ExportColumn(key="debit", header="Debit", kind="currency"),
    ExportColumn(key="credit", header="Credit", kind="currency"),
    ExportColumn(key="balance", header="Balance", kind="currency"),
    ExportColumn(key="memo", header="Memo", kind="currency"),
    ExportColumn(key="entity_label", header="Entity", kind="text"),
    ExportColumn(key="description", header="Description", kind="text"),
    ExportColumn(key="notes", header="Notes", kind="text"),
)

XLSX_COLUMNS: tuple[XlsxColumn, ...] = (
    XlsxColumn(key="account_name", header="Account Name", kind="text", width=40),
    XlsxColumn(key="debit", header="Debit", kind="currency", width=18),
    XlsxColumn(key="credit", header="Credit", kind="currency", width=18),
    XlsxColumn(key="balance", header="Balance", kind="currency", width=18),
    XlsxColumn(key="memo", header="Memo", kind="currency", width=30),
    XlsxColumn(key="entity_label", header="Entity", kind="text", width=50),
    XlsxColumn(key="description", header="Description", kind="text", width=80),
    XlsxColumn(key="notes", header="Notes", kind="text", width=40),
)

TEXT_KEYS: frozenset[str] = frozenset(
    column.key for column in CSV_COLUMNS if column.kind == "text"
)

Row = dict[str, Any]

# --------------------------------------------------------------------- row builders

def _row(account_name: str, **cells: Any) -> Row:
    """Assemble one read-model row over the full value-object matrix."""
    row: Row = {
        "account_name": account_name,
        "debit": CurrencyAmount.from_str("1234.56", 2),
        "credit": CurrencyAmount.from_str("-98765.43", 2),
        "balance": CurrencyAmount.zero(2),
        "memo": CurrencyAmount.MISSING,
        "entity_label": UNICODE_ENTITY_LABEL,
        "description": "Ordinary narrative text",
        "notes": "Reviewer approved",
    }
    row.update(cells)
    return row

def _sample_rows() -> list[Row]:
    """Rows exercising sign, zero, sentinel, Unicode, separators and markup."""
    return [
        _row("Bank Charges"),
        _row("Vendor Rebates", description=COMMA_QUOTE_TEXT),
        _row("Payroll Taxes", notes=NEWLINE_TEXT),
        _row("Marketing Accrual", notes=HTML_TEXT),
    ]

def _formula_rows() -> list[Row]:
    """Free-text cells whose lead glyph a spreadsheet would evaluate."""
    return [
        _row("Formula Vector A", notes="=SUM(A1:A9)"),
        _row("Formula Vector B", notes="+1,000 units"),
        _row("Formula Vector C", notes="@SUM(A1)"),
        _row("Formula Vector D", notes="-1*2"),
        _row("Formula Vector E", notes="\tTabFirst"),
        _row("Formula Vector F", notes=HOMOGLYPH_FORMULA),
    ]

def _bulk_row(index: int) -> Row:
    """A compact row for streaming and capacity runs."""
    return _row(
        f"Bulk Account {index:06d}",
        entity_label=f"Entity {index % 97}",
        description=f"Narrative line {index}",
        notes="",
    )

def _bulk_rows(count: int) -> Iterator[Row]:
    """Lazily produce ``count`` rows so input consumption stays observable."""
    for index in range(1, count + 1):
        yield _bulk_row(index)

def _csv_serializer(**overrides: Any) -> CsvSerializer:
    kwargs: dict[str, Any] = {"columns": CSV_COLUMNS}
    kwargs.update(overrides)
    return CsvSerializer(**kwargs)

def _xlsx_serializer(**overrides: Any) -> XlsxSerializer:
    kwargs: dict[str, Any] = {
        "columns": XLSX_COLUMNS,
        "precision": PrecisionConfig.for_report(),
        "report_id": EXPORT_REPORT_ID,
        "version": 1,
        "generated_at_utc": EXPORT_GENERATED_AT,
    }
    kwargs.update(overrides)
    return XlsxSerializer(**kwargs)

# ---------------------------------------------------------------------- io helpers

def _collect_csv(serializer: CsvSerializer, rows: list[Row]) -> bytes:
    return b"".join(serializer.stream(iter(rows)))

def _parse_csv(data: bytes) -> list[list[str]]:
    """Re-read an export through ``csv.reader`` after stripping the BOM."""
    body = data[len(UTF8_BOM):] if data.startswith(UTF8_BOM) else data
    return list(csv.reader(io.StringIO(body.decode("utf-8"), newline="")))

def _by_account(rows: list[list[str]]) -> dict[str, list[str]]:
    return {row[0]: row for row in rows}

def _materialize_xlsx(
    serializer: XlsxSerializer, rows: list[Row]
) -> tuple[io.BytesIO, list[bytes]]:
    chunks = list(serializer.stream(iter(rows)))
    buffer = io.BytesIO(b"".join(chunks))
    buffer.seek(0)
    return buffer, chunks

def _open_workbook(buffer: io.BytesIO):
    return load_workbook(io.BytesIO(buffer.getvalue()))

def _rows_by_account(worksheet) -> dict[str, list]:
    rows = list(worksheet.iter_rows())
    return {row[0].value: row for row in rows[1:]}

def _cell_grid(worksheet) -> list[list]:
    return [list(row) for row in worksheet.iter_rows()]

def _unescaped_formula_leads(values: list[str]) -> list[str]:
    """Text cells a spreadsheet would still evaluate, per the pinned policy."""
    offending: list[str] = []
    for value in values:
        if not value or value.startswith("'"):
            continue
        lead = value[0]
        hyphen_armed = (
            lead == "-"
            and len(value) > 2
            and value[1].isdigit()
            and value[2] in FORMULA_OPERATOR_CHARS
        )
        if lead in FORMULA_LEAD_CHARS or hyphen_armed:
            offending.append(value)
    return offending

# ------------------------------------------------------------------------ fixtures

@pytest.fixture
def sample_report_rows() -> list[Row]:
    """The CurrencyAmount/Unicode/separator matrix both serializers must preserve."""
    return _sample_rows()

@pytest.fixture
def csv_serializer() -> CsvSerializer:
    """Default CSV adapter: BOM on, accounting parentheses, em-dash sentinel."""
    return _csv_serializer()

@pytest.fixture
def xlsx_serializer() -> XlsxSerializer:
    """Default XLSX adapter bound to the document's precision standard."""
    return _xlsx_serializer()

@pytest.fixture
def csv_bytes(csv_serializer: CsvSerializer, sample_report_rows: list[Row]) -> bytes:
    """Fully materialized CSV artifact for byte-level assertions."""
    return _collect_csv(csv_serializer, sample_report_rows)

@pytest.fixture
def xlsx_bytes(
    xlsx_serializer: XlsxSerializer, sample_report_rows: list[Row]
) -> io.BytesIO:
    """Streamed XLSX chunks joined into a seekable in-memory file."""
    buffer, _ = _materialize_xlsx(xlsx_serializer, sample_report_rows)
    return buffer

@pytest.fixture
def xlsx_worksheet(xlsx_bytes: io.BytesIO):
    """First worksheet of the read-back workbook, closed after the test."""
    workbook = _open_workbook(xlsx_bytes)
    try:
        yield workbook.worksheets[0]
    finally:
        workbook.close()

# ------------------------------------------------------------------------------ CSV

def test_csv_starts_with_utf8_bom(csv_bytes: bytes, csv_serializer: CsvSerializer) -> None:
    """BOM-prefixed, strictly valid UTF-8, and carrying no other byte-order mark."""
    assert csv_bytes[:3] == UTF8_BOM
    assert csv_bytes[3:].decode("utf-8", errors="strict")
    assert csv_bytes.count(UTF8_BOM) == 1
    for other_bom in (b"\xff\xfe", b"\xfe\xff", b"\x00\xfe", b"\x00\xff"):
        assert not csv_bytes.startswith(other_bom)
    assert csv_serializer.content_type == "text/csv; charset=utf-8"
    assert csv_serializer.content_type == ExportFormat.CSV.mime_type
    assert csv_serializer.needs_bom is True
    assert ExportFormat.CSV.needs_bom is True

def test_csv_headers_match_on_screen_columns(
    csv_bytes: bytes, csv_serializer: CsvSerializer
) -> None:
    """Header row order and labels equal the column definitions (section 6.8)."""
    assert csv_serializer.header_row() == list(COLUMN_HEADERS)
    assert [column.header for column in CSV_COLUMNS] == list(COLUMN_HEADERS)
    assert _parse_csv(csv_bytes)[0] == list(COLUMN_HEADERS)

def test_csv_negative_values_parenthetical(csv_bytes: bytes) -> None:
    """Sign survives as the accounting convention, never an absolute value."""
    row = _by_account(_parse_csv(csv_bytes))["Bank Charges"]
    assert row[2] == "($98,765.43)"
    assert row[1] == "$1,234.56"
    assert row[3] == "0.00"

def test_csv_rfc4180_escaping(csv_bytes: bytes) -> None:
    """Separator/quote/newline fields round-trip byte-exact and row shape holds."""
    parsed = _parse_csv(csv_bytes)
    assert all(len(row) == len(COLUMN_HEADERS) for row in parsed)
    rows = _by_account(parsed)
    assert rows["Vendor Rebates"][6] == COMMA_QUOTE_TEXT
    assert rows["Payroll Taxes"][7] == NEWLINE_TEXT
    assert rows["Bank Charges"][5] == UNICODE_ENTITY_LABEL
    assert '"value,""with,commas"",""and""quotes"' in csv_bytes.decode("utf-8")
    assert '"line1\nline2"' in csv_bytes

def test_csv_unicode_roundtrip_utf8(csv_bytes: bytes) -> None:
    """German/Unicode labels survive encode then decode with no mojibake artifact."""
    decoded = csv_bytes.decode("utf-8")
    label = _by_account(_parse_csv(csv_bytes))["Bank Charges"][5]
    assert label == UNICODE_ENTITY_LABEL
    assert "Müller & Söhne — €1,234" in decoded
    for artifact in ("â‚¬", "Ã¼", "&#x20ac;", "\\u"):
        assert artifact not in decoded

def test_csv_null_sentinel_never_zero_coerced(csv_bytes: bytes) -> None:
    """The MISSING sentinel stays text and stays distinguishable from a real zero."""
    row = _by_account(_parse_csv(csv_bytes))["Bank Charges"]
    assert row[4] == EM_DASH
    assert row[4] not in {"0", "0.00", ""}
    assert row[3] == "0.00"
    assert row[3] != row[4]
    assert CurrencyAmount.MISSING != CurrencyAmount.zero(2)

def test_csv_formula_injection_neutralized() -> None:
    """Formula-armed free text is apostrophe-escaped before it reaches the file."""
    parsed = _parse_csv(_collect_csv(_csv_serializer(), _formula_rows()))
    assert all(len(row) == len(COLUMN_HEADERS) for row in parsed)
    assert [row[7] for row in parsed[1:]] == [
        "'=SUM(A1:A9)",
        "'+1,000 units",
        "'@SUM(A1)",
        "'-1*2",
        "'\tTabFirst",
        HOMOGLYPH_FORMULA,
    ]
    text_cells = [
        value
        for row in parsed[1:]
        for index, value in enumerate(row)
        if COLUMN_KEYS[index] in TEXT_KEYS
    ]
    assert _unescaped_formula_leads(text_cells) == [HOMOGLYPH_FORMULA]

def test_csv_formula_injection_unicode_homoglyph() -> None:
    """A fullwidth homoglyph lead is stored literally, never as an ASCII sigil."""
    row = _by_account(_parse_csv(_collect_csv(_csv_serializer(), _formula_rows())))[
        "Formula Vector F"
    ]
    assert row[7] == HOMOGLYPH_FORMULA
    assert not row[7].startswith(FORMULA_LEAD_CHARS[:3])

def test_csv_formula_injection_survives_reparse() -> None:
    """Escaping lives in the field value, so a compliant reader shows literal text."""
    parsed = _parse_csv(_collect_csv(_csv_serializer(), _formula_rows()))
    notes = [row[7] for row in parsed[1:]]
    assert all(value.startswith("'") for value in notes[:5])
    assert not any(value.startswith("=cmd") or value.startswith("=SUM") for value in notes)

def test_csv_markup_field_is_quoted_not_rewritten() -> None:
    """Free text is carried verbatim; row integrity, not rewriting, is the contract.

    Render-context safety is the consuming HTTP adapter's duty (attachment
    disposition plus ``X-Content-Type-Options: nosniff``), so the file itself must
    stay parseable and unaltered rather than silently HTML-escaped.
    """
    data = _collect_csv(_csv_serializer(), _sample_rows())
    parsed = _parse_csv(data)
    assert all(len(row) == len(COLUMN_HEADERS) for row in parsed)
    assert _by_account(parsed)["Marketing Accrual"][7] == HTML_TEXT

def test_csv_streaming_is_chunked_not_materialized() -> None:
    """Rows are consumed incrementally: bytes flow before the input is exhausted."""
    consumed: list[int] = []

    def counting_rows() -> Iterator[Row]:
        for index in range(250):
            consumed.append(index)
            yield _bulk_row(index)

    emitted: list[int] = []
    chunks: list[bytes] = []
    for chunk in _csv_serializer().stream(counting_rows()):
        chunks.append(chunk)
        emitted.append(len(consumed))

    assert len(chunks) > 1
    assert all(len(chunk) > 0 for chunk in chunks)
    assert emitted[0] == 0
    assert min(emitted[2:]) < 250
    assert max(emitted) == 250

def test_csv_memory_cap_enforced_on_small_threshold(sample_report_rows: list[Row]) -> None:
    """Over the cap the stream fails typed, mid-stream, and emits nothing past it."""
    serializer = _csv_serializer(max_bytes=128)
    assert serializer.max_bytes == 128
    stream = serializer.stream(iter(sample_report_rows))
    chunks: list[bytes] = []
    with pytest.raises(CsvExportTooLargeError):
        for chunk in stream:
            chunks.append(chunk)
    assert chunks, "the refusal must not replace the artifact's leading bytes"
    assert all(len(chunk) > 0 for chunk in chunks)
    assert sum(len(chunk) for chunk in chunks) <= 128
    assert UNICODE_ENTITY_LABEL.encode("utf-8") not in b"".join(chunks)
    with pytest.raises(StopIteration):
        next(stream)

def test_csv_error_message_contains_no_cell_values(sample_report_rows: list[Row]) -> None:
    """The cap refusal is static: no figure or entity name crosses to the caller."""
    chunks: list[bytes] = []
    with pytest.raises(CsvExportTooLargeError) as excinfo:
        for chunk in _csv_serializer(max_bytes=128).stream(iter(sample_report_rows)):
            chunks.append(chunk)
    message = str(excinfo.value)
    for fragment in FORBIDDEN_ERROR_FRAGMENTS:
        assert fragment not in message
    assert excinfo.value.code == "EXPORT_TOO_LARGE"

def test_csv_empty_result_exports_headers_only(csv_serializer: CsvSerializer) -> None:
    """An empty result set is still an exportable artifact: BOM plus header row."""
    data = _collect_csv(csv_serializer, [])
    assert data == UTF8_BOM + (",".join(COLUMN_HEADERS) + "\r\n").encode("utf-8")
    parsed = _parse_csv(data)
    assert len(parsed) == 1
    assert parsed[0] == list(COLUMN_HEADERS)

def test_csv_content_type_is_readonly_and_agrees_with_domain_enum(
    csv_serializer: CsvSerializer,
) -> None:
    """The response media type is the domain fact and cannot be overridden."""
    assert csv_serializer.content_type == ExportFormat.CSV.mime_type
    assert csv_serializer.content_type == "text/csv; charset=utf-8"
    with pytest.raises(AttributeError):
        csv_serializer.content_type = "text/html"

def test_csv_serializer_is_deterministic(sample_report_rows: list[Row]) -> None:
    """Identical rows and columns produce identical bytes (section 2.4)."""
    assert _collect_csv(_csv_serializer(), sample_report_rows) == _collect_csv(
        _csv_serializer(), sample_report_rows
    )

def test_default_memory_cap_is_512_mb() -> None:
    """The production streaming ceiling stays at the 512 MB worker budget (7.3)."""
    assert CSV_DEFAULT_MAX_BYTES == WORKER_MEMORY_CAP_BYTES
    assert XLSX_DEFAULT_MAX_BYTES == WORKER_MEMORY_CAP_BYTES
    if os.environ.get(CSV_MAX_BYTES_ENV_KEY) is None:
        assert _csv_serializer().max_bytes == WORKER_MEMORY_CAP_BYTES

@pytest.mark.parametrize("corrupt_fragment", ["\ud83d", "\udfff"])
def test_csv_cannot_emit_malformed_utf8(corrupt_fragment: str) -> None:
    """Unencodable text fails loud instead of producing a mis-decodable file."""
    rows = [_row("Corrupt Entity", entity_label=f"Müller {corrupt_fragment}")]
    with pytest.raises(UnicodeEncodeError):
        _collect_csv(_csv_serializer(), rows)

# ---------------------------------------------------------------------------- XLSX

def test_produces_openable_xlsx(xlsx_worksheet, sample_report_rows: list[Row]) -> None:
    """The stream is a real workbook with the header row plus every record."""
    rows = list(xlsx_worksheet.iter_rows(values_only=True))
    assert rows[0] == COLUMN_HEADERS
    assert len(rows) >= 1 + len(sample_report_rows)
    assert {row["account_name"] for row in sample_report_rows} <= {
        row[0] for row in rows[1:]
    }

def test_numeric_cells_are_real_numbers_with_sign(xlsx_worksheet) -> None:
    """Amounts stay numeric with sign and an accounting format; never strings."""
    row = _rows_by_account(xlsx_worksheet)["Bank Charges"]
    credit = row[2]
    assert credit.data_type == "n"
    assert isinstance(credit.value, (int, float))
    assert credit.value < 0
    assert f"{credit.value:.2f}" == "-98765.43"
    assert Decimal(f"{credit.value:.2f}") == Decimal("-98765.43")
    assert "(" in credit.number_format and ")" in credit.number_format
    assert "#,##0.00" in credit.number_format
    debit = row[1]
    assert debit.data_type == "n"
    assert f"{debit.value:.2f}" == "1234.56"

def test_null_sentinel_in_xlsx(xlsx_worksheet) -> None:
    """A missing figure is a text sentinel; a zero is a numeric zero (section 7)."""
    row = _rows_by_account(xlsx_worksheet)["Bank Charges"]
    memo = row[4]
    balance = row[3]
    assert memo.data_type == "s"
    assert memo.value == EM_DASH
    assert balance.data_type == "n"
    assert float(balance.value) == 0.0
    assert "0.00" in balance.number_format
    assert memo.data_type != balance.data_type

def test_unicode_headers_and_labels(xlsx_worksheet) -> None:
    """Unicode labels read back character-for-character."""
    assert [cell.value for cell in xlsx_worksheet[1]] == list(COLUMN_HEADERS)
    assert _rows_by_account(xlsx_worksheet)["Bank Charges"][5].value == UNICODE_ENTITY_LABEL

def test_xlsx_formula_injection_neutralized(xlsx_bytes: io.BytesIO) -> None:
    """Free text can never become a formula cell: forced string type, escaped lead."""
    buffer, _ = _materialize_xlsx(_xlsx_serializer(), _formula_rows())
    workbook = _open_workbook(buffer)
    try:
        sheet = workbook.worksheets[0]
        grid = _cell_grid(sheet)
        assert [cell.data_type for cells in grid for cell in cells].count("f") == 0
        notes = _rows_by_account(sheet)
        assert [notes[f"Formula Vector {letter}"][7].value for letter in "ABCDE"] == [
            "'=SUM(A1:A9)",
            "'+1,000 units",
            "'@SUM(A1)",
            "'-1*2",
            "'\tTabFirst",
        ]
        homoglyph = notes["Formula Vector F"][7]
        assert homoglyph.data_type == "s"
        assert homoglyph.value == HOMOGLYPH_FORMULA
        assert _unescaped_formula_leads(
            [
                cell.value
                for cells in grid
                for cell in cells
                if isinstance(cell.value, str)
            ]
        ) == [HOMOGLYPH_FORMULA]
    finally:
        workbook.close()

def test_xlsx_zip_parts_do_not_contain_raw_markup() -> None:
    """Markup in free text is XML-escaped on the way into the OOXML parts."""
    rows = _sample_rows() + [_row("Markup Vector", notes=HTML_TEXT)]
    buffer, _ = _materialize_xlsx(_xlsx_serializer(), rows)
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        assert any(name.startswith("xl/") for name in archive.namelist())
        for name in archive.namelist():
            blob = archive.read(name)
            assert b"<img " not in blob
            assert b"<script" not in blob
    reopened = _open_workbook(buffer)
    try:
        assert _rows_by_account(reopened.worksheets[0])["Markup Vector"][7].value == HTML_TEXT
    finally:
        reopened.close()

def test_xlsx_streams_multiple_bounded_chunks() -> None:
    """Output leaves the worker in repeated bounded pieces, never one blob."""
    chunk_size = 512
    chunks = list(
        _xlsx_serializer(chunk_size=chunk_size).stream(iter(_bulk_rows(400)))
    )
    assert len(chunks) > 1
    assert all(len(chunk) <= chunk_size for chunk in chunks[:-1])
    assert sum(len(chunk) for chunk in chunks) > chunk_size

def test_xlsx_memory_cap_small_threshold() -> None:
    """A tiny injected cap refuses the workbook typed, before an oversized spill."""
    chunk_size = 512
    max_bytes = 2048
    serializer = _xlsx_serializer(max_bytes=max_bytes, chunk_size=chunk_size)
    chunks: list[bytes] = []
    with pytest.raises(XlsxExportTooLargeError) as excinfo:
        for chunk in serializer.stream(iter(_bulk_rows(6000))):
            chunks.append(chunk)
    assert all(len(chunk) <= chunk_size for chunk in chunks[:-1])
    assert sum(len(chunk) for chunk in chunks) <= max_bytes + chunk_size
    assert UNICODE_ENTITY_LABEL.encode("utf-8") not in b"".join(chunks)
    assert type(excinfo.value).__name__ == "ExportTooLargeError"
    assert excinfo.value.code == "EXPORT_TOO_LARGE"
    message = str(excinfo.value)
    for fragment in FORBIDDEN_ERROR_FRAGMENTS:
        assert fragment not in message

def test_xlsx_content_type_is_readonly_and_agrees_with_domain_enum(
    xlsx_bytes: io.BytesIO, xlsx_serializer: XlsxSerializer
) -> None:
    """The workbook's media type is the domain fact and is not caller-overridable."""
    expected = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    assert xlsx_serializer.content_type == expected
    assert xlsx_serializer.content_type == ExportFormat.XLSX.mime_type
    assert ExportFormat.XLSX.needs_bom is False
    assert not xlsx_bytes.getvalue().startswith(UTF8_BOM)
    assert xlsx_bytes.getvalue().startswith(b"PK\x03\x04")
    with pytest.raises(AttributeError):
        xlsx_serializer.content_type = "application/zip"

def test_xlsx_serializer_is_deterministic(
    xlsx_serializer: XlsxSerializer, sample_report_rows: list[Row]
) -> None:
    """Two streams of the same document agree cell-for-cell and format-for-format."""
    first, _ = _materialize_xlsx(xlsx_serializer, sample_report_rows)
    second, _ = _materialize_xlsx(xlsx_serializer, sample_report_rows)
    left = _open_workbook(first).worksheets[0]
    right = _open_workbook(second).worksheets[0]
    assert _cell_grid(left) == _cell_grid(right)
    assert [[c.number_format for c in row] for row in _cell_grid(left)] == [
        [c.number_format for c in row] for row in _cell_grid(right)
    ]

def test_xlsx_empty_result_still_produces_a_workbook(xlsx_serializer: XlsxSerializer) -> None:
    """Zero records still export: a header row and no numeric data rows (section 7)."""
    buffer, chunks = _materialize_xlsx(xlsx_serializer, [])
    assert chunks
    workbook = _open_workbook(buffer)
    try:
        rows = list(workbook.worksheets[0].iter_rows(values_only=True))
    finally:
        workbook.close()
    assert rows[0] == COLUMN_HEADERS
    assert len(rows) in (1, 2)
    if len(rows) == 2:
        assert rows[1][0] in (None, "No records match the selected filters.")

def test_exports_leave_no_temporary_files_behind(
    tmp_path, monkeypatch: pytest.MonkeyPatch, sample_report_rows: list[Row]
) -> None:
    """Nothing is written to the scratch directory, and a refusal cleans up after it."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert _collect_csv(_csv_serializer(), sample_report_rows)
    with pytest.raises(XlsxExportTooLargeError):
        list(
            _xlsx_serializer(max_bytes=2048, chunk_size=512).stream(
                iter(_bulk_rows(6000))
            )
        )
    assert list(tmp_path.iterdir()) == []
