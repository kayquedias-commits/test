"""Closed fact table for supported report export formats.

The MIME type, ``Content-Disposition`` extension and UTF-8 BOM policy are stated
here exactly once so serializers, the export use case and response shaping read
the same server-side facts instead of re-declaring them (section 6.8). The
``str`` mixin lets members persist as their lowercase value in
``report_artifacts.format``; strings crossing the HTTP boundary must still go
through :meth:`ExportFormat.parse`.
"""

from __future__ import annotations

from enum import Enum

from app.domain.errors import DomainError

__all__ = ["ExportFormat"]


class ExportFormat(str, Enum):
    """Supported export formats; closed set, allowlist-validated on entry."""

    PDF = "pdf"
    CSV = "csv"
    XLSX = "xlsx"

    @property
    def mime_type(self) -> str:
        """Authoritative ``Content-Type`` value for this format."""
        return _MIME_TYPES[self]

    @property
    def file_extension(self) -> str:
        """Filename suffix for ``Content-Disposition`` composition."""
        return _FILE_EXTENSIONS[self]

    @property
    def needs_bom(self) -> bool:
        """Whether the byte stream must be prefixed with a UTF-8 BOM."""
        return self in _NEEDS_BOM

    @classmethod
    def supported(cls) -> tuple[str, ...]:
        """Canonical values in declaration order, for hints and error copy."""
        return tuple(member.value for member in cls)

    @classmethod
    def parse(cls, raw: str) -> ExportFormat:
        """Resolve a supplied format string to a member; exact allowlist only."""
        normalized = raw.strip().lower() if isinstance(raw, str) else ""
        member = _BY_VALUE.get(normalized)
        if member is None:
            # Static message: the offending value is never echoed back.
            raise DomainError(
                message="Unsupported export format",
                code="UNSUPPORTED_EXPORT_FORMAT",
            )
        return member


_MIME_TYPES: dict[ExportFormat, str] = {
    ExportFormat.PDF: "application/pdf",
    ExportFormat.CSV: "text/csv; charset=utf-8",
    ExportFormat.XLSX: (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    ),
}

_FILE_EXTENSIONS: dict[ExportFormat, str] = {
    ExportFormat.PDF: "pdf",
    ExportFormat.CSV: "csv",
    ExportFormat.XLSX: "xlsx",
}

# Excel silently mis-decodes BOM-less UTF-8 CSV (section 6.8).
_NEEDS_BOM: frozenset[ExportFormat] = frozenset({ExportFormat.CSV})

_BY_VALUE: dict[str, ExportFormat] = {member.value: member for member in ExportFormat}
