"""UTC fiscal period window: the only sanctioned source of report period edges.

Period start/end are resolved against the configured fiscal calendar per
jurisdiction and persisted as UTC instants; the user's local timezone never enters a
period definition (sections 2.4, 7 "timezone boundary at period start/end").
``cutoff_tz`` is provenance metadata, never an arithmetic input. Standard library
only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from zoneinfo import available_timezones

from app.domain.errors import DomainError, InvalidDateRangeError

__all__ = ["PeriodBoundary"]

_MAX_FISCAL_LABEL_CHARS = 32

# All-numeric, locale-independent key format (section 2.4 determinism).
_CANONICAL_KEY_FORMAT = "%Y%m%dT%H%M%SZ"

# Allowlists, not blocklists (section 5.3). calendar_id feeds the colon-delimited
# canonical key, so ':' '/' '\' whitespace and control characters never enter it.
_CALENDAR_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CUTOFF_TZ_RE = re.compile(r"[A-Za-z0-9_+/-]{1,64}")
_FISCAL_LABEL_RE = re.compile(r"[A-Za-z0-9 .\u2013\u2014()\u2019\-]{1,32}")

# Materialised once: with no IANA database installed this set is empty and only
# "UTC" can pass, which is the fail-closed outcome (CWE-20).
_AVAILABLE_ZONES: frozenset[str] = frozenset(available_timezones())


@dataclass(frozen=True, slots=True)
class PeriodBoundary:
    """Immutable, identity-free half-open ``[start_utc, end_utc)`` fiscal window."""

    start_utc: datetime
    end_utc: datetime
    fiscal_label: str
    calendar_id: str
    cutoff_tz: str

    def __post_init__(self) -> None:
        """Re-check every construction invariant; no invalid instance can exist."""
        _require_utc_instant(self.start_utc, "start_utc")
        _require_utc_instant(self.end_utc, "end_utc")
        if self.start_utc >= self.end_utc:
            raise InvalidDateRangeError(
                "Period boundary must have positive duration",
                context={"reason": "inverted_or_empty_period"},
            )
        if not isinstance(self.fiscal_label, str):
            raise TypeError("fiscal_label must be a string")
        # Validated on the trimmed form; frozen slots forbid normalising in place.
        label = self.fiscal_label.strip()
        if not label or len(label) > _MAX_FISCAL_LABEL_CHARS:
            raise DomainError(
                message="fiscal_label must be non-empty and within the length cap",
                code="INVALID_FISCAL_LABEL",
            )
        if _FISCAL_LABEL_RE.fullmatch(label) is None:
            # Static message: the label may double as display text, never echoed.
            raise DomainError(
                message="fiscal_label contains disallowed characters",
                code="INVALID_FISCAL_LABEL",
            )
        if not isinstance(self.calendar_id, str) or (
            _CALENDAR_ID_RE.fullmatch(self.calendar_id) is None
        ):
            raise DomainError(
                message="calendar_id must match the canonical identifier pattern",
                code="INVALID_CALENDAR_ID",
            )
        if not isinstance(self.cutoff_tz, str) or (
            _CUTOFF_TZ_RE.fullmatch(self.cutoff_tz) is None
        ):
            # Rejects traversal sequences, NUL, newlines and over-long names before
            # any log/export consumer renders them.
            raise DomainError(
                message="cutoff_tz must be a well-formed IANA zone name",
                code="INVALID_TIMEZONE_NAME",
            )
        if self.cutoff_tz != "UTC" and self.cutoff_tz not in _AVAILABLE_ZONES:
            raise DomainError(
                message="cutoff_tz is not a known IANA timezone",
                code="INVALID_TIMEZONE_NAME",
            )

    def canonical_key(self) -> str:
        """Locale-free determinism fingerprint: ``calendar_id:start:end`` in UTC.

        Consumed by ``determinism.parameter_hash`` and the snapshot descriptor;
        ``cutoff_tz`` deliberately does not participate, so DST-crossing inputs
        through the same calendar produce byte-identical keys.
        """
        return (
            f"{self.calendar_id}"
            f":{self.start_utc.strftime(_CANONICAL_KEY_FORMAT)}"
            f":{self.end_utc.strftime(_CANONICAL_KEY_FORMAT)}"
        )

    def contains(self, instant: datetime) -> bool:
        """Half-open ``[start, end)`` membership used by aggregation filters.

        An instant equal to ``end_utc`` is excluded, structurally matching the
        ``>= :start AND < :end`` predicate the repository adapter emits.
        """
        if not isinstance(instant, datetime):
            raise TypeError("instant must be a datetime")
        if instant.tzinfo is None:
            # Fail closed: assuming UTC would mask a tz bug upstream (CWE-754).
            raise DomainError(
                message="Naive instants are rejected; supply a timezone-aware value",
                code="INVALID_PERIOD_BOUNDARY",
            )
        utc_instant = (
            instant
            if instant.tzinfo is timezone.utc
            else instant.astimezone(timezone.utc)
        )
        return self.start_utc <= utc_instant < self.end_utc

    def to_dict(self) -> dict[str, Any]:
        """Artifact-metadata projection for ``report_metadata``.

        Domain-level projection only: the interface adapter must map it into the
        response DTO; a fresh dict of primitives is returned each call so callers
        cannot mutate the VO through the projection.
        """
        return {
            "calendar_id": self.calendar_id,
            "fiscal_label": self.fiscal_label,
            "cutoff_tz": self.cutoff_tz,
            "start_utc": self.start_utc.isoformat(),
            "end_utc": self.end_utc.isoformat(),
            "canonical_key": self.canonical_key(),
        }


def _require_utc_instant(value: datetime, field_name: str) -> None:
    """Reject non-``datetime`` and any instant not exactly on ``timezone.utc``."""
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    # Identity check, not equality: a spoofed tzinfo subclass must not pass (CWE-295).
    if value.tzinfo is not timezone.utc:
        raise InvalidDateRangeError(
            f"{field_name} must be a timezone-aware UTC datetime",
            context={"reason": "non_utc_boundary"},
        )
