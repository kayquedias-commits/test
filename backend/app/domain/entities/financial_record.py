"""Canonical upstream financial records: the Anti-Corruption Layer's target shapes.

These are the only representations of ERP/GL data the Report Generation domain may
ever see (section 3.2 ACL); an upstream schema change is absorbed by
``infrastructure/data_sources/acl_mapper.py``, the sole production construction site,
and never propagates inward. All three are flat, identity-light frozen records:
structural equality and hashing are required so identical source bytes produce
identical instances and sort keys (section 2.4 determinism). ``AccountNode`` is a node
*descriptor*, not a navigable graph: children maps and cycle/depth guards are built in
``generation/account_rollup.py``, so a malformed upstream cycle can never break
construction. Standard library only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.period_boundary import PeriodBoundary

__all__ = ["FinancialTransaction", "AccountBalance", "AccountNode"]

_MAX_CODE_CHARS = 64
_MAX_TEXT_CHARS = 200
_MAX_JOURNAL_REF_CHARS = 64
_MIN_LEVEL = 1
_MAX_LEVEL = 20

# Allowlists, not blocklists (section 5.3): canonical account codes carry neither
# whitespace, control characters, path separators nor markup.
_CODE_RE = re.compile(r"[A-Za-z0-9._\-]{1,64}")
# ':' is permitted for provenance pointers only (e.g. ``JE:2024:0007``).
_JOURNAL_REF_RE = re.compile(r"[A-Za-z0-9._:\-]{1,64}")

_CONTROL_CHARS = frozenset(chr(c) for c in range(0x20)) | {chr(0x7F)}


def _validate_code(value: object, field_name: str) -> str:
    """Assert a normalized canonical code; values are never echoed in messages."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip() or len(value) > _MAX_CODE_CHARS:
        raise ValueError(f"{field_name} must be non-empty and within the length cap")
    if _CODE_RE.fullmatch(value) is None:
        raise ValueError(f"{field_name} contains disallowed characters")
    return value


def _validate_journal_ref(value: object, field_name: str) -> str:
    """Assert a provenance pointer safe for audit-log and export contexts."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip() or len(value) > _MAX_JOURNAL_REF_CHARS:
        raise ValueError(f"{field_name} must be non-empty and within the length cap")
    if _JOURNAL_REF_RE.fullmatch(value) is None:
        raise ValueError(f"{field_name} contains disallowed characters")
    return value


def _validate_text(value: object, field_name: str, *, optional: bool) -> None:
    """Assert free text is bounded, control-character free and UTF-8 encodable."""
    if value is None and optional:
        return
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if len(value) > _MAX_TEXT_CHARS:
        raise ValueError(f"{field_name} exceeds the length cap")
    # Null bytes and other control characters arrive from malformed XML/JSON payloads.
    if any(char in _CONTROL_CHARS for char in value):
        raise ValueError(f"{field_name} contains control characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        # Lone surrogates are not encodable and would corrupt every export (section 7).
        raise ValueError(f"{field_name} is not valid UTF-8 text") from exc


@dataclass(frozen=True, slots=True)
class FinancialTransaction:
    """Canonical ledger line: normalized code, fiscal period, explicit-amount record.

    ``amount`` is required and can never be ``None``; a genuinely null upstream point
    arrives as ``CurrencyAmount.MISSING`` so nulls render as ``—`` and are never
    zero-coerced (section 7). ``journal_ref`` is the mandatory provenance pointer used
    for audit replay and is metadata only — no domain logic dereferences it.
    """

    account_code: str
    period: PeriodBoundary
    amount: CurrencyAmount
    department: str | None
    cost_center: str | None
    journal_ref: str

    def __post_init__(self) -> None:
        """Re-check the ACL contract at construction; malformed records fail fast."""
        _validate_code(self.account_code, "account_code")
        if not isinstance(self.period, PeriodBoundary):
            # Type identity rejects naive datetimes, dates and strings outright.
            raise TypeError("period must be a PeriodBoundary")
        if not isinstance(self.amount, CurrencyAmount):
            raise TypeError(
                "amount must be CurrencyAmount; use CurrencyAmount.MISSING for a "
                "null upstream amount, never None"
            )
        _validate_text(self.department, "department", optional=True)
        _validate_text(self.cost_center, "cost_center", optional=True)
        _validate_journal_ref(self.journal_ref, "journal_ref")


@dataclass(frozen=True, slots=True)
class AccountBalance:
    """Point-in-time account position aligned to a single fiscal period boundary."""

    account_code: str
    amount: CurrencyAmount
    as_of: PeriodBoundary

    def __post_init__(self) -> None:
        """Re-check the ACL contract at construction; malformed records fail fast."""
        _validate_code(self.account_code, "account_code")
        if not isinstance(self.as_of, PeriodBoundary):
            raise TypeError("as_of must be a PeriodBoundary")
        if not isinstance(self.amount, CurrencyAmount):
            raise TypeError(
                "amount must be CurrencyAmount; use CurrencyAmount.MISSING for a "
                "null upstream amount, never None"
            )

    def is_zero(self) -> bool:
        """True only for a genuine zero balance; ``MISSING`` is never zero.

        The two states are semantically distinct: zero renders per accounting
        convention, missing renders ``—`` and is flagged in report metadata.
        """
        return not self.amount.is_missing and self.amount.value == 0


@dataclass(frozen=True, slots=True)
class AccountNode:
    """Flat account-hierarchy node descriptor; ``parent=None`` marks a root.

    The hierarchy tree, children maps and cycle/depth guards are built in
    ``generation/account_rollup.py``, so malformed upstream parent references cannot
    make construction fail or recurse. The level bound caps traversal depth
    independently of upstream data quality.
    """

    code: str
    name: str
    parent: str | None
    normal_balance: Literal["debit", "credit"]
    level: int

    def __post_init__(self) -> None:
        """Re-check the descriptor contract without touching the wider graph."""
        _validate_code(self.code, "code")
        _validate_text(self.name, "name", optional=False)
        if not self.name.strip():
            raise ValueError("name must be non-empty")
        if self.parent is not None:
            _validate_code(self.parent, "parent")
            if self.parent == self.code:
                raise ValueError("parent must not reference the node itself")
        # Literal[...] is not enforced at runtime, so the allowlist is checked here.
        if self.normal_balance not in ("debit", "credit"):
            raise ValueError("normal_balance must be 'debit' or 'credit'")
        if (
            isinstance(self.level, bool)
            or not isinstance(self.level, int)
            or not _MIN_LEVEL <= self.level <= _MAX_LEVEL
        ):
            raise ValueError(f"level must be an integer between {_MIN_LEVEL} and {_MAX_LEVEL}")

    def sign_convention(self) -> int:
        """Normal-balance sign multiplier consumed by ``account_rollup`` normalization."""
        return 1 if self.normal_balance == "debit" else -1
