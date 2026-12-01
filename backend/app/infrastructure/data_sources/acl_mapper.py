"""Anti-Corruption Layer translator: ERP/GL wire schema to canonical financial records.

Upstream schema volatility terminates here (section 3.2): field aliases, accounting
wire notations and additive upstream fields are absorbed so the Report Generation
domain only ever sees ``FinancialTransaction``, ``AccountBalance`` and ``AccountNode``.
This module is the fixed-point choke point (section 2.2) -- IEEE-754 floats cannot
become an amount unless an operator explicitly opts in -- and it never derives period
edges, never rounds, and never reads a clock (sections 2.4, 5). Standard library and
inward domain imports only; no ORM, HTTP or framework types (section 3.1).
"""

from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Callable

from app.domain.entities.financial_record import (
    AccountBalance,
    AccountNode,
    FinancialTransaction,
)
from app.domain.errors import PartialDataIncompleteError, PrecisionOverflowError
from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.period_boundary import PeriodBoundary
from app.infrastructure.observability.logging import get_logger

__all__ = [
    "AMOUNT_FIELD_ALIASES",
    "ACCOUNT_CODE_FIELD_ALIASES",
    "AclMapper",
]

# Tolerant reader: several upstream names per concept, resolved in declared tuple
# order only. Tuples (never sets) so resolution cannot depend on PYTHONHASHSEED.
AMOUNT_FIELD_ALIASES: tuple[str, ...] = ("amount", "amount_value", "amt", "value")
ACCOUNT_CODE_FIELD_ALIASES: tuple[str, ...] = (
    "account_code",
    "acct",
    "gl_account",
    "code",
)

_BALANCE_AMOUNT_ALIASES: tuple[str, ...] = (
    "balance",
    "balance_amount",
    "closing_balance",
) + AMOUNT_FIELD_ALIASES

_JOURNAL_REF_ALIASES: tuple[str, ...] = (
    "journal_ref",
    "journal_reference",
    "je_reference",
    "entry_id",
    "source_id",
)
_POSTED_AT_ALIASES: tuple[str, ...] = ("posted_at", "posted_date", "transaction_date")
_PERIOD_START_ALIASES: tuple[str, ...] = ("period_start", "period_from", "start_date")
_PERIOD_END_ALIASES: tuple[str, ...] = ("period_end", "period_to", "end_date")
_CALENDAR_ID_ALIASES: tuple[str, ...] = ("calendar_id", "fiscal_calendar")
_FISCAL_LABEL_ALIASES: tuple[str, ...] = ("fiscal_label", "period_label")
_CUTOFF_TZ_ALIASES: tuple[str, ...] = ("cutoff_tz", "cutoff_timezone")
_DEPARTMENT_ALIASES: tuple[str, ...] = ("department", "dept")
_COST_CENTER_ALIASES: tuple[str, ...] = ("cost_center", "cc")
_ENTITY_ID_ALIASES: tuple[str, ...] = ("entity_id", "entity")
_PARENT_CODE_ALIASES: tuple[str, ...] = ("parent_code", "parent", "parent_acct")
_ACCOUNT_NAME_ALIASES: tuple[str, ...] = (
    "name",
    "account_name",
    "description",
    "title",
)
_BALANCE_SIDE_ALIASES: tuple[str, ...] = (
    "balance_side",
    "debit_credit",
    "normal_balance",
)

# Recognised-but-unused keys belong here too, so a known field is never reported as
# unknown merely because this mapper does not project it.
_KNOWN_FIELDS: frozenset[str] = frozenset(
    AMOUNT_FIELD_ALIASES
    + ACCOUNT_CODE_FIELD_ALIASES
    + _BALANCE_AMOUNT_ALIASES
    + _JOURNAL_REF_ALIASES
    + _POSTED_AT_ALIASES
    + _PERIOD_START_ALIASES
    + _PERIOD_END_ALIASES
    + _CALENDAR_ID_ALIASES
    + _FISCAL_LABEL_ALIASES
    + _CUTOFF_TZ_ALIASES
    + _DEPARTMENT_ALIASES
    + _COST_CENTER_ALIASES
    + _ENTITY_ID_ALIASES
    + _PARENT_CODE_ALIASES
    + _ACCOUNT_NAME_ALIASES
    + _BALANCE_SIDE_ALIASES
)

# Present-but-null tokens: a legitimate missing data point, never a zero (section 7).
_NULL_TOKENS: frozenset[str] = frozenset(
    {"", "null", "none", "nan", "n/a", "na", "-", "\u2014"}
)

# Stripped only as prefix/suffix: a symbol inside the digits is malformed or hostile.
_CURRENCY_CODES: tuple[str, ...] = ("USD", "EUR", "GBP", "JPY", "INR")
_CURRENCY_SYMBOLS: tuple[str, ...] = ("$", "\u20ac", "\u00a3", "\u00a5", "\u20b9", "R$")

# Group-of-three thousands grouping validated outward from the decimal point, so
# "12,34,56" is refused rather than silently mis-stated (CWE-682).
_GROUPED_INT_RE = re.compile(r"\d{1,3}(?:,\d{3})*|\d+")
# Mirrors ``financial_record._CODE_RE``: the ACL applies it so a bad code surfaces as
# a typed source-contract error here instead of a ValueError from the entity.
_CODE_RE = re.compile(r"[A-Za-z0-9._\-]{1,64}")
# Mirrors ``financial_record._JOURNAL_REF_RE``, which additionally allows ':'.
_JOURNAL_REF_RE = re.compile(r"[A-Za-z0-9._:\-]{1,64}")
_CURRENCY_CODE_RE = re.compile(r"[A-Z]{3}")

_MAX_CODE_CHARS = 64
_MAX_TEXT_CHARS = 200
_MAX_CYCLE_REPORT_ITEMS = 20
_MAX_TREE_RECORDS = 100_000
_MAX_TREE_LEVEL = 20
_CURRENCY_PRECISION = 2
_JOURNAL_REF_DIGEST_CHARS = 32

# Invisible codepoints survive NFKC but break RLS string matching and sorting.
_INVISIBLE_CHARS: tuple[str, ...] = (
    "\ufeff",
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
)
# Mirrors ``financial_record._CONTROL_CHARS``: nulls, CR/LF and DEL never survive.
_CONTROL_CHARS: frozenset[str] = frozenset(chr(c) for c in range(0x20)) | {chr(0x7F)}

_NORMAL_BALANCE: dict[str, str] = {
    "d": "debit",
    "dr": "debit",
    "debit": "debit",
    "c": "credit",
    "cr": "credit",
    "credit": "credit",
}

_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})


def _missing_sentinel() -> CurrencyAmount:
    """Return the missing-data sentinel; a null amount is never coerced to zero."""
    return CurrencyAmount.MISSING


def _parse_decimal(raw: object, *, allow_lossy_float: bool) -> CurrencyAmount:
    """Convert one wire amount to a fixed-point :class:`CurrencyAmount`.

    The single precision choke point (section 2.2): strings, ints and Decimals are
    exact; floats are refused unless ``allow_lossy_float`` is set; null tokens become
    the MISSING sentinel. Nothing is rounded here -- uniform quantization is applied
    per report by ``generation/precision.py``.
    """
    if isinstance(raw, bool):
        # bool is an int subclass; a JSON true/false is not an amount.
        raise PrecisionOverflowError("Boolean amount rejected")
    if isinstance(raw, (bytes, bytearray)):
        # No heuristic decoding: bytes at this boundary is a source-contract failure.
        raise PartialDataIncompleteError(
            "Amount payload is not text",
            context={"reason": "non_text_payload"},
        )
    if raw is None:
        return _missing_sentinel()
    if isinstance(raw, float):
        if not allow_lossy_float:
            raise PrecisionOverflowError("Float amount rejected at ACL boundary")
        # Explicit, logged escape hatch: repr() yields the shortest round-tripping
        # literal rather than the binary expansion of the IEEE-754 value.
        return CurrencyAmount.from_decimal(Decimal(repr(raw)), _CURRENCY_PRECISION)
    if isinstance(raw, int):
        return CurrencyAmount.from_decimal(Decimal(raw), _CURRENCY_PRECISION)
    if isinstance(raw, Decimal):
        if raw.is_nan():
            return _missing_sentinel()
        if not raw.is_finite():
            raise PrecisionOverflowError("Non-finite amount rejected")
        return CurrencyAmount.from_decimal(raw, _CURRENCY_PRECISION)
    if isinstance(raw, str):
        return _parse_amount_text(raw)
    raise PrecisionOverflowError("Unsupported amount type")


def _parse_amount_text(text: str) -> CurrencyAmount:
    """Parse an accounting wire literal (grouping, currency markup, parentheses)."""
    body = text.strip()
    if body.lower() in _NULL_TOKENS:
        return _missing_sentinel()

    negative = False
    if body.startswith("(") and body.endswith(")"):
        # Parenthetical negatives are the accounting wire convention (section 7).
        negative = True
        body = body[1:-1].strip()
        if body.startswith(("-", "+")):
            raise PrecisionOverflowError("Ambiguous double-negative amount notation")
    if body.lower() in _NULL_TOKENS:
        # Empty parentheses are a formatting error, not a negative zero.
        return _missing_sentinel()

    body = _strip_currency_markup(body)
    if body.lower() in _NULL_TOKENS:
        return _missing_sentinel()
    if body.startswith("+"):
        body = body[1:].strip()
    elif body.startswith("-"):
        negative = True
        body = body[1:].strip()

    int_digits, dot, frac_digits = body.partition(".")
    if int_digits == "":
        int_digits = "0"
    if "," in frac_digits or _GROUPED_INT_RE.fullmatch(int_digits) is None:
        raise PrecisionOverflowError(
            "Invalid thousands grouping in amount",
            context={"reason": "grouping"},
        )
    int_digits = int_digits.replace(",", "")
    literal = f"{int_digits}.{frac_digits}" if dot else int_digits

    # from_str owns the final literal allowlist plus magnitude and scale bounds; the
    # unscaled value is carried through as received so the ACL cannot introduce
    # per-record rounding variance.
    amount = CurrencyAmount.from_str(literal, _CURRENCY_PRECISION)
    return amount.negate() if negative else amount


def _strip_currency_markup(body: str) -> str:
    """Remove ISO-4217 codes and currency symbols from the ends only."""
    result = body.strip()
    changed = True
    while changed:
        changed = False
        for code in _CURRENCY_CODES:
            if len(result) > len(code) and result.upper().startswith(code):
                result = result[len(code) :].strip()
                changed = True
            elif len(result) > len(code) and result.upper().endswith(code):
                result = result[: -len(code)].strip()
                changed = True
        for symbol in _CURRENCY_SYMBOLS:
            if len(result) > len(symbol) and result.startswith(symbol):
                result = result[len(symbol) :].strip()
                changed = True
            elif len(result) > len(symbol) and result.endswith(symbol):
                result = result[: -len(symbol)].strip()
                changed = True
    return result


class AclMapper:
    """Stateless translator from upstream ERP/GL records to canonical domain records.

    Purely a function of its inputs: no clock, no randomness, no order-dependent
    alias resolution, and output order always equals input order (section 2.4).
    Counters are telemetry only and never influence a mapped field.

    ``account_code_normalizer`` is applied after the built-in canonicalization and
    MUST be a pure function: a non-deterministic callable makes the ACL's output
    non-reproducible, which breaks audit replay (section 6.1).
    """

    def __init__(
        self,
        *,
        default_currency: str = "USD",
        allow_lossy_float: bool = False,
        account_code_normalizer: Callable[[str], str] | None = None,
    ) -> None:
        """Configure the mapper; the lossy-float hatch additionally needs an env var.

        ``default_currency`` is provenance metadata for the source connection: the
        canonical records expose no currency field, so it is validated and retained
        here but cannot travel with a mapped record.
        """
        if not isinstance(default_currency, str) or (
            _CURRENCY_CODE_RE.fullmatch(default_currency) is None
        ):
            raise ValueError("default_currency must be a 3-letter ISO-4217 code")
        self.default_currency = default_currency
        self._account_code_normalizer = account_code_normalizer
        self._log = get_logger(__name__, source_currency=default_currency)

        # Fail-closed gate: an unreviewed constructor flag must not silently degrade
        # every report to IEEE-754 precision (sections 2.2, 12.5, CWE-754).
        env_enabled = (
            os.environ.get("ACL_ALLOW_LOSSY_FLOAT", "false").strip().lower()
            in _TRUTHY_ENV
        )
        self._allow_lossy_float = bool(allow_lossy_float) and env_enabled
        if allow_lossy_float and not env_enabled:
            self._log.warning(
                "acl.lossy_float_refused",
                error_code="PRECISION_OVERFLOW",
                reason="env_gate",
            )

        self._skipped_outside_boundary = 0
        self._float_conversions = 0
        self._unknown_fields = 0

    @property
    def skipped_outside_boundary(self) -> int:
        """Records excluded because their posted instant fell outside a period."""
        return self._skipped_outside_boundary

    @property
    def float_conversions(self) -> int:
        """Float amounts converted under the lossy-float escape hatch."""
        return self._float_conversions

    @property
    def unknown_fields(self) -> int:
        """Unrecognized upstream field occurrences absorbed (tolerant reader)."""
        return self._unknown_fields

    def to_transaction(
        self, raw: Mapping[str, Any], boundary: PeriodBoundary
    ) -> FinancialTransaction | None:
        """Map one ledger line onto the canonical record for ``boundary``.

        Returns ``None`` when the record's posted instant lies outside ``boundary``:
        out-of-period data is excluded and counted, never clamped onto an edge, which
        would admit data from outside the caller's authorized period.
        """
        self._report_unknown_fields(raw)

        amount_fields = [name for name in AMOUNT_FIELD_ALIASES if name in raw]
        if not amount_fields:
            raise PartialDataIncompleteError(
                "Amount field absent from source record",
                context={"missing_dimensions": ["amount"]},
            )
        if len(amount_fields) > 1:
            # Conflicting aliases resolve by declared priority only, never merged.
            self._log.warning("acl.alias_conflict", field_names=list(amount_fields))
        amount_field = amount_fields[0]

        code_fields = [name for name in ACCOUNT_CODE_FIELD_ALIASES if name in raw]
        if not code_fields:
            raise PartialDataIncompleteError(
                "Account code absent from source record",
                context={"missing_dimensions": ["account_code"]},
            )
        if len(code_fields) > 1:
            self._log.warning("acl.alias_conflict", field_names=list(code_fields))
        code_field = code_fields[0]

        account_code = self._normalize_code(raw[code_field], code_field)
        amount = self._amount(amount_field, raw[amount_field])
        department = self._optional_text(_DEPARTMENT_ALIASES, raw, "department")
        cost_center = self._optional_text(_COST_CENTER_ALIASES, raw, "cost_center")
        # Read for validation only: the canonical transaction carries no entity scope,
        # so upstream entity selection stays the caller's row-level-security concern.
        self._optional_text(_ENTITY_ID_ALIASES, raw, "entity_id")

        posted_field = self._first_present(_POSTED_AT_ALIASES, raw)
        posted_at = self._parse_instant(
            raw[posted_field] if posted_field is not None else None
        )
        if posted_at is not None and not boundary.contains(posted_at):
            # period_start/period_end in the payload are ignored: the supplied
            # boundary is the only period authority (section 2.4).
            self._skipped_outside_boundary += 1
            self._log.debug(
                "acl.period_skip",
                field_name=posted_field,
                period_key=boundary.canonical_key(),
                skipped_outside_boundary=self._skipped_outside_boundary,
            )
            return None

        return FinancialTransaction(
            account_code=account_code,
            period=boundary,
            amount=amount,
            department=department,
            cost_center=cost_center,
            journal_ref=self._journal_ref(
                raw, account_code=account_code, amount=amount, boundary=boundary
            ),
        )

    def to_balance(self, raw: Mapping[str, Any]) -> AccountBalance:
        """Map one balance snapshot onto the canonical point-in-time record.

        ``AccountBalance.as_of`` requires a :class:`PeriodBoundary` while this entry
        point receives none, so the window is taken from the record's own
        ``period_start``/``period_end`` fields -- supplied edges, never a clock read.
        """
        self._report_unknown_fields(raw)

        amount_fields = [name for name in _BALANCE_AMOUNT_ALIASES if name in raw]
        if not amount_fields:
            raise PartialDataIncompleteError(
                "Balance amount absent from source record",
                context={"missing_dimensions": ["amount"]},
            )
        amount_field = amount_fields[0]

        code_fields = [name for name in ACCOUNT_CODE_FIELD_ALIASES if name in raw]
        if not code_fields:
            raise PartialDataIncompleteError(
                "Account code absent from source record",
                context={"missing_dimensions": ["account_code"]},
            )
        code_field = code_fields[0]

        return AccountBalance(
            account_code=self._normalize_code(raw[code_field], code_field),
            amount=self._amount(amount_field, raw[amount_field]),
            as_of=self._boundary_from_raw(raw),
        )

    def to_account_tree(self, raw: Sequence[Mapping[str, Any]]) -> list[AccountNode]:
        """Build flat node descriptors from a parent/child listing, in input order.

        Cycle breaking and the depth cap are a defensive pre-filter; the authoritative
        hierarchy guard stays in ``generation/account_rollup.py``.
        """
        if len(raw) > _MAX_TREE_RECORDS:
            raise PartialDataIncompleteError(
                "Account listing exceeds ingestion cap",
                context={
                    "reason": "tree_too_large",
                    "max_records": _MAX_TREE_RECORDS,
                },
            )

        entries: dict[str, dict[str, Any]] = {}
        for record in raw:
            self._report_unknown_fields(record)
            code_field = self._first_present(ACCOUNT_CODE_FIELD_ALIASES, record)
            if code_field is None:
                raise PartialDataIncompleteError(
                    "Account code absent from hierarchy record",
                    context={"missing_dimensions": ["account_code"]},
                )
            code = self._normalize_code(record[code_field], code_field)
            if code in entries:
                self._log.warning("acl.duplicate_code", account_code=code)
                continue

            name = self._optional_text(_ACCOUNT_NAME_ALIASES, record, "name")
            if name is None or not name.strip():
                self._log.debug("acl.missing_name", account_code=code)
                name = code

            parent_field = self._first_present(_PARENT_CODE_ALIASES, record)
            parent = (
                self._normalize_parent(record[parent_field], code)
                if parent_field is not None
                else None
            )

            entries[code] = {
                "name": name[:_MAX_TEXT_CHARS],
                "parent": parent,
                "normal_balance": self._normal_balance(record, code),
            }

        levels = self._resolve_levels(entries)
        return [
            AccountNode(
                code=code,
                name=entry["name"],
                parent=entry["parent"],
                normal_balance=entry["normal_balance"],
                level=levels[code],
            )
            for code, entry in entries.items()
        ]

    def _amount(self, field_name: str, value: Any) -> CurrencyAmount:
        """Parse an amount, logging every rejection without echoing its value."""
        try:
            return _parse_decimal(value, allow_lossy_float=self._allow_lossy_float)
        except PartialDataIncompleteError:
            raise
        except PrecisionOverflowError:
            if isinstance(value, float):
                if self._allow_lossy_float:
                    self._float_conversions += 1
                    self._log.warning(
                        "acl.float_converted",
                        field_name=field_name,
                        float_conversions=self._float_conversions,
                    )
                else:
                    self._log.warning(
                        "acl.float_rejected",
                        field_name=field_name,
                        error_code="PRECISION_OVERFLOW",
                    )
            raise
        except Exception as exc:
            # DomainError raised by CurrencyAmount (bad literal, scale bound) is
            # re-typed so no payload text can reach the API error envelope (CWE-209).
            raise PrecisionOverflowError(
                "Amount parse failed",
                context={"field_name": field_name, "reason": type(exc).__name__},
            ) from exc

    def _normalize_code(self, value: Any, field_name: str) -> str:
        """Canonicalize an account code; leading zeros stay significant.

        String codes are never numerically coerced: ``00100`` and ``100`` are distinct
        codes and distinct row-level-security keys, so coercion would silently
        re-partition authorized data.
        """
        if isinstance(value, (bytes, bytearray, bool)) or isinstance(
            value, (float, Decimal)
        ):
            raise PartialDataIncompleteError(
                "Account code payload is not text",
                context={"reason": "non_text_payload", "field_name": field_name},
            )
        if isinstance(value, int):
            # Upstream already lost the zero padding; surfaced rather than dropped.
            self._log.debug("acl.numeric_code_coerced", field_name=field_name)
        code = self._clean_text(str(value))
        # NFKC runs before the allowlist so fullwidth or homoglyph digits cannot
        # smuggle codepoints past it (CWE-179).
        code = unicodedata.normalize("NFKC", code).strip().upper()
        if len(code) > _MAX_CODE_CHARS:
            # Rejected, never truncated: a shortened code could collide with another
            # account and silently re-partition row-level security.
            raise PartialDataIncompleteError(
                "Account code exceeds length cap",
                context={"reason": "code_too_long", "field_name": field_name},
            )
        if self._account_code_normalizer is not None:
            code = self._clean_text(self._account_code_normalizer(code)).upper()
        if _CODE_RE.fullmatch(code) is None:
            raise PartialDataIncompleteError(
                "Account code failed canonical validation",
                context={"reason": "code_characters", "field_name": field_name},
            )
        return code

    def _normalize_parent(self, value: Any, child_code: str) -> str | None:
        """Resolve a parent reference; an unusable one leaves the node a root."""
        if value is None:
            return None
        try:
            parent = self._normalize_code(value, "parent_code")
        except PartialDataIncompleteError:
            self._log.debug("acl.unusable_parent", account_code=child_code)
            return None
        if parent == child_code:
            # Self-reference is the shortest cycle, and the entity forbids it.
            self._log.error(
                "acl.cycle_detected",
                account_code=child_code,
                cycle_path_codes=[child_code],
            )
            return None
        return parent

    def _optional_text(
        self, aliases: Sequence[str], raw: Mapping[str, Any], field_name: str
    ) -> str | None:
        """Read an optional dimension; absent and empty string stay distinguishable."""
        name = self._first_present(aliases, raw)
        if name is None:
            return None
        value = raw[name]
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray)):
            raise PartialDataIncompleteError(
                "Text payload is not text",
                context={"reason": "non_text_payload", "field_name": field_name},
            )
        text = self._clean_text(str(value))
        if len(text) > _MAX_TEXT_CHARS:
            self._log.warning("acl.text_truncated", field_name=field_name)
            text = text[:_MAX_TEXT_CHARS]
        return text

    def _first_present(self, aliases: Sequence[str], raw: Mapping[str, Any]) -> str | None:
        """Return the first alias present in ``raw``, in declared priority order."""
        for name in aliases:
            if name in raw:
                return name
        return None

    def _parse_instant(self, value: Any) -> datetime | None:
        """Parse a posted instant to UTC; naive or unparseable input yields ``None``.

        ``None`` means "no time check possible", never a fabricated instant: assuming
        UTC for a naive timestamp would mask an upstream timezone bug (CWE-754).
        """
        if value is None:
            return None
        if isinstance(value, datetime):
            if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
                self._log.debug("acl.naive_timestamp_dropped")
                return None
            return value.astimezone(timezone.utc)
        if isinstance(value, str):
            text = value.strip()
            if not text or text.lower() in _NULL_TOKENS:
                return None
            normalized = text[:-1] + "+00:00" if text[-1] in "Zz" else text
            try:
                parsed = datetime.fromisoformat(normalized)
            except ValueError:
                self._log.debug("acl.unparseable_timestamp")
                return None
            if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
                self._log.debug("acl.naive_timestamp_dropped")
                return None
            return parsed.astimezone(timezone.utc)
        # Epoch integers carry no agreed offset convention; excluded, not guessed.
        self._log.debug("acl.unparseable_timestamp")
        return None

    def _boundary_from_raw(self, raw: Mapping[str, Any]) -> PeriodBoundary:
        """Assemble the balance window from the record's own supplied period edges."""
        start_field = self._first_present(_PERIOD_START_ALIASES, raw)
        end_field = self._first_present(_PERIOD_END_ALIASES, raw)
        start_utc = self._parse_instant(raw[start_field] if start_field else None)
        end_utc = self._parse_instant(raw[end_field] if end_field else None)
        missing = [
            name
            for name, instant in (("period_start", start_utc), ("period_end", end_utc))
            if instant is None
        ]
        if missing:
            raise PartialDataIncompleteError(
                "Balance record carries no usable period edges",
                context={"missing_dimensions": missing},
            )

        calendar_field = self._first_present(_CALENDAR_ID_ALIASES, raw)
        label_field = self._first_present(_FISCAL_LABEL_ALIASES, raw)
        cutoff_field = self._first_present(_CUTOFF_TZ_ALIASES, raw)
        calendar_raw = raw[calendar_field] if calendar_field else None
        label_raw = raw[label_field] if label_field else None
        cutoff_raw = raw[cutoff_field] if cutoff_field else None
        return PeriodBoundary(
            start_utc=start_utc,
            end_utc=end_utc,
            fiscal_label=(
                str(label_raw).strip() if label_raw is not None else "BALANCE"
            ),
            calendar_id=(
                self._clean_text(str(calendar_raw)).upper()
                if calendar_raw is not None
                else "UNSPECIFIED"
            ),
            cutoff_tz=(str(cutoff_raw).strip() if cutoff_raw is not None else "UTC"),
        )

    def _journal_ref(
        self,
        raw: Mapping[str, Any],
        *,
        account_code: str,
        amount: CurrencyAmount,
        boundary: PeriodBoundary,
    ) -> str:
        """Resolve the mandatory provenance pointer, synthesizing a stable one if absent."""
        field = self._first_present(_JOURNAL_REF_ALIASES, raw)
        value = raw[field] if field is not None else None
        if value is not None and not isinstance(value, (bytes, bytearray)):
            candidate = (
                unicodedata.normalize("NFKC", self._clean_text(str(value)))
                .strip()
                .upper()
            )
            candidate = candidate.replace("/", ".").replace(" ", ".")[:64]
            if _JOURNAL_REF_RE.fullmatch(candidate):
                return candidate
        # Deterministic content digest: identical source bytes yield an identical
        # pointer, so a re-generation replays the same audit provenance.
        digest = hashlib.sha256(
            f"{boundary.canonical_key()}|{account_code}|{amount.to_decimal_str()}".encode(
                "utf-8"
            )
        ).hexdigest()
        return f"SYN:{digest[:_JOURNAL_REF_DIGEST_CHARS]}"

    def _normal_balance(self, record: Mapping[str, Any], account_code: str) -> str:
        """Read the normal-balance side, defaulting to ``debit`` with a WARN."""
        field = self._first_present(_BALANCE_SIDE_ALIASES, record)
        value = record[field] if field is not None else None
        side = (
            _NORMAL_BALANCE.get(str(value).strip().lower())
            if value is not None
            else None
        )
        if side is None:
            self._log.warning("acl.missing_balance_side", account_code=account_code)
            return "debit"
        return side

    def _resolve_levels(self, entries: dict[str, dict[str, Any]]) -> dict[str, int]:
        """Derive parent-chain depth per node with no recursion and a hard step bound.

        Every node is walked in input order and receives a level: cycle edges are cut
        and reported, unresolvable parents promote the node to root, and chains deeper
        than the entity's bound are cut. Each cut makes the walked node a root, so the
        walk always terminates and always covers ``entries`` exactly once.
        """
        levels: dict[str, int] = {}
        for start in entries:
            if start in levels:
                continue
            path: list[str] = []
            position: dict[str, int] = {}
            current: str | None = start
            root_level = 1
            while True:
                if current is None:
                    root_level = 1
                    break
                if current in levels:
                    root_level = levels[current] + 1
                    break
                if current in position:
                    cycle = path[position[current] :]
                    self._sever(entries, path[-1])
                    self._log.error(
                        "acl.cycle_detected",
                        account_code=cycle[0],
                        cycle_path_codes=list(cycle[:_MAX_CYCLE_REPORT_ITEMS]),
                    )
                    root_level = 1
                    break
                entry = entries.get(current)
                if entry is None:
                    # Parent outside the listing: the deepest walked node is an orphan.
                    self._sever(entries, path[-1])
                    self._log.info("acl.orphan_promoted", account_code=path[-1])
                    root_level = 1
                    break
                if len(path) >= _MAX_TREE_LEVEL:
                    self._sever(entries, path[-1])
                    self._log.warning(
                        "acl.depth_capped",
                        account_code=path[-1],
                        max_level=_MAX_TREE_LEVEL,
                    )
                    root_level = 1
                    break
                path.append(current)
                position[current] = len(path) - 1
                current = entry["parent"]

            depth = root_level
            for node in reversed(path):
                levels[node] = min(depth, _MAX_TREE_LEVEL)
                depth += 1
        return levels

    @staticmethod
    def _sever(entries: dict[str, dict[str, Any]], code: str) -> None:
        """Drop a node's parent edge so it becomes a root; caller logs why."""
        entry = entries.get(code)
        if entry is not None:
            entry["parent"] = None

    def _report_unknown_fields(self, raw: Mapping[str, Any]) -> None:
        """Log unrecognized field names only (never values) and carry on."""
        for key in sorted(raw, key=str):
            name = key if isinstance(key, str) else str(key)
            if name not in _KNOWN_FIELDS:
                self._unknown_fields += 1
                self._log.debug("acl.unknown_field", field_name=name)

    @staticmethod
    def _clean_text(value: str) -> str:
        """Drop control characters and zero-width codepoints; keep UTF-8 intact."""
        cleaned = value
        for invisible in _INVISIBLE_CHARS:
            cleaned = cleaned.replace(invisible, "")
        return "".join(char for char in cleaned if char not in _CONTROL_CHARS)
