"""Canonical ordering and serialization for the determinism invariant (§2.4).

Identical inputs (parameter set + source-data snapshot) must produce identical
report output bytes. Two rules from that invariant are enforced here: every
collection passes through a *total* order with a final unique discriminator,
and every fingerprint is taken over a canonical serialization — sorted keys,
no dict-iteration reliance, no ``repr(float)``, no locale-sensitive formatting.
The canonical form is a frozen business contract: changing it changes the hash
of every artifact persisted to date, so it is a deliberate, versioned act.

Stdlib-only; the only inward imports are domain value objects supplying the
canonical keys these hashes compose (Dependency Rule, §3.1). No third-party
canonical-json library — dependency drift over the 7-year artifact-retention
window would silently break reproducibility.

Security boundary: the digests below are content fingerprints for identity and
reproducibility, **not** security tokens, MACs, or access-control keys
(CWE-345). The client-supplied ``Idempotency-Key`` UUID stays the primary
idempotency key; ``parameter_hash`` only confirms that a key was reused with
semantically identical parameters. Cryptographic sealing of the audit chain is
owned by the audit repository, not by this module.

Errors raised here are programmer or upstream-data-quality errors — never
user-correctable. Module C must map them to a generic 500 carrying only
``error_code`` and ``correlation_id``; the messages must go to structured logs
(§8.1), never into an HTTP body (OWASP A05).

Caller contracts asserted nowhere at runtime inside this module:
* ``formatting`` mappings must arrive with default-valued keys already stripped
  by the report-assembly step, so cosmetic defaults cannot shift the hash.
  This module is a pure function over what it receives and never consults a
  defaults registry; the contract is enforced by use-case tests.
* Payload values must be ``Decimal``/``CurrencyAmount``, never raw ``float``
  (fixed-point invariant, §2.4) — enforced fail-closed by ``canonical_json``.
* Row sets must satisfy the (> 100k rows → async worker) gate *before*
  ``snapshot_hash`` is invoked (CWE-400).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from decimal import Decimal
from typing import Any, TypeVar

from app.domain.errors import DomainError
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.filter_criteria import FilterCriteria

__all__ = ["canonical_json", "parameter_hash", "snapshot_hash", "total_order"]

T = TypeVar("T")

# Module-local codes (same convention as filter_criteria's INVALID_FILTER):
# they are not part of errors.CODES because a valid request never produces
# them — the API mapper routes each to a generic 500 /
# INTERNAL_DETERMINISM_VIOLATION with a correlation_id.
_NON_TOTAL_ORDER = "NON_TOTAL_ORDER"
_INCOMPARABLE_KEY_TYPES = "INCOMPARABLE_KEY_TYPES"
_KEY_NOT_TUPLE = "KEY_NOT_TUPLE"
_FLOAT_IN_CANONICAL = "FLOAT_IN_CANONICAL"
_NON_CANONICAL_TYPE = "NON_CANONICAL_TYPE"

# Composite discriminator every snapshot row must carry; all three components
# are strings so the order is a total lexicographic comparison (§2.5).
_ROW_KEY_FIELDS = ("section_id", "row_key", "column_key")

# errors.py caps error context at 20 keys / 20 sequence items.
_MAX_REPORTED_DUPES = 20

def _error(code: str, message: str, context: dict[str, Any] | None = None) -> DomainError:
    """Build a determinism-invariant DomainError; context carries opaque ids only."""
    return DomainError(message, code, context)

def _normalize(obj: Any, location: str) -> Any:
    """Return the canonical, JSON-safe form of *obj*; *location* labels payload paths."""
    # bool before int: bool is an int subclass, and json renders true/false
    # whereas int rendering of True would silently change payload bytes.
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, str):
        # NFC (CWE-176): "Cafe\u0301" and "Café" must hash alike, otherwise an
        # NFD-encoded re-submission defeats idempotency collision detection.
        # Callers must not pre-normalize with NFD/NFKC.
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, float):
        # Fail closed: IEEE-754 repr drift violates §2.4's fixed-point rule.
        raise _error(
            _FLOAT_IN_CANONICAL,
            "Raw float in determinism payload; supply Decimal instead.",
            {"location": location},
        )
    if isinstance(obj, int):
        return obj
    if isinstance(obj, Decimal):
        if obj.is_nan() or obj.is_infinite():
            # NaN/Infinity have no stable textual form and are never a valid
            # monetary figure — sentinels, not values (§7).
            raise _error(
                _NON_CANONICAL_TYPE,
                "Decimal values must be finite.",
                {"location": location},
            )
        # Plain notation only (same directive as filter_criteria._tag), so
        # Decimal("1.01E+1") and Decimal("10.1") render byte-identically.
        # Trailing zeros remain significant: Decimal("10.10") != "10.1"; the
        # ACL upstream must normalize zero-padding representations.
        return format(obj, "f")
    # datetime before date: datetime subclasses date, and accepting a naive or
    # non-UTC one would smuggle locale/tz state into the digest (§2.4).
    if isinstance(obj, datetime.datetime):
        if obj.tzinfo is None:
            raise _error(
                _NON_CANONICAL_TYPE,
                "Naive datetime in determinism payload; must be UTC-aware.",
                {"location": location},
            )
        return obj.astimezone(datetime.timezone.utc).isoformat()
    if isinstance(obj, datetime.date):
        return obj.isoformat()
    if isinstance(obj, Mapping):
        normalized: dict[str, Any] = {}
        for key, value in obj.items():
            # Exact type: an int key would be coerced to "1" by json.dumps,
            # a format-sensitive conversion that drifts across locales.
            if type(key) is not str:
                raise _error(
                    _NON_CANONICAL_TYPE,
                    "Mapping keys in determinism payloads must be strings.",
                    {"location": location},
                )
            canonical_key = unicodedata.normalize("NFC", key)
            if canonical_key in normalized:
                # Two distinct keys collapsing to one would silently drop a
                # payload field from the hash — fail closed instead.
                raise _error(
                    _NON_CANONICAL_TYPE,
                    "Mapping keys collide after Unicode normalization.",
                    {"location": location},
                )
            normalized[canonical_key] = _normalize(value, f"{location}.{canonical_key}")
        # Lexicographic key sort removes dict-build-order variance; json's
        # sort_keys is belt-and-braces over this explicit ordering.
        return {key: normalized[key] for key in sorted(normalized)}
    if isinstance(obj, (list, tuple)):
        # Order is preserved: sequences reaching here are already total-ordered
        # by the caller (see total_order), so reordering would break meaning.
        return [
            _normalize(value, f"{location}[{index}]")
            for index, value in enumerate(obj)
        ]
    raise _error(
        _NON_CANONICAL_TYPE,
        f"Unsupported type in determinism payload: {type(obj).__name__}.",
        {"location": location},
    )

def canonical_json(obj: Any) -> bytes:
    """Serialize *obj* to the platform's canonical JSON byte form.

    Sorted keys, sequences preserved in given order, ``Decimal`` rendered in
    plain notation via ``str``, tz-aware datetimes as ISO-8601 UTC, UTF-8 with
    ``ensure_ascii=False`` so Unicode entity names hash faithfully (§7), and
    compact separators. ``float``, naive datetimes, non-string mapping keys and
    any other type raise ``DomainError`` — the payload surface is an allowlist,
    not an open ``Any`` (CWE-20).

    The canonical form is frozen: changing it invalidates every stored
    ``parameter_hash``/``snapshot_hash`` (7-year retention).
    """
    return json.dumps(
        _normalize(obj, "$"),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

def total_order(items: Iterable[T], key: Callable[[T], tuple]) -> list[T]:
    """Sort *items* by *key*, rejecting any key that is not total.

    Callers must include a final unique discriminator in *key*: Python's sort
    stability is not sufficient for cross-run byte determinism, so equal full
    keys are a hard failure rather than a documented caveat.

    Returns the new ordered list. Raises ``DomainError`` with
    ``KEY_NOT_TUPLE`` when *key* yields a non-tuple, ``INCOMPARABLE_KEY_TYPES``
    when key elements are not mutually comparable (raw ``TypeError`` must never
    leak, CWE-707), and ``NON_TOTAL_ORDER`` for duplicate full keys.
    """
    materialized = list(items)
    keys: list[tuple] = []
    for item in materialized:
        computed = key(item)
        if not isinstance(computed, tuple):
            raise _error(
                _KEY_NOT_TUPLE,
                "Total-order key must return a tuple.",
                {"key_type": type(computed).__name__},
            )
        keys.append(computed)

    try:
        positions = sorted(range(len(materialized)), key=keys.__getitem__)
    except TypeError as exc:
        raise _error(
            _INCOMPARABLE_KEY_TYPES,
            "Total-order key elements are not mutually comparable.",
            {"item_count": len(materialized)},
        ) from exc

    ordered_keys = [keys[position] for position in positions]
    duplicate_positions = [
        str(position)
        for position in range(1, len(ordered_keys))
        if ordered_keys[position] == ordered_keys[position - 1]
    ][:_MAX_REPORTED_DUPES]
    if duplicate_positions:
        # Indices only: values may be account identifiers from the upstream
        # snapshot, which must not enter error payloads.
        raise _error(
            _NON_TOTAL_ORDER,
            "Sort key is not total: at least two items share the full key.",
            {"duplicate_positions": duplicate_positions},
        )
    return [materialized[position] for position in positions]

def parameter_hash(
    report_type: str,
    range: DateRange,
    entity_id: str,
    criteria: FilterCriteria,
    formatting: Mapping[str, Any],
) -> str:
    """SHA-256 hex over the canonical parameter set — command identity (§2.4).

    Composes the value objects' own canonical keys (both already permutation-
    and locale-stable strings) so filter declaration order cannot shift the
    digest. Used for rejection-cycle lineage and to confirm that a reused
    idempotency key carries identical parameters; it is a content fingerprint,
    not a security token (CWE-345), and never the sole idempotency identifier.

    ``formatting`` must have had default-valued keys stripped by the assembly
    step — see the module docstring. Raises the ``DomainError``s of
    ``canonical_json`` on float, naive-datetime or non-canonical inputs.
    """
    payload = {
        "report_type": report_type,
        "range": range.canonical_key(),
        "entity_id": entity_id,
        "criteria": criteria.canonical_key(),
        "formatting": dict(formatting),
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()

def _row_key(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """Total-order key of one snapshot row; components validated by snapshot_hash."""
    return (row["section_id"], row["row_key"], row["column_key"])

def snapshot_hash(snapshot_id: str, rows: Sequence[Mapping[str, Any]]) -> str:
    """SHA-256 hex over a snapshot's identity and total-ordered rows (§2.5).

    The total order is fixed by ``total_order`` *before* any incremental
    ``hashlib.update``: never parallelize per-row hashing without preserving
    that sequence (CWE-367). Each row is serialized and fed one at a time, so
    peak memory is one row's bytes rather than the whole payload (§7.3).

    Duplicate ``(section_id, row_key, column_key)`` tuples — e.g. from a bad
    ERP extract — raise ``NON_TOTAL_ORDER`` rather than being silently deduped.
    Callers must route row sets above the async threshold here only from the
    async worker, after the snapshot has been materialized (CWE-400).
    """
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise _error(
                _NON_CANONICAL_TYPE,
                "Snapshot rows must be mappings.",
                {"location": f"rows[{index}]"},
            )
        for field in _ROW_KEY_FIELDS:
            if field not in row:
                raise _error(
                    _NON_CANONICAL_TYPE,
                    f"Snapshot row is missing '{field}'.",
                    {"location": f"rows[{index}]"},
                )
            # Homogeneous string components keep the comparator total: a
            # Decimal in one row and a str in another would raise TypeError
            # mid-sort (CWE-707), and "001" vs "1" padding changes the order.
            if type(row[field]) is not str:
                raise _error(
                    _INCOMPARABLE_KEY_TYPES,
                    "Snapshot row key components must be strings.",
                    {"location": f"rows[{index}].{field}"},
                )

    digest = hashlib.sha256()
    digest.update(canonical_json({"snapshot_id": snapshot_id}))
    for row in total_order(rows, key=_row_key):
        digest.update(canonical_json(row))
    return digest.hexdigest()
