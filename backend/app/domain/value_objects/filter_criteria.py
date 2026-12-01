"""Typed report filter criteria (§2.2 value objects, §5.3 input validation).

``FilterCriterion`` / ``FilterCriteria`` are the domain vocabulary for report
filter dimensions (department, cost center, account code/range, jurisdiction).
They serve two contracts:

* ``canonical_key()`` is the stable, permutation-invariant serialization fed
  into the generation determinism key (§2.4) — identical parameter sets must
  hash identically so idempotent retries resolve to one artifact.
* ``to_predicates()`` yields a neutral structural form (``PredicateSpec``)
  that repository adapters translate into parameterized SQL fragments — this
  module never produces SQL text (§5.5 injection prevention).

Values are validated server-authoritatively here (the DTO layer checks wire
shape first): dimension allowlist, per-op cardinality, ≤ 200-char UTF-8
strings, ``Decimal``-only numerics capped at 4 dp (§5.3, §2.2 precision).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import ClassVar, Literal

from app.domain.errors import DomainError, PrecisionOverflowError

__all__ = ["ALLOWED_DIMENSIONS", "FilterCriteria", "FilterCriterion", "PredicateSpec"]

ALLOWED_DIMENSIONS = frozenset(
    {"department", "cost_center", "account_code", "account_range", "jurisdiction"}
)

_IN_VALUE_CAP = 500
_ITEMS_CAP = 20
_VALUE_LEN_CAP = 200
_MAX_DP = 4
_CANONICAL_BYTES_CAP = 4096

# Dimension names are validated as canonical identifiers *after* lowercase
# normalization, so 'Department' cannot bypass the allowlist (CWE-180).
_DIMENSION_RE = re.compile(r"[a-z_]{1,64}")

# SQL LIKE / glob metacharacters — no adapter may treat filter values as
# patterns, but reject them defensively so a LIKE-capable adapter is safe.
_SQL_METACHARS = frozenset("%_*?[]")


def _tag(value: str | Decimal) -> str:
    """Type-tagged, length-prefixed rendering used for canonical hashing.

    The length prefix makes the serialization unambiguous: a value containing
    ':' or ',' cannot shift the parse boundary of another value.
    """
    if isinstance(value, str):
        return f"s:{len(value.encode('utf-8'))}:{value}"
    # format(v, 'f') forces plain notation — never scientific/exponent form —
    # so equal Decimals always render byte-identically.
    rendered = format(value, "f")
    return f"d:{len(rendered)}:{rendered}"


def _err(message: str, dimension: str = "", op: str = "") -> DomainError:
    """Generic INVALID_FILTER error; never enumerates valid dimensions."""
    return DomainError(message, "INVALID_FILTER", {"dimension": dimension, "op": op})


@dataclass(frozen=True, slots=True)
class PredicateSpec:
    """Neutral bind-parameter contract consumed only by repository adapters.

    ``infrastructure/db/repositories/*`` is the sole consumer permitted to
    turn this into SQL, and it binds ``values`` as named parameters — never
    interpolated. Output is ANDed with the RLS predicate from
    ``PermissionService.row_level_predicate``; callers must validate
    ``jurisdiction`` values against the JWT claim before construction (this
    VO cannot know the caller's scope).
    """

    dimension: str
    op: str
    values: tuple[str | Decimal, ...]


@dataclass(frozen=True, slots=True)
class FilterCriterion:
    """One typed filter dimension with its operator and bounded operands."""

    dimension: str
    op: Literal["eq", "in", "range"]
    values: tuple[str | Decimal, ...]

    def __post_init__(self) -> None:
        # object.__setattr__ is the only mutation allowed: canonicalizing the
        # dimension spelling and taking a private tuple copy are set-up, not
        # state change — caller input is never mutated.
        object.__setattr__(self, "dimension", self.dimension.lower())
        object.__setattr__(self, "values", tuple(self.values))
        self.validate()

    def validate(self) -> None:
        """Enforce allowlist, cardinality, precision and value-legality rules."""
        if type(self.dimension) is not str or not _DIMENSION_RE.fullmatch(
            self.dimension
        ):
            raise _err("Filter dimension must be a canonical identifier.")
        if self.dimension not in ALLOWED_DIMENSIONS:
            raise _err("Unknown filter dimension.", self.dimension, self.op)
        if self.op not in ("eq", "in", "range"):
            raise _err("Unknown filter operator.", self.dimension, self.op)

        count = len(self.values)
        if self.op == "eq" and count != 1:
            raise _err("'eq' requires exactly one value.", self.dimension, self.op)
        if self.op == "in" and not 1 <= count <= _IN_VALUE_CAP:
            raise _err(
                f"'in' requires 1..{_IN_VALUE_CAP} values.", self.dimension, self.op
            )
        if self.op == "range" and count != 2:
            raise _err("'range' requires exactly two values.", self.dimension, self.op)

        # A mixed str/Decimal set has no total ordering; range comparison
        # would raise TypeError instead of a domain error.
        if len({type(v) for v in self.values}) > 1:
            raise _err(
                "Values must be uniformly string or numeric.",
                self.dimension,
                self.op,
            )

        for value in self.values:
            self._validate_value(value)

        if self.op == "range" and self.values[0] > self.values[1]:
            raise _err(
                "Range low bound exceeds high bound.", self.dimension, self.op
            )

    def _validate_value(self, value: str | Decimal) -> None:
        """Validate one operand: exact type, encoding, length, precision."""
        # Exact-type checks, not isinstance: bool is an int subclass and
        # transitively-imported numpy float types must not masquerade as
        # Decimal (IEEE-754 drift across RLS boundaries, CWE-843).
        if type(value) is float or type(value) is bool:
            raise _err(
                "Numeric filter values must be decimal.", self.dimension, self.op
            )
        if type(value) is str:
            if not value.strip():
                raise _err(
                    "Filter values must be non-empty.", self.dimension, self.op
                )
            if len(value) > _VALUE_LEN_CAP:
                raise _err(
                    f"Filter values must be at most {_VALUE_LEN_CAP} characters.",
                    self.dimension,
                    self.op,
                )
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise _err(
                    "Filter values must be UTF-8 text.", self.dimension, self.op
                ) from exc
            if any(ch in _SQL_METACHARS for ch in value):
                raise _err(
                    "Filter values contain illegal characters.",
                    self.dimension,
                    self.op,
                )
            return
        if type(value) is not Decimal:
            raise _err(
                "Numeric filter values must be decimal.", self.dimension, self.op
            )
        # NaN/Infinity pass isinstance(Decimal) but make BETWEEN predicates
        # silently always-false — a silent-empty-result bug (§2.4).
        if value.is_nan() or value.is_infinite():
            raise _err("Filter values must be finite.", self.dimension, self.op)
        exponent = value.as_tuple().exponent
        if isinstance(exponent, int) and -exponent > _MAX_DP:
            # errors.py forbids raw Decimal objects in error context — pass
            # the plain-notation string rendering instead.
            raise PrecisionOverflowError(
                f"Filter bound exceeds {_MAX_DP} decimal places.",
                {
                    "dimension": self.dimension,
                    "op": self.op,
                    "max_dp": _MAX_DP,
                    "value": format(value, "f"),
                },
            )

    def canonical_fragment(self) -> str:
        """Render this criterion in canonical, permutation-stable form."""
        if self.op == "in":
            # Order normalization applies to 'in' only: sort and de-duplicate
            # by tagged rendering (total, locale-independent comparator).
            tags = list(dict.fromkeys(sorted(_tag(v) for v in self.values)))
        else:
            # 'range' endpoints keep declared low-high order — collapsing
            # (b, a) onto (a, b) would erase a semantic distinction.
            tags = [_tag(v) for v in self.values]
        return f"{self.dimension}={self.op}:{','.join(tags)}"

    def to_predicate(self) -> PredicateSpec:
        """Return the neutral predicate structure for repository adapters."""
        return PredicateSpec(self.dimension, self.op, self.values)


@dataclass(frozen=True, slots=True)
class FilterCriteria:
    """An immutable, duplicate-free set of filter criteria (empty = no filter)."""

    items: tuple[FilterCriterion, ...]

    #: Identity element for composition; its canonical key is a fixed golden
    #: hash — the SHA-256 of the empty rendering — treated as a security
    #: fixture: any serialization drift changes it and must be deliberate.
    EMPTY: ClassVar["FilterCriteria"]

    def __post_init__(self) -> None:
        object.__setattr__(self, "items", tuple(self.items))
        self.validate()

    def validate(self) -> None:
        """Validate each criterion and reject duplicate (dimension, op) pairs."""
        if len(self.items) > _ITEMS_CAP:
            raise _err(f"At most {_ITEMS_CAP} filter criteria are allowed.")
        seen: set[tuple[str, str]] = set()
        for criterion in self.items:
            criterion.validate()
            pair = (criterion.dimension, criterion.op)
            if pair in seen:
                raise _err(
                    "Duplicate filter criterion for the same dimension and operation.",
                    pair[0],
                    pair[1],
                )
            seen.add(pair)

    def canonical_key(self) -> str:
        """SHA-256 hex over the canonically ordered serialization.

        Criteria are sorted by ``(dimension, op)`` and rendered
        ``dimension=op:v1,v2|...`` so ``{dept=A, dept=B}`` and
        ``{dept=B, dept=A}`` hash identically (§2.4 determinism). The input
        is byte-capped before hashing (DoS bound, CWE-400); ``EMPTY`` yields
        the well-known SHA-256 of the empty byte string.
        """
        rendered = "|".join(sorted(c.canonical_fragment() for c in self.items)).encode(
            "utf-8"
        )
        if len(rendered) > _CANONICAL_BYTES_CAP:
            raise _err("Filter criteria exceed the canonical serialization limit.")
        return hashlib.sha256(rendered).hexdigest()

    def to_predicates(self) -> tuple[PredicateSpec, ...]:
        """Return neutral predicate specs, ordered by ``(dimension, op)``.

        Repository adapters bind every value as a named parameter — no SQL is
        produced here. Consumers AND these with the RLS predicate from
        ``PermissionService.row_level_predicate`` (user filters only narrow,
        never widen, the authorized row set) and must have validated any
        ``jurisdiction`` values against the caller's JWT claim beforehand.
        """
        return tuple(
            sorted(
                (c.to_predicate() for c in self.items),
                key=lambda p: (p.dimension, p.op),
            )
        )


FilterCriteria.EMPTY = FilterCriteria(items=())
