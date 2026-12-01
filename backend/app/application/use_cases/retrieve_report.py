"""Retrieve persisted report artifacts: the query side of the report lifecycle (§4.1, §7.1).

CQRS-in-spirit read half — it never writes, which is what lets the injected
``UnitOfWork`` resolve to a read replica (lag-aware fallback lives in the driver, §3.3).
Standard library plus ports and domain types only (Dependency Rule, §3.1): no transport,
ORM or cache-driver type crosses inward, and the page shape stays plain so the interface
adapter owns the wire envelope.

Guard order inside ``get`` is load-bearing: identifier format, then RBAC, then a cache read
only under a freshly derived row-level scope, then the artifact itself. A cache hit therefore
cannot bypass an authorization check, and a permission revoked after a cached write still
denies rather than serving the cached artifact.

Freshness is always answered explicitly: the database is authoritative, so anything read
from it is fresh; only a cache-served payload can carry ``stale``. Cacheability is derived
from the artifact's own lifecycle state and never from a client hint (§7.1).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Generic, Protocol, TypeVar

from app.application.ports.cache_port import MAX_KEY_LENGTH, CacheKeys, CachePort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService, RlsPredicate
from app.domain.entities.report import EM_DASH, CellKind, LifecycleState, Report
from app.domain.errors import DomainError, InsufficientPermissionError, NotFoundError

__all__ = [
    "Freshness",
    "Page",
    "Principal",
    "ReportFilters",
    "ReportMetadataView",
    "ReportSummary",
    "ReportView",
    "RetrieveReportUseCase",
    "SectionPageView",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action/resource strings: a free-form label would not resolve against the
# permission matrix, and the resource must be the action's first dotted segment.
VIEW_ACTION = "report.view"
REPORT_RESOURCE = "report"

# §4.1 pagination contract. The default is conservative for interactive viewers; the
# ceiling is re-applied here as defense-in-depth even when the controller clamped first.
_DEFAULT_LIMIT = 50
_MIN_LIMIT = 1
_MAX_PAGE_LIMIT = 200

# §7.1: approved artifacts are effectively permanent, so the TTL is a safety net and the
# real invalidation is an explicit eviction (plus a new version id) on re-generation.
_APPROVED_CACHE_TTL_SECONDS = 3600

# Opaque cursor tokens reach the repository untouched; only an upper bound is enforced here,
# so a megabyte of base64 cannot reach a bind parameter or a cache key (CWE-770).
_MAX_CURSOR_CHARS = 1024

# Allowlist, not blocklist: an identifier reaching a bind parameter, a cache key or a log
# line must be opaque and short (CWE-20 / CWE-22).
_ID_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")

# Mirrors the aggregate's closed report-type set; unknown types would reach template
# lookup and audit-log categorization (CWE-20).
_VALID_REPORT_TYPES: frozenset[str] = frozenset(
    {
        "income_statement",
        "balance_sheet",
        "cash_flow",
        "trial_balance",
        "consolidated",
    }
)

_VALID_STATES: frozenset[str] = frozenset(member.value for member in LifecycleState)

# The aggregate's sealing states (§2.5). The specification's cacheable pair is
# "Approved/Published"; this codebase has no PUBLISHED member, and ARCHIVED is the
# immutable post-approval retention state, so both sealed states are cache-fronted.
_CACHEABLE_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.APPROVED, LifecycleState.ARCHIVED}
)

# Same states in serialized form, for validating a payload read back from cache.
_CACHEABLE_STATE_VALUES: frozenset[str] = frozenset(
    state.value for state in _CACHEABLE_STATES
)

# History-page badge text, derived from state so the list payload never needs a join.
_STATUS_BADGES: Mapping[str, str] = {
    LifecycleState.DRAFT.value: "Generated",
    LifecycleState.PENDING_REVIEW.value: "Pending",
    LifecycleState.APPROVED.value: "Approved",
    LifecycleState.REVISION_REQUIRED.value: "Rejected",
    LifecycleState.ARCHIVED.value: "Archived",
}

# Rows projected into a view model built straight from an aggregate (the command-side
# ``from_report`` path). Bounds response size, not scan size.
_MAX_ROWS_PER_VIEW = 200

_T = TypeVar("_T")

def _invalid_field(name: str, reason: str) -> DomainError:
    """Structured validation failure carrying the offending field name only."""
    return DomainError(
        f"{name} is invalid.",
        "INVALID_FIELD_FORMAT",
        {"field": name, "reason": reason},
    )

class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool

@dataclass(frozen=True, slots=True)
class Page(Generic[_T]):
    """Plain ordered page; the interface adapter adds the HTTP envelope and ``_links``.

    Declared here because the transport-side pagination helper sits outside this layer's
    dependency set — a use case must not import upward.
    """

    items: tuple[_T, ...] = ()
    next_cursor: str | None = None
    has_more: bool = False

    def to_envelope(self) -> dict[str, Any]:
        """Return the ``items`` / ``next_cursor`` / ``has_more`` triple (§4.1)."""
        return {
            "items": [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in self.items
            ],
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
        }

@dataclass(frozen=True, slots=True)
class ReportFilters:
    """Optional narrowing dimensions for the history listing.

    Every dimension is *narrowing only*: a value outside the principal's row-level scope
    cannot widen it, and ``entity_id`` is intersected with the authorized set before the
    query is composed (§5.2).
    """

    entity_id: str | None = None
    from_utc: str | date | datetime | None = None
    to_utc: str | date | datetime | None = None
    report_type: str | None = None
    lifecycle_state: str | None = None
    lineage_root_id: str | None = None

    @property
    def date_from(self) -> str | date | datetime | None:
        """Alias read by the repository's structural filter lookup."""
        return self.from_utc

    @property
    def date_to(self) -> str | date | datetime | None:
        """Alias read by the repository's structural filter lookup."""
        return self.to_utc

    @property
    def state(self) -> str | None:
        """Alias read by the repository's structural filter lookup."""
        return self.lifecycle_state

@dataclass(frozen=True, slots=True)
class ReportMetadataView:
    """Artifact provenance and disclosures — identifiers and scalars, never row payloads.

    Numeric figures stay decimal *strings*: the Generation Engine's fixed-point invariant
    (§2.2) is destroyed the moment a projection turns a figure into a JSON float.
    """

    report_id: str
    version_no: int
    lifecycle_state: str
    parameter_hash: str | None
    data_snapshot_id: str | None
    precision_mode: str | None
    fiscal_calendar_ref: str | None
    fiscal_label: str | None
    rounding_variance: str | None
    generated_at_utc: str
    sealed_at: str | None
    lineage_root_id: str | None
    missing_data_flags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Project onto a JSON-safe mapping (also the cache payload shape)."""
        return {
            "report_id": self.report_id,
            "version_no": self.version_no,
            "lifecycle_state": self.lifecycle_state,
            "parameter_hash": self.parameter_hash,
            "data_snapshot_id": self.data_snapshot_id,
            "precision_mode": self.precision_mode,
            "fiscal_calendar_ref": self.fiscal_calendar_ref,
            "fiscal_label": self.fiscal_label,
            "rounding_variance": self.rounding_variance,
            "generated_at_utc": self.generated_at_utc,
            "sealed_at": self.sealed_at,
            "lineage_root_id": self.lineage_root_id,
            "missing_data_flags": list(self.missing_data_flags),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "ReportMetadataView":
        """Rebuild from a cache payload; a payload missing identity fails closed."""
        report_id = payload.get("report_id")
        state = payload.get("lifecycle_state")
        version_no = payload.get("version_no")
        stamp = payload.get("generated_at_utc")
        if not isinstance(report_id, str) or not isinstance(state, str):
            raise ValueError("cached report metadata payload is malformed")
        if type(version_no) is not int or not isinstance(stamp, str):
            raise ValueError("cached report metadata payload is malformed")
        flags = payload.get("missing_data_flags") or ()
        if not isinstance(flags, (list, tuple)) or not all(
            isinstance(flag, str) for flag in flags
        ):
            raise ValueError("cached report metadata payload is malformed")
        return cls(
            report_id=report_id,
            version_no=version_no,
            lifecycle_state=state,
            parameter_hash=_text(payload.get("parameter_hash")),
            data_snapshot_id=_text(payload.get("data_snapshot_id")),
            precision_mode=_text(payload.get("precision_mode")),
            fiscal_calendar_ref=_text(payload.get("fiscal_calendar_ref")),
            fiscal_label=_text(payload.get("fiscal_label")),
            rounding_variance=_text(payload.get("rounding_variance")),
            generated_at_utc=stamp,
            sealed_at=_text(payload.get("sealed_at")),
            lineage_root_id=_text(payload.get("lineage_root_id")),
            missing_data_flags=tuple(flags),
        )

@dataclass(frozen=True, slots=True)
class SectionPageView:
    """One page of one section: column descriptors plus stringified typed cells."""

    section_id: str | None = None
    columns: tuple[Mapping[str, Any], ...] = ()
    rows: tuple[Mapping[str, Any], ...] = ()
    next_cursor: str | None = None
    has_more: bool = False
    total_rows: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Project onto a JSON-safe mapping."""
        return {
            "section_id": self.section_id,
            "columns": [dict(column) for column in self.columns],
            "rows": [dict(row) for row in self.rows],
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
            "total_rows": self.total_rows,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "SectionPageView":
        """Rebuild from a cache payload; anything not exactly as written fails closed."""
        rows = payload.get("rows") or ()
        columns = payload.get("columns") or ()
        if not isinstance(rows, (list, tuple)) or not isinstance(
            columns, (list, tuple)
        ):
            raise ValueError("cached section page payload is malformed")
        if any(not isinstance(row, Mapping) for row in rows) or any(
            not isinstance(column, Mapping) for column in columns
        ):
            raise ValueError("cached section page payload is malformed")
        section_id = payload.get("section_id")
        if section_id is not None and not isinstance(section_id, str):
            raise ValueError("cached section page payload is malformed")
        has_more = payload.get("has_more", False)
        total_rows = payload.get("total_rows", 0)
        if type(has_more) is not bool or type(total_rows) is not int:
            raise ValueError("cached section page payload is malformed")
        return cls(
            section_id=section_id,
            columns=tuple(columns),
            rows=tuple(rows),
            next_cursor=_text(payload.get("next_cursor")),
            has_more=has_more,
            total_rows=total_rows,
        )

@dataclass(frozen=True, slots=True)
class Freshness:
    """Freshness indicator; ``stale`` is decided server-side only (§2.4, §7 edge cases)."""

    snapshot_taken_at_utc: str = ""
    stale: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Project onto a JSON-safe mapping."""
        return {
            "snapshot_taken_at_utc": self.snapshot_taken_at_utc,
            "stale": self.stale,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "Freshness":
        """Rebuild from a cache payload."""
        stamp = payload.get("snapshot_taken_at_utc")
        stale = payload.get("stale", False)
        if not isinstance(stamp, str) or type(stale) is not bool:
            raise ValueError("cached freshness payload is malformed")
        return cls(snapshot_taken_at_utc=stamp, stale=stale)

@dataclass(frozen=True, slots=True)
class ReportView:
    """Retrieval read model: metadata + one section page + hints + cache directives.

    ``_rls_scope`` is deliberately private and excluded from :meth:`to_dict`: it records the
    row-level scope under which the entry was produced, and is used only for cache-key
    attribution. It must never reach a client or a log.
    """

    report_metadata: ReportMetadataView
    sections_page: SectionPageView
    presentation_hints: Mapping[str, Any] = field(default_factory=dict)
    freshness: Freshness = field(default_factory=Freshness)
    cacheable: bool = False
    cache_ttl_seconds: int | None = None
    _rls_scope: Mapping[str, Any] = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Project onto the client/cache payload shape (``_links`` added by the adapter)."""
        return {
            "report_metadata": self.report_metadata.to_dict(),
            "data_sections": self.sections_page.to_dict(),
            "presentation_hints": dict(self.presentation_hints),
            "freshness": self.freshness.to_dict(),
            "cacheable": self.cacheable,
            "cache_ttl_seconds": self.cache_ttl_seconds,
        }

    @classmethod
    def from_report(
        cls,
        report: Report,
        *,
        freshness: str,
        cacheable: bool,
    ) -> "ReportView":
        """Project a freshly written aggregate for the command-side callers.

        Args:
            report: Just-written (or just-sealed) aggregate.
            freshness: Transport freshness token; anything other than ``"fresh"`` marks the
                payload stale, which also withdraws cacheability.
            cacheable: Whether the artifact may be cached; the caller owns that decision
                because only it knows the post-transition state.
        """
        stale = not (
            isinstance(freshness, str) and freshness.strip().casefold() == "fresh"
        )
        cacheable = bool(cacheable) and not stale
        sections = report.sections_view()
        if sections:
            section = sections[0]
            rows = tuple(getattr(section, "rows", ()) or ())
            page = SectionPageView(
                section_id=str(section.section_id),
                columns=_column_views(section),
                rows=tuple(_row_view(row) for row in rows[:_MAX_ROWS_PER_VIEW]),
                next_cursor=None,
                has_more=len(rows) > _MAX_ROWS_PER_VIEW,
                total_rows=len(rows),
            )
        else:
            # Empty-state edge case: an artifact with no sections is still a valid
            # document, and an empty page is more honest than a fabricated zero row.
            page = SectionPageView()
        return cls(
            report_metadata=_metadata_view(report),
            sections_page=page,
            presentation_hints=dict(report.presentation_hints_view()),
            freshness=Freshness(
                snapshot_taken_at_utc=_source_timestamp(report), stale=stale
            ),
            cacheable=cacheable,
            cache_ttl_seconds=_APPROVED_CACHE_TTL_SECONDS if cacheable else None,
        )

    @property
    def scope_fingerprint(self) -> str:
        """Row-level scope this view was produced under (``""`` when unrestricted)."""
        marker = self._rls_scope.get("fingerprint") if self._rls_scope else None
        return marker if isinstance(marker, str) else ""

@dataclass(frozen=True, slots=True)
class ReportSummary:
    """History-list row: identity, type, state and timing only.

    No cell values, account names or hashes — the history list is the payload most likely to
    land in an intermediary cache or a structured log, so its exposure surface is minimized.
    """

    report_id: str
    name: str | None
    report_type: str | None
    entity_id: str | None
    lifecycle_state: str
    version_no: int
    generated_at_utc: str | None
    status_badge: str

    def to_dict(self) -> dict[str, Any]:
        """Project onto a JSON-safe mapping."""
        return {
            "report_id": self.report_id,
            "name": self.name,
            "report_type": self.report_type,
            "entity_id": self.entity_id,
            "lifecycle_state": self.lifecycle_state,
            "version_no": self.version_no,
            "generated_at_utc": self.generated_at_utc,
            "status_badge": self.status_badge,
        }

class RetrieveReportUseCase:
    """Serve single-artifact pages and the history listing under RBAC plus row-level scope."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        cache: CachePort,
        perms: PermissionService,
    ) -> None:
        self._uow_factory = uow_factory
        self._cache = cache
        self._perms = perms

    def get(
        self,
        report_id: str,
        actor: Principal,
        *,
        section_id: str | None = None,
        cursor: str | None = None,
        limit: int = _DEFAULT_LIMIT,
        correlation_id: str | None = None,
    ) -> ReportView:
        """Return one page of one section of ``report_id`` for ``actor``.

        Args:
            report_id: Opaque artifact identifier.
            actor: Authenticated principal; must hold ``report.view`` and cover the
                artifact's row-level scope.
            section_id: Section to page through; the first stored section when omitted.
            cursor: Opaque row cursor produced by the previous page.
            limit: Rows to return; clamped to ``[1, 200]``.
            correlation_id: Request id, for structured logging only.

        Returns:
            A :class:`ReportView` whose ``cacheable`` flag follows the artifact's lifecycle
            state, never client input.

        Raises:
            DomainError: Malformed identifier or cursor.
            NotFoundError: Artifact or section absent, or hidden by jurisdiction/entity
                masking (one indistinguishable 404 shape — no existence oracle).
            InsufficientPermissionError: Missing ``report.view`` scope, unresolvable
                principal, or an artifact referencing accounts outside the caller's scope.
        """
        self._assert_id(report_id, "report_id")
        self._assert_cursor(cursor)
        if section_id is not None:
            self._assert_id(section_id, "section_id")
        page_size = self._clamp_limit(limit)

        # Short read-only transaction #1: identity and authorization only. It closes before
        # the cache round trip so no transaction is held open across network I/O, and
        # RlsPredicate is a frozen value object that is safe to carry out of it.
        with self._uow_factory() as uow:
            # The DB-loaded User aggregate is the permission source of truth; token claims
            # only look it up (§5.2 — client role flags are ignored).
            actor_user = None if actor is None else uow.users.get(actor.user_id)
            if actor_user is None:
                raise InsufficientPermissionError(
                    "Not authorized to view reports.",
                    {"action": VIEW_ACTION, "resource": REPORT_RESOURCE},
                )
            if self._perms.can(actor_user, VIEW_ACTION, REPORT_RESOURCE) is not True:
                # Denied before any artifact read: a cached entry must never answer a
                # request the caller is not entitled to make.
                raise InsufficientPermissionError(
                    "Not authorized to view reports.",
                    {"action": VIEW_ACTION, "resource": REPORT_RESOURCE},
                )
            predicate = self._perms.row_level_predicate(actor_user)

        fingerprint = _scope_fingerprint(predicate)

        served = self._serve_cached(
            report_id, predicate, fingerprint, section_id, cursor, page_size
        )
        if served is not None:
            self._log(actor, report_id, section_id, page_size, True, correlation_id)
            return served

        # Short read-only transaction #2: the artifact itself, reached on a cache miss or
        # when the cached entry could not be honored (state raced, scope narrowed, or this
        # exact page was never cached).
        with self._uow_factory() as uow:
            report = self._load_full_report(uow, report_id)
            if report is None:
                raise NotFoundError(
                    "Report not found.",
                    {"resource_type": "report", "resource_id": str(report_id)},
                )
            # Enforced before a view model exists, so no cell payload survives a denial.
            self._assert_visible(report, predicate, str(report_id))
            page = self._section_page(report, section_id, cursor, page_size)
            cacheable = _is_cacheable(report)
            view = ReportView(
                report_metadata=_metadata_view(report),
                sections_page=page,
                presentation_hints=dict(report.presentation_hints_view()),
                freshness=Freshness(
                    snapshot_taken_at_utc=_source_timestamp(report), stale=False
                ),
                cacheable=cacheable,
                cache_ttl_seconds=(_APPROVED_CACHE_TTL_SECONDS if cacheable else None),
                _rls_scope=_scope_marker(fingerprint),
            )

        self._write_cache(report, view, page, cursor, page_size, fingerprint)
        self._log(actor, report_id, section_id, page_size, False, correlation_id)
        return view

    def list(
        self,
        filters: ReportFilters,
        actor: Principal,
        *,
        cursor: str | None = None,
        limit: int = _DEFAULT_LIMIT,
    ) -> Page[ReportSummary]:
        """Return one page of accessible artifact summaries, newest first.

        Sections are never loaded on this path: summaries only, so a history page cannot
        become an unbounded row fetch or an indirect financial-data carrier.

        Raises:
            DomainError: Malformed limit, cursor, report type, lifecycle state or bound.
            InsufficientPermissionError: Missing ``report.view`` scope or unresolvable
                principal.
        """
        self._assert_cursor(cursor)
        page_size = self._clamp_limit(limit)
        selected = self._normalize_filters(filters)

        with self._uow_factory() as uow:
            actor_user = None if actor is None else uow.users.get(actor.user_id)
            if actor_user is None:
                raise InsufficientPermissionError(
                    "Not authorized to view reports.",
                    {"action": VIEW_ACTION, "resource": REPORT_RESOURCE},
                )
            if self._perms.can(actor_user, VIEW_ACTION, REPORT_RESOURCE) is not True:
                raise InsufficientPermissionError(
                    "Not authorized to view reports.",
                    {"action": VIEW_ACTION, "resource": REPORT_RESOURCE},
                )
            predicate = self._perms.row_level_predicate(actor_user)
            scoped = _narrow_entities(selected, predicate)
            if scoped is None:
                # Deny-all scope, or an entity filter entirely outside it: answer empty
                # without querying, and never widen the predicate to suit the request.
                self._log(actor, None, None, page_size, False, None)
                return Page()

            try:
                found = uow.reports.find_page(scoped, cursor, page_size, predicate)
            except ValueError as exc:
                # The adapter's cursor codec signals a tampered token with a bare
                # ValueError; that is a client error, not a server fault (CWE-20).
                if "cursor" not in str(exc).casefold():
                    raise
                raise _invalid_field("cursor", "is not a valid page cursor") from None

        self._log(actor, None, None, page_size, False, None)
        return Page(
            items=tuple(_summary_view(item) for item in _page_items(found)),
            next_cursor=_page_next_cursor(found),
            has_more=bool(getattr(found, "has_more", False)),
        )

    # -- guards ---------------------------------------------------------------

    @staticmethod
    def _assert_id(value: object, name: str) -> None:
        """Require an opaque, allowlisted identifier before it reaches any backend."""
        if type(value) is not str or _ID_RE.fullmatch(value) is None:
            raise _invalid_field(name, "does not match the expected format")

    @staticmethod
    def _assert_cursor(cursor: object) -> None:
        """Bound and type-check an opaque token; only the repository decodes its contents.

        Nothing here interprets the token, which is what keeps it a bind parameter rather
        than a fragment (CWE-89) and concentrates untrusted-data handling in one place
        (CWE-502).
        """
        if cursor is None:
            return
        if type(cursor) is not str or not cursor or len(cursor) > _MAX_CURSOR_CHARS:
            raise _invalid_field("cursor", "must be a short opaque string")

    @staticmethod
    def _clamp_limit(limit: object) -> int:
        """Clamp to ``[1, 200]`` regardless of what the controller already validated."""
        value = limit if type(limit) is int else _DEFAULT_LIMIT
        return max(_MIN_LIMIT, min(value, _MAX_PAGE_LIMIT))

    @staticmethod
    def _normalize_filters(filters: ReportFilters | None) -> ReportFilters:
        """Validate the closed-vocabulary filter dimensions; blanks collapse to ``None``."""
        if filters is None:
            return ReportFilters()
        if not isinstance(filters, ReportFilters):
            raise _invalid_field("filters", "must be a ReportFilters value object")

        report_type = filters.report_type
        if report_type is not None and report_type not in _VALID_REPORT_TYPES:
            # Names the field only: reflecting the value back invites type probing.
            raise _invalid_field("report_type", "is not a recognised report type")

        state = filters.lifecycle_state
        state_value = None if state is None else str(getattr(state, "value", state))
        if state_value is not None and state_value not in _VALID_STATES:
            raise _invalid_field("lifecycle_state", "is not a recognised state")

        from_bound, to_bound = _coerce_bounds(filters.from_utc, filters.to_utc)
        return ReportFilters(
            entity_id=_optional_text(filters.entity_id, "entity_id"),
            from_utc=from_bound,
            to_utc=to_bound,
            report_type=report_type,
            lifecycle_state=state_value,
            # Carried for lineage-scoped listings; the current summary query does not
            # consume it, so it survives the round trip rather than being dropped here.
            lineage_root_id=filters.lineage_root_id,
        )

    # -- reads ----------------------------------------------------------------

    @staticmethod
    def _load_full_report(uow: UnitOfWork, report_id: str) -> Report | None:
        """Load one artifact with its sections and rows in the adapter's single eager plan."""
        eager = getattr(uow.reports, "get_with_sections", None)
        if callable(eager):
            return eager(report_id)
        # The SQL adapter's ``get`` already eager-loads sections and rows through one
        # selectin plan; whichever read the port exposes, statement count stays bounded
        # and independent of section count (§3.3 N+1 prevention).
        return uow.reports.get(report_id)

    def _cache_lookup(self, key: str) -> Mapping[str, Any] | None:
        """Read and decode one cache entry, treating every failure mode as a miss."""
        if self._cache.degraded:
            # Transparent DB fallback: cache availability is never a correctness signal,
            # and what the database returns is authoritative, therefore fresh.
            return None
        try:
            payload = self._cache.get(key)
        except Exception:
            logger.warning("artifact cache read failed", exc_info=True)
            return None
        if payload is None:
            return None
        try:
            decoded = json.loads(payload)
        except (ValueError, TypeError, RecursionError):
            # Undecodable means absent, never executed and never trusted: the port
            # mandates json-only adapters, so a non-JSON value is a foreign writer.
            logger.warning("discarding unreadable cached artifact payload")
            return None
        if not isinstance(decoded, Mapping):
            logger.warning("discarding malformed cached artifact payload")
            return None
        return decoded

    def _serve_cached(
        self,
        report_id: str,
        predicate: RlsPredicate,
        fingerprint: str,
        section_id: str | None,
        cursor: str | None,
        page_size: int,
    ) -> ReportView | None:
        """Assemble an answer from cache, or return ``None`` to read the database.

        Metadata and the row page are cached at separate granularities, so both must be
        present and both must still be attributable to the caller's *current* row-level
        scope. Three independent reasons to fall through, each about correctness rather
        than performance: the artifact is no longer in a cacheable state (a rejection raced
        the cached write), the scope no longer covers the caller (permission revoked after
        the cached write — the classic stale-permission window), or this exact page was
        never cached (no cursor-semantics guessing at this layer).
        """
        shell = self._cache_lookup(_meta_key(report_id))
        if shell is None or not _scope_covers(shell.get("scope"), fingerprint):
            return None
        try:
            metadata = ReportMetadataView.from_dict(
                _mapping(shell.get("report_metadata"))
            )
            hints = _mapping(shell.get("presentation_hints"))
            freshness = Freshness.from_dict(_mapping(shell.get("freshness")))
        except (ValueError, TypeError, KeyError):
            logger.warning("discarding malformed cached metadata shell")
            return None

        cacheable = shell.get("cacheable", False)
        ttl = shell.get("cache_ttl_seconds")
        if type(cacheable) is not bool or not (ttl is None or type(ttl) is int):
            return None
        if metadata.lifecycle_state not in _CACHEABLE_STATE_VALUES:
            return None

        # A caller who omitted section_id gets the artifact's first stored section; the
        # shell records which id that was, so the lookup key matches the one the write path
        # used instead of guessing.
        chosen = section_id if section_id is not None else _text(
            shell.get("first_section_id")
        )
        entry = self._cache_lookup(
            _page_key(report_id, metadata.version_no, chosen, cursor, page_size, fingerprint)
        )
        if entry is None or not _scope_covers(entry.get("scope"), fingerprint):
            return None
        try:
            page = SectionPageView.from_dict(_mapping(entry.get("page")))
        except (ValueError, TypeError, KeyError):
            logger.warning("discarding malformed cached section page")
            return None

        # An entry that arrived through a degraded or breaker path carrying stale=True is
        # never served as cacheable: a stale figure must not be promotable into an HTTP
        # cache (security §3), even though sealed state alone would allow it.
        cacheable = bool(cacheable) and not freshness.stale
        return ReportView(
            report_metadata=metadata,
            sections_page=page,
            presentation_hints=dict(hints),
            freshness=freshness,
            cacheable=cacheable,
            cache_ttl_seconds=_APPROVED_CACHE_TTL_SECONDS if cacheable else None,
            _rls_scope=_scope_marker(fingerprint),
        )

    def _write_cache(
        self,
        report: Report,
        view: ReportView,
        page: SectionPageView,
        cursor: str | None,
        page_size: int,
        fingerprint: str,
    ) -> None:
        """Best-effort cache write for sealed artifacts only; failure never fails a read."""
        if not view.cacheable:
            # Drafts and pending-review artifacts must never reach a shared cache: they
            # mutate, and an intermediary would serve a superseded figure as final
            # (CWE-525).
            return
        try:
            self._cache.set(
                _meta_key(report.report_id),
                _dump(
                    {
                        "scope": fingerprint,
                        "first_section_id": _first_section_id(report),
                        "report_metadata": view.report_metadata.to_dict(),
                        "presentation_hints": dict(view.presentation_hints),
                        "freshness": view.freshness.to_dict(),
                        "cacheable": view.cacheable,
                        "cache_ttl_seconds": view.cache_ttl_seconds,
                    }
                ),
                _APPROVED_CACHE_TTL_SECONDS,
            )
            if page.section_id is not None:
                self._cache.set(
                    _page_key(
                        report.report_id,
                        view.report_metadata.version_no,
                        page.section_id,
                        cursor,
                        page_size,
                        fingerprint,
                    ),
                    _dump({"scope": fingerprint, "page": page.to_dict()}),
                    _APPROVED_CACHE_TTL_SECONDS,
                )
        except Exception:
            logger.warning(
                "approved artifact cache write failed",
                extra={"report_id": report.report_id},
                exc_info=True,
            )

    # -- projection -----------------------------------------------------------

    @staticmethod
    def _section_page(
        report: Report, section_id: str | None, cursor: str | None, page_size: int
    ) -> SectionPageView:
        """Slice rows server-side; the aggregate owns ordering, clamping and cursor rules."""
        sections = report.sections_view()
        if not sections:
            return SectionPageView()
        chosen = sections[0] if section_id is None else next(
            (s for s in sections if str(s.section_id) == section_id), None
        )
        if chosen is None:
            # 404, not an empty page: an empty page would be an existence oracle.
            raise NotFoundError(
                "Report section not found.",
                {"resource_type": "report_section", "resource_id": str(section_id)},
            )
        page = report.section_page(str(chosen.section_id), cursor, page_size)
        return SectionPageView(
            section_id=str(chosen.section_id),
            columns=_column_views(chosen),
            rows=tuple(_row_view(row) for row in page.rows),
            next_cursor=page.next_cursor,
            has_more=page.has_more,
            total_rows=page.total_rows,
        )

    # -- authorization --------------------------------------------------------

    @staticmethod
    def _assert_visible(
        report: Report, predicate: RlsPredicate, report_id: str
    ) -> None:
        """Fail closed when the artifact falls outside the caller's row-level scope.

        Masking decision (documented default): a jurisdiction or entity-partition miss is
        answered as *absent*, so the endpoint cannot be used to discover which artifacts
        exist in another partition; an account-scope miss is an explicit 403, because the
        caller's jurisdiction and entity already entitle them to know it exists.
        """
        user_jurisdiction = getattr(predicate, "jurisdiction", None)
        report_jurisdiction = getattr(report, "jurisdiction", None)
        if (
            isinstance(user_jurisdiction, str)
            and isinstance(report_jurisdiction, str)
            and user_jurisdiction.strip().casefold()
            != report_jurisdiction.strip().casefold()
        ):
            # The server-side log keeps the real reason; the client sees only the 404
            # (CWE-209), and uniformity is what stops id enumeration (CWE-204).
            logger.warning(
                "report retrieval masked on jurisdiction partition report_id=%s", report_id
            )
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "report", "resource_id": report_id},
            )

        allowed_entities = getattr(predicate, "entity_ids", None)
        if allowed_entities is not None and report.entity_id not in frozenset(
            str(entity) for entity in allowed_entities
        ):
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "report", "resource_id": report_id},
            )

        allowed_accounts = getattr(predicate, "authorized_account_ids", None)
        if allowed_accounts is None:
            return
        permitted = frozenset(str(account) for account in allowed_accounts)
        for account in _referenced_accounts(report):
            if account not in permitted:
                logger.warning(
                    "report retrieval denied on account scope report_id=%s", report_id
                )
                raise InsufficientPermissionError(
                    "Not authorized to view this report.",
                    {"action": VIEW_ACTION, "resource": REPORT_RESOURCE},
                )

    # -- observability --------------------------------------------------------

    @staticmethod
    def _log(
        actor: Principal,
        report_id: str | None,
        section_id: str | None,
        limit: int,
        cache_hit: bool,
        correlation_id: str | None,
    ) -> None:
        """Log identifiers only — never cell values, account names or figures (CWE-532)."""
        logger.info(
            "report retrieval completed",
            extra={
                "user_id": getattr(actor, "user_id", None),
                "report_id": report_id,
                "section_id": section_id,
                "limit": limit,
                "cache_hit": cache_hit,
                "correlation_id": correlation_id,
            },
        )

def _optional_text(value: object, name: str) -> str | None:
    """Validate an optional opaque filter value; blank collapses to "no filter"."""
    if value is None:
        return None
    if type(value) is not str or _ID_RE.fullmatch(value) is None:
        raise _invalid_field(name, "does not match the expected format")
    return value

def _text(value: object) -> str | None:
    """Return ``value`` when it is a plain string, else ``None``."""
    return value if isinstance(value, str) else None

def _mapping(value: object) -> Mapping[str, Any]:
    """Return ``value`` as a mapping, or an empty one when it is not."""
    return value if isinstance(value, Mapping) else {}

def _dump(payload: Mapping[str, Any]) -> str:
    """Serialize a cache payload; ``default=str`` covers Decimal and datetime leaves."""
    return json.dumps(payload, sort_keys=True, default=str)

def _coerce_bounds(
    from_utc: object, to_utc: object
) -> tuple[str | date | datetime | None, str | date | datetime | None]:
    """Pass a date bound through untouched; reject an unparseable ISO string."""
    bounds: list[str | date | datetime | None] = []
    for name, value in (("from_utc", from_utc), ("to_utc", to_utc)):
        if value is None or isinstance(value, (date, datetime)):
            bounds.append(value)
            continue
        if type(value) is not str:
            raise _invalid_field(name, "must be an ISO-8601 date or datetime")
        token = value.strip()
        parser = datetime if ("T" in token or " " in token) else date
        try:
            parser.fromisoformat(token)
        except ValueError:
            raise _invalid_field(name, "is not a valid ISO-8601 date") from None
        bounds.append(token)
    return (bounds[0], bounds[1])

def _narrow_entities(
    filters: ReportFilters, predicate: RlsPredicate
) -> ReportFilters | None:
    """Intersect the requested entity with the authorized set; ``None`` means "answer empty".

    Client filters narrow and never widen: an entity id outside the authorized set yields an
    empty page rather than either an error (which would enumerate the scope) or a query that
    includes it (§5.2, API1:2023 BOLA).
    """
    allowed = getattr(predicate, "entity_ids", None)
    if allowed is None:
        return filters
    permitted = frozenset(str(entity) for entity in allowed)
    if not permitted:
        return None
    requested = filters.entity_id
    if requested is None:
        return filters
    if requested not in permitted:
        return None
    return ReportFilters(
        entity_id=requested,
        from_utc=filters.from_utc,
        to_utc=filters.to_utc,
        report_type=filters.report_type,
        lifecycle_state=filters.lifecycle_state,
        lineage_root_id=filters.lineage_root_id,
    )

def _scope_fingerprint(predicate: RlsPredicate) -> str:
    """Stable short digest of the caller's row-level scope, or ``""`` when unrestricted.

    Salting the cache keys with this means a revoked restriction changes the key, forcing a
    database read that is re-authorized — a cached artifact cannot outlive the scope entitled
    to read it. The digest is never reversed and never serialized to a client.
    """
    accounts = getattr(predicate, "authorized_account_ids", None)
    entities = getattr(predicate, "entity_ids", None)
    jurisdiction = getattr(predicate, "jurisdiction", None)
    if accounts is None and entities is None and jurisdiction is None:
        return ""
    material = "|".join(
        (
            (
                "A:" + ",".join(sorted(str(account) for account in accounts))
                if accounts is not None
                else "-"
            ),
            (
                "E:" + ",".join(sorted(str(entity) for entity in entities))
                if entities is not None
                else "-"
            ),
            ("J:" + str(jurisdiction).strip().casefold() if jurisdiction else "-"),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

def _scope_marker(fingerprint: str) -> Mapping[str, Any]:
    """Wrap a scope digest for the private carrier field."""
    return {"fingerprint": fingerprint}

def _scope_covers(recorded: object, fingerprint: str) -> bool:
    """Whether a cached entry's recorded scope still matches the caller's current one."""
    if not isinstance(recorded, str):
        # An entry written without a scope marker is not attributable to anyone: refuse it
        # rather than serve it to the first caller who asks.
        return False
    return recorded == fingerprint

def _is_cacheable(report: Report) -> bool:
    """Cacheability follows the artifact's own state, computed server-side only."""
    return report.lifecycle_state in _CACHEABLE_STATES

def _first_section_id(report: Report) -> str | None:
    """Stored-order first section id — the section a section-less request is served."""
    sections = report.sections_view()
    return str(sections[0].section_id) if sections else None

def _referenced_accounts(report: Report) -> frozenset[str]:
    """Every account code the artifact's rows reference, for the row-level check."""
    codes: set[str] = set()
    for section in report.sections_view():
        for row in getattr(section, "rows", ()) or ():
            code = getattr(row, "account_code", None)
            if isinstance(code, str) and code:
                codes.add(code)
    return frozenset(codes)

def _metadata_view(report: Report) -> ReportMetadataView:
    """Project aggregate provenance and footer disclosures onto the read model."""
    footer = getattr(report, "footer", None)
    state = getattr(report, "lifecycle_state", LifecycleState.DRAFT)
    return ReportMetadataView(
        report_id=str(report.report_id),
        version_no=int(getattr(report, "version_no", 1) or 1),
        lifecycle_state=str(getattr(state, "value", state)),
        parameter_hash=_text(getattr(report, "parameter_hash", None)),
        data_snapshot_id=_text(getattr(report, "data_snapshot_id", None)),
        precision_mode=_precision_mode(footer, getattr(report, "precision", None)),
        fiscal_calendar_ref=_text(getattr(footer, "fiscal_calendar_id", None)),
        fiscal_label=_text(getattr(footer, "fiscal_label", None)),
        rounding_variance=_variance_text(getattr(footer, "rounding_variance", None)),
        generated_at_utc=_source_timestamp(report),
        sealed_at=_instant_text(getattr(report, "sealed_at", None)),
        lineage_root_id=_text(getattr(report, "lineage_root_id", None)),
        missing_data_flags=_missing_flags(footer),
    )

def _precision_mode(footer: Any, precision: Any) -> str | None:
    """Footer's declared mode, else the bound precision config rendered as ``2dp/4dp``."""
    declared = _text(getattr(footer, "precision_mode", None))
    if declared is not None:
        return declared
    currency_dp = getattr(precision, "currency_dp", None)
    rate_dp = getattr(precision, "rate_dp", None)
    if type(currency_dp) is int and type(rate_dp) is int:
        return f"{currency_dp}dp_currency/{rate_dp}dp_rates"
    return None

def _variance_text(variance: Any) -> str | None:
    """Total rounding variance as a decimal string, or ``None`` when undisclosed (§7)."""
    if isinstance(variance, Decimal):
        return None if variance.is_zero() else format(variance, "f")
    if isinstance(variance, str) and variance.strip():
        return variance.strip()
    return None

def _missing_flags(footer: Any) -> tuple[str, ...]:
    """Missing-figure disclosure as ``account:field`` pairs — which figures, never values."""
    rendered: list[str] = []
    for flag in getattr(footer, "missing_data_flags", None) or ():
        account = _text(getattr(flag, "account_code", None))
        name = _text(getattr(flag, "field_name", None))
        if account is None and name is None:
            continue
        rendered.append(f"{account or '-'}:{name or '-'}")
    return tuple(rendered)

def _column_views(section: Any) -> tuple[Mapping[str, Any], ...]:
    """Column descriptors, carrying the visibility default the viewer needs (§4.2)."""
    views: list[Mapping[str, Any]] = []
    for column in getattr(section, "columns", ()) or ():
        kind = getattr(column, "kind", None)
        views.append(
            {
                "key": str(column.key),
                "label": _text(getattr(column, "label", None)) or str(column.key),
                "kind": str(getattr(kind, "value", kind)),
                "visible": bool(getattr(column, "visible_default", True)),
                "width_hint": int(getattr(column, "width_hint", 120) or 0),
            }
        )
    return tuple(views)

def _row_view(row: Any) -> Mapping[str, Any]:
    """One row as strings: figures never cross this boundary as binary floats."""
    cells: dict[str, Any] = {}
    for key, cell in sorted(
        (getattr(row, "cells", None) or {}).items(), key=lambda pair: str(pair[0])
    ):
        cells[str(key)] = _cell_view(cell)
    return {
        "row_no": getattr(row, "row_no", None),
        "account_code": _text(getattr(row, "account_code", None)),
        "level": getattr(row, "level", None),
        "is_subtotal": bool(getattr(row, "is_subtotal", False)),
        "cells": cells,
    }

def _cell_view(cell: Any) -> Mapping[str, Any]:
    """One cell's typed figure or label in display form; absence stays absence (§2.4)."""
    kind = getattr(cell, "kind", None)
    kind_value = str(getattr(kind, "value", kind))
    value = getattr(cell, "value", None)
    label = _text(getattr(cell, "label", None))
    if value is None or bool(getattr(value, "is_missing", False)):
        return {
            "kind": kind_value,
            "value": None,
            # A label cell renders its text; a missing figure renders the em-dash
            # sentinel, never a coerced zero.
            "display": label if (kind is CellKind.LABEL and label) else EM_DASH,
        }
    to_str = getattr(value, "to_decimal_str", None)
    if callable(to_str):
        figure = to_str()
        rendered = None if figure is None else str(figure)
        return {
            "kind": kind_value,
            "value": rendered,
            "display": str(getattr(value, "display", None) or rendered or EM_DASH),
        }
    return {"kind": kind_value, "value": None, "display": label or EM_DASH}

def _source_timestamp(report: Report) -> str:
    """The artifact's generation instant as ISO-8601 UTC, falling back to its stamps."""
    for name in ("generated_at_utc", "created_at_utc", "updated_at_utc"):
        text = _instant_text(getattr(report, name, None))
        if text:
            return text
    return ""

def _instant_text(value: object) -> str | None:
    """Render a timezone-aware UTC instant, assuming UTC for a naive stored value."""
    if not isinstance(value, datetime):
        return None
    aware = value if value.tzinfo is not None else value.replace(tzinfo=_UTC)
    return aware.astimezone(_UTC).isoformat()

def _summary_view(summary: Any) -> ReportSummary:
    """Project a repository summary row; ordering fallbacks keep the page total-ordered."""
    state = getattr(summary, "lifecycle_state", LifecycleState.DRAFT)
    state_value = str(getattr(state, "value", state))
    timestamp = getattr(summary, "generated_at_utc", None) or getattr(
        summary, "created_at_utc", None
    )
    report_type = _text(getattr(summary, "report_type", None))
    return ReportSummary(
        report_id=str(getattr(summary, "report_id", "")),
        name=_text(getattr(summary, "name", None)) or report_type,
        report_type=report_type,
        entity_id=_text(getattr(summary, "entity_id", None)),
        lifecycle_state=state_value,
        version_no=int(getattr(summary, "version_no", 1) or 1),
        generated_at_utc=_instant_text(timestamp),
        status_badge=_text(getattr(summary, "status_badge", None))
        or _STATUS_BADGES.get(state_value, "Generated"),
    )

def _page_items(page: Any) -> tuple[Any, ...]:
    """Items of a repository page, tolerating a bare sequence from an in-memory port."""
    items = getattr(page, "items", None)
    if items is None:
        return tuple(page) if isinstance(page, (list, tuple)) else ()
    return tuple(items)

def _page_next_cursor(page: Any) -> str | None:
    """Next cursor reported by the repository, or ``None`` when it reports none."""
    cursor = getattr(page, "next_cursor", None)
    return cursor if isinstance(cursor, str) else None

def _meta_key(report_id: str) -> str:
    """``report:{id}:approved`` — the port's version-agnostic sealed-artifact key.

    The key must be resolvable *before* the artifact is read, so the version-pinned
    ``CacheKeys.report`` spelling cannot be used here; ``approved_report`` is the builder the
    port documents for the sealed artifact, and re-generation evicts ``report:{id}:*``, so
    the metadata shell cannot outlive the version it describes.
    """
    return CacheKeys.approved_report(report_id)

def _page_key(
    report_id: str,
    version_no: int,
    section_id: str | None,
    cursor: str | None,
    page_size: int,
    fingerprint: str,
) -> str:
    """``report:{id}:v{n}:sec:{section}:cur:{cursor}:n{size}``, scope-salted.

    ``CacheKeys`` owns the spelling of the namespaces it declares; this extends it under the
    same ``report`` prefix with the same non-empty and length guarantees. The version pin is
    what makes an eviction race safe: a re-generated version reads a different key space and
    can never alias the previous version's rows. Page size is part of the identity because a
    smaller cached page must never answer a larger request. The cursor is digested rather
    than embedded, so an attacker-chosen cursor cannot shape a key (CWE-22) or overflow it.
    """
    token = (
        "start"
        if cursor is None
        else hashlib.sha256(cursor.encode("utf-8")).hexdigest()[:16]
    )
    parts = (
        CacheKeys.REPORT,
        str(report_id),
        f"v{int(version_no)}",
        f"sec:{section_id if section_id is not None else '-'}",
        f"cur:{token}",
        f"n{int(page_size)}",
        f"scope:{fingerprint or 'all'}",
    )
    key = ":".join(parts)
    if any(not part for part in parts):
        raise ValueError("cache key part must be non-empty")
    if len(key) > MAX_KEY_LENGTH:
        raise ValueError(f"cache key exceeds {MAX_KEY_LENGTH} characters")
    return key
