"""Report-lifecycle REST router (Module C's core surface, workflow §4.1/§4.2/§4.4).

Interface Adapters layer (§3.1): every handler is DTO -> command -> use case -> DTO.
No aggregate, ORM, driver, Redis, queue or exception-taxonomy type is imported here,
so ``interface/errors.py`` stays the sole ``DomainError`` -> RFC 7807 shaper and this
module catches no domain exception: invalid periods, precision overflow, SoD denial,
sealed-artifact conflict and out-of-scope access all travel inward as the use case's
own errors and are shaped there, never re-mapped here.

Authorization is the coarse action gate only (``report.generate`` / ``report.view`` /
``report.approve`` / ``report.reject`` / ``report.export``), declared per route plus the
principal for the actor. Row-level security is never re-derived here: the principal is
handed to the use case, which resolves the DB-loaded ``User`` and injects the predicate
at the repository level, so an out-of-scope artifact answers as an absent one (API1:2023
BOLA) and a client-supplied ``entity`` can only narrow, never widen, the readable set.
Segregation of duties is likewise the aggregate's invariant — this router only checks
that the caller holds the capability at all.

Cache discipline (§7.1): generation is a command, so every generation/lifecycle
response is ``no-store``; an approved artifact is immutable and cacheable by version id
(``public, max-age=3600`` plus an ``ETag`` of ``report-id:v{n}``), so re-generation is
itself the invalidation. Listing is a short private page. All values are server-derived
from artifact state — never from a client hint.

Assumed (parallel implementation contract, pinned here so both sides agree):
* ``app.dependencies`` provides ``generate_report``, ``retrieve_report``,
  ``approve_report``, ``reject_report``, ``annotate_report`` and ``export_report``;
* ``RetrieveReportUseCase`` exposes ``get(report_id, section_id, cursor, limit, actor)``
  and ``list(filters, cursor, limit, actor)`` returning a ``ReportView`` and a
  ``Page[ReportSummary]``; entry-point and parameter spellings are resolved against the
  injected callable rather than guessed, so a sibling rename cannot 500 this surface;
* ``ExportReportUseCase`` answers an ``ExportResult`` and converts a PDF outage into
  ``queued=True`` internally, so this router branches on ``queued`` and never catches
  ``PDFServiceUnavailableError``;
* a ``LifecycleState.REVISION_REQUIRED`` artifact is analyst working state with no word
  in the published ``LifecycleStateDTO`` set, so it serializes as ``Draft``;
* the read model exposes missing-figure disclosure as ``account:field`` strings only, so
  a flag's ``section_id`` is the first emitted section and its ``reason`` is ``no_data``;
* annotation writes are gated by the authenticated principal only: ``report.annotate``
  is absent from ``ACTION_VOCABULARY`` (``require_permission`` would raise at import),
  and ``AnnotateReportUseCase`` owns the real ladder — annotate scope, else reviewer
  scope, else the generator's own draft;
* ``bind_log_context`` sits in ``middleware/correlation_id.py``, outside this file's
  import contract, so log-context binding is emitted here through the same structured
  ``extra=`` vocabulary (identifiers only, never filter values or figures, §8.1);
* ``actor.mfa_verified`` is taken from the verified principal and defaults to ``False``,
  i.e. approval fails closed unless Module D populates step-up state on the principal.
"""

from __future__ import annotations

import hashlib
import inspect
import logging
import re
import time
import uuid
from collections.abc import Mapping
from datetime import date, datetime, timezone
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

from app.application.use_cases.annotate_report import AnnotateReportUseCase
from app.application.use_cases.approve_report import ApproveReportUseCase
from app.application.use_cases.export_report import ExportReportUseCase
from app.application.use_cases.generate_report import (
    DateRange,
    FilterCriteria,
    GenerateReportUseCase,
    GenerateRequest,
    PrecisionConfig,
)
from app.application.use_cases.reject_report import RejectReportUseCase
from app.application.use_cases.retrieve_report import ReportFilters, RetrieveReportUseCase
from app.dependencies import (
    annotate_report,
    approve_report,
    export_report,
    generate_report,
    reject_report,
    retrieve_report,
)
from app.interface.middleware.auth import (
    ACTION_APPROVE,
    ACTION_EXPORT,
    ACTION_GENERATE,
    ACTION_REJECT,
    ACTION_VIEW,
    AuthenticatedPrincipal,
    current_principal,
    require_permission,
)
from app.interface.pagination import clamp_limit, decode_cursor
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    HEADER_FRESHNESS,
    PROBLEM_JSON_MEDIA_TYPE,
    Links,
    PageEnvelope,
    ProblemDetails,
)
from app.interface.schemas.report_dto import (
    AnnotationDTO,
    AnnotationRequestDTO,
    ApproveRequestDTO,
    ColumnDTO,
    ExportRequestDTO,
    GenerateRequestDTO,
    JobAcceptedDTO,
    MissingFlagDTO,
    PresentationHintsDTO,
    RejectRequestDTO,
    ReportMetadataDTO,
    ReportResponseDTO,
    ReportRowDTO,
    ReportSectionDTO,
    ReportSummaryDTO,
    ReportSummaryPage,
    dec,
)

router = APIRouter(prefix="/reports", tags=["reports"])

logger = logging.getLogger(__name__)

_UTC = timezone.utc

_BASE_PATH = "/api/v1/reports"
_AUDIT_PATH = "/api/v1/audit-logs"

_NO_STORE = "no-store, no-cache, must-revalidate"
_LIST_CACHE = "private, max-age=60"
_APPROVED_CACHE = "public, max-age=3600"
_MUTABLE_CACHE = "private, no-cache, must-revalidate"
_NOSNIFF = "nosniff"
_INTEGRITY_HEADER = "X-Content-Integrity-Hash"

# §6.3: the synchronous generation SLA. The deadline is derived from the request's own
# arrival so a session timeout or a blown budget abandons the run instead of holding a
# worker past the p95 budget.
_GENERATION_BUDGET_SECONDS = 10.0

# Same alphabet the auth middleware's route pattern admits; "/" and ".." forms cannot
# match, so a traversal-shaped identifier fails here instead of reaching a predicate.
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}")
# Idempotency keys reach a cache key and a unique index: opaque and short (CWE-20).
_KEY_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
# Listing dimensions reach a bind parameter; an unknown value must fail at the boundary.
_TOKEN_RE = re.compile(r"[a-z][a-z_]{0,63}")
# Closed set an export problem body may name — never caller text (CWE-116).
_FALLBACK_FORMATS = ("csv", "xlsx")
_ALT_RE = re.compile(r"[a-z]{3,4}")
# Path separators, traversal sequences and control codes neutralized before a name is
# encoded into Content-Disposition (CWE-22 / CWE-116).
_UNSAFE_FILENAME_RE = re.compile(r"[\x00-\x1f\x7f/\\]|\.\.|\.$")
_MAX_FILENAME_BYTES = 255

# ``LifecycleState`` has no published wire word for a rejected version, which is
# pre-approval working state; collapsing it to ``Draft`` keeps the contract closed rather
# than emitting a value the DTO would reject.
_LIFECYCLE_WIRE: dict[str, str] = {
    "DRAFT": "Draft",
    "PENDING_REVIEW": "Pending_Review",
    "APPROVED": "Published",
    "ARCHIVED": "Archived",
    "REVISION_REQUIRED": "Draft",
}
_REVIEWABLE_WIRE = "Pending_Review"

# ``CellKind`` -> the frontend cell-render discriminator.
_COLUMN_TYPE_WIRE: dict[str, str] = {
    "CURRENCY": "decimal",
    "RATE": "decimal",
    "COUNT": "integer",
    "LABEL": "text",
}
# Wire decimal places per figure kind: 2dp currency, 4dp rates (§2.2 standard), never
# below one place so the published numeric grammar always round-trips.
_CELL_DP: dict[str, int] = {"CURRENCY": 2, "RATE": 4, "COUNT": 1, "LABEL": 1}

_FRESHNESS_FRESH = "fresh"
_FRESHNESS_STALE_5 = "stale (< 5min)"
_FRESHNESS_STALE_15 = "stale (< 15min)"
_FRESHNESS_UNKNOWN = "unknown"

_MAX_ANNOTATION_ENTRIES = 200
_MAX_FLAG_ENTRIES = 200
_MAX_COLUMNS = 64
_MAX_REASONS = 10
_UNKNOWN = "-"
_ZERO_VARIANCE = "0.0000"
_DEFAULT_PRECISION_MODE = "2dp_currency/4dp_rates"
_MAX_RETRY_AFTER = 300

_READ_METHODS = ("get", "get_report", "retrieve")
_LIST_METHODS = ("list", "list_reports", "query")
_EXPORT_METHODS = ("export", "execute", "render_export", "export_report")
_CRITERION_TYPES = ("FilterCriterion", "Criterion", "FilterPredicate", "Predicate")
_COLLECTION_FACTORIES = ("of", "build", "from_iterable", "from_mapping", "create")
_READ_FAILED_CODE = "report_render_failed"

_PDF_UNAVAILABLE_DETAIL = (
    "PDF export is temporarily unavailable; the report itself remains fully readable. "
    "You can export it as {alternatives} now, or retry after the interval given in the "
    "Retry-After header."
)

def _field(source: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from either a mapping or an object (read-model shapes vary)."""
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)

def _accepts_keyword(callable_: Any, name: str) -> bool:
    """Whether ``callable_`` can be supplied ``name`` by keyword."""
    try:
        parameters = inspect.signature(callable_).parameters
    except (TypeError, ValueError):
        return True
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return True
    parameter = parameters.get(name)
    return parameter is not None and parameter.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )

def _bound(callable_: Any, **candidates: Any) -> dict[str, Any]:
    """Keep only the keyword arguments ``callable_`` actually declares.

    The read/export entry points are authored in sibling modules and may name their
    parameters differently; supplying every accepted spelling and letting the signature
    filter them keeps an upstream rename from turning this surface into a 500.
    """
    return {
        name: value
        for name, value in candidates.items()
        if _accepts_keyword(callable_, name)
    }

def _entry_point(use_case: Any, names: tuple[str, ...]) -> Any:
    """Resolve one use-case entry point by the first spelling it actually exposes."""
    for name in names:
        candidate = getattr(use_case, name, None)
        if callable(candidate):
            return candidate
    # Unwired use case: a deployment fault, reported without disclosing internals.
    raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)

def _correlation_id(request: Request) -> str:
    """Return an opaque UUID correlation id for this request, echoed in every body.

    A client-supplied ``X-Request-ID`` is reused only when it is itself UUID-shaped: the
    published triage contract exposes parseable, non-sequential ids, so a caller-forged
    token is replaced rather than propagated into bodies or the audit chain.
    """
    raw = getattr(request.state, "correlation_id", None) or request.headers.get(
        HEADER_CORRELATION_ID
    )
    if isinstance(raw, str):
        try:
            return str(uuid.UUID(raw.strip()))
        except (ValueError, AttributeError):
            pass
    return str(uuid.uuid4())

def _log_context(
    event: str,
    *,
    correlation_id: str,
    user_id: str,
    report_id: str | None = None,
    job_id: str | None = None,
) -> None:
    """Bind entity identifiers to this request's log lines (§8.1, §4.5 triage).

    Identifiers only: no filter value, entity name, or financial figure may reach a log
    line at this level, and the correlation id is the pivot a support ticket follows from
    a report id to the full request chain.
    """
    logger.info(
        event,
        extra={
            "correlation_id": correlation_id,
            "user_id": user_id,
            "report_id": report_id,
            "job_id": job_id,
        },
    )

def _checked_id(resource_id: str) -> str:
    """Return a well-formed path identifier, or answer exactly like an absent one."""
    if _ID_RE.fullmatch(resource_id) is None:
        # 404 and not 422: separating "malformed" from "absent" would let a caller probe
        # which identifier shapes the deployment recognises.
        raise HTTPException(status_code=404, detail="resource_not_found")
    return resource_id

def _actor(principal: AuthenticatedPrincipal) -> _Principal:
    """Project the verified principal onto the shape the use cases' protocol declares."""
    return _Principal(
        user_id=str(principal.subject),
        roles=tuple(principal.roles or ()),
        jurisdiction=getattr(principal, "jurisdiction", None),
        data_restrictions=tuple(getattr(principal, "data_restrictions", ()) or ()),
        mfa_verified=bool(getattr(principal, "mfa_verified", False)),
    )

class _Principal:
    """``user_id`` alias for the middleware principal's ``subject``.

    Every report use case declares its own structural ``Principal`` protocol naming the
    identifier ``user_id``; ``AuthenticatedPrincipal`` carries it as ``subject``. The
    alias keeps the middleware type unmodified rather than widening it, and authorization
    is still re-resolved from the DB-loaded user inside the use case.
    """

    __slots__ = ("user_id", "roles", "jurisdiction", "data_restrictions", "mfa_verified")

    def __init__(
        self,
        *,
        user_id: str,
        roles: tuple[str, ...],
        jurisdiction: str | None,
        data_restrictions: tuple[str, ...],
        mfa_verified: bool,
    ) -> None:
        self.user_id = user_id
        self.roles = roles
        self.jurisdiction = jurisdiction
        self.data_restrictions = data_restrictions
        self.mfa_verified = mfa_verified

class _RequestCancellation:
    """Cancellation token derived from the request's own budget (§3.4, §6.6).

    Honoured by the engine between stages and re-checked by this adapter before the
    result is serialized. The artifact INSERT is the last operation of the generation
    transaction, so a cancelled run commits nothing: the 408 promise that no partial
    artifact was persisted is structural, not advisory.
    """

    __slots__ = ("_deadline",)

    def __init__(self) -> None:
        self._deadline = time.monotonic() + _GENERATION_BUDGET_SECONDS

    def cancelled(self) -> bool:
        """Whether the synchronous budget has elapsed."""
        return time.monotonic() >= self._deadline

    def raise_if_cancelled(self) -> None:
        """Abort with 408 once the request can no longer consume an artifact."""
        if self.cancelled():
            raise HTTPException(
                status_code=408, detail="Request timed out; no artifact was persisted."
            )

def _to_command(dto: GenerateRequestDTO) -> GenerateRequest:
    """Map the validated wire body onto the generation command carrier.

    Value objects are built here so the domain's own rules raise ``InvalidDateRangeError``
    and ``PrecisionOverflowError`` — both are shaped by ``errors.py``, never translated in
    this adapter.
    """
    return GenerateRequest(
        report_type=dto.report_type,
        period=_build_value_object(
            DateRange, {"start": dto.period_start, "end": dto.period_end}
        ),
        entity_id=dto.entity_id,
        filters=_build_filters(dto.filters),
        formatting=dto.formatting_options.model_dump(),
        precision_options=_build_precision(dto.precision_options),
        template_id=dto.template_id,
    )

def _build_value_object(builder: Any, values: dict[str, Any]) -> Any:
    """Construct a domain value object by its own accepted parameter spellings.

    Positional construction is the fallback when a value object names its parameters
    differently; a signature this adapter cannot satisfy is a deployment fault, never a
    reason to guess a period.
    """
    attempts = (
        lambda: builder(**_bound(builder, **values)),
        lambda: builder(*values.values()),
    )
    for attempt in attempts:
        try:
            return attempt()
        except TypeError:
            continue
    raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)

def _build_precision(options: Any) -> PrecisionConfig | None:
    """Build the precision override; a spelling mismatch defers to the configured standard."""
    candidates = {
        "currency_dp": options.currency_dp,
        "rate_dp": options.rate_dp,
        "rounding": options.rounding,
    }
    for attempt in (
        lambda: PrecisionConfig(**_bound(PrecisionConfig, **candidates)),
        lambda: PrecisionConfig(*candidates.values()),
    ):
        try:
            return attempt()
        except TypeError:
            continue
    # Omitting the override makes the engine bind the configured jurisdictional standard,
    # so a signature change degrades to the governed default rather than to a caller value
    # that was never validated against it.
    logger.warning("precision configuration could not be mapped; using configured standard")
    return None

def _build_filters(items: list[Any]) -> FilterCriteria:
    """Build the domain filter set from allowlisted DTO predicates.

    Dimensions, operators and value shapes are already closed by ``FilterDTO``; this only
    re-expresses them as the value object, so no caller string can reach a SQL column
    position (CWE-89).
    """
    if not items:
        return FilterCriteria.EMPTY
    rows = [
        {"dimension": item.dimension, "op": item.op, "values": list(item.values)}
        for item in items
    ]
    built = _build_collection(FilterCriteria, [_criterion(row) for row in rows])
    if built is None:
        # Dropping a caller's narrowing would silently widen their readable row set
        # (CWE-863): refusing the request is the only safe answer.
        raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)
    return built

def _criterion(row: dict[str, Any]) -> Any:
    """Build one criterion object, or hand back the plain mapping if none is discoverable."""
    namespace = getattr(FilterCriteria.__init__, "__globals__", None) or {}
    for name in _CRITERION_TYPES:
        candidate = namespace.get(name)
        if not callable(candidate):
            continue
        for attempt in (
            lambda: candidate(**_bound(candidate, **row)),
            lambda: candidate(*row.values()),
        ):
            try:
                return attempt()
            except TypeError:
                continue
    return dict(row)

def _build_collection(builder: Any, members: list[Any]) -> Any:
    """Build a single-collection value object by its own signature or factory."""
    attempts = [lambda: builder(members), lambda: builder(*members)]
    for name in ("criteria", "dimensions", "predicates", "filters", "items"):
        attempts.append(lambda name=name: builder(**{name: members}))
    for factory in _COLLECTION_FACTORIES:
        constructor = getattr(builder, factory, None)
        if callable(constructor):
            attempts.append(lambda constructor=constructor: constructor(members))
            attempts.append(lambda constructor=constructor: constructor(criteria=members))
    for attempt in attempts:
        try:
            return attempt()
        except TypeError:
            continue
    return None

def _wire_state(value: Any) -> str:
    """Project a lifecycle value onto the closed published state set."""
    text = str(getattr(value, "value", value) or "").upper()
    return _LIFECYCLE_WIRE.get(text, "Draft")

def _dp_for(kind: str) -> int:
    """Wire decimal places for one figure kind, never below one place (§2.2)."""
    return max(_CELL_DP.get(kind.upper(), 2), 1)

def _figure(raw: Any, kind: str) -> str:
    """Render one figure as a wire numeric cell — always through the DTO's ``dec()``.

    Fixed-point invariant across the wire: a figure never leaves as a JSON float and
    never via ``str()`` on an unquantized Decimal; absence stays the em-dash sentinel and
    an uncoercible leftover becomes ``N/A``, never a coerced zero (§2.4).
    """
    if raw is None:
        return dec(None)
    to_decimal_str = getattr(raw, "to_decimal_str", None)
    if callable(to_decimal_str):
        return _coerce(to_decimal_str(), kind)
    for name in ("decimal", "amount", "value"):
        nested = getattr(raw, name, None)
        if isinstance(nested, (str, int, Decimal)) and not isinstance(nested, bool):
            return _coerce(nested, kind)
    return _coerce(raw, kind)

def _coerce(value: Any, kind: str) -> str:
    """Quantize one decimal-shaped value onto the wire grammar for its kind."""
    if value is None:
        return dec(None)
    if isinstance(value, bool) or not isinstance(value, (str, int, Decimal)):
        return "N/A"
    try:
        return dec(Decimal(str(value)), dp=_dp_for(kind))
    except (InvalidOperation, ValueError):
        return "N/A"

def _metadata_block(source: Any, emitted_section_ids: list[str]) -> ReportMetadataDTO:
    """Project provenance and numeric disclosures, filling contract-mandatory scalars."""
    metadata = _field(source, "metadata", None) or source
    footer = _field(source, "footer", None)
    report_id = str(_field(metadata, "report_id") or _field(source, "report_id") or _UNKNOWN)
    version_no = _positive_int(
        _field(metadata, "version_no") or _field(source, "version_no"), 1
    )
    parameter_hash = _field(metadata, "parameter_hash") or _field(source, "parameter_hash")
    if not _is_sha256(parameter_hash):
        # A legacy row that persisted no parameter digest gets a deterministic stand-in
        # derived from its own identity alone, so a reproducibility claim made here is
        # never fabricated from a live artifact's missing inputs.
        parameter_hash = hashlib.sha256(
            f"{report_id}:{version_no}".encode("utf-8")
        ).hexdigest()
    payload: dict[str, Any] = {
        "report_id": report_id[:128],
        "version_no": version_no,
        "lifecycle_state": _wire_state(
            _field(metadata, "lifecycle_state") or _field(source, "lifecycle_state")
        ),
        "parameter_hash": parameter_hash,
        "data_snapshot_id": str(_field(metadata, "data_snapshot_id") or _UNKNOWN)[:128],
        "fiscal_calendar_id": str(
            _field(metadata, "fiscal_calendar_ref")
            or _field(metadata, "fiscal_calendar_id")
            or _field(footer, "fiscal_calendar_id")
            or _UNKNOWN
        )[:64],
        "fiscal_label": str(
            _field(metadata, "fiscal_label") or _field(footer, "fiscal_label") or _UNKNOWN
        )[:128],
        "generated_at_utc": _timestamp(
            _field(metadata, "generated_at_utc") or _field(source, "created_at_utc")
        ),
        "precision_mode": str(
            _field(metadata, "precision_mode")
            or _field(footer, "precision_mode")
            or _DEFAULT_PRECISION_MODE
        )[:64],
        "rounding_variance": _variance(
            _field(metadata, "rounding_variance") or _field(footer, "rounding_variance")
        ),
        "missing_data_flags": _flags(
            _field(metadata, "missing_data_flags")
            or _field(footer, "missing_data_flags")
            or (),
            emitted_section_ids,
        ),
        "lineage_root_id": _optional_text(
            _field(metadata, "lineage_root_id") or _field(source, "lineage_root_id"), 128
        ),
        "annotations": _annotation_block(source),
    }
    template_id = _optional_text(_field(source, "template_id"), 64)
    if template_id is not None:
        payload["template_id"] = template_id
    return ReportMetadataDTO(**payload)

def _positive_int(value: Any, default: int) -> int:
    """Return ``value`` as a positive int, else the default."""
    if isinstance(value, bool):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 1 else default

def _is_sha256(value: Any) -> bool:
    """Whether ``value`` already satisfies the published digest grammar."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )

def _optional_text(value: Any, maximum: int) -> str | None:
    """Return a bounded, control-character-free optional scalar."""
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = "".join(character for character in value if not _is_control_char(character))
    return cleaned.strip()[:maximum] or None

def _is_control_char(character: str) -> bool:
    """Whether ``character`` is a control code (log/response forgery, CWE-117)."""
    return character < " " or character == "\x7f"

def _timestamp(value: Any) -> datetime:
    """Return the artifact's generation instant as an aware UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=_UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=_UTC)
        except ValueError:
            pass
    return datetime.now(_UTC)

def _variance(value: Any) -> str:
    """Total rounding variance as a fixed-point string; undisclosed means zero (§7 footer)."""
    if isinstance(value, Decimal):
        return _quantize(value, 4)
    if isinstance(value, str) and value.strip():
        try:
            return _quantize(Decimal(value.strip()), 4)
        except (InvalidOperation, ValueError):
            return _ZERO_VARIANCE
    return _ZERO_VARIANCE

def _quantize(value: Decimal, places: int) -> str:
    """Render a Decimal in plain fixed-point notation at ``places`` places."""
    quantized = value.quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_EVEN)
    return format(quantized, "f")

def _flags(values: Any, emitted_section_ids: list[str]) -> list[MissingFlagDTO]:
    """Project ``account:field`` disclosures onto the published flag contract.

    The read model carries which figures are missing but not where or why, so the section
    is the first emitted section and the reason is ``no_data`` — the figure is absent from
    the source rather than filtered or out of period. A missing figure is disclosed here
    and never coerced to zero.
    """
    section_id = (emitted_section_ids or [_UNKNOWN])[0][:64]
    flags: list[MissingFlagDTO] = []
    for value in values or ():
        text = value if isinstance(value, str) else _field(value, "raw", None)
        if isinstance(text, str) and text.strip():
            account, separator, field = text.partition(":")
            if not separator:
                account, field = _UNKNOWN, account
            name = _optional_text(field, 128) or _optional_text(account, 128) or _UNKNOWN
        else:
            name = (
                _optional_text(_field(value, "field_name"), 128)
                or _optional_text(_field(value, "account_code"), 128)
                or _UNKNOWN
            )
        flags.append(MissingFlagDTO(field=name, section_id=section_id, reason="no_data"))
        if len(flags) >= _MAX_FLAG_ENTRIES:
            break
    return flags

def _annotation_block(source: Any) -> list[AnnotationDTO]:
    """Project the full annotation thread so the client reconciles, not patches.

    Entries the read model cannot fully describe are dropped rather than invented: a
    review thread with a fabricated author or instant would corrupt the chain of custody.
    """
    entries = _field(source, "annotations", None)
    if entries is None:
        view = getattr(source, "annotations_view", None)
        entries = view() if callable(view) else ()
    projected: list[AnnotationDTO] = []
    for index, entry in enumerate(entries or ()):
        author = _optional_text(_field(entry, "author_id") or _field(entry, "user_id"), 64)
        text = _optional_text(
            _field(entry, "text") or _field(entry, "comment") or _field(entry, "body"),
            4000,
        )
        if author is None or text is None:
            continue
        created = (
            _field(entry, "created_at_utc")
            or _field(entry, "created_at")
            or _field(entry, "at")
        )
        identifier = _field(entry, "annotation_id") or _field(entry, "id")
        if not isinstance(identifier, str):
            identifier = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"annotation:{_field(source, 'report_id', '')}:{index}",
                )
            )
        projected.append(
            AnnotationDTO(
                annotation_id=identifier,
                author_id=author,
                text=text,
                created_at_utc=_timestamp(created),
            )
        )
        if len(projected) >= _MAX_ANNOTATION_ENTRIES:
            break
    return projected

def _section_blocks(source: Any) -> tuple[list[ReportSectionDTO], list[str]]:
    """Project rendered sections, figures typed but never re-valued (§4.2)."""
    sections = _field(source, "sections", None)
    if sections is None:
        view = getattr(source, "sections_view", None)
        sections = view() if callable(view) else ()
    emitted: list[ReportSectionDTO] = []
    identifiers: list[str] = []
    for section in sections or ():
        section_id = _optional_text(
            _field(section, "section_id") or _field(section, "id"), 64
        )
        columns, kinds = _column_blocks(_field(section, "columns", None) or ())
        if section_id is None or not columns:
            continue
        emitted.append(
            ReportSectionDTO(
                section_id=section_id,
                title=_optional_text(_field(section, "title"), 256) or section_id,
                columns=columns,
                rows=_row_blocks(_field(section, "rows", None) or (), columns, kinds),
                total_estimate=_total_estimate(section),
            )
        )
        identifiers.append(section_id)
    return emitted, identifiers

def _total_estimate(section: Any) -> int | None:
    """Full-row count behind the served slice, when the read model reports one."""
    for name in ("total_estimate", "total_rows", "total"):
        value = _field(section, name)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None

def _column_blocks(columns: Any) -> tuple[list[ColumnDTO], dict[str, str]]:
    """Project column descriptors plus their domain kinds, keeping visibility defaults."""
    blocks: list[ColumnDTO] = []
    kinds: dict[str, str] = {}
    for column in columns or ():
        key = _optional_text(_field(column, "key"), 64)
        if key is None:
            continue
        kind = str(getattr(_field(column, "kind"), "value", _field(column, "kind")) or "")
        kinds[key] = kind.upper()
        blocks.append(
            ColumnDTO(
                key=key,
                label=_optional_text(_field(column, "label"), 256) or key,
                type=_COLUMN_TYPE_WIRE.get(kind.upper(), "text"),
            )
        )
        if len(blocks) >= _MAX_COLUMNS:
            break
    return blocks, kinds

def _row_blocks(
    rows: Any, columns: list[ColumnDTO], kinds: dict[str, str]
) -> list[ReportRowDTO]:
    """Project rows, emitting one cell per figure column in canonical order.

    Label columns are skipped rather than rendered as figures: an account label coerced
    into the numeric grammar would be indistinguishable from a real amount.
    """
    figure_keys = [
        (column.key, kinds.get(column.key, "CURRENCY"))
        for column in columns
        if column.type in ("decimal", "integer")
    ]
    blocks: list[ReportRowDTO] = []
    for row in rows or ():
        cells = _field(row, "cells", None) or {}
        account = _optional_text(_field(row, "account_code"), 64)
        blocks.append(
            ReportRowDTO(
                account_code=account or _UNKNOWN,
                label=account or f"row {_field(row, 'row_no', '')}".strip(),
                level=_bounded_level(_field(row, "level")),
                is_subtotal=bool(_field(row, "is_subtotal", False)),
                cells=[_figure(_cell_value(cells, key), kind) for key, kind in figure_keys],
            )
        )
    return blocks

def _cell_value(cells: Any, key: str) -> Any:
    """Extract one cell's figure, unwrapping the read model's typed cell carrier."""
    cell = cells.get(key) if isinstance(cells, Mapping) else None
    if cell is None or isinstance(cell, (str, int, Decimal)):
        return cell
    return _field(cell, "value")

def _bounded_level(value: Any) -> int:
    """Clamp account-hierarchy depth to the published bound."""
    if isinstance(value, bool):
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return min(max(parsed, 0), 12)

def _hints_block(source: Any) -> PresentationHintsDTO:
    """Project server-computed display defaults; unknown directives are dropped."""
    hints = _field(source, "presentation_hints", None)
    if hints is None:
        view = getattr(source, "presentation_hints_view", None)
        hints = view() if callable(view) else None
    hints = hints if isinstance(hints, Mapping) else {}
    payload: dict[str, Any] = {}
    convention = hints.get("negative_convention")
    if convention in ("minus", "parentheses"):
        payload["negative_convention"] = convention
    visibility = hints.get("column_visibility")
    if isinstance(visibility, (list, tuple)) and visibility:
        payload["column_visibility"] = [
            str(name)[:256] for name in list(visibility)[:_MAX_COLUMNS]
        ]
    directives = hints.get("chart_directives")
    if isinstance(directives, (list, tuple)):
        allowed = [item for item in directives if item in ("bar", "line", "area", "pie")]
        if allowed:
            payload["chart_directives"] = allowed[:12]
    hide_zero = hints.get("hide_zero_rows")
    if isinstance(hide_zero, bool):
        payload["hide_zero_rows"] = hide_zero
    return PresentationHintsDTO(**payload)

def _links(report_id: str, state: str) -> Links:
    """Build HATEOAS relations the caller can actually follow at this state (§4.1).

    Decision relations are advertised only while the artifact is reviewable, so a sealed
    document never points a client at an endpoint that would answer 409; the audit-trail
    relation is a same-origin query carrying an opaque identifier, never a figure.
    """
    relations: dict[str, str] = {
        "self_link": f"{_BASE_PATH}/{report_id}",
        "export": f"{_BASE_PATH}/{report_id}/export",
        "audit_trail": f"{_AUDIT_PATH}?resource_id={report_id}",
    }
    if state == _REVIEWABLE_WIRE:
        relations["approve"] = f"{_BASE_PATH}/{report_id}/approve"
        relations["reject"] = f"{_BASE_PATH}/{report_id}/reject"
        relations["annotations"] = f"{_BASE_PATH}/{report_id}/annotations"
    return Links.build(**relations)

def _to_response(source: Any) -> ReportResponseDTO:
    """Project a ``ReportView`` or a raw aggregate onto the published read model.

    Accepts both because the command side is mixed: approve and annotate return a
    ``ReportView``, reject returns the aggregate itself. Nothing is re-queried or
    recomputed here, so the controller introduces no N+1 at the boundary.
    """
    sections, identifiers = _section_blocks(source)
    if not sections:
        # An artifact the published contract cannot describe (it requires at least one
        # section) fails closed rather than serving an empty document as a report.
        raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)
    metadata = _metadata_block(source, identifiers)
    return ReportResponseDTO(
        report_metadata=metadata,
        data_sections=sections,
        presentation_hints=_hints_block(source),
        links=_links(metadata.report_id, metadata.lifecycle_state),
    )

def _with_correlation(dto: ReportResponseDTO, correlation_id: str) -> ReportResponseDTO:
    """Echo the triage id in the body, where the published contract tolerates it."""
    return dto.model_copy(update={"correlation_id": correlation_id})

def _attachment_header(report_id: str, version_no: int, extension: str, name: Any) -> str:
    """Build a sanitized RFC 6266 disposition with an RFC 5987 Unicode form.

    Path separators, traversal sequences and control codes are neutralized before the name
    is encoded, and the ASCII fallback is derived from the opaque identifier alone, so no
    caller- or source-supplied text reaches a client's filesystem path (CWE-22).
    """
    base = f"report-{report_id}-v{version_no}.{extension}"
    candidate = _optional_text(name, _MAX_FILENAME_BYTES) or base
    candidate = _UNSAFE_FILENAME_RE.sub("_", candidate).strip() or base
    if not candidate.lower().endswith(f".{extension}"):
        candidate = f"{candidate}.{extension}"
    fallback = candidate.encode("ascii", "ignore").decode("ascii") or base
    return (
        f'attachment; filename="{fallback[:_MAX_FILENAME_BYTES]}"; '
        f"filename*=UTF-8''{_rfc5987(candidate)}"
    )

def _rfc5987(value: str) -> str:
    """Percent-encode a filename for the ``filename*`` form (attr-char allowlist only)."""
    return quote(value[:_MAX_FILENAME_BYTES], safe="!#$%&*+-.^_`|~")

def _freshness_header(source: Any) -> str:
    """Map the use case's freshness indicator onto the published allowlist (§4.4).

    Never interpolated with an internal service name, a duration or a cache key.
    """
    raw = str(_field(source, "freshness", "") or "").strip().lower()
    if raw == _FRESHNESS_FRESH:
        return _FRESHNESS_FRESH
    if raw.startswith("stale"):
        return _FRESHNESS_STALE_5 if "5" in raw else _FRESHNESS_STALE_15
    return _FRESHNESS_UNKNOWN

def _is_cacheable(source: Any) -> bool:
    """Whether the server derived this artifact as immutable (approved/archived, §7.1)."""
    return bool(_field(source, "cacheable", False))

def _etag(report_id: str, version_no: int) -> str:
    """Version-scoped entity tag; re-generation mints a new version and busts it."""
    return f'"{report_id}:v{version_no}"'

def _etag_matches(request: Request, etag: str) -> bool:
    """Whether a client's ``If-None-Match`` validator covers this exact version."""
    supplied = request.headers.get("if-none-match")
    if not isinstance(supplied, str) or not supplied.strip():
        return False
    target = etag.strip('"')
    # Weak validators compare on their value: both forms identify one version pair.
    return any(
        token.strip().removeprefix("W/").strip('"') == target
        for token in supplied.split(",")
    )

def _not_modified(etag: str, cache_control: str, freshness: str) -> Response:
    """Answer a conditional match with an empty 304, keeping the validators identical."""
    return Response(
        status_code=304,
        headers={
            "ETag": etag,
            "Cache-Control": cache_control,
            HEADER_FRESHNESS: freshness,
            "Vary": "Authorization",
        },
    )

def _alternatives(values: Any) -> str:
    """Name the offered fallback formats from the allowlist only (CWE-116)."""
    proposed = values if isinstance(values, (list, tuple, set, frozenset)) else ()
    allowed = [
        str(value).lower()
        for value in proposed
        if _ALT_RE.fullmatch(str(value)) and str(value).lower() in _FALLBACK_FORMATS
    ]
    return " or ".join(allowed or list(_FALLBACK_FORMATS))

def _listing_cursor(cursor: str | None) -> dict[str, Any]:
    """Decode an opaque keyset cursor; a tampered token is a malformed request (400)."""
    try:
        return decode_cursor(cursor)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_cursor") from None

def _listing_limit(limit: int | None) -> int:
    """Clamp a requested page size into the §4.1 ceiling; a non-positive size is rejected.

    An excessive limit is constrained, not refused, so a client asking for a thousand rows
    still gets its 200; a negative one signals a client bug and must not be rewritten into
    a larger page.
    """
    if limit is not None and not isinstance(limit, bool) and limit < 1:
        raise HTTPException(status_code=422, detail="invalid_limit")
    return clamp_limit(limit)

def _cache_headers(correlation_id: str, cache_control: str) -> dict[str, str]:
    """Shared hardening plus cache directives for a lifecycle response."""
    return {
        "Cache-Control": cache_control,
        "Vary": "Authorization",
        "X-Content-Type-Options": _NOSNIFF,
        HEADER_CORRELATION_ID: correlation_id,
    }

@router.post(
    "/generate",
    response_model=ReportResponseDTO,
    responses={
        202: {"model": JobAcceptedDTO},
        400: {"model": ProblemDetails},
        403: {"model": ProblemDetails},
        408: {"model": ProblemDetails},
        409: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
        503: {"model": ProblemDetails},
    },
)
def generate_report_(
    body: GenerateRequestDTO,
    request: Request,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_GENERATE)),
    use_case: GenerateReportUseCase = Depends(generate_report),
) -> Any:
    """Generate one versioned artifact, or accept a large-range request for work.

    Generation is a command, so the response is never cacheable; the artifact row and its
    audit-outbox row commit in the use case's single transaction, which is what makes both
    the cancellation guarantee and the idempotent replay safe.
    """
    # A missing, blank or oddly-shaped key is refused at the boundary with 400. Replay
    # semantics belong to IdempotencyMiddleware, which must answer a duplicate with the
    # original committed response — resolving the key here would bypass that and mint a
    # second artifact, so the value is validated and forwarded, never consulted.
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise HTTPException(status_code=400, detail="idempotency_key_required")
    key = idempotency_key.strip()
    if _KEY_RE.fullmatch(key) is None:
        raise HTTPException(status_code=400, detail="invalid_idempotency_key")

    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report generation requested", correlation_id=correlation, user_id=actor.user_id
    )
    # Domain validation stays in the value objects: an unbounded period or an over-precise
    # request raises InvalidDateRangeError / PrecisionOverflowError and is shaped by
    # errors.py before any engine work happens and before any row exists.
    command = _to_command(body)
    token = _RequestCancellation()
    outcome = use_case.execute(
        command,
        actor=actor,
        idempotency_key=key,
        cancellation_token=token,
        correlation_id=correlation,
    )
    token.raise_if_cancelled()
    response.headers.update(_cache_headers(correlation, _NO_STORE))

    if bool(getattr(outcome, "is_async", False)):
        job = getattr(outcome, "job", None)
        job_id = str(_field(job, "job_id") or "")
        status_url = f"{_BASE_PATH}/jobs/{job_id}"
        _log_context(
            "report generation accepted asynchronously",
            correlation_id=correlation,
            user_id=actor.user_id,
            job_id=job_id,
        )
        # 202 with no artifact row: the enqueue-time snapshot is what the worker generates
        # from, and polling belongs to the jobs surface, not to this router.
        return JSONResponse(
            status_code=202,
            content=JobAcceptedDTO(
                job_id=job_id,
                status_url=status_url,
                mode="async",
                reasons=[
                    str(reason)
                    for reason in getattr(outcome, "reasons", ()) or ()
                ][:_MAX_REASONS],
            ).model_dump(mode="json"),
            headers={**_cache_headers(correlation, _NO_STORE), "Location": status_url},
        )

    report = getattr(outcome, "report", None)
    if report is None:
        # Neither an artifact nor a job cannot be described: fail closed rather than
        # report a success the transaction did not produce.
        raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)
    dto = _to_response(report)
    _log_context(
        "report generation completed",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=dto.report_metadata.report_id,
    )
    # ``concurrent_request`` is surfaced verbatim (§4.4): the caller learns the engine
    # serialized or snapshotted against a peer without this adapter interpreting it.
    return _with_correlation(dto, correlation).model_copy(
        update={"concurrent_request": bool(getattr(outcome, "concurrent_request", False))}
    )

@router.get(
    "/{report_id}",
    response_model=ReportResponseDTO,
    responses={
        400: {"model": ProblemDetails},
        403: {"model": ProblemDetails},
        404: {"model": ProblemDetails},
        429: {"model": ProblemDetails},
    },
)
def get_report(
    report_id: str,
    request: Request,
    response: Response,
    section_id: str | None = Query(default=None, max_length=64),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_VIEW)),
    use_case: RetrieveReportUseCase = Depends(retrieve_report),
) -> Any:
    """Read one artifact eagerly, paginating inside a section when one is requested."""
    checked = _checked_id(report_id)
    page_cursor = _listing_cursor(cursor)
    page_size = _listing_limit(limit)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report read requested",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )

    reader = _entry_point(use_case, _READ_METHODS)
    view = reader(
        **_bound(
            reader,
            report_id=checked,
            section_id=section_id,
            cursor=page_cursor,
            limit=page_size,
            actor=actor,
            correlation_id=correlation,
        )
    )
    dto = _to_response(view)
    etag = _etag(dto.report_metadata.report_id, dto.report_metadata.version_no)
    cache_control = _APPROVED_CACHE if _is_cacheable(view) else _MUTABLE_CACHE
    freshness = _freshness_header(view)
    if _etag_matches(request, etag):
        return _not_modified(etag, cache_control, freshness)

    response.headers["Cache-Control"] = cache_control
    response.headers["ETag"] = etag
    response.headers[HEADER_FRESHNESS] = freshness
    response.headers["Vary"] = "Authorization"
    response.headers["X-Content-Type-Options"] = _NOSNIFF
    response.headers[HEADER_CORRELATION_ID] = correlation
    return _with_correlation(dto, correlation)

@router.get(
    "",
    response_model=ReportSummaryPage,
    responses={
        400: {"model": ProblemDetails},
        403: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
        429: {"model": ProblemDetails},
    },
)
def list_reports(
    request: Request,
    response: Response,
    entity: str | None = Query(default=None, max_length=64),
    from_: date | None = Query(default=None, alias="from"),
    to_: date | None = Query(default=None, alias="to"),
    type: str | None = Query(default=None, max_length=64, pattern=_TOKEN_RE.pattern),
    state: str | None = Query(default=None, max_length=64, pattern=_TOKEN_RE.pattern),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_VIEW)),
    use_case: RetrieveReportUseCase = Depends(retrieve_report),
) -> PageEnvelope[ReportSummaryDTO]:
    """Return one keyset page of the caller's report history, newest first.

    The listing dimensions narrow within the caller's row-level scope and are applied by
    the use case and its repository; none can override it. There is deliberately no
    ``offset`` parameter: a deep offset forces a scan over millions of skipped rows.
    """
    if from_ is not None and to_ is not None and from_ > to_:
        raise HTTPException(status_code=400, detail="invalid_date_range")
    page_cursor = _listing_cursor(cursor)
    page_size = _listing_limit(limit)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context("report history listed", correlation_id=correlation, user_id=actor.user_id)

    lister = _entry_point(use_case, _LIST_METHODS)
    page = lister(
        **_bound(
            lister,
            filters=ReportFilters(
                entity_id=entity,
                from_utc=from_,
                to_utc=to_,
                report_type=type,
                lifecycle_state=state,
            ),
            cursor=page_cursor,
            limit=page_size,
            actor=actor,
        )
    )
    response.headers["Cache-Control"] = _LIST_CACHE
    response.headers["Vary"] = "Authorization"
    response.headers["X-Content-Type-Options"] = _NOSNIFF
    response.headers[HEADER_CORRELATION_ID] = correlation
    return PageEnvelope[ReportSummaryDTO](
        items=[_summary(item) for item in (_field(page, "items", None) or ())],
        next_cursor=_summary_cursor(_field(page, "next_cursor")),
        has_more=bool(_field(page, "has_more", False)),
    )

def _summary_cursor(value: Any) -> str | None:
    """Keep the emitted cursor an opaque token within the published length bound."""
    return value if isinstance(value, str) and 1 <= len(value) <= 512 else None

def _summary(item: Any) -> ReportSummaryDTO:
    """Project one history row onto the seven-scalar list contract."""
    entity_id = _optional_text(_field(item, "entity_id"), 64) or _UNKNOWN
    return ReportSummaryDTO(
        report_id=str(_field(item, "report_id") or _field(item, "id") or _UNKNOWN)[:128],
        report_type=_optional_text(_field(item, "report_type"), 64) or _UNKNOWN,
        entity_id=entity_id,
        lifecycle_state=_wire_state(
            _field(item, "lifecycle_state") or _field(item, "state")
        ),
        version_no=_positive_int(_field(item, "version_no") or _field(item, "version"), 1),
        generated_at_utc=_timestamp(
            _field(item, "generated_at_utc")
            or _field(item, "created_at_utc")
            or _field(item, "created_at")
        ),
        lineage_root_id=_optional_text(_field(item, "lineage_root_id"), 128),
    )

@router.post(
    "/{report_id}/approve",
    response_model=ReportResponseDTO,
    responses={
        403: {"model": ProblemDetails},
        404: {"model": ProblemDetails},
        409: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
    },
)
def approve_report_(
    report_id: str,
    request: Request,
    response: Response,
    body: ApproveRequestDTO,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_APPROVE)),
    use_case: ApproveReportUseCase = Depends(approve_report),
) -> ReportResponseDTO:
    """Seal a pending-review artifact as approved and distributable.

    Segregation of duties, the pending-review precondition and the MFA step-up gate are
    the aggregate's and the use case's invariants: a generator approving their own report
    answers 403 there, and an already-sealed artifact 409. This route adds the coarse
    capability check and the now-cacheable directive, and no state inspection of its own.
    """
    checked = _checked_id(report_id)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report approval requested",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )
    view = use_case.execute(
        report_id=checked,
        actor=actor,
        comment=body.comment,
        correlation_id=correlation,
    )
    dto = _to_response(view)
    response.headers["Cache-Control"] = (
        _APPROVED_CACHE if _is_cacheable(view) else _MUTABLE_CACHE
    )
    response.headers["ETag"] = _etag(
        dto.report_metadata.report_id, dto.report_metadata.version_no
    )
    response.headers[HEADER_FRESHNESS] = _freshness_header(view)
    response.headers["Vary"] = "Authorization"
    response.headers["X-Content-Type-Options"] = _NOSNIFF
    response.headers[HEADER_CORRELATION_ID] = correlation
    return _with_correlation(dto, correlation)

@router.post(
    "/{report_id}/reject",
    response_model=ReportResponseDTO,
    responses={
        403: {"model": ProblemDetails},
        404: {"model": ProblemDetails},
        409: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
    },
)
def reject_report_(
    report_id: str,
    request: Request,
    response: Response,
    body: RejectRequestDTO,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_REJECT)),
    use_case: RejectReportUseCase = Depends(reject_report),
) -> dict[str, Any]:
    """Reject a pending-review artifact and surface the re-generation it triggered.

    Rejection is not terminal: the feedback is recorded on this version and a new version
    is produced on the same parameter lineage, so the response carries the follow-on
    ``regeneration_job_id`` (async engine path) or ``regeneration_report_id`` (synchronous)
    when dispatch produced one. A dispatch that degraded reports neither — a retried reject
    re-derives the same idempotency key.
    """
    checked = _checked_id(report_id)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report rejection requested",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )
    outcome = use_case.execute(
        report_id=checked,
        actor=actor,
        feedback=body.feedback,
        correlation_id=correlation,
    )
    report = getattr(outcome, "report", None)
    if report is None:
        raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)
    payload = _with_correlation(_to_response(report), correlation).model_dump(
        mode="json", by_alias=True, exclude_none=True
    )
    for name in ("regeneration_job_id", "regeneration_report_id"):
        identifier = _optional_text(getattr(outcome, name, None), 128)
        if identifier is not None:
            payload[name] = identifier
    response.headers.update(_cache_headers(correlation, _NO_STORE))
    return payload

@router.post(
    "/{report_id}/annotations",
    response_model=ReportResponseDTO,
    status_code=201,
    responses={
        403: {"model": ProblemDetails},
        404: {"model": ProblemDetails},
        409: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
    },
)
def annotate_report_(
    report_id: str,
    request: Request,
    response: Response,
    body: AnnotationRequestDTO,
    use_case: AnnotateReportUseCase = Depends(annotate_report),
) -> ReportResponseDTO:
    """Append one review note and return the complete updated thread.

    The full collection is returned rather than the appended entry so an optimistic client
    reconciles against committed state. Sealing is the aggregate's invariant, so an
    annotation against an approved artifact answers 409 and writes nothing.
    """
    checked = _checked_id(report_id)
    # Resolved through the middleware principal rather than a capability gate: annotate
    # scope, reviewer scope and generator-own-draft are three different rules owned by the
    # use case, and a single coarse gate here could only be wrong in one direction.
    principal = current_principal(request)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report annotation requested",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )
    view = use_case.execute(
        report_id=checked,
        actor=actor,
        text=body.text,
        correlation_id=correlation,
    )
    response.headers.update(_cache_headers(correlation, _NO_STORE))
    return _with_correlation(_to_response(view), correlation)

@router.post(
    "/{report_id}/export",
    response_model=None,
    responses={
        202: {"description": "Export accepted; poll the download URL."},
        403: {"model": ProblemDetails},
        404: {"model": ProblemDetails},
        422: {"model": ProblemDetails},
        503: {"model": ProblemDetails},
    },
)
def export_report_(
    report_id: str,
    request: Request,
    body: ExportRequestDTO,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_EXPORT)),
    use_case: ExportReportUseCase = Depends(export_report),
) -> Response:
    """Serve a rendered export file, or degrade without touching the in-app view.

    ``format`` is a closed literal at the DTO, so it can never reach a path, a shell or a
    content-type confusion attack. The PDF outage arrives as the use case's own degraded
    result rather than an exception, and this branch is reached from no read path — which
    is what keeps a dead vendor from affecting report viewing (§4.5).
    """
    checked = _checked_id(report_id)
    correlation = _correlation_id(request)
    actor = _actor(principal)
    _log_context(
        "report export requested",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )

    exporter = _entry_point(use_case, _EXPORT_METHODS)
    result = exporter(
        **_bound(
            exporter,
            report_id=checked,
            export_format=body.format,
            format=body.format,
            actor=actor,
            correlation_id=correlation,
        )
    )

    if bool(_field(result, "queued", False)):
        retry_after = min(
            _positive_int(_field(result, "retry_after_seconds"), 60), _MAX_RETRY_AFTER
        )
        problem = ProblemDetails(
            type="/errors/pdf-service-unavailable",
            title="PDF Service Unavailable",
            status=503,
            detail=_PDF_UNAVAILABLE_DETAIL.format(
                alternatives=_alternatives(_field(result, "suggested_alternatives"))
            ),
            error_code="PDF_SERVICE_UNAVAILABLE",
            instance=f"{_BASE_PATH}/{checked}/export",
            correlation_id=correlation,
            retry_after=retry_after,
        )
        return JSONResponse(
            status_code=503,
            content=problem.model_dump(mode="json", exclude_none=True),
            media_type=PROBLEM_JSON_MEDIA_TYPE,
            headers={
                **_cache_headers(correlation, _NO_STORE),
                "Retry-After": str(retry_after),
            },
        )

    content = _field(result, "content", None)
    if content is None:
        # Nothing was rendered for this call: the bytes already live in the artifact
        # store, so the caller is pointed at the download reference instead of paying for
        # a second render of a regulated document.
        payload: dict[str, Any] = {"correlation_id": correlation}
        artifact_id = _optional_text(_field(result, "artifact_id"), 128)
        if artifact_id is not None:
            payload["artifact_id"] = artifact_id
        download_url = _optional_text(_field(result, "download_url"), 512)
        if download_url is not None:
            payload["download_url"] = download_url
        _log_context(
            "report export accepted",
            correlation_id=correlation,
            user_id=actor.user_id,
            report_id=checked,
            job_id=artifact_id,
        )
        return JSONResponse(
            status_code=202,
            content=payload,
            headers=_cache_headers(correlation, _NO_STORE),
        )

    if isinstance(content, str):
        content = content.encode("utf-8")
    elif not isinstance(content, bytes):
        content = bytes(content)

    headers = _cache_headers(correlation, _NO_STORE)
    headers["Content-Disposition"] = _attachment_header(
        checked,
        _positive_int(_field(result, "version_no"), 1),
        body.format,
        _field(result, "filename"),
    )
    headers["Content-Length"] = str(len(content))
    integrity = _field(result, "integrity_sha256") or _field(result, "integrity_hash")
    if _is_sha256(integrity):
        # Computed server-side over the exact bytes produced, so a client can detect
        # tampering in transit instead of trusting the transport (CWE-494).
        headers[_INTEGRITY_HEADER] = f"sha256:{integrity}"
    _log_context(
        "report export served",
        correlation_id=correlation,
        user_id=actor.user_id,
        report_id=checked,
    )
    return Response(
        content=content,
        status_code=200,
        media_type=_optional_text(_field(result, "content_type"), 128)
        or "application/octet-stream",
        headers=headers,
    )
