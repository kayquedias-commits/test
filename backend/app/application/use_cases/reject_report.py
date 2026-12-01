"""Reject a pending-review report with feedback and trigger a re-generation cycle (§4.2).

Application layer (Dependency Rule, §3.1): depends only on ports (``UnitOfWork``,
``NotificationPort``), the application ``PermissionService``, the sibling
``GenerateReportUseCase`` and domain types. No HTTP framework, ORM or auth-middleware type
crosses inward — the actor arrives as the structural :class:`Principal` protocol.

Rejection is not terminal in this domain: the feedback is recorded permanently on the
reviewed version, the artifact moves to ``REVISION_REQUIRED``, and a new version is
generated on the same parameter lineage with the feedback bound as context, so the analyst
sees why a further version exists (chain-of-custody, §4.2).

Guard order inside one short transaction: existence + row lock, identity resolution,
row-level scope containment, RBAC from the DB-loaded ``User``, segregation of duties,
lifecycle state. The re-generation runs strictly after commit so the review transaction
never spans the engine run (§3.3) and the 10 s p95 budget of the review call is preserved.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass, fields, replace
from datetime import datetime, timezone
from typing import Any, Protocol

from app.application.ports.notification_port import NotificationPort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.application.use_cases.generate_report import (
    GenerateCommand,
    GenerateReportUseCase,
)
from app.domain.entities.report import LifecycleState, Report
from app.domain.errors import (
    DomainError,
    IllegalStateTransitionError,
    IdempotencyConflictError,
    InsufficientPermissionError,
    NotFoundError,
    ReportSealedError,
    SegregationOfDutiesError,
)
from app.domain.events import MAX_FEEDBACK_EXCERPT_LEN, DomainEvent, ReportRejected

__all__ = [
    "Principal",
    "RejectOutcome",
    "RejectReportUseCase",
    "REJECT_ACTION",
    "SYSTEM_REGENERATION_PRINCIPAL",
    "SystemRegenerationPrincipal",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action strings (the vocabulary EVENT_AUDIT_ACTION and the permission matrix
# use); a free-form label such as "reject" would not resolve against either. ``report.reject``
# is its own token, deliberately not an alias of ``report.approve``, so a future
# reviewer-only role can hold one decision without the other.
REJECT_ACTION = "report.reject"
GENERATE_ACTION = "report.generate"

_MIN_FEEDBACK_LEN = 1
_MAX_FEEDBACK_LEN = 4000

# Mirrors the aggregate's annotation-thread cap: feedback above it is still mandatory and is
# recorded permanently by ``reject_with`` in the version's rejection chain, so the optional
# annotation-thread copy is skipped rather than tripping the root's own bound.
_MAX_ANNOTATION_LEN = 2000

# C0/C1 control characters and zero-width code points: feedback is retained for the whole
# retention period and flows into a follow-on artifact, so it must not be able to forge a
# record in an audit export, a log aggregator or a CSV/XLSX rendering (CWE-117).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

# Same shape DomainEvent requires; a malformed caller-supplied id is replaced, never
# propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Non-human identity for the triggered re-generation: generate scope only, constrained to
# the rejected version's own jurisdiction and entity (§5.2). It is constructed fresh per
# dispatch so the rejecting approver can never be assumed into it.
SYSTEM_REGENERATION_PRINCIPAL = "system:regeneration"

# Declared (init) field names of the rejection event; the fallback constructor binds only
# what the event actually declares, so a vocabulary edit cannot turn an audit row into a
# raised TypeError inside the review transaction.
_REJECTED_EVENT_FIELDS = frozenset(f.name for f in fields(ReportRejected) if f.init)


class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool


@dataclass(frozen=True, slots=True)
class SystemRegenerationPrincipal:
    """Constrained in-process principal for a rejection-triggered re-generation (§5.2)."""

    user_id: str = SYSTEM_REGENERATION_PRINCIPAL
    roles: tuple[str, ...] = ("generator",)
    jurisdiction: str | None = None
    data_restrictions: tuple[str, ...] = ()
    mfa_verified: bool = True


@dataclass(frozen=True, slots=True)
class RejectOutcome:
    """Result of one rejection: the rejected version plus what re-generation produced.

    ``regeneration_job_id`` is populated when the engine routed the re-generation
    asynchronously (large-range parameters → 202 path); ``regeneration_report_id`` when it
    completed synchronously. Both are ``None`` if dispatch degraded, since a retried reject
    re-derives the same idempotency key.
    """

    report: Report
    regeneration_job_id: str | None = None
    regeneration_report_id: str | None = None


@dataclass(frozen=True, slots=True)
class _RegenerationRequest:
    """The rejected version's parameter set, captured inside the lock (§2.1 determinism key)."""

    report_type: str
    entity_id: str
    period: Any
    filters: Any
    lineage_root_id: str
    parameter_hash: str
    jurisdiction: str | None


class RejectReportUseCase:
    """Reject a pending-review report and trigger its re-generation cycle."""

    def __init__(
        self,
        uow: UnitOfWork,
        perms: PermissionService,
        generate: GenerateReportUseCase,
        notifier: NotificationPort,
    ) -> None:
        self._uow = uow
        self._perms = perms
        self._generate = generate
        self._notifier = notifier

    def execute(
        self,
        report_id: str,
        actor: Principal,
        feedback: str,
        correlation_id: str | None = None,
    ) -> RejectOutcome:
        """Reject ``report_id`` as ``actor``, then re-generate on the same lineage.

        Args:
            report_id: Opaque identifier of the artifact to reject.
            actor: Authenticated principal; must hold reject scope and differ from the
                generator.
            feedback: Mandatory reviewer feedback (1–4,000 characters, stored verbatim).
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The rejected artifact and, when re-generation produced one, its job or report id.

        Raises:
            NotFoundError: Artifact absent or outside the actor's row-level scope.
            InsufficientPermissionError: Unresolvable approver or missing reject scope.
            SegregationOfDutiesError: The generator is rejecting their own report, or the
                approver also holds generate scope.
            DomainError: The feedback is blank, malformed or too long.
            ReportSealedError: The artifact is already approved or archived.
            IllegalStateTransitionError: The artifact is not pending review.
        """
        feedback_text = self._normalize_feedback(feedback)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            # SELECT ... FOR UPDATE: serializes a concurrent approve of this artifact and
            # authorizes against the locked row, so generated_by/state cannot shift
            # between check and write (CWE-362).
            report = self._uow.reports.get_with_lock(report_id)
            if report is None:
                # One indistinguishable response for absent and out-of-scope rows: the
                # endpoint must not become an existence oracle.
                raise NotFoundError(
                    "Report not found.",
                    {"resource_type": "report", "resource_id": str(report_id)},
                )

            # The DB-loaded User aggregate is the permission source of truth; token claims
            # are used only to look it up (§5.2 — client role flags are ignored).
            actor_user = self._uow.users.get(actor.user_id)
            if actor_user is None:
                raise InsufficientPermissionError(
                    "Not authorized to reject this report.",
                    {"action": REJECT_ACTION, "resource": "report"},
                )

            self._assert_in_scope(actor_user, report, report_id)
            self._assert_reject_scope(actor_user, report)
            self._assert_segregation_of_duties(actor_user, report, report_id)
            self._assert_pending_review(report, report_id)

            # Read from the locked row: a key minted from pre-lock state could re-generate
            # against a version that has already advanced (replay guard, §4.5). Captured as
            # plain values so nothing is read off the entity after the session closes.
            version_no = report.version_no
            request = _RegenerationRequest(
                report_type=report.report_type,
                entity_id=report.entity_id,
                period=report.period,
                filters=report.filters,
                lineage_root_id=report.lineage_root_id,
                parameter_hash=report.parameter_hash,
                jurisdiction=getattr(report, "jurisdiction", None),
            )

            if len(feedback_text) <= _MAX_ANNOTATION_LEN:
                report.append_annotation(actor_user.user_id, feedback_text)
            report.reject_with(actor_user.user_id, feedback_text)

            events = report.pull_domain_events()
            rejected = next(
                (event for event in events if isinstance(event, ReportRejected)), None
            )
            if rejected is None:
                # The transition queued nothing: synthesize the event so the audit row and
                # the generator notification are never silently missing.
                synthesized = self._build_rejected_event(
                    report, actor_user.user_id, feedback_text, event_correlation
                )
                rejected = synthesized
                if synthesized is not None:
                    events.append(synthesized)
            else:
                # An aggregate-queued event carries the aggregate's own correlation id;
                # rebind it to the request's so the audit row pivots to the request chain
                # (§8.1). The same instance goes to audit and notification.
                rebound = self._rebind(rejected, event_correlation)
                events[events.index(rejected)] = rebound
                rejected = rebound

            for event in events:
                # The outbox row shares the business transaction: a rolled-back rejection
                # leaves no orphan audit row, while audit-store availability can never roll
                # back a committed rejection. Payload comes from event_to_payload, so it
                # stays identifiers-and-counts only and the feedback text is not duplicated
                # into the 7-year trail.
                self._uow.write_audit_outbox(event)

            self._uow.commit()

        job_id, regenerated_id = self._dispatch_regeneration(
            report_id=report_id,
            version_no=version_no,
            feedback=feedback_text,
            request=request,
            correlation_id=event_correlation,
        )

        if rejected is not None:
            self._notify(rejected, report)

        return RejectOutcome(
            report=report,
            regeneration_job_id=job_id,
            regeneration_report_id=regenerated_id,
        )

    # -- guards ---------------------------------------------------------------

    def _assert_in_scope(self, actor_user: object, report: Report, report_id: str) -> None:
        """Deny a report outside the actor's jurisdiction/entity scope as absent."""
        # Assumed: a null jurisdiction on the User aggregate means "unrestricted"
        # (org-wide approver); a non-null one is an allowlist, matched case-insensitively.
        user_jurisdiction = getattr(actor_user, "jurisdiction", None)
        report_jurisdiction = getattr(report, "jurisdiction", None)
        if (
            isinstance(user_jurisdiction, str)
            and isinstance(report_jurisdiction, str)
            and user_jurisdiction.strip().casefold()
            != report_jurisdiction.strip().casefold()
        ):
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "report", "resource_id": str(report_id)},
            )

        predicate = self._perms.row_level_predicate(actor_user)
        entity_ids = getattr(predicate, "entity_ids", None)
        if entity_ids is None:
            return
        allowed = frozenset(str(entity) for entity in entity_ids)
        if report.entity_id not in allowed:
            # Repository adapters compose this same predicate into the FOR UPDATE
            # statement; this is the application-level backstop for adapters that scope
            # the lock by identifier alone (API1:2023 BOLA).
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "report", "resource_id": str(report_id)},
            )

    def _assert_reject_scope(self, actor_user: object, report: Report) -> None:
        """Require reject scope, decided from the DB-loaded role set."""
        if self._perms.can(actor_user, REJECT_ACTION, report) is not True:
            raise InsufficientPermissionError(
                "Not authorized to reject this report.",
                {"action": REJECT_ACTION, "resource": "report"},
            )

    def _assert_segregation_of_duties(
        self, actor_user: object, report: Report, report_id: str
    ) -> None:
        """Enforce generator/approver separation and the no-dual-scope invariant (§5.2)."""
        # Identity comparison on the immutable user id, never a display name: a rehire or
        # duplicate name must not open a reject-then-self-generate path.
        if report.generated_by == actor_user.user_id:
            raise SegregationOfDutiesError(
                "A report cannot be rejected by its generator.",
                {"reason": "sod_self_reject", "resource_id": str(report_id)},
            )

        # No principal may hold generate and reject scope for the same artifact, however
        # the permission matrix was configured: rejection would otherwise become a
        # shortcut to producing one's own replacement. Evaluated against the DB-loaded
        # roles within this transaction's snapshot, so a stale token claim cannot mask it.
        if self._perms.can(actor_user, GENERATE_ACTION, report) is True:
            raise SegregationOfDutiesError(
                "Rejection actor is not permitted to both generate and reject reports.",
                {"reason": "sod_role_conflict", "resource_id": str(report_id)},
            )

    @staticmethod
    def _assert_pending_review(report: Report, report_id: str) -> None:
        """Fail before any mutation unless the artifact is reviewable (§4.2 lifecycle)."""
        state = report.lifecycle_state
        if state in (LifecycleState.APPROVED, LifecycleState.ARCHIVED) or bool(
            getattr(report, "sealed", False)
        ):
            # Sealed state is authoritative even if the immutability flag is stale; the
            # aggregate's own mutability guard stays as the backstop. Messages omit the
            # approver identity and sealed_at so a 409 body discloses nothing (CWE-209).
            raise ReportSealedError(
                "This report has already been approved and sealed.",
                {"resource_id": str(report_id)},
            )
        if state is not LifecycleState.PENDING_REVIEW:
            # Also the primary replay guard: a retried reject sees REVISION_REQUIRED.
            raise IllegalStateTransitionError(
                "Report is not pending review.",
                {
                    "resource_id": str(report_id),
                    "from_state": getattr(state, "value", str(state)),
                    "to_state": LifecycleState.REVISION_REQUIRED.value,
                },
            )

    # -- re-generation dispatch ----------------------------------------------

    def _dispatch_regeneration(
        self,
        report_id: str,
        version_no: int,
        feedback: str,
        request: _RegenerationRequest,
        correlation_id: str,
    ) -> tuple[str | None, str | None]:
        """Run the follow-on generation cycle for the rejected version's parameters.

        Invoked only after commit: the review transaction is closed, so a slow or failing
        engine run can neither hold the row lock nor roll back the rejection. Returns the
        ``(job_id, report_id)`` the engine produced, or ``(None, None)`` when dispatch
        degraded — the deterministic key makes a retried reject safe either way (§4.5).
        """
        idempotency_key = f"reject:{report_id}:{version_no}"
        principal = SystemRegenerationPrincipal(
            jurisdiction=request.jurisdiction,
            data_restrictions=(request.entity_id,),
        )
        try:
            # Command construction sits inside the guard: the rejection is already
            # committed, so a dispatch-time defect must degrade to a retry-safe no-op
            # rather than turn a successful rejection into a client error (§3.4). The
            # command carries the original parameter set verbatim plus the feedback
            # context; the system principal cannot widen period, entity or filters.
            command = GenerateCommand(
                report_type=request.report_type,
                entity_id=request.entity_id,
                period=request.period,
                filters=request.filters,
                lineage_root_id=request.lineage_root_id,
                feedback_context=feedback,
            )
            outcome = self._generate.execute(
                command,
                actor=principal,
                idempotency_key=idempotency_key,
                cancellation_token=None,
            )
        except IdempotencyConflictError as exc:
            # A retried reject (client retry, crash between commit and dispatch): the
            # artifact this key already produced is the answer, not a second artifact.
            context = getattr(exc, "context", None) or {}
            logger.info(
                "rejection re-generation already dispatched",
                extra={
                    "report_id": report_id,
                    "parameter_hash": request.parameter_hash,
                    "idempotency_key": idempotency_key,
                    "correlation_id": correlation_id,
                },
            )
            return (
                _optional_id(context.get("job_id") or context.get("existing_job_id")),
                _optional_id(
                    context.get("report_id") or context.get("existing_report_id")
                ),
            )
        except Exception:
            # Parameters are never logged; the hash stands in for them (§8.1).
            logger.warning(
                "rejection re-generation dispatch failed",
                extra={
                    "report_id": report_id,
                    "parameter_hash": request.parameter_hash,
                    "idempotency_key": idempotency_key,
                    "correlation_id": correlation_id,
                },
                exc_info=True,
            )
            return (None, None)

        return (
            _optional_id(getattr(outcome, "job_id", None)),
            _optional_id(getattr(getattr(outcome, "report", None), "report_id", None)),
        )

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

    @staticmethod
    def _rebind(event: ReportRejected, correlation_id: str) -> ReportRejected:
        """Copy ``event`` onto ``correlation_id``, keeping the original if that fails."""
        values: dict[str, Any] = {}
        if event.correlation_id != correlation_id:
            values["correlation_id"] = correlation_id
        # The dispatch decision is taken here, before the engine answers, so the audit row
        # records the intent the transaction committed rather than an outcome it cannot
        # know yet.
        if (
            "regeneration_triggered" in _REJECTED_EVENT_FIELDS
            and getattr(event, "regeneration_triggered", None) is not True
        ):
            values["regeneration_triggered"] = True
        if not values:
            return event
        try:
            return replace(event, **values)
        except (TypeError, ValueError):
            # Never lose the event over an id binding: the audit row is mandatory, the
            # request link is not.
            logger.warning(
                "could not rebind rejection event envelope",
                extra={"event_id": event.event_id},
                exc_info=True,
            )
            return event

    @staticmethod
    def _normalize_feedback(feedback: str) -> str:
        """Validate mandatory rejection feedback to its storable form.

        Enforced here and not only in the request schema, so a non-HTTP trigger (worker,
        event handler) cannot reach the aggregate with a blank or oversized note.
        """
        if type(feedback) is not str:
            raise DomainError(
                "feedback is invalid.",
                "feedback_required",
                {"field": "feedback", "reason": "must be a string"},
            )
        # Surrogates bypass a naive length check and truncate in some drivers or corrupt
        # export serialization; control characters are a log/audit-forgery vector (CWE-117).
        if _CONTROL_CHARS_RE.search(feedback) or any(
            "\ud800" <= char <= "\udfff" for char in feedback
        ):
            raise DomainError(
                "feedback is invalid.",
                "feedback_required",
                {"field": "feedback", "reason": "contains control characters"},
            )
        cleaned = feedback.strip()
        if len(cleaned) < _MIN_FEEDBACK_LEN:
            raise DomainError(
                "Rejection feedback is mandatory.",
                "feedback_required",
                {"field": "feedback", "reason": "must not be blank"},
            )
        if len(cleaned) > _MAX_FEEDBACK_LEN:
            raise DomainError(
                "feedback is invalid.",
                "feedback_required",
                {"field": "feedback", "reason": f"exceeds {_MAX_FEEDBACK_LEN} characters"},
            )
        # Stored verbatim: HTML escaping is a presentation concern (§2.4), and the text
        # must not be interpolated by any renderer (raw-text node, CWE-94).
        return cleaned

    @staticmethod
    def _build_rejected_event(
        report: Report,
        approver_id: str,
        feedback: str,
        correlation_id: str,
    ) -> ReportRejected | None:
        """Construct the rejection event when the aggregate queued none for this call."""
        occurred_at = getattr(report, "updated_at_utc", None)
        if not isinstance(occurred_at, datetime):
            occurred_at = datetime.now(_UTC)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=_UTC)

        minimal: dict[str, Any] = {
            "correlation_id": correlation_id,
            "actor_id": approver_id,
            "occurred_at_utc": occurred_at,
            "report_id": report.report_id,
            "version_no": report.version_no,
            "lineage_root_id": report.lineage_root_id,
            "approver_id": approver_id,
            "generator_id": report.generated_by,
            # Data minimization: the trail records that feedback exists and how long it is;
            # the verbatim note stays on the report artifact only.
            "feedback_length": len(feedback),
            "regeneration_triggered": True,
            "regeneration_job_id": None,
            "rejected_at_utc": occurred_at,
        }
        wide = dict(minimal)
        wide["feedback_excerpt"] = feedback[:MAX_FEEDBACK_EXCERPT_LEN]

        for candidate in (minimal, wide):
            supplied = {
                name: value
                for name, value in candidate.items()
                if name in _REJECTED_EVENT_FIELDS
            }
            try:
                return ReportRejected(**supplied)
            except TypeError:
                # A required field this producer did not name: widen once, then give up.
                continue
            except ValueError:
                break
        # An audit gap is a control gap: it is logged loudly rather than allowed to abort
        # an otherwise valid rejection that has already mutated the aggregate.
        logger.error(
            "could not synthesize rejection event; audit row for this rejection "
            "depends on the aggregate having queued one",
            extra={"report_id": report.report_id},
            exc_info=True,
        )
        return None

    def _notify(self, event: DomainEvent, report: Report) -> None:
        """Deliver the rejection notification after commit; failure never propagates."""
        generated_by = report.generated_by
        recipients = (generated_by,) if generated_by else ()
        try:
            self._notifier.emit(event, recipients)
        except Exception:
            # The rejection is committed; delivery is best-effort (§4.3) and a broken
            # adapter must not turn a successful rejection into a client error. Feedback
            # text is never part of the notification payload.
            logger.warning(
                "rejection notification delivery failed",
                extra={
                    "report_id": report.report_id,
                    "event_id": getattr(event, "event_id", None),
                    "correlation_id": getattr(event, "correlation_id", None),
                },
                exc_info=True,
            )


def _optional_id(value: Any) -> str | None:
    """Return ``value`` as an opaque id string, or ``None`` for any non-string."""
    return value if type(value) is str and value else None
