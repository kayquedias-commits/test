"""Approve a pending-review report: the command side of the review workflow (§4.2, §5).

Application layer (Dependency Rule, §3.1): depends only on ports (``UnitOfWork``,
``NotificationPort``), the application ``PermissionService`` and domain types. No HTTP
framework, ORM or auth-middleware type crosses inward — the actor arrives as the
structural :class:`Principal` protocol, satisfied by the middleware's concrete principal.

Guard order inside one short transaction: existence + row lock, identity resolution, MFA
step-up, row-level scope containment, RBAC from the DB-loaded ``User``, segregation of
duties, lifecycle state. Authorization failures therefore roll back before any mutation,
and an out-of-scope report is reported as missing rather than forbidden so the endpoint is
not an existence oracle.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from typing import Protocol

from app.application.ports.notification_port import NotificationPort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.application.use_cases.retrieve_report import ReportView
from app.domain.entities.report import LifecycleState, Report
from app.domain.errors import (
    DomainError,
    IllegalStateTransitionError,
    InsufficientPermissionError,
    NotFoundError,
    ReportSealedError,
    SegregationOfDutiesError,
)
from app.domain.events import DomainEvent, ReportApproved

__all__ = ["ApproveReportUseCase", "Principal"]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action strings (the vocabulary EVENT_AUDIT_ACTION uses); a free-form label such
# as "approve" would not resolve against the permission matrix.
APPROVE_ACTION = "report.approve"
GENERATE_ACTION = "report.generate"

# Mirrors the aggregate's own annotation cap: the use case fails fast on the rule the root
# would enforce anyway, so an over-long comment never reaches the sealed document.
_MAX_COMMENT_LEN = 2000

# C0/C1 control characters and zero-width code points: the comment is retained with the
# sealed document for the whole retention period, so it must not be able to forge a record
# in an audit export, a log aggregator or a CSV/XLSX rendering (CWE-117).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

# Same shape DomainEvent requires; a malformed caller-supplied id is replaced, never
# propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool

class ApproveReportUseCase:
    """Seal a pending-review report version as approved and notify its generator."""

    def __init__(
        self,
        uow: UnitOfWork,
        perms: PermissionService,
        notifier: NotificationPort,
    ) -> None:
        self._uow = uow
        self._perms = perms
        self._notifier = notifier

    def execute(
        self,
        report_id: str,
        actor: Principal,
        comment: str | None = None,
        correlation_id: str | None = None,
    ) -> ReportView:
        """Approve ``report_id`` as ``actor``, optionally appending a reviewer comment.

        Args:
            report_id: Opaque identifier of the artifact to seal.
            actor: Authenticated principal; must hold approve scope and differ from the
                generator.
            comment: Optional reviewer note kept with the sealed document.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The committed artifact projected as a fresh, cacheable ``ReportView``.

        Raises:
            NotFoundError: Artifact absent or outside the actor's row-level scope.
            InsufficientPermissionError: Unresolvable approver, missing approve scope or
                missing MFA verification.
            SegregationOfDutiesError: The generator is approving their own report, or the
                approver also holds generate scope.
            ReportSealedError: The artifact is already approved or archived.
            IllegalStateTransitionError: The artifact is not pending review.
            DomainError: The comment is malformed or too long.
        """
        annotation = self._normalize_comment(comment)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            # SELECT ... FOR UPDATE: serializes concurrent approvals of this artifact and
            # authorizes against the locked row, so generated_by/state cannot shift
            # between check and write (CWE-362).
            report = self._uow.reports.get_with_lock(report_id)
            if report is None:
                # One indistinguishable response for absent, out-of-scope and
                # already-sealed-elsewhere rows: no existence oracle.
                raise NotFoundError(
                    "Report not found.",
                    {"resource_type": "report", "resource_id": str(report_id)},
                )

            # The DB-loaded User aggregate is the permission source of truth; token claims
            # are used only to look it up (§5.2 — client role flags are ignored).
            actor_user = self._uow.users.get(actor.user_id)
            if actor_user is None:
                raise InsufficientPermissionError(
                    "Not authorized to approve this report.",
                    {"action": APPROVE_ACTION, "resource": "report"},
                )

            self._assert_mfa(actor)
            self._assert_in_scope(actor_user, report, report_id)
            self._assert_approve_scope(actor_user, report)
            self._assert_segregation_of_duties(actor_user, report, report_id)
            self._assert_pending_review(report, report_id)

            if annotation is not None:
                report.append_annotation(actor_user.user_id, annotation)
            report.approve(actor_user.user_id)

            events = report.pull_domain_events()
            approved = next(
                (event for event in events if isinstance(event, ReportApproved)), None
            )
            if approved is None:
                # The transition queued nothing: synthesize the event so the audit row and
                # the generator notification are never silently missing.
                approved = self._build_approved_event(
                    report, actor_user.user_id, annotation, event_correlation
                )
                events.append(approved)
            else:
                # An aggregate-queued event carries the aggregate's own correlation id;
                # rebind it to the request's so the audit row pivots to the request chain
                # (§8.1). The same instance goes to audit and notification.
                rebound = self._rebind(approved, event_correlation)
                events[events.index(approved)] = rebound
                approved = rebound

            for event in events:
                # The outbox row shares the business transaction: a rolled-back approval
                # leaves no orphan audit row, while audit-store availability can never roll
                # back a committed approval (resolved open conflict; worker flushes <= 5 s).
                # Payload comes from event_to_payload, so it stays identifiers-only and the
                # reviewer comment is not duplicated into the 7-year audit trail.
                self._uow.write_audit_outbox(event)

            self._uow.commit()

        self._notify(approved, report)
        # Approved artifacts are immutable, hence always fresh and cacheable (§7.1).
        return ReportView.from_report(report, freshness="fresh", cacheable=True)

    # -- guards ---------------------------------------------------------------

    @staticmethod
    def _assert_mfa(actor: Principal) -> None:
        """Require step-up: the seal is irreversible, so approval is privileged (§5.1)."""
        if actor.mfa_verified is not True:
            raise InsufficientPermissionError(
                "MFA verification is required to approve a report.",
                {"action": APPROVE_ACTION, "reason": "mfa_required"},
            )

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

    def _assert_approve_scope(self, actor_user: object, report: Report) -> None:
        """Require approve scope, decided from the DB-loaded role set."""
        if self._perms.can(actor_user, APPROVE_ACTION, report) is not True:
            raise InsufficientPermissionError(
                "Not authorized to approve this report.",
                {"action": APPROVE_ACTION, "resource": "report"},
            )

    def _assert_segregation_of_duties(
        self, actor_user: object, report: Report, report_id: str
    ) -> None:
        """Enforce generator/approver separation and the no-dual-scope invariant (§5.2)."""
        if report.generated_by == actor_user.user_id:
            raise SegregationOfDutiesError(
                "A report cannot be approved by its generator.",
                {"reason": "sod_self_approve", "resource_id": str(report_id)},
            )

        # No principal may hold generate and approve scope for the same artifact, however
        # the permission matrix was configured. Evaluated against the DB-loaded roles
        # within this transaction's snapshot, so a stale token claim cannot mask it.
        if self._perms.can(actor_user, GENERATE_ACTION, report) is True:
            raise SegregationOfDutiesError(
                "Approver is not permitted to both generate and approve reports.",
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
            raise IllegalStateTransitionError(
                "Report is not pending review.",
                {
                    "resource_id": str(report_id),
                    "from_state": getattr(state, "value", str(state)),
                    "to_state": LifecycleState.APPROVED.value,
                },
            )

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

    @staticmethod
    def _rebind(event: ReportApproved, correlation_id: str) -> ReportApproved:
        """Copy ``event`` onto ``correlation_id``, keeping the original if that fails."""
        if event.correlation_id == correlation_id:
            return event
        try:
            return replace(event, correlation_id=correlation_id)
        except ValueError:
            # Never lose the event over an id binding: the audit row is mandatory, the
            # request link is not.
            logger.warning(
                "could not rebind approval correlation id",
                extra={"event_id": event.event_id},
                exc_info=True,
            )
            return event

    @staticmethod
    def _normalize_comment(comment: str | None) -> str | None:
        """Validate and normalize an optional reviewer comment to its storable form."""
        if comment is None:
            return None
        if type(comment) is not str:
            raise DomainError(
                "comment is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "comment", "reason": "must be a string"},
            )
        if _CONTROL_CHARS_RE.search(comment):
            raise DomainError(
                "comment is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "comment", "reason": "contains control characters"},
            )
        cleaned = comment.strip()
        if not cleaned:
            # A blank note carries no review value: record no annotation at all rather
            # than an empty entry sealed permanently into the document.
            return None
        if len(cleaned) > _MAX_COMMENT_LEN:
            raise DomainError(
                "comment is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "comment", "reason": f"exceeds {_MAX_COMMENT_LEN} characters"},
            )
        return cleaned

    @staticmethod
    def _build_approved_event(
        report: Report,
        approver_id: str,
        annotation: str | None,
        correlation_id: str,
    ) -> ReportApproved:
        """Construct the approval event when the aggregate queued none for this call."""
        sealed_at = getattr(report, "sealed_at", None)
        occurred_at = sealed_at if isinstance(sealed_at, datetime) else datetime.now(_UTC)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=_UTC)
        return ReportApproved(
            correlation_id=correlation_id,
            actor_id=approver_id,
            occurred_at_utc=occurred_at,
            report_id=report.report_id,
            version_no=report.version_no,
            approver_id=approver_id,
            comment_present=annotation is not None,
            sealed_at_utc=occurred_at,
        )

    def _notify(self, event: DomainEvent, report: Report) -> None:
        """Deliver the approval notification after commit; failure never propagates."""
        generated_by = report.generated_by
        recipients = (generated_by,) if generated_by else ()
        try:
            self._notifier.emit(event, recipients)
        except Exception:
            # The approval is committed and sealed; delivery is best-effort (§4.3) and a
            # broken adapter must not turn a successful approval into a client error.
            logger.warning(
                "approval notification delivery failed",
                extra={
                    "report_id": report.report_id,
                    "event_id": getattr(event, "event_id", None),
                    "correlation_id": getattr(event, "correlation_id", None),
                },
                exc_info=True,
            )
