"""Append a review annotation to a mutable report artifact (§4.2 step 2, §2.5).

Application layer (Dependency Rule, §3.1): depends only on the ``UnitOfWork`` port, the
application ``PermissionService``, the canonical ``ReportView`` and domain types. No HTTP
framework, ORM or auth-middleware type crosses inward — the actor arrives as the
structural :class:`Principal` protocol, satisfied by the middleware's concrete principal.

Annotations are append-only by design: the aggregate exposes no update or remove
operation, and this endpoint has no edit/delete counterpart anywhere in the API surface,
so an entry is permanent once written and is sealed into the document when the artifact
is approved. Appends mutate a JSONB annotation list on the report row, so they take the
row lock to prevent a lost update between two simultaneous approvers (§3.3).

Guard order inside one short transaction: text validation (before any database access),
existence + row lock, identity resolution, row-level scope containment, RBAC from the
DB-loaded ``User``, reviewer/generator-self restriction, lifecycle state. Authorization
failures therefore roll back before any mutation, and an out-of-scope report is reported
as missing rather than forbidden so the endpoint is not an existence oracle.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import fields, replace
from datetime import datetime, timezone
from typing import Any, Protocol

from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.application.use_cases.retrieve_report import ReportView
from app.domain.entities.report import LifecycleState, Report
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    NotFoundError,
    ReportSealedError,
)
from app.domain.events import ReportAnnotated

__all__ = ["AnnotateReportUseCase", "Principal", "ANNOTATE_ACTION"]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action strings (the vocabulary EVENT_AUDIT_ACTION and the permission matrix
# use); a free-form label such as "annotate" would not resolve against either.
ANNOTATE_ACTION = "report.annotate"
REVIEW_APPROVE_ACTION = "report.approve"
REVIEW_REJECT_ACTION = "report.reject"

_MIN_ANNOTATION_LEN = 1

# Mirrors the aggregate's own annotation cap: the use case fails fast on the rule the root
# would enforce anyway, so an over-long comment never reaches the sealed document.
_MAX_ANNOTATION_LEN = 2000

# C0/C1 control characters and zero-width code points: an annotation is retained for the
# whole retention period and is sealed permanently with the artifact, so it must not be
# able to forge a record in an audit export, a log aggregator or a CSV/XLSX rendering
# (CWE-117). Newlines are part of this class: the root forbids them.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

# Same shape DomainEvent requires; a malformed caller-supplied id is replaced, never
# propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Declared (init) field names of the annotation event; the fallback constructor binds
# only what the event actually declares, so a vocabulary edit cannot turn an audit row
# into a raised TypeError inside the annotation transaction.
_ANNOTATED_EVENT_FIELDS = frozenset(f.name for f in fields(ReportAnnotated) if f.init)

class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool

class AnnotateReportUseCase:
    """Append one review annotation to a draft or pending-review report version."""

    def __init__(self, uow: UnitOfWork, perms: PermissionService) -> None:
        self._uow = uow
        self._perms = perms

    def execute(
        self,
        report_id: str,
        actor: Principal,
        text: str,
        correlation_id: str | None = None,
    ) -> ReportView:
        """Append ``text`` to ``report_id``'s annotation thread as ``actor``.

        Args:
            report_id: Opaque identifier of the artifact to annotate.
            actor: Authenticated principal; a reviewer holds annotate scope directly, a
                generator only on their own draft.
            text: Annotation body (1–2,000 characters, stored verbatim).
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The committed artifact projected as a fresh, non-cacheable ``ReportView``
            carrying the updated annotation thread and metadata.

        Raises:
            DomainError: The annotation is blank, malformed or too long.
            NotFoundError: Artifact absent or outside the actor's row-level scope.
            InsufficientPermissionError: Unresolvable principal, missing annotate scope,
                or a generator annotating something other than their own draft.
            ReportSealedError: The artifact is already approved or archived.
        """
        annotation = self._normalize_text(text)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            # SELECT ... FOR UPDATE: serializes concurrent annotators on this single row,
            # so the second append reads the JSONB list the first committed rather than
            # overwriting it (lost-update prevention, §3.3). The lock is held for this one
            # short transaction only and authorizes against the locked row, so neither
            # lifecycle_state nor generated_by can shift between check and write (CWE-367).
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
                    "Not authorized to annotate this report.",
                    {"action": ANNOTATE_ACTION, "resource": "report"},
                )

            self._assert_in_scope(actor_user, report, report_id)
            self._assert_annotate_scope(actor_user, report, report_id)
            self._assert_may_annotate(actor_user, report, report_id)
            self._assert_annotatable(report, report_id)

            appended = report.append_annotation(actor_user.user_id, annotation)
            annotation_index = (
                appended if type(appended) is int else len(report.annotations_view()) - 1
            )

            events = report.pull_domain_events()
            annotated = next(
                (event for event in events if isinstance(event, ReportAnnotated)), None
            )
            if annotated is None:
                # The append queued nothing: synthesize the event so the audit row is never
                # silently missing for a review action.
                synthesized = self._build_annotated_event(
                    report,
                    actor_user.user_id,
                    annotation,
                    annotation_index,
                    event_correlation,
                )
                if synthesized is not None:
                    events.append(synthesized)
            else:
                # An aggregate-queued event carries the aggregate's own correlation id;
                # rebind it to the request's so the audit row pivots to the request chain
                # (§8.1).
                events[events.index(annotated)] = self._rebind(
                    annotated, event_correlation
                )

            for event in events:
                # The outbox row shares the business transaction: a rolled-back append
                # leaves no orphan audit row, while audit-store availability can never roll
                # back a committed annotation (resolved open conflict). Annotation is not a
                # security-sensitive action, so the normal <= 5 s worker flush applies
                # (§7.3). The payload comes from event_to_payload, so it carries the
                # annotation's length and position only — never its text.
                self._uow.write_audit_outbox(event)

            self._uow.commit()

        logger.info(
            "report annotated report_id=%s actor_id=%s annotation_index=%s "
            "annotation_length=%s correlation_id=%s",
            report.report_id,
            actor_user.user_id,
            annotation_index,
            len(annotation),
            event_correlation,
        )
        # Annotated artifacts are pre-approval working state: an in-progress thread must
        # never be served from cache, so this view is marked non-cacheable and the adapter
        # emits no cache lifetime for it (§7.1).
        return ReportView.from_report(report, freshness="fresh", cacheable=False)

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

    def _assert_annotate_scope(
        self, actor_user: object, report: Report, report_id: str
    ) -> None:
        """Require annotate scope, decided from the DB-loaded role set (§5.2)."""
        if self._perms.can(actor_user, ANNOTATE_ACTION, report) is not True:
            # Denials are auditable events: opaque identifiers only, never the withheld
            # annotation content (CWE-117).
            logger.warning(
                "annotate_denied user_id=%s report_id=%s reason=missing_scope",
                getattr(actor_user, "user_id", None),
                report_id,
            )
            raise InsufficientPermissionError(
                "Not authorized to annotate this report.",
                {"action": ANNOTATE_ACTION, "resource": "report"},
            )

    def _assert_may_annotate(
        self, actor_user: object, report: Report, report_id: str
    ) -> None:
        """Allow reviewers any mutable state; a generator only their own draft (§4.2).

        Annotating is not a privileged operation under §5.1, so no MFA step-up is
        required or consulted here — a false ``mfa_verified`` must not block review.
        """
        for review_action in (REVIEW_APPROVE_ACTION, REVIEW_REJECT_ACTION):
            if self._perms.can(actor_user, review_action, report) is True:
                # Approver/Admin scope: the review workflow opens the thread on any
                # unsealed version. Evaluated off the locked row, so a concurrent
                # submission cannot change the state this decision rests on (CWE-367).
                return

        # Annotate without either decision right is the Generator ladder: permitted on the
        # analyst's own draft only, never on someone else's artifact or on a version that
        # has already entered the review queue.
        if (
            report.lifecycle_state is LifecycleState.DRAFT
            and report.generated_by == getattr(actor_user, "user_id", None)
        ):
            return

        logger.warning(
            "annotate_denied user_id=%s report_id=%s reason=not_reviewer_and_not_draft_owner",
            getattr(actor_user, "user_id", None),
            report_id,
        )
        raise InsufficientPermissionError(
            "Not authorized to annotate this report.",
            {"action": ANNOTATE_ACTION, "resource": "report"},
        )

    @staticmethod
    def _assert_annotatable(report: Report, report_id: str) -> None:
        """Fail before any mutation unless the artifact is still mutable (§2.5)."""
        state = report.lifecycle_state
        if state in (LifecycleState.APPROVED, LifecycleState.ARCHIVED) or bool(
            getattr(report, "sealed", False)
        ):
            # Sealed state is authoritative even if the immutability flag is stale; the
            # aggregate's own mutability guard stays as the backstop. The message discloses
            # no approver identity or sealed_at timestamp (CWE-209).
            raise ReportSealedError(
                "This report has already been approved and sealed.",
                {"resource_id": str(report_id)},
            )
        # DRAFT, PENDING_REVIEW and REVISION_REQUIRED are all reviewable working states.

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

    @staticmethod
    def _normalize_text(text: str) -> str:
        """Validate a mandatory annotation body to its storable form.

        Enforced here and not only in the request schema, so a non-HTTP trigger (worker,
        event handler, admin CLI) cannot reach the aggregate with a blank or oversized
        note (defense-in-depth, §5.3).
        """
        if type(text) is not str:
            raise DomainError(
                "annotation is invalid.",
                "annotation_invalid",
                {"field": "text", "reason": "must be a string"},
            )
        # Surrogates bypass a naive length check and truncate in some drivers or corrupt
        # export serialization; control characters are a log/audit-forgery vector (CWE-117).
        if _CONTROL_CHARS_RE.search(text) or any(
            "\ud800" <= char <= "\udfff" for char in text
        ):
            raise DomainError(
                "annotation is invalid.",
                "annotation_invalid",
                {"field": "text", "reason": "contains control characters"},
            )
        cleaned = text.strip()
        if len(cleaned) < _MIN_ANNOTATION_LEN:
            raise DomainError(
                "annotation is invalid.",
                "annotation_invalid",
                {"field": "text", "reason": "must not be blank"},
            )
        if len(cleaned) > _MAX_ANNOTATION_LEN:
            # The cap bounds the JSONB row payload as well as the review thread (CWE-400).
            raise DomainError(
                "annotation is invalid.",
                "annotation_invalid",
                {"field": "text", "reason": f"exceeds {_MAX_ANNOTATION_LEN} characters"},
            )
        # Stored verbatim, never escaped or transformed here: HTML escaping is a
        # presentation concern and CSV/XLSX escaping an export concern — every consumer of
        # ReportView.annotations owns context-appropriate escaping for its own sink
        # (§2.4, CWE-79, CWE-1236). There is deliberately no edit or delete path.
        return cleaned

    @staticmethod
    def _rebind(event: ReportAnnotated, correlation_id: str) -> ReportAnnotated:
        """Copy ``event`` onto ``correlation_id``, keeping the original if that fails."""
        if event.correlation_id == correlation_id:
            return event
        try:
            return replace(event, correlation_id=correlation_id)
        except (TypeError, ValueError):
            # Never lose the event over an id binding: the audit row is mandatory, the
            # request link is not.
            logger.warning(
                "could not rebind annotation correlation id",
                extra={"event_id": event.event_id},
                exc_info=True,
            )
            return event

    @staticmethod
    def _build_annotated_event(
        report: Report,
        annotator_id: str,
        annotation: str,
        annotation_index: int,
        correlation_id: str,
    ) -> ReportAnnotated | None:
        """Construct the annotation event when the aggregate queued none for this call."""
        occurred_at = getattr(report, "updated_at_utc", None)
        if not isinstance(occurred_at, datetime):
            occurred_at = datetime.now(_UTC)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=_UTC)

        # Data minimization: the 7-year trail records who annotated, at which position and
        # how long the entry is; the verbatim comment stays on the report artifact only.
        minimal: dict[str, Any] = {
            "correlation_id": correlation_id,
            "actor_id": annotator_id,
            "occurred_at_utc": occurred_at,
            "report_id": report.report_id,
            "version_no": report.version_no,
            "annotator_id": annotator_id,
            "annotation_length": len(annotation),
        }
        wide = dict(minimal)
        wide["annotation_index"] = annotation_index
        wide["annotated_at_utc"] = occurred_at

        for candidate in (wide, minimal):
            supplied = {
                name: value
                for name, value in candidate.items()
                if name in _ANNOTATED_EVENT_FIELDS
            }
            try:
                return ReportAnnotated(**supplied)
            except TypeError:
                # A required field this producer did not name: narrow once, then give up.
                continue
            except ValueError:
                break
        # An audit gap is a control gap: it is logged loudly rather than allowed to abort
        # an otherwise valid annotation that has already mutated the aggregate.
        logger.error(
            "could not synthesize annotation event; audit row for this annotation "
            "depends on the aggregate having queued one",
            extra={"report_id": report.report_id},
            exc_info=True,
        )
        return None
