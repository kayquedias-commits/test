"""Outbound notification port — the one-directional email + in-app delivery channel.

This is the Application-layer *port*: use cases and workers announce a committed domain
event and the driver layer decides how it travels (SMTP plus one in-app row). Inbound
delivery is out of scope by design — there is no callback surface, no WebSocket and no
SSE; the bell badge is driven by polling ``GET /notifications``, and the in-app row this
port persists is that poll's source of truth.

Notifications are a side effect, never a dependency: ``emit`` sits off every critical
path so SMTP latency cannot consume the 10 s generation budget and a mail-server outage
cannot roll back a committed report or approval. The vocabulary below (kinds, channels,
recipient policies) is deliberately owned here rather than in the domain — the domain
states facts ("this report was approved"), this layer decides who hears about it.

stdlib only; the single inward dependency is ``app.domain.events``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal

from app.domain.events import (
    AnyDomainEvent,
    AsyncJobCompleted,
    DomainEvent,
    EVENT_NOTIFY_RECIPIENTS_POLICY,
    ReportAnnotated,
    ReportApproved,
    ReportExported,
    ReportGenerated,
    ReportRejected,
    ReportSubmittedForReview,
    TemplateScheduleMissedRun,
)

# Closed recipient *policy* vocabulary. Mirrors the values of
# ``EVENT_NOTIFY_RECIPIENTS_POLICY`` and adds ``user_ids`` for the one case where a caller
# names concrete application user ids; ``recipient_spec_for`` never produces it.
_RecipientPolicyKind = Literal[
    "actor",
    "generator",
    "approvers",
    "role_admin",
    "role_compliance",
    "user_ids",
]


class NotificationKind(str, Enum):
    """Alert vocabulary the notification bell and mail subject lines may render.

    Values are stored verbatim as the ``notifications.kind`` column, so they double as the
    persistence CHECK-constraint domain. ``ASYNC_JOB_FAILED``, ``SOURCE_DEGRADED`` and
    ``EXPORT_DEGRADED`` have no entry in ``_KIND_MAP`` because no domain event triggers
    them: the worker and the degradation adapters synthesize them directly.
    """

    REPORT_PENDING_REVIEW = "REPORT_PENDING_REVIEW"
    REPORT_GENERATED = "REPORT_GENERATED"
    REPORT_APPROVED = "REPORT_APPROVED"
    REPORT_REJECTED = "REPORT_REJECTED"
    REPORT_EXPORTED = "REPORT_EXPORTED"
    ASYNC_JOB_COMPLETED = "ASYNC_JOB_COMPLETED"
    ASYNC_JOB_FAILED = "ASYNC_JOB_FAILED"
    SCHEDULE_MISSED_RUN = "SCHEDULE_MISSED_RUN"
    SOURCE_DEGRADED = "SOURCE_DEGRADED"
    EXPORT_DEGRADED = "EXPORT_DEGRADED"


class NotificationChannel(str, Enum):
    """Delivery transport selection for a single ``emit`` call."""

    IN_APP = "IN_APP"
    EMAIL = "EMAIL"
    ALL = "ALL"


@dataclass(frozen=True, slots=True, kw_only=True)
class RecipientSpec:
    """A recipient *policy*, not a mailing list.

    The adapter resolves ``kind`` to concrete users through ``UserRepository.find_by_roles``
    under the emitting actor's jurisdiction — recipients are never taken from request bodies
    or event payload fields, which keeps this port from becoming a mail-relay or phishing
    surface. ``user_ids`` is only meaningful for ``kind='user_ids'`` and holds opaque
    application user ids that the adapter must validate against the actor's authorized
    entity/account set before dispatch.
    """

    kind: _RecipientPolicyKind
    user_ids: tuple[str, ...] = ()


# Domain fact -> alert label. Unregistered event types are intentional: ``ReportArchived``,
# ``PermissionChanged``, ``RoleChanged``, ``CalendarUpdated``, ``ConfigurationChanged`` and
# ``DataSourceUpdated`` are audit/configuration concerns whose audience is served by the
# audit-log and health surfaces, not by a user-facing alert.
_KIND_MAP: Mapping[type[AnyDomainEvent], NotificationKind] = MappingProxyType(
    {
        ReportGenerated: NotificationKind.REPORT_GENERATED,
        ReportSubmittedForReview: NotificationKind.REPORT_PENDING_REVIEW,
        ReportApproved: NotificationKind.REPORT_APPROVED,
        ReportRejected: NotificationKind.REPORT_REJECTED,
        # Annotation leaves the version in review, so it reuses the pending-review label —
        # the vocabulary has no separate "annotated" kind and the badge text stays truthful.
        ReportAnnotated: NotificationKind.REPORT_PENDING_REVIEW,
        ReportExported: NotificationKind.REPORT_EXPORTED,
        AsyncJobCompleted: NotificationKind.ASYNC_JOB_COMPLETED,
        TemplateScheduleMissedRun: NotificationKind.SCHEDULE_MISSED_RUN,
    }
)


def derive_notification_kind(event: DomainEvent) -> NotificationKind | None:
    """Return the alert label implied by ``event``, or ``None`` for unmapped event types."""
    return _KIND_MAP.get(type(event))


def recipient_spec_for(event: DomainEvent) -> RecipientSpec:
    """Return the default recipient policy for ``event``, falling back to administrators.

    The domain's policy table is a default *hint* only — callers override it by passing an
    explicit ``recipient_ids`` tuple. An event type missing from the table resolves to
    ``role_admin`` rather than raising, so a new domain event can never break a use case.
    """
    policy = EVENT_NOTIFY_RECIPIENTS_POLICY.get(type(event))
    if policy is None:
        return RecipientSpec(kind="role_admin")
    return RecipientSpec(kind=policy)


@dataclass(frozen=True, slots=True)
class NotificationReceipt:
    """Structured observation of one ``emit`` call — logged, never persisted.

    Immutable value object: the caller reads ``deferred``/``error_code`` instead of catching
    exceptions, and every field defaults so a no-op path returns an empty receipt.
    """

    in_app_created: int = 0
    email_attempted: int = 0
    email_delivered: int = 0
    deferred: bool = False
    error_code: str | None = None


class NotificationPort(ABC):
    """Best-effort outbound notification channel, invoked strictly post-commit.

    Implementations live in ``app/infrastructure/notifications/``; application code depends
    only on this abstraction, so the SMTP transport, the in-app table and the retry policy
    are swappable without touching a use case.
    """

    @abstractmethod
    def emit(
        self,
        event: DomainEvent,
        recipient_ids: tuple[str, ...] | None,
        kind: NotificationKind | None = None,
        channel: NotificationChannel = NotificationChannel.ALL,
    ) -> NotificationReceipt:
        """Announce ``event`` to ``recipient_ids`` and report what happened.

        Binding contract for every implementation — a caller may rely on all of it:

        **Never raises.** Transport, broker, template or resolution failures are absorbed
        and surfaced as ``deferred=True`` with ``error_code`` set, never as an exception.
        Call sites therefore need no ``try``/``except`` for correctness: an exception here
        would roll back a committed report and make the caller retry with a *new*
        ``event_id``, defeating deduplication.

        **Never blocks on delivery.** Retries (base 1 s, factor 2, max 5, <= 30 s total,
        +/-20 % jitter) and the SMTP host circuit breaker run in a bounded background pool
        (<= 200 pending; saturation returns ``deferred=True`` instead of dropping the event),
        so SMTP latency stays outside the 10 s p95 generation budget.

        **After commit, own transaction.** Invoke only once the caller's transaction has
        committed. The in-app row is written in the adapter's own short session, never the
        caller's, so a failed email cannot roll back an in-app row or business state.

        **Idempotent per ``event.event_id``.** A retried or re-delivered event produces one
        in-app row and at most one email per recipient (adapter dedupe keyed on ``event_id``
        plus recipient, backstopped by a unique constraint).

        **Degenerate input is a no-op.** ``recipient_ids`` of ``None``/empty, an unknown
        event type, or recipients that resolve to nobody returns a zero-valued receipt
        (``deferred=True`` with ``error_code`` when something was dropped). An unmapped
        ``event`` type also falls back to the ``role_admin`` policy via ``recipient_spec_for``.

        **Content rules.** Rendered subject and body carry identifiers, lifecycle labels,
        dates and next-step hints only — never ``Decimal``/``CurrencyAmount``-derived
        figures or PII, mirroring the financial-value-free event payloads. ``kind`` is the
        sole display vocabulary. Adapter-side obligations: HTML-escape text fields before
        any ``text/html`` part, strip CR/LF from subject and headers, length-cap
        caller-supplied feedback excerpts, enforce STARTTLS, and log the opaque ``user_id``
        rather than the resolved email address.

        Args:
            event: The committed domain event being announced.
            recipient_ids: Concrete application user ids, resolved server-side from RBAC;
                ``None`` defers to ``recipient_spec_for(event)``.
            kind: Alert label; ``None`` derives it via ``derive_notification_kind``.
            channel: Transport restriction; ``ALL`` sends email and writes the in-app row.

        Returns:
            A ``NotificationReceipt`` describing in-app rows created, email attempts and any
            deferral reason.
        """

    def health(self) -> Mapping[str, Any]:
        """Non-blocking notification-subsystem status for ``GET /health``.

        ``state`` is one of ``ok``, ``degraded``, ``open``; implementations read in-memory
        state only, so the health endpoint never waits on SMTP or the database.
        """
        return {"state": "ok", "last_error_code": None, "queue_depth": 0}

    def flush(self) -> None:
        """Drain pending deliveries during graceful shutdown, within a bounded window."""

    def aclose(self) -> None:
        """Release SMTP connections and worker-pool resources."""


__all__ = [
    "NotificationKind",
    "NotificationChannel",
    "RecipientSpec",
    "NotificationReceipt",
    "NotificationPort",
    "derive_notification_kind",
    "recipient_spec_for",
]
