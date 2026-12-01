"""SMTP + in-app notification adapter — the ``NotificationPort`` driver.

Frameworks & Drivers layer (§3.1). The only module in the codebase that imports
``smtplib``; everything above the port boundary stays transport-agnostic.

Three invariants are load-bearing and belong to this class, not to its callers:

**Committed independently.** In-app rows are written in this adapter's own short
session (``Database.primary()`` + ``READ COMMITTED``), never the caller's, so a
row written here is *not* undone by a caller rollback and a failed insert can
never roll back an approval. Call sites must still invoke ``emit`` after their
own commit — that ordering is what keeps the bell badge truthful about real state.

**Never raises.** Every fault is absorbed into ``NotificationReceipt.deferred``
plus a fixed ``error_code``; only ``KeyboardInterrupt``/``SystemExit``/
``CancelledError`` pass through, since swallowing those would break shutdown.

**Off the critical path.** Invoked from mutation use cases and workers only, never
from a synchronous read. Delivery is bounded anyway — 5 s per I/O operation, a
30 s retry cap and a per-port breaker — but the architectural rule stands: no GET
handler calls ``emit``.

Logs carry opaque ids and fixed codes only: no message bodies, no SMTP URLs or
credentials, no exception text (``smtplib``/``OSError`` strings can embed banner,
DSN and credential material), and never a full recipient address (§8.1).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import smtplib
import ssl
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Final, Protocol
from urllib.parse import unquote, urlsplit

from sqlalchemy import text

from app.application.ports.notification_port import (
    NotificationChannel,
    NotificationKind,
    NotificationPort,
    NotificationReceipt,
    derive_notification_kind,
    recipient_spec_for,
)
from app.config import Settings
from app.domain.events import (
    AsyncJobCompleted,
    DomainEvent,
    ReportApproved,
    ReportRejected,
    TemplateScheduleMissedRun,
)
from app.infrastructure.data_sources.circuit_breaker import (
    BreakerOpenError,
    CircuitBreaker,
    is_retriable,
    retry_with_backoff,
)
from app.infrastructure.db.session import Database

__all__ = [
    "DEFAULT_SMTP_SENDER",
    "EMAIL_WORTHY_EVENTS",
    "SMTP_TIMEOUT_SECONDS",
    "SmtpNotificationAdapter",
    "SmtpTransport",
    "SmtplibTransport",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

def _utcnow() -> datetime:
    """Current time as a UTC-aware datetime."""
    return datetime.now(_UTC)

# Assumed: Settings exposes no SMTP_TIMEOUT_S knob (it only validates SMTP_URL's
# TLS posture), so the per-operation relay budget is a module constant held under
# the 10 s p95 SLA — an accidental synchronous call site cannot eat the budget.
SMTP_TIMEOUT_SECONDS: Final[float] = 5.0

DEFAULT_SMTP_SENDER: Final[str] = "notifications@localhost"

_BREAKER_NAME: Final[str] = "smtp_notification"

# Bounded fan-out: one caller must not monopolize a worker with a huge list.
_MAX_RECIPIENTS: Final[int] = 200
_DEDUPE_CAPACITY: Final[int] = 4096

# Allowlist check (CWE-20) on caller-supplied recipient ids: user ids are opaque
# UUIDs, so rejecting anything else before the query removes the type-confusion
# surface on a UUID-typed user_id column.
_UUID_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

# Header-splitting material (CWE-93): CR/LF/NUL lets event-derived text forge
# To:/Cc:/Bcc: headers or split the message body.
_HEADER_UNSAFE_RE: Final[re.Pattern[str]] = re.compile(r"[\r\n\0]")
_HEADER_MAX_LEN: Final[int] = 78
_SUBJECT_MAX_LEN: Final[int] = 998

# Email-worthiness is a code-level frozenset, never mutable runtime state: a
# mutable set could be broadened in-process to widen the mail surface.
# ReportExported/ReportGenerated deliberately stay out — in-app-only alerts.
EMAIL_WORTHY_EVENTS: Final[frozenset[type[DomainEvent]]] = frozenset(
    {
        ReportApproved,
        ReportRejected,
        AsyncJobCompleted,
        TemplateScheduleMissedRun,
    }
)

# Closed action vocabulary for subject lines and badges. Free text from an event
# (annotation feedback, the scheduler's ``reason``) can never become a header.
_ACTION_APPROVED: Final[str] = "approved"
_ACTION_REVISION_REQUIRED: Final[str] = "revision required"
_ACTION_COMPLETED: Final[str] = "completed"
_ACTION_SCHEDULE_MISSED: Final[str] = "schedule missed"
_ACTION_GENERIC: Final[str] = "update"

_ACTION_LABELS: Mapping[type[DomainEvent], str] = MappingProxyType(
    {
        ReportApproved: _ACTION_APPROVED,
        ReportRejected: _ACTION_REVISION_REQUIRED,
        AsyncJobCompleted: _ACTION_COMPLETED,
        TemplateScheduleMissedRun: _ACTION_SCHEDULE_MISSED,
    }
)

# Field allowlist for payload/body rendering, per event type. Enumerated names
# only — never ``dataclasses.asdict`` — so approver feedback text, the scheduler's
# ``reason`` and any Decimal-bearing field are structurally excluded (§6.10, §8.1).
_DEFAULT_ALLOWED_FIELDS: Final[tuple[str, ...]] = ("report_id", "version_no")
_ALLOWED_FIELDS: Mapping[type[DomainEvent], tuple[str, ...]] = MappingProxyType(
    {
        ReportApproved: ("report_id", "version_no", "approver_id"),
        ReportRejected: ("report_id", "version_no", "approver_id"),
        AsyncJobCompleted: ("report_id", "job_id"),
        TemplateScheduleMissedRun: ("template_id", "execution_window", "last_outcome"),
    }
)

# Benign policy misses stay out of ``health()``'s last_error_code: they are
# expected no-ops, not subsystem degradation.
_BENIGN_DEFERRALS: Final[frozenset[str]] = frozenset(
    {"UNMAPPED_EVENT", "RECIPIENTS_UNRESOLVED", "DUPLICATE_EVENT"}
)

_TRANSIENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    smtplib.SMTPServerDisconnected,
    smtplib.SMTPConnectError,
    smtplib.SMTPHeloError,
    # socket.timeout/TimeoutError are OSError subclasses on supported runtimes.
    OSError,
)

# Permanent faults: a retry re-sends the same deterministic rejection, and a
# STARTTLS/cert failure is misconfiguration that should page ops rather than
# silently open a breaker and mask the root cause.
_PERMANENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    smtplib.SMTPRecipientsRefused,
    smtplib.SMTPSenderRefused,
    smtplib.SMTPAuthenticationError,
    smtplib.SMTPNotSupportedError,
    smtplib.SMTPDataError,
    ssl.SSLError,
    ValueError,
)

_SELECT_RECIPIENTS: Final = text(
    "SELECT id, email FROM users WHERE id = ANY(:ids) AND is_active = true"
)

# One batched statement for N recipients (§7.3): a single round trip, parameterized
# binds only. The cast keeps payload_json JSONB while the bind stays text, and the
# document itself is produced by json.dumps — never interpolated SQL.
_INSERT_NOTIFICATION: Final = text(
    "INSERT INTO notifications "
    "(id, user_id, kind, message, payload_json, read, created_at_utc) "
    "VALUES (:id, :user_id, :kind, :message, CAST(:payload_json AS jsonb), false, "
    ":created_at_utc)"
)


class SmtpTransport(Protocol):
    """Send seam for one notification batch; implemented by fakes in tests."""

    def deliver(self, recipients: Sequence[str], subject: str, body: str) -> int:
        """Send one message to ``recipients`` and return the accepted-recipient count."""
        raise NotImplementedError

    def close(self) -> None:
        """Release the underlying connection; must be idempotent."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class _SmtpTarget:
    """One recipient: opaque application user id paired with the resolved address."""

    user_id: str
    email: str


class SmtplibTransport:
    """``smtplib`` adapter that reuses one connection across a single batch.

    TLS is negotiated before authentication whenever the configuration asks for
    it, with certificate and hostname verification on. ``close`` is called by the
    emitter in a ``finally`` block so a long-lived worker leaks no descriptors.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        username: str | None,
        password: str | None,
        use_ssl: bool,
        require_tls: bool,
        sender: str,
        timeout: float = SMTP_TIMEOUT_SECONDS,
    ) -> None:
        """Bind connect parameters parsed from ``SMTP_URL``; nothing here is logged."""
        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._use_ssl = use_ssl
        self._require_tls = require_tls
        self._sender = sender
        self._timeout = timeout
        self._smtp: smtplib.SMTP | None = None

    def deliver(self, recipients: Sequence[str], subject: str, body: str) -> int:
        """Send one RFC-2822 plain-text message over the (lazily opened) connection."""
        smtp = self._connect()
        refused = smtp.sendmail(self._sender, list(recipients), self._render(subject, body))
        return len(recipients) - len(refused)

    def close(self) -> None:
        """Quit and drop the connection; safe to call more than once."""
        smtp, self._smtp = self._smtp, None
        if smtp is None:
            return
        for shutdown in (smtp.quit, smtp.close):
            try:
                shutdown()
            except Exception:  # noqa: BLE001 - teardown must never surface
                pass

    def _connect(self) -> smtplib.SMTP:
        """Open, upgrade and authenticate the connection at most once per batch."""
        if self._smtp is not None:
            return self._smtp

        factory = smtplib.SMTP_SSL if self._use_ssl else smtplib.SMTP
        smtp = factory(self._host, self._port, timeout=self._timeout)
        try:
            if not self._use_ssl:
                self._ensure_tls(smtp)
            if self._username is not None:
                smtp.login(self._username, self._password or "")
        except BaseException:
            # A TLS/auth fault leaves a half-negotiated socket; never hand it back.
            try:
                smtp.close()
            except Exception:  # noqa: BLE001 - teardown must never surface
                pass
            raise
        self._smtp = smtp
        return smtp

    def _ensure_tls(self, smtp: smtplib.SMTP) -> None:
        """Negotiate STARTTLS and refuse to continue in cleartext when required."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
        except (smtplib.SMTPNotSupportedError, smtplib.SMTPException) as exc:
            if self._require_tls:
                # Fixed code and exception type only — no banner, relay identity or
                # credential material — and no sendmail may follow.
                logger.error(
                    "smtp_starttls_unavailable",
                    extra={
                        "event": "smtp_starttls_unavailable",
                        "breaker": _BREAKER_NAME,
                        "exc_type": type(exc).__name__,
                    },
                )
                raise smtplib.SMTPNotSupportedError(
                    "STARTTLS is required but was not negotiated"
                ) from exc
            logger.warning(
                "smtp_plaintext_fallback_dev_only",
                extra={
                    "event": "smtp_plaintext_fallback_dev_only",
                    "breaker": _BREAKER_NAME,
                    "exc_type": type(exc).__name__,
                },
            )

    @staticmethod
    def _render(subject: str, body: str) -> str:
        """Serialize the message; every header value is already sanitized upstream."""
        return "\r\n".join(
            [
                f"Subject: {subject}",
                "MIME-Version: 1.0",
                "Content-Type: text/plain; charset=utf-8",
                "Auto-Submitted: auto-generated",
                "X-FinReport-Notify: 1",
                "",
                body,
                "",
            ]
        )


class SmtpNotificationAdapter(NotificationPort):
    """Durable in-app notification rows plus best-effort SMTP outbound delivery."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        *,
        transport: SmtpTransport | None = None,
        breaker: CircuitBreaker | None = None,
        sender: str | None = None,
        clock: Callable[[], datetime] = _utcnow,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Bind the adapter to settings, the session factory and its test seams."""
        self._settings = settings
        self._db = db
        # One breaker per dependency (§3.4 bulkhead): a mail-relay outage must not
        # open the GL or PDF circuits, and never shares their failure counters.
        self._breaker = breaker if breaker is not None else CircuitBreaker(_BREAKER_NAME)
        self._transport_override = transport
        self._clock = clock
        self._sleep = sleep
        self._last_error_code: str | None = None
        # Dev/test default: an unset SMTP_URL means in-app-only delivery, so the
        # E2E suite needs no mail server and no mail can leak from a dev box.
        self._disabled = settings.SMTP_URL is None
        self._target = _split_smtp_url(settings.SMTP_URL) if settings.SMTP_URL else None
        self._sender = sender or self._default_sender()

        self._dedupe_lock = threading.Lock()
        self._dedupe: OrderedDict[tuple[str, str], None] = OrderedDict()

    def emit(
        self,
        event: DomainEvent,
        recipient_ids: tuple[str, ...] | None,
        kind: NotificationKind | None = None,
        channel: NotificationChannel = NotificationChannel.ALL,
    ) -> NotificationReceipt:
        """Announce ``event`` to ``recipient_ids``; never raises, never blocks."""
        try:
            return self._emit(event, recipient_ids, kind, channel)
        except Exception as exc:  # noqa: BLE001 - the never-throws contract (§4.3)
            # Exception type name only: str/repr/args/traceback are forbidden here
            # because smtplib and OSError text can carry banner, DSN or credentials.
            logger.error(
                "notification_emit_failed",
                extra={
                    "event": "notification_emit_failed",
                    "correlation_id": getattr(event, "correlation_id", None),
                    "event_type": type(event).__name__,
                    "recipients": len(recipient_ids or ()),
                    "exc_type": type(exc).__name__,
                },
            )
            return self._defer("NOTIFY_UNEXPECTED")

    def health(self) -> Mapping[str, Any]:
        """Non-blocking notification status; in-memory reads, no SMTP or DB probe."""
        state = self._breaker.state
        mapped = "open" if state == "open" else "degraded" if state == "half_open" else "ok"
        return {
            "state": mapped,
            "last_error_code": self._last_error_code,
            "queue_depth": 0,
            "email_enabled": not self._disabled,
            "breaker_state": state,
        }

    def _emit(
        self,
        event: DomainEvent,
        recipient_ids: tuple[str, ...] | None,
        kind: NotificationKind | None,
        channel: NotificationChannel,
    ) -> NotificationReceipt:
        """Run policy → recipient resolution → durable in-app write → SMTP best-effort."""
        kind = kind if kind is not None else derive_notification_kind(event)
        if kind is None:
            logger.warning(
                "notification_unmapped_event",
                extra={
                    "event": "notification_unmapped_event",
                    "correlation_id": event.correlation_id,
                    "event_type": type(event).__name__,
                },
            )
            return self._defer("UNMAPPED_EVENT")

        targets, error_code = self._resolve_recipients(event, recipient_ids)
        if error_code is not None:
            return self._defer(error_code)
        if not targets:
            return self._defer("RECIPIENTS_UNRESOLVED")

        deferred = False
        in_app_created = 0
        if channel in (NotificationChannel.ALL, NotificationChannel.IN_APP):
            in_app_created, in_app_error = self._write_in_app(event, kind, targets)
            if in_app_error is not None:
                deferred = True

        email_attempted = 0
        email_delivered = 0
        if channel in (NotificationChannel.ALL, NotificationChannel.EMAIL):
            email_attempted, email_delivered, email_deferred = self._deliver_email(
                event, kind, targets
            )
            deferred = deferred or email_deferred

        return NotificationReceipt(
            in_app_created=in_app_created,
            email_attempted=email_attempted,
            email_delivered=email_delivered,
            deferred=deferred,
            error_code=self._last_error_code if deferred else None,
        )

    def _resolve_recipients(
        self, event: DomainEvent, recipient_ids: tuple[str, ...] | None
    ) -> tuple[list[_SmtpTarget], str | None]:
        """Return validated active recipients, or the code explaining why there are none.

        A lookup failure aborts *both* phases: an unresolved set is an unvalidated
        set, and mailing it could reach a deactivated mailbox or a user who was
        never authorized to see the report.
        """
        ids = self._candidate_ids(event, recipient_ids)
        if not ids:
            return [], "RECIPIENTS_UNRESOLVED"

        valid: list[str] = []
        rejected = 0
        for raw in ids:
            if isinstance(raw, str) and _UUID_RE.fullmatch(raw) and raw not in valid:
                valid.append(raw)
            else:
                rejected += 1
        if rejected:
            # Count only: an invalid id is caller-supplied text, not log material.
            logger.warning(
                "notification_invalid_recipient",
                extra={
                    "event": "notification_invalid_recipient",
                    "correlation_id": event.correlation_id,
                    "rejected_count": rejected,
                },
            )
        if not valid:
            return [], "RECIPIENTS_UNRESOLVED"

        if len(valid) > _MAX_RECIPIENTS:
            logger.warning(
                "notification_recipient_cap_exceeded",
                extra={
                    "event": "notification_recipient_cap_exceeded",
                    "correlation_id": event.correlation_id,
                    "requested": len(valid),
                    "cap": _MAX_RECIPIENTS,
                },
            )
            valid = valid[:_MAX_RECIPIENTS]

        valid = self._undelivered(event.event_id, valid)
        if not valid:
            return [], "DUPLICATE_EVENT"

        try:
            with self._db.primary() as session:
                rows = session.execute(_SELECT_RECIPIENTS, {"ids": valid}).all()
        except Exception as exc:  # noqa: BLE001 - resolved into a deferral code
            logger.error(
                "notification_recipient_lookup_failed",
                extra={
                    "event": "notification_recipient_lookup_failed",
                    "correlation_id": event.correlation_id,
                    "requested": len(valid),
                    "exc_type": type(exc).__name__,
                },
            )
            return [], "RECIPIENT_LOOKUP_FAILED"

        found = {str(row[0]): row[1] for row in rows}
        targets: list[_SmtpTarget] = []
        for user_id in valid:
            email = found.get(user_id)
            if not email:
                # Inactive or absent: skipped server-side, and the caller learns
                # nothing — emit returns a receipt, never a per-recipient status.
                logger.warning(
                    "notification_recipient_skipped",
                    extra={
                        "event": "notification_recipient_skipped",
                        "correlation_id": event.correlation_id,
                        "recipient": _redact_recipient(user_id),
                    },
                )
                continue
            targets.append(_SmtpTarget(user_id=user_id, email=str(email)))

        if not targets:
            return [], "RECIPIENTS_UNRESOLVED"
        return targets, None

    def _candidate_ids(
        self, event: DomainEvent, recipient_ids: tuple[str, ...] | None
    ) -> list[str]:
        """Explicit caller recipients win; otherwise derive from the domain policy."""
        if recipient_ids:
            return list(recipient_ids)

        spec = recipient_spec_for(event)
        if spec.kind == "actor":
            return [event.actor_id]
        if spec.kind == "generator":
            return [getattr(event, "generator_id", None) or event.actor_id]
        if spec.kind == "user_ids":
            return list(spec.user_ids)
        # 'approvers', 'role_admin' and 'role_compliance' need a role -> user
        # fan-out this driver cannot perform: role resolution belongs to the User &
        # Access context (a UserDirectoryPort follow-up), not to the SMTP adapter.
        logger.warning(
            "notification_recipients_unresolved",
            extra={
                "event": "notification_recipients_unresolved",
                "correlation_id": event.correlation_id,
                "policy": spec.kind,
            },
        )
        return []

    def _undelivered(self, event_id: str, valid: Sequence[str]) -> list[str]:
        """Drop ``(event_id, user_id)`` pairs already delivered in this process."""
        with self._dedupe_lock:
            return [uid for uid in valid if (event_id, uid) not in self._dedupe]

    def _mark_delivered(self, event_id: str, user_ids: Sequence[str]) -> None:
        """Record delivery so a retried ``event_id`` yields at most one row per user."""
        with self._dedupe_lock:
            for uid in user_ids:
                self._dedupe[(event_id, uid)] = None
            while len(self._dedupe) > _DEDUPE_CAPACITY:
                self._dedupe.popitem(last=False)

    def _write_in_app(
        self, event: DomainEvent, kind: NotificationKind, targets: Sequence[_SmtpTarget]
    ) -> tuple[int, str | None]:
        """Batch-insert one unread row per recipient in this adapter's own transaction."""
        now = self._clock()
        message = self._render_message(event, kind)
        payload_json = json.dumps(self._build_payload(event, kind), sort_keys=True)
        rows = [
            {
                "id": str(uuid.uuid4()),
                "user_id": target.user_id,
                "kind": kind.value,
                "message": message,
                "payload_json": payload_json,
                "created_at_utc": now,
            }
            for target in targets
            # A row with no owner would leak to any authenticated user if the feed's
            # WHERE clause were ever relaxed; skipping is the fail-closed choice.
            if target.user_id
        ]
        if not rows:
            self._defer("RECIPIENTS_UNRESOLVED")
            return 0, "RECIPIENTS_UNRESOLVED"

        try:
            # Own short transaction on the primary — never the caller's session — so
            # these rows survive a caller rollback and cannot cause one.
            with self._db.transaction(
                self._db.primary(), isolation="READ COMMITTED"
            ) as session:
                session.execute(_INSERT_NOTIFICATION, rows)
        except Exception as exc:  # noqa: BLE001 - business state outranks the badge
            logger.error(
                "notification_in_app_write_failed",
                extra={
                    "event": "notification_in_app_write_failed",
                    "correlation_id": event.correlation_id,
                    "report_id": getattr(event, "report_id", None),
                    "recipients": len(rows),
                    "exc_type": type(exc).__name__,
                },
            )
            self._defer("IN_APP_WRITE_FAILED")
            return 0, "IN_APP_WRITE_FAILED"

        self._mark_delivered(event.event_id, [str(row["user_id"]) for row in rows])
        logger.info(
            "notification_in_app_created",
            extra={
                "event": "notification_in_app_created",
                "correlation_id": event.correlation_id,
                "kind": kind.value,
                "created": len(rows),
            },
        )
        return len(rows), None

    def _deliver_email(
        self, event: DomainEvent, kind: NotificationKind, targets: Sequence[_SmtpTarget]
    ) -> tuple[int, int, bool]:
        """Best-effort SMTP phase; returns ``(attempted, delivered, deferred)``."""
        if type(event) not in EMAIL_WORTHY_EVENTS or self._disabled:
            return 0, 0, False

        addresses = [target.email for target in targets if target.email]
        if not addresses:
            logger.warning(
                "notification_no_email_target",
                extra={
                    "event": "notification_no_email_target",
                    "correlation_id": event.correlation_id,
                    "recipients": len(targets),
                },
            )
            self._defer("SMTP_NO_TARGET")
            return 0, 0, True

        if self._breaker.state == "open":
            # Skipping entirely beats queueing doomed sends through the retry loop;
            # the durable in-app row above is already committed and visible.
            logger.warning(
                "smtp_skipped_breaker_open",
                extra={
                    "event": "smtp_skipped_breaker_open",
                    "breaker": _BREAKER_NAME,
                    "correlation_id": event.correlation_id,
                    "recipients": len(addresses),
                },
            )
            self._defer("CIRCUIT_OPEN")
            return 0, 0, True

        subject = self._render_subject(event)
        body = self._render_body(event, kind)
        transport = self._transport_override or self._build_transport()
        if transport is None:
            self._defer("SMTP_NOT_CONFIGURED")
            return 0, 0, True

        attempted = len(addresses)
        try:
            delivered = retry_with_backoff(
                lambda: self._send_guarded(transport, addresses, subject, body),
                base=1.0,
                factor=2.0,
                max_retries=5,
                total_cap_s=30.0,
                jitter=0.20,
                retriable=self._is_transient,
                sleep=self._sleep,
            )
        except BreakerOpenError:
            # A breaker that opened mid-retry: short-circuit, never re-attempted.
            logger.warning(
                "smtp_skipped_breaker_open",
                extra={
                    "event": "smtp_skipped_breaker_open",
                    "breaker": _BREAKER_NAME,
                    "correlation_id": event.correlation_id,
                    "recipients": attempted,
                },
            )
            self._defer("CIRCUIT_OPEN")
            return attempted, 0, True
        except Exception as exc:  # noqa: BLE001 - degraded, never fatal
            logger.warning(
                "smtp_delivery_failed",
                extra={
                    "event": "smtp_delivery_failed",
                    "code": self._failure_code(exc),
                    "breaker": _BREAKER_NAME,
                    "correlation_id": event.correlation_id,
                    "report_id": getattr(event, "report_id", None),
                    "template_id": getattr(event, "template_id", None),
                    "recipients": attempted,
                    "exc_type": type(exc).__name__,
                },
            )
            self._defer(self._failure_code(exc))
            return attempted, 0, True
        finally:
            # The batch owns its connection; a long-lived worker must not leak it
            # whether the send succeeded, exhausted its retries or was refused.
            transport.close()

        logger.info(
            "smtp_delivery_succeeded",
            extra={
                "event": "smtp_delivery_succeeded",
                "correlation_id": event.correlation_id,
                "recipients": attempted,
                "delivered": delivered,
            },
        )
        return attempted, int(delivered), False

    def _send_guarded(
        self, transport: SmtpTransport, addresses: Sequence[str], subject: str, body: str
    ) -> int:
        """Send through the breaker, counting faults the breaker's own allowlist misses.

        ``CircuitBreaker.call`` accumulates failures only for exceptions
        ``is_retriable`` recognizes — the ``app.domain.errors`` taxonomy, which a
        raw ``smtplib``/socket fault is not. Without this explicit accounting a dead
        relay would never open the notification breaker. Successes need no
        counterpart: ``call`` already records them exactly once.
        """
        try:
            return self._breaker.call(transport.deliver, addresses, subject, body)
        except Exception as exc:
            if self._is_transient(exc) and not is_retriable(exc):
                self._breaker.record_failure()
            raise

    def _build_transport(self) -> SmtpTransport | None:
        """Construct the smtplib transport from the parsed ``SMTP_URL``."""
        if self._target is None:
            return None
        host, port, username, password, use_ssl, require_tls = self._target
        return SmtplibTransport(
            host,
            port,
            username=username,
            password=password,
            use_ssl=use_ssl,
            require_tls=require_tls,
            sender=self._sender,
            timeout=SMTP_TIMEOUT_SECONDS,
        )

    def _default_sender(self) -> str:
        """Derive the non-reply sender from the relay host — never from event data."""
        if self._target is None or not self._target[0]:
            return DEFAULT_SMTP_SENDER
        return f"notifications@{self._target[0]}"

    @staticmethod
    def _is_transient(exc: BaseException) -> bool:
        """Classify a transport fault as retryable or as a permanent rejection."""
        if isinstance(exc, _PERMANENT_ERRORS):
            return False
        return isinstance(exc, _TRANSIENT_ERRORS)

    @staticmethod
    def _failure_code(exc: BaseException) -> str:
        """Map a transport fault onto a fixed, log-safe code (CWE-209)."""
        if isinstance(exc, smtplib.SMTPAuthenticationError):
            return "SMTP_AUTH_FAILED"
        if isinstance(exc, smtplib.SMTPRecipientsRefused):
            return "SMTP_RECIPIENTS_REFUSED"
        if isinstance(exc, smtplib.SMTPNotSupportedError):
            return "SMTP_STARTTLS_UNAVAILABLE"
        if isinstance(exc, ssl.SSLError):
            return "SMTP_TLS_ERROR"
        return "SMTP_DELIVERY_FAILED"

    def _defer(self, error_code: str) -> NotificationReceipt:
        """Record the deferral on the health signal and return its receipt."""
        if error_code not in _BENIGN_DEFERRALS:
            self._last_error_code = error_code
        return NotificationReceipt(deferred=True, error_code=error_code)

    def _build_payload(self, event: DomainEvent, kind: NotificationKind) -> dict[str, Any]:
        """Build the closed ``payload_json`` document: identifiers and labels only."""
        payload: dict[str, Any] = {
            "kind": kind.value,
            "action": _ACTION_LABELS.get(type(event), _ACTION_GENERIC),
            "event_id": event.event_id,
            "correlation_id": event.correlation_id,
        }
        for name in _allowed_fields(event):
            value = getattr(event, name, None)
            if value is not None:
                payload[name] = _safe_header(str(value))
        return payload

    def _render_message(self, event: DomainEvent, kind: NotificationKind) -> str:
        """Pre-render the bell-badge text so the read path stays a plain SELECT."""
        action = _ACTION_LABELS.get(type(event), _ACTION_GENERIC)
        link = self._resource_link(event)
        version = getattr(event, "version_no", None)
        if link is None:
            return f"Notification: {action}"
        if version is None:
            return f"Report notification: {link} — {action}"
        return f"Report notification: {link} — {action} (version {int(version)})"

    def _render_subject(self, event: DomainEvent) -> str:
        """Build the subject from a fixed template and allowlisted values only."""
        action = _ACTION_LABELS.get(type(event), _ACTION_GENERIC)
        report_id = getattr(event, "report_id", None)
        template_id = getattr(event, "template_id", None)
        if report_id:
            resource = f"Report {_safe_header(str(report_id))}"
        elif template_id:
            resource = f"Template {_safe_header(str(template_id))}"
        else:
            resource = "Report"
        subject = f"[{_safe_header(self._settings.SERVICE_NAME)}] {resource} — {action}"
        return _HEADER_UNSAFE_RE.sub(" ", subject)[:_SUBJECT_MAX_LEN]

    def _render_body(self, event: DomainEvent, kind: NotificationKind) -> str:
        """Render the plain-text body: identifiers, lifecycle labels, opaque link only."""
        action = _ACTION_LABELS.get(type(event), _ACTION_GENERIC)
        lines = [
            f"A report lifecycle event occurred: {action}.",
            "",
            f"Application: {_safe_header(self._settings.SERVICE_NAME)}",
            f"Link: {self._resource_link(event) or 'n/a'}",
            f"Kind: {kind.value}",
            f"Occurred at: {event.occurred_at_utc.isoformat()}",
            f"Correlation id: {event.correlation_id}",
        ]
        for name in _allowed_fields(event):
            value = getattr(event, name, None)
            if value is not None:
                lines.append(f"{name}: {_safe_header(str(value))}")
        lines.extend(
            [
                "",
                "Open the link in the application to review the report.",
                "This mailbox does not receive replies and never contains report figures.",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def _resource_link(event: DomainEvent) -> str | None:
        """Opaque relative link — never absolute, never carrying figures (§6.10)."""
        report_id = getattr(event, "report_id", None)
        if report_id:
            return f"/reports/{_safe_header(str(report_id))}"
        template_id = getattr(event, "template_id", None)
        if template_id:
            return f"/templates/{_safe_header(str(template_id))}"
        return None


def _allowed_fields(event: DomainEvent) -> tuple[str, ...]:
    """Return the per-event allowlist of field names safe for mail and badge text."""
    return _ALLOWED_FIELDS.get(type(event), _DEFAULT_ALLOWED_FIELDS)


def _split_smtp_url(url: str) -> tuple[str, int, str | None, str | None, bool, bool]:
    """Parse ``SMTP_URL`` into connect parameters, never echoing the credentials.

    ``smtps``/``smtp+ssl`` mean implicit TLS; ``smtp+starttls`` or ``starttls=true``
    require a STARTTLS upgrade before any credential is sent; a bare ``smtp://`` URL
    is tolerated outside production only.
    """
    parts = urlsplit(url)
    scheme = (parts.scheme or "smtp").lower()
    use_ssl = scheme in {"smtps", "smtp+ssl"}
    query = parts.query.lower()
    require_tls = use_ssl or scheme == "smtp+starttls" or "starttls=true" in query
    username = unquote(parts.username) if parts.username else None
    password = unquote(parts.password) if parts.password else None
    default_port = 465 if use_ssl else 25
    return (
        parts.hostname or "",
        parts.port or default_port,
        username,
        password,
        use_ssl,
        require_tls,
    )


def _safe_header(value: str) -> str:
    """Strip header-splitting characters from one value and length-cap it (CWE-93)."""
    return _HEADER_UNSAFE_RE.sub(" ", value).strip()[:_HEADER_MAX_LEN]


def _redact_recipient(identifier: str) -> str:
    """Stable non-reversible digest prefix for a recipient id or address (§8.1)."""
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:12]
