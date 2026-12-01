"""Application-layer port for asynchronous report-generation dispatch.

Requests breaching the 10 s synchronous SLA (date range > 1 year or > 100k
estimated rows) are handed to a broker and replayed by the generation worker.
The promise made to the client — ``202 Accepted + job_id`` — is only honest if
dispatch either provably succeeded or produced a different, honest outcome, so
this port's central obligation is *"no silent data loss"*: a broker outage
returns ``EnqueueResult(fallback_required=True)`` instead of raising, and the
caller completes the work synchronously rather than dropping the job.

The port is stdlib-only and driver-free — no Redis client, HTTP client, ORM or
framework type crosses it. Production binds it to the Redis-stream adapter in
``app/infrastructure/queue/redis_queue.py``; an in-memory implementation backs
application-layer tests with zero broker dependency. The fallback path raises
no domain exception by design, which is why ``app.domain.errors`` is not
imported here: a degraded broker is an expected operational mode, so the
outcome is carried as *data* rather than as an exception the caller must catch.
"""

from __future__ import annotations

import abc
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from app.domain.entities.generation_job import GenerationJob

__all__ = ["EnqueueResult", "JobEnvelope", "QueuePort"]

# Closed set, deliberately a Literal rather than an Enum so the port stays
# free of wire-format concerns; adapters map each value to a typed exception.
FallbackReason = Literal["broker_unavailable", "payload_too_large", "queue_full"]

# Serialized JobEnvelope cap; exceeding it forces a fallback instead of a
# silent truncation of the command payload.
MAX_PAYLOAD_BYTES = 256 * 1024
MAX_ATTEMPTS = 5
QUEUE_HARD_CAP = 10_000
# Margin over the longest expected generation so a running job is not
# redelivered while it is still being worked on.
VISIBILITY_TIMEOUT_SECONDS = 60

def _as_utc(name: str, value: datetime) -> datetime:
    """Coerce an aware timestamp to UTC; reject naive input outright."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"{name} must be timezone-aware (UTC)")
    return value.astimezone(timezone.utc)

def _require_text(name: str, value: str, max_length: int) -> None:
    """Reject identifiers that would forge log lines or blow out message fields."""
    if (
        not value
        or value != value.strip()
        or len(value) > max_length
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ValueError(
            f"{name} must be a non-empty identifier without control characters"
        )

@dataclass(frozen=True, slots=True)
class EnqueueResult:
    """Three-way dispatch outcome — the port's whole contract in one value.

    Decision matrix (total; no combination is undefined):

    =====================  =====================  ==========================
    ``queued``             ``fallback_required``  Caller behaviour
    =====================  =====================  ==========================
    ``True``               ``False``              ``202 Accepted`` with
                                                   ``{job_id, status_url}``
    ``False``              ``True``               Re-run generation
                                                   synchronously and attach
                                                   a timeout warning plus
                                                   ``X-Data-Freshness`` and
                                                   ``retry_after`` hints —
                                                   the job is never dropped
    ``False``              ``False``              Raise a typed
                                                   ``InfrastructureException``
                                                   surfaced as ``503`` with
                                                   ``Retry-After`` and a
                                                   ``correlation_id``; the
                                                   user is notified and
                                                   nothing is lost
    =====================  =====================  ==========================

    ``queued`` and ``fallback_required`` are mutually exclusive: a job that
    reached the broker must not also be scheduled for synchronous execution.

    This result is a **dispatch routing signal, not an authorization grant**.
    The synchronous fallback path re-enters the standard auth middleware chain
    (JWT validation, RBAC, row-level security) exactly as the async path would
    have; branching on ``fallback_required`` bypasses no access check.
    """

    queued: bool
    broker_available: bool
    fallback_required: bool
    # Job identity is allocated before the enqueue attempt, so it is present
    # even on the failure paths and can be correlated in the audit log.
    job_id: str
    fallback_reason: FallbackReason | None = None
    queue_depth_at_enqueue: int | None = None
    webhook_supported: bool = True

    def __post_init__(self) -> None:
        if self.queued and self.fallback_required:
            raise ValueError("queued and fallback_required are mutually exclusive")
        _require_text("job_id", self.job_id, 64)

@dataclass(frozen=True, slots=True)
class JobEnvelope:
    """What actually crosses the broker boundary, captured at enqueue time.

    The worker replays from this snapshot rather than from live request
    context: ``command`` carries the serialized ``GenerateRequest`` plus the
    ``data_snapshot_id`` resolved when the job was accepted, so a drain hours
    later regenerates against the same data state (§2.3, "snapshot taken at
    enqueue time").

    Security invariants the adapter must preserve:

    * ``command`` stays minimal — ``report_type``, ``period_start``,
      ``period_end``, ``entity_id``, ``template_id``, ``idempotency_key``,
      ``data_snapshot_id``. No raw financial rows, no filter values beyond
      dimension identifiers, no PII beyond ``actor_id``, no token material.
    * ``actor_claims_digest`` is a server-side ``HMAC-SHA256`` over the
      canonicalized ``(sub, sorted(roles), jurisdiction,
      sorted(data_restrictions))`` tuple keyed from the secrets manager. It is
      never a client-supplied value and never a bearer token. The worker
      re-derives row-level security from the *persisted* request row and uses
      the digest only for tamper detection, so a forged or replayed message
      cannot widen data access.
    * The whole envelope is signed (``HMAC-SHA256`` over its canonical JSON).
      The adapter validates the signature on consume; a mismatch is WARN-logged
      with the ``correlation_id``, audit-logged, and dead-lettered — never
      processed.
    * Serialized size must stay under ``MAX_PAYLOAD_BYTES``; the adapter checks
      this *before* ``XADD`` and returns
      ``fallback_reason='payload_too_large'`` rather than truncating.
    * ``attempt`` is bounded by ``max_attempts`` (ceiling ``MAX_ATTEMPTS``).
      Redelivery increments it; exceeding the ceiling dead-letters the message
      — dead-lettering is the adapter's policy, the ceiling is this port's
      contract.
    """

    job_id: str
    command: Mapping[str, Any]
    idempotency_key: str
    actor_claims_digest: str
    enqueued_at_utc: datetime
    attempt: int
    deadline_utc: datetime

    def __post_init__(self) -> None:
        _require_text("job_id", self.job_id, 64)
        _require_text("idempotency_key", self.idempotency_key, 128)
        _require_text("actor_claims_digest", self.actor_claims_digest, 128)
        if isinstance(self.attempt, bool) or not isinstance(self.attempt, int):
            raise ValueError("attempt must be an integer")
        if not 1 <= self.attempt <= MAX_ATTEMPTS:
            raise ValueError(f"attempt must satisfy 1 <= attempt <= {MAX_ATTEMPTS}")
        enqueued = _as_utc("enqueued_at_utc", self.enqueued_at_utc)
        deadline = _as_utc("deadline_utc", self.deadline_utc)
        if deadline <= enqueued:
            raise ValueError("deadline_utc must be after enqueued_at_utc")
        # Frozen dataclass: in-place assignment here would raise, so the
        # UTC-normalized values are installed through the frozen bypass.
        object.__setattr__(self, "enqueued_at_utc", enqueued)
        object.__setattr__(self, "deadline_utc", deadline)

class QueuePort(abc.ABC):
    """Port for enqueueing generation jobs and draining them on the worker side.

    Delivery is **at-least-once**, so consumers must be idempotent: a worker
    claims a job with a compare-and-set transition (``queued`` -> ``running``
    guarded on ``attempt``) and re-derives the idempotency key before doing
    work, which makes a redelivered or replayed message a no-op. The visibility
    timeout is the maximum generation duration plus
    ``VISIBILITY_TIMEOUT_SECONDS`` so a legitimately long job is not redelivered
    while it is still running.

    Limits declared here and enforced by the adapter: a 256 KB payload cap
    (``fallback_reason='payload_too_large'``), a ``QUEUE_HARD_CAP`` message cap
    (``fallback_reason='queue_full'``), the ``MAX_ATTEMPTS`` retry ceiling, and
    stream ``MAXLEN`` trimming so neither depth nor memory grows without bound.
    Messages past their ``deadline_utc`` are dead-lettered, not reprocessed.
    Per-actor enqueue rate limiting is a precondition enforced upstream by the
    API rate limiter; the port does not re-check it.

    Redis-stream adapter notes for ``app/infrastructure/queue/redis_queue.py``:
    ``XADD`` with an explicit message id so a second enqueue of the same
    ``job_id`` is deduplicated, ``XREADGROUP`` against a consumer group,
    ``XAUTOCLAIM`` to recover stalled messages, ``XLEN`` for depth, and
    ``MAXLEN`` trimming on append. The circuit breaker (open after 5
    consecutive failures in 30 s) lives in that adapter; ``queue_depth()`` and
    ``ping()`` give it the signal it needs without the port owning breaker
    state. The in-memory implementation used by application tests satisfies the
    same contract with plain dicts.
    """

    @abc.abstractmethod
    def enqueue_job(
        self, job: GenerationJob, envelope: JobEnvelope | None = None
    ) -> EnqueueResult:
        """Dispatch ``job`` to the worker, never at the cost of losing it.

        The snapshot identity used MUST be the one captured at enqueue time
        (§2.3); an adapter must not re-resolve ``data_snapshot_id`` at drain
        time. When ``envelope`` is ``None`` the adapter synthesizes one from
        ``job``, which is why the enqueue-time fields on ``job`` remain
        authoritative even without an explicit envelope.

        MUST NOT raise on broker outage: it returns
        ``EnqueueResult(queued=False, broker_available=False,
        fallback_required=True, fallback_reason='broker_unavailable')`` so the
        caller can run synchronously instead. This is the port's differentiating
        guarantee — raising here would leave the caller's transaction scope
        ambiguous and the job unwritten.

        MUST be safe to call twice for the same ``job_id``: enqueue is
        deduplicated by ``job_id``, and the second call returns the equivalent
        result without inserting a second pending message.
        """

    @abc.abstractmethod
    def publish_webhook(self, url: str, payload: Mapping[str, Any]) -> bool:
        """Best-effort completion notification; ``False`` once retries are spent.

        Never invoked on a read path, and never raises: on exhaustion the
        caller logs WARN with the ``correlation_id`` and the client falls back
        to polling ``GET /api/v1/reports/jobs/{job_id}``.

        Retry/backoff is internal and follows the §3.4 policy (base 1 s, factor
        2, max 5 retries, ≤ 30 s total, jittered).

        SSRF contract, validated **before** any outbound call — a malformed or
        non-allowlisted URL returns ``False`` without emitting a request:

        * scheme must be ``https``; ``http``, ``file``, ``gopher``, ``data`` and
          ``javascript`` are rejected outright;
        * the host must appear in the optional host allowlist from settings;
        * resolved addresses must not be private, loopback, link-local or
          reserved (RFC 1918, RFC 6598, ``169.254.0.0/16``, ``127.0.0.0/8``,
          ``::1``, ``fc00::/7``) — checked against the *resolved* IP to close
          the DNS-rebinding gap;
        * redirects are never followed (``follow_redirects=False``), which
          blocks the open-redirect → SSRF chain;
        * TLS 1.2+ minimum, no downgrade.

        ``payload`` carries identifiers and status only (``job_id``,
        ``status``, ``completed_at``): no financial figures, no PII, and
        critically no ``Authorization``, ``X-Api-Key`` or bearer-token material.
        Outbound authentication is limited to an
        ``X-Webhook-Signature: sha256=<HMAC(secret, timestamp + body)>`` header
        whose key comes from the secrets manager, so the receiver can verify
        authenticity without this service handing over a credential. A blocked
        webhook is a security-relevant event and is audit-logged synchronously.
        """

    @abc.abstractmethod
    def queue_depth(self) -> int:
        """Pending-message count, O(1) (``XLEN``/``len()``) — never a scan.

        Backs the ``QUEUE_DEPTH`` gauge, the ``depth > 50 ⇒ add worker``
        autoscale rule and the ``depth > 100 ⇒ page on-call`` alert, making the
        close-cycle scale-out decision observable rather than estimated.
        """

    @abc.abstractmethod
    def consume(
        self,
        handler: Callable[[JobEnvelope], None],
        max_messages: int = 1,
        block_ms: int = 1000,
    ) -> int:
        """Worker-side drain: invoke ``handler`` per message, return the count.

        Blocks up to ``block_ms`` and returns 0 promptly when the stream is
        empty — the worker must not busy-loop while idle. Messages are fetched
        in one batch (a single ``XREADGROUP``), never one query per message, and
        ``handler`` runs at-least-once, so it must be idempotent.
        """

    def ping(self) -> bool:
        """Broker reachability probe feeding ``GET /health`` readiness."""
        return True

    def aclose(self) -> None:
        """Release broker resources during graceful shutdown (drain-first)."""
        return None

    def stats(self) -> Mapping[str, Any]:
        """Adapter-specific gauges (stream length, consumer groups, pending)."""
        return {}
