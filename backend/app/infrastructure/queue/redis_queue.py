"""Redis-Streams adapter for the asynchronous generation dispatch port.

Layer: Frameworks & Drivers. This is the only module in the codebase that
imports ``redis``; no Redis type crosses the ``QueuePort`` boundary.

Private wire contract (consumer side must mirror it exactly)
------------------------------------------------------------
* Stream ``jobs:generation``, consumer group ``gen-workers``; ``XADD`` on
  enqueue, ``XREADGROUP`` + ``XACK`` on consume, ``XAUTOCLAIM`` (via
  ``claim_stale``) to reclaim entries whose consumer died mid-flight.
* Stream ``jobs:webhooks`` (separate so a dead webhook consumer cannot block
  generation) and dead-letter stream ``jobs:generation:dead``.
* Stream field layout (snake_case identifiers only, values UTF-8):
  ``job_id``, ``command`` (JSON), ``idempotency_key``, ``claims_digest``,
  ``enqueued_at`` (ISO-8601 UTC), ``attempt`` (decimal integer >= 1),
  ``deadline`` (ISO-8601 UTC), ``url`` (webhook stream only).
* ``command`` is key-allowlisted (identifiers and references only) on both the
  enqueue and consume boundaries: no financial figures, filter values beyond
  dimension identifiers, PII, or token material may ride the queue (CWE-200).

Operational invariants
----------------------
* Enqueue runs **after** the caller's transaction commits: the queue is a
  signal channel, not a data store, so a worker can never read a job whose
  backing rows are uncommitted. "No silent data loss" holds because the job
  row is persisted either way; a failed enqueue routes the caller into its
  synchronous fallback via ``EnqueueResult(fallback_required=True)``.
* Delivery is **at-least-once**. Correctness relies on the idempotency key
  carried in every envelope, not on the queue — the queue cannot guarantee
  exactly-once. Handlers must be idempotent.
* Messages past ``deadline_utc``, oversized past ``MAX_PAYLOAD_BYTES``,
  schema-invalid, or past the ``MAX_ATTEMPTS`` ceiling are dead-lettered to
  ``jobs:generation:dead``, never silently dropped or reprocessed.
* Envelope signature validation (HMAC over canonical JSON keyed from the
  secrets manager) is *not* implemented here because no key-provider module is
  in this adapter's dependency contract; ``claims_digest`` is transported
  opaquely and the worker re-derives row-level security from the persisted
  job row. Keyed signing is a follow-up task for the worker/adapter pair.
* Security posture this adapter cannot itself enforce: Redis network access
  must be restricted to the API and worker CIDRs (security groups / Redis
  ACLs); TLS is enforced at boot by ``config.py`` (``rediss://`` required in
  production) and this adapter pins ``ssl_cert_reqs=required``.
* Webhook SSRF is defended *before* any ``XADD`` (https-only, no userinfo,
  no control characters, private/loopback/link-local IP literals rejected).
  The post-DNS-resolution recheck (DNS-rebinding) and the
  ``X-Webhook-Signature`` header live in the webhook delivery worker.

Structured logging events: ``queue.enqueued`` (INFO), ``queue.enqueue_replay``
(INFO), ``queue.broker_unavailable`` (ERROR), ``queue.payload_rejected``
(ERROR), ``queue.full`` (ERROR), ``queue.dead_lettered`` (ERROR),
``queue.handler_failed`` (ERROR), ``queue.claimed_stale`` (WARN),
``queue.webhook_rejected`` (WARN), ``queue.webhook_published`` (INFO). Only
sanitized identifiers are logged — never payload financial values, raw
message bytes, or the Redis URL.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import redis

from app.application.ports.queue_port import (
    MAX_ATTEMPTS,
    MAX_PAYLOAD_BYTES,
    QUEUE_HARD_CAP,
    EnqueueResult,
    JobEnvelope,
    QueuePort,
)
from app.config import Settings
from app.domain.entities.generation_job import GenerationJob
from app.infrastructure.observability import metrics

logger = logging.getLogger(__name__)

__all__ = ["RedisQueue"]

GENERATION_STREAM = "jobs:generation"
WEBHOOK_STREAM = "jobs:webhooks"
DEAD_LETTER_STREAM = "jobs:generation:dead"
CONSUMER_GROUP = "gen-workers"

GENERATION_STREAM_MAXLEN = 100_000
WEBHOOK_STREAM_MAXLEN = 10_000
DEAD_LETTER_STREAM_MAXLEN = 5_000

# Circuit breaker (port docstring): open after 5 consecutive failures within
# 30 s; stays open for a 10 s cooldown, then a single probe half-opens it.
_BREAKER_FAILURE_THRESHOLD = 5
_BREAKER_WINDOW_SECONDS = 30.0
_BREAKER_COOLDOWN_SECONDS = 10.0

# Enqueue dedupe marker TTL floor; the settings TTL is used when larger.
_DEDUPE_TTL_FLOOR_SECONDS = 3600
_DEDUPE_KEY_PREFIX = "frg:queue:dedupe:"

WEBHOOK_MAX_URL_LENGTH = 2048
WEBHOOK_MAX_PAYLOAD_BYTES = 64 * 1024

MAX_CONSUME_BATCH = 100
MAX_BLOCK_MS = 60_000
DEFAULT_MIN_IDLE_MS = 300_000
MIN_MIN_IDLE_MS = 1_000

# Worker-side execution budget for jobs enqueued without an explicit envelope;
# the caller may carry a longer deadline supplied by the API layer.
DEFAULT_JOB_DEADLINE_SECONDS = 900

# Allowlist for keys inside the serialized ``command`` (port contract:
# identifiers/references only). ``parameter_hash`` is included because the
# domain job carries a hash of parameters rather than the raw period bounds.
_COMMAND_KEYS = frozenset(
    {
        "report_type",
        "period_start",
        "period_end",
        "entity_id",
        "template_id",
        "idempotency_key",
        "data_snapshot_id",
        "parameter_hash",
    }
)

# Webhook hosts rejected even before DNS (names that trivially resolve to
# loopback/metadata endpoints). The delivery worker re-checks resolved IPs.
_REJECTED_WEBHOOK_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal", "ip6.localdomain"}
)

_REQUIRED_FIELDS = frozenset(
    {
        "job_id",
        "command",
        "idempotency_key",
        "claims_digest",
        "enqueued_at",
        "attempt",
        "deadline",
    }
)

def _safe_id(value: object, max_length: int = 128) -> str:
    """Strip control/escape characters from identifiers before logging (CWE-117)."""
    text = str(value)
    cleaned = "".join(ch for ch in text if ch.isprintable())[:max_length]
    return cleaned or "<invalid>"

def _mask_host(url: str) -> str:
    """Host:port only, from a Redis URL; never call with a value to keep."""
    parsed = urlparse(url)
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.hostname or '<unparsed>'}{port}"

def _is_blocked_ip_literal(host: str) -> bool:
    """True when a webhook host is an IP literal in a blocked range (CWE-918)."""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )

class RedisQueue(QueuePort):
    """``QueuePort`` driver backed by Redis Streams consumer groups.

    One pooled client is reused for every operation (``socket_timeout=2`` so a
    hung broker fails fast inside the synchronous fallback's timeout budget);
    ``decode_responses=False`` keeps the wire binary-safe and JSON encoding
    explicit — messages are parsed with ``json.loads`` only, never
    ``pickle``/``eval`` (CWE-502).
    """

    def __init__(self, settings: Settings, *, client: redis.Redis | None = None) -> None:
        self._settings = settings
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            kwargs: dict[str, Any] = {
                "socket_timeout": 2,
                "socket_connect_timeout": 2,
                "health_check_interval": 30,
                "decode_responses": False,
                "max_connections": 20,
                "retry_on_timeout": True,
            }
            if settings.REDIS_URL.startswith("rediss://"):
                kwargs["ssl_cert_reqs"] = "required"
            self._client = redis.Redis.from_url(settings.REDIS_URL, **kwargs)
            self._owns_client = True
        # Host:port only — the URL may embed credentials (CWE-532).
        self._masked_host = _mask_host(settings.REDIS_URL)
        # Server-generated identity: never accept a caller-supplied consumer
        # name, so a compromised caller cannot impersonate a worker (CWE-862).
        self._consumer_name = f"gen-worker-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self._group_ready = False
        self._consecutive_failures = 0
        self._first_failure_at: float | None = None
        self._breaker_opened_at: float | None = None
        self._breaker_half_open = False
        metrics.set_breaker_state("queue", 0)

    # ------------------------------------------------------------------
    # Circuit breaker (lives here per the port's adapter note)
    # ------------------------------------------------------------------

    def _breaker_blocks(self) -> bool:
        """True while the breaker is open and the cooldown has not elapsed."""
        if self._breaker_opened_at is None:
            return False
        if time.monotonic() - self._breaker_opened_at >= _BREAKER_COOLDOWN_SECONDS:
            # Cooldown elapsed: allow one probe (half-open).
            self._breaker_half_open = True
            metrics.set_breaker_state("queue", 1)
            return False
        return True

    def _record_failure(self) -> None:
        now = time.monotonic()
        if self._breaker_half_open:
            # A failed probe re-opens the breaker for another cooldown window.
            self._breaker_half_open = False
            self._breaker_opened_at = now
            self._consecutive_failures = _BREAKER_FAILURE_THRESHOLD
            metrics.set_breaker_state("queue", 2)
            return
        if self._first_failure_at is None or now - self._first_failure_at > _BREAKER_WINDOW_SECONDS:
            self._first_failure_at = now
            self._consecutive_failures = 1
        else:
            self._consecutive_failures += 1
        if self._consecutive_failures >= _BREAKER_FAILURE_THRESHOLD:
            self._breaker_opened_at = now
            metrics.set_breaker_state("queue", 2)

    def _record_success(self) -> None:
        if self._consecutive_failures or self._breaker_opened_at is not None or self._breaker_half_open:
            self._consecutive_failures = 0
            self._first_failure_at = None
            self._breaker_opened_at = None
            self._breaker_half_open = False
            metrics.set_breaker_state("queue", 0)

    def _log_broker_error(self, event: str, exc: Exception, **context: str) -> None:
        # Exception class + masked host only: tracebacks and URLs can carry
        # credentials (CWE-532).
        logger.error(
            "%s",
            event,
            extra={
                "event": event,
                "exc_type": type(exc).__name__,
                "redis_host": self._masked_host,
                **context,
            },
        )

    # ------------------------------------------------------------------
    # Producer side
    # ------------------------------------------------------------------

    def enqueue_job(
        self, job: GenerationJob, envelope: JobEnvelope | None = None
    ) -> EnqueueResult:
        """``XADD`` the job envelope; never raise on broker trouble (§3.4).

        The caller must invoke this **after** its transaction commits. A
        breaker-open or broker-error outcome returns
        ``fallback_required=True`` so the use case runs synchronously; a full
        queue returns both flags ``False`` so the API layer maps the decision
        matrix's third row to a 503.
        """
        job_id = _safe_id(job.job_id)
        if envelope is None:
            envelope = self._synthesize_envelope(job)

        try:
            fields = self._serialize_envelope(envelope)
        except (TypeError, ValueError) as exc:
            # Not JSON-serializable, oversized, off-allowlist, or violating the
            # envelope contract: the job cannot ride the queue intact — route
            # to the synchronous fallback rather than truncating or leaking.
            logger.error(
                "queue.payload_rejected",
                extra={
                    "event": "queue.payload_rejected",
                    "job_id": job_id,
                    "exc_type": type(exc).__name__,
                },
            )
            return EnqueueResult(
                queued=False,
                broker_available=True,
                fallback_required=True,
                job_id=job_id,
                fallback_reason="payload_too_large",
            )

        if self._breaker_blocks():
            return EnqueueResult(
                queued=False,
                broker_available=False,
                fallback_required=True,
                job_id=job_id,
                fallback_reason="broker_unavailable",
                webhook_supported=False,
            )

        try:
            depth = int(self._client.xlen(GENERATION_STREAM))
            if depth >= QUEUE_HARD_CAP:
                metrics.set_queue_depth(depth)
                logger.error(
                    "queue.full",
                    extra={"event": "queue.full", "job_id": job_id, "depth": depth},
                )
                return EnqueueResult(
                    queued=False,
                    broker_available=True,
                    fallback_required=False,
                    job_id=job_id,
                    fallback_reason="queue_full",
                    queue_depth_at_enqueue=depth,
                )

            ttl = max(_DEDUPE_TTL_FLOOR_SECONDS, self._settings.IDEMPOTENCY_KEY_TTL_HOURS * 3600)
            marker = f"{_DEDUPE_KEY_PREFIX}{envelope.job_id}"
            claimed = self._client.set(marker, "1", nx=True, ex=ttl)
            if not claimed:
                # Safe-retry replay of the same job_id: report success without
                # inserting a second pending message (port idempotency rule).
                logger.info(
                    "queue.enqueue_replay",
                    extra={
                        "event": "queue.enqueue_replay",
                        "job_id": job_id,
                        "stream": GENERATION_STREAM,
                    },
                )
                return EnqueueResult(
                    queued=True,
                    broker_available=True,
                    fallback_required=False,
                    job_id=job_id,
                    queue_depth_at_enqueue=depth,
                )

            self._client.xadd(
                GENERATION_STREAM,
                fields,
                maxlen=GENERATION_STREAM_MAXLEN,
                approximate=True,
            )
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, job_id=job_id)
            return EnqueueResult(
                queued=False,
                broker_available=False,
                fallback_required=True,
                job_id=job_id,
                fallback_reason="broker_unavailable",
                webhook_supported=False,
            )

        self._record_success()
        new_depth = depth + 1
        metrics.set_queue_depth(new_depth)
        logger.info(
            "queue.enqueued",
            extra={
                "event": "queue.enqueued",
                "job_id": job_id,
                "stream": GENERATION_STREAM,
                "depth": new_depth,
            },
        )
        return EnqueueResult(
            queued=True,
            broker_available=True,
            fallback_required=False,
            job_id=job_id,
            queue_depth_at_enqueue=new_depth,
        )

    def publish_webhook(self, url: str, payload: Mapping[str, Any]) -> bool:
        """Validate then park a webhook request on ``jobs:webhooks``.

        Returns ``False`` (never raises) on SSRF-policy violations, oversized
        payloads, or broker trouble; the caller then falls back to client
        polling. The delivery worker owns the post-DNS recheck, redirect
        prohibition, and ``X-Webhook-Signature`` issuance.
        """
        host = _safe_id(urlparse(url).hostname or "<none>") if url else "<none>"
        violation = self._webhook_violation(url, payload)
        if violation is not None:
            # Security-relevant rejection; host only, never the full URL query.
            logger.warning(
                "queue.webhook_rejected",
                extra={"event": "queue.webhook_rejected", "reason": violation, "host": host},
            )
            return False

        try:
            body = json.dumps(dict(payload), sort_keys=True, separators=(",", ":"))
            if len(body.encode("utf-8")) > WEBHOOK_MAX_PAYLOAD_BYTES:
                logger.warning(
                    "queue.webhook_rejected",
                    extra={"event": "queue.webhook_rejected", "reason": "payload_too_large", "host": host},
                )
                return False
            if self._breaker_blocks():
                logger.warning(
                    "queue.webhook_rejected",
                    extra={"event": "queue.webhook_rejected", "reason": "broker_unavailable", "host": host},
                )
                return False
            self._client.xadd(
                WEBHOOK_STREAM,
                {"url": url, "body": body},
                maxlen=WEBHOOK_STREAM_MAXLEN,
                approximate=True,
            )
        except (TypeError, ValueError) as exc:
            logger.error(
                "queue.webhook_rejected",
                extra={
                    "event": "queue.webhook_rejected",
                    "reason": "payload_unserializable",
                    "host": host,
                    "exc_type": type(exc).__name__,
                },
            )
            return False
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="publish_webhook")
            return False

        self._record_success()
        logger.info(
            "queue.webhook_published",
            extra={"event": "queue.webhook_published", "host": host},
        )
        return True

    def queue_depth(self) -> int:
        """O(1) ``XLEN`` of the generation stream; feeds QUEUE_DEPTH gauges."""
        try:
            depth = int(self._client.xlen(GENERATION_STREAM))
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="queue_depth")
            return 0
        self._record_success()
        metrics.set_queue_depth(depth)
        return depth

    # ------------------------------------------------------------------
    # Consumer side
    # ------------------------------------------------------------------

    def consume(
        self,
        handler: Callable[[JobEnvelope], None],
        max_messages: int = 1,
        block_ms: int = 1000,
    ) -> int:
        """Drain one batch via ``XREADGROUP``; ``XACK`` only on handler success.

        Reads this consumer's previously delivered-but-unacked entries first
        (id ``0``) — which is how messages reclaimed by ``claim_stale`` are
        actually processed — then new entries (id ``>``). A handler exception
        re-publishes the envelope with ``attempt + 1`` (bounded retry) and
        re-delivers it; at the ``MAX_ATTEMPTS`` ceiling it is dead-lettered.
        Returns the count of successfully handled messages.
        """
        count = max(1, min(int(max_messages), MAX_CONSUME_BATCH))
        block = max(0, min(int(block_ms), MAX_BLOCK_MS))
        try:
            self._ensure_group()
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="ensure_group")
            return 0

        processed = 0
        seen: set[object] = set()
        try:
            for stream_key in ("0", ">"):
                response = self._client.xreadgroup(
                    CONSUMER_GROUP,
                    self._consumer_name,
                    {GENERATION_STREAM: stream_key},
                    count=count,
                    block=block if stream_key == ">" else None,
                )
                if not response:
                    continue
                for _stream, entries in response:
                    for message_id, raw_fields in entries:
                        if message_id in seen:
                            continue
                        seen.add(message_id)
                        if self._dispatch(handler, message_id, raw_fields):
                            processed += 1
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="consume")
        return processed

    def claim_stale(self, min_idle_ms: int = DEFAULT_MIN_IDLE_MS) -> int:
        """``XAUTOCLAIM`` entries idle past ``min_idle_ms`` to this consumer.

        A SIGKILLed replica's in-flight jobs are otherwise stranded in its
        PEL forever; claiming them into this consumer's pending list lets the
        next ``consume()`` call (which drains id ``0`` first) work them.
        """
        min_idle = max(int(min_idle_ms), MIN_MIN_IDLE_MS)
        try:
            _cursor, claimed, _deleted = self._client.xautoclaim(
                GENERATION_STREAM, CONSUMER_GROUP, self._consumer_name, min_idle
            )
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="claim_stale")
            return 0
        if claimed:
            logger.warning(
                "queue.claimed_stale",
                extra={
                    "event": "queue.claimed_stale",
                    "count": len(claimed),
                    "consumer": self._consumer_name,
                },
            )
        return len(claimed)

    def ping(self) -> bool:
        """Broker reachability for ``GET /health`` readiness."""
        try:
            return bool(self._client.ping())
        except redis.RedisError:
            return False

    def aclose(self) -> None:
        """Release pooled sockets during graceful shutdown.

        Callers must stop the ``consume()`` loop (drain-first, §11) before
        closing; this is not safe against a concurrent consumer. Injected
        clients are owned by the caller and left open.
        """
        if not self._owns_client:
            return
        try:
            self._client.close()
        except redis.RedisError as exc:
            self._log_broker_error("queue.close_failed", exc, op="aclose")

    def stats(self) -> Mapping[str, Any]:
        """Stream length + pending count; pushes pending into ACTIVE_JOBS."""
        try:
            stream_len = int(self._client.xlen(GENERATION_STREAM))
            pending = self._client.xpending(GENERATION_STREAM, CONSUMER_GROUP)
            webhook_len = int(self._client.xlen(WEBHOOK_STREAM))
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="stats")
            return {}
        self._record_success()
        pending_count = int(pending.get("pending", 0)) if isinstance(pending, Mapping) else 0
        metrics.set_queue_depth(stream_len)
        metrics.set_active_jobs(pending_count)
        return {
            "stream": GENERATION_STREAM,
            "consumer_group": CONSUMER_GROUP,
            "stream_len": stream_len,
            "pending": pending_count,
            "webhook_stream_len": webhook_len,
        }

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _ensure_group(self) -> None:
        """Create the consumer group once; BUSYGROUP means it already exists."""
        if self._group_ready:
            return
        try:
            self._client.xgroup_create(GENERATION_STREAM, CONSUMER_GROUP, id="$", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def _synthesize_envelope(self, job: GenerationJob) -> JobEnvelope:
        """Build the enqueue-time snapshot from the job aggregate root."""
        now = datetime.now(UTC)
        attempt = min(max(job.attempt or 1, 1), MAX_ATTEMPTS)
        command = {
            "report_type": job.report_type,
            "entity_id": job.entity_id,
            "template_id": job.template_id,
            "parameter_hash": job.parameter_hash,
            "data_snapshot_id": job.data_snapshot_id,
            "idempotency_key": job.idempotency_key or job.job_id,
        }
        # Placeholder digest: a keyed HMAC from the secrets manager is the
        # worker's re-derivation path; this adapter has no key provider in
        # scope, so the digest is a stable fingerprint for tamper-*presence*
        # checks only.
        digest = hashlib.sha256(job.requested_by.encode("utf-8")).hexdigest()
        return JobEnvelope(
            job_id=job.job_id,
            command=command,
            idempotency_key=job.idempotency_key or job.job_id,
            actor_claims_digest=digest,
            enqueued_at_utc=now,
            attempt=attempt,
            deadline_utc=now + timedelta(seconds=DEFAULT_JOB_DEADLINE_SECONDS),
        )

    @staticmethod
    def _serialize_envelope(envelope: JobEnvelope) -> dict[str, str]:
        """Encode the envelope to stream fields; reject off-key or oversize."""
        unknown = set(envelope.command) - _COMMAND_KEYS
        if unknown:
            # Field names go through untrusted-key hygiene too (CWE-77): only
            # allowlisted snake_case identifiers may become stream content.
            raise ValueError(
                f"command contains keys outside the allowlist: {sorted(map(_safe_id, unknown))}"
            )
        fields = {
            "job_id": envelope.job_id,
            "command": json.dumps(dict(envelope.command), sort_keys=True, separators=(",", ":")),
            "idempotency_key": envelope.idempotency_key,
            "claims_digest": envelope.actor_claims_digest,
            "enqueued_at": envelope.enqueued_at_utc.isoformat(),
            "attempt": str(envelope.attempt),
            "deadline": envelope.deadline_utc.isoformat(),
        }
        total = sum(len(key) + len(value.encode("utf-8")) for key, value in fields.items())
        if total > MAX_PAYLOAD_BYTES:
            raise ValueError(f"serialized envelope exceeds {MAX_PAYLOAD_BYTES} bytes")
        return fields

    @staticmethod
    def _decode_fields(raw_fields: Mapping[Any, Any]) -> dict[str, str]:
        """Decode raw ``bytes`` stream fields to str; strict UTF-8 only."""
        decoded: dict[str, str] = {}
        for key, value in raw_fields.items():
            field_name = key.decode("utf-8") if isinstance(key, bytes) else str(key)
            decoded[field_name] = value.decode("utf-8") if isinstance(value, bytes) else str(value)
        return decoded

    def _dispatch(
        self,
        handler: Callable[[JobEnvelope], None],
        message_id: Any,
        raw_fields: Mapping[Any, Any],
    ) -> bool:
        """Rebuild, hand off, and acknowledge one stream entry; True on success."""
        safe_id = _safe_id(message_id)
        try:
            fields = self._decode_fields(raw_fields)
        except UnicodeDecodeError:
            self._dead_letter(message_id, {}, "undecodable_fields")
            return False

        if not _REQUIRED_FIELDS.issubset(fields):
            self._dead_letter(message_id, fields, "schema_mismatch")
            return False

        try:
            attempt = int(fields["attempt"])
            command = json.loads(fields["command"])
            if not isinstance(command, dict):
                raise ValueError("command must decode to a JSON object")
            if set(command) - _COMMAND_KEYS:
                # Key set drifts are contract violations, never processed —
                # a writer bypassing the enqueue gate must not reach handlers.
                raise ValueError("command contains keys outside the allowlist")
            envelope = JobEnvelope(
                job_id=fields["job_id"],
                command=command,
                idempotency_key=fields["idempotency_key"],
                actor_claims_digest=fields["claims_digest"],
                enqueued_at_utc=datetime.fromisoformat(fields["enqueued_at"]),
                attempt=min(attempt, MAX_ATTEMPTS) if attempt >= 1 else 1,
                deadline_utc=datetime.fromisoformat(fields["deadline"]),
            )
        except (ValueError, TypeError) as exc:
            # Malformed JSON / bad timestamps / contract violation — never
            # fallback parsers (CWE-502); message id only, never raw bytes.
            logger.error(
                "queue.dead_lettered",
                extra={
                    "event": "queue.dead_lettered",
                    "message_id": safe_id,
                    "reason": "malformed_envelope",
                    "exc_type": type(exc).__name__,
                },
            )
            self._dead_letter(message_id, fields, "malformed_envelope")
            return False

        if attempt > MAX_ATTEMPTS:
            self._dead_letter(message_id, fields, "max_attempts_exceeded")
            return False

        if datetime.now(UTC) >= envelope.deadline_utc:
            # Expired messages are dead-lettered, not reprocessed (port rule).
            self._dead_letter(message_id, fields, "deadline_exceeded")
            return False

        try:
            handler(envelope)
        except Exception as exc:
            # At-least-once: re-publish with attempt+1 (bounded) rather than
            # leaving it unacked forever; crash-window duplicates remain safe
            # because the handler dedupes on the idempotency key.
            logger.error(
                "queue.handler_failed",
                extra={
                    "event": "queue.handler_failed",
                    "message_id": safe_id,
                    "job_id": _safe_id(envelope.job_id),
                    "attempt": attempt,
                    "exc_type": type(exc).__name__,
                },
            )
            if attempt >= MAX_ATTEMPTS:
                self._dead_letter(message_id, fields, "handler_failed_ceiling")
            else:
                try:
                    retry_fields = dict(fields)
                    retry_fields["attempt"] = str(attempt + 1)
                    self._client.xadd(
                        GENERATION_STREAM,
                        retry_fields,
                        maxlen=GENERATION_STREAM_MAXLEN,
                        approximate=True,
                    )
                    self._client.xack(GENERATION_STREAM, CONSUMER_GROUP, message_id)
                except redis.RedisError as redis_exc:
                    self._record_failure()
                    self._log_broker_error("queue.broker_unavailable", redis_exc, op="retry_republish")
            return False

        try:
            self._client.xack(GENERATION_STREAM, CONSUMER_GROUP, message_id)
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="xack")
            # Handler already succeeded; the PEL entry is reclaimed by
            # claim_stale and re-delivered to an idempotent handler.
        return True

    def _dead_letter(self, message_id: Any, fields: Mapping[str, str], reason: str) -> None:
        """Park an unusable entry on the dead-letter stream and ACK the original."""
        safe_id = _safe_id(message_id)
        logger.error(
            "queue.dead_lettered",
            extra={
                "event": "queue.dead_lettered",
                "message_id": safe_id,
                "reason": reason,
                "job_id": _safe_id(fields.get("job_id", "<none>")),
            },
        )
        try:
            payload = {key: _safe_id(value, 4096) for key, value in fields.items() if isinstance(value, str)}
            payload["dead_lettered_at"] = datetime.now(UTC).isoformat()
            payload["dead_letter_reason"] = reason
            self._client.xadd(
                DEAD_LETTER_STREAM,
                payload,
                maxlen=DEAD_LETTER_STREAM_MAXLEN,
                approximate=True,
            )
            self._client.xack(GENERATION_STREAM, CONSUMER_GROUP, message_id)
        except redis.RedisError as exc:
            self._record_failure()
            self._log_broker_error("queue.broker_unavailable", exc, op="dead_letter")

    @staticmethod
    def _webhook_violation(url: str, payload: Mapping[str, Any]) -> str | None:
        """Return an SSRF/validation violation reason, or None when allowed.

        Checks run before any ``XADD`` and, contractually, before any outbound
        request by the delivery worker (CWE-918).
        """
        if not isinstance(url, str) or not url or len(url) > WEBHOOK_MAX_URL_LENGTH:
            return "url_length"
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            return "url_control_characters"
        try:
            parsed = urlparse(url)
            port = parsed.port
        except ValueError:
            return "url_unparseable"
        if parsed.scheme != "https":
            return "url_scheme"
        if "@" in (parsed.netloc or ""):
            # Any userinfo in the authority is rejected; signed webhooks use
            # headers, not credentials-in-URL.
            return "url_userinfo"
        host = parsed.hostname
        if not host:
            return "url_host_missing"
        if host.lower().rstrip(".") in _REJECTED_WEBHOOK_HOSTNAMES:
            return "url_host_blocked"
        if _is_blocked_ip_literal(host):
            return "url_host_private_literal"
        if port is not None and port != 443:
            return "url_port"
        if not isinstance(payload, Mapping):
            return "payload_type"
        return None
