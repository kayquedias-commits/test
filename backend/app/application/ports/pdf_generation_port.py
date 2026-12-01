"""Outbound port for the external digital-signature / PDF rendering service.

Application-layer contract only; the concrete adapter lives in
``app/infrastructure/pdf/external_pdf_adapter.py``. Failure of this service must
never block core data retrieval or in-app report viewing (section 4.5):
degradation is expressed as a single typed error carrying fallback guidance.

Bulkhead invariant (section 3.4): ``render`` is reachable exclusively from
``ExportReportUseCase`` running in the isolated export worker pool. It MUST NOT
be called from ``RetrieveReportUseCase``, ``GenerateReportUseCase``, or any GET
handler -- a slow vendor must not consume synchronous generation capacity or
breach the 10 s p95 SLA.

The single project import (``app.domain.errors``) is load-bearing, not incidental:
it keeps ORM, queue, and session types structurally unreachable from this port.
The import allowlist enforced by the CI static guard is exactly
``{abc, dataclasses, datetime, typing, collections.abc, app.domain.errors}``.
"""

from __future__ import annotations

import abc
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from app.domain.errors import PDFServiceUnavailableError  # noqa: F401 -- sole project import by design (see module docstring)

__all__ = [
    "SUPPORTED_EXPORT_FALLBACKS",
    "MAX_SERIALIZED_PAYLOAD_BYTES",
    "MAX_CONTENT_BYTES",
    "MAX_COLUMNS",
    "MAX_TEXT_CHARS",
    "ALLOWED_FONT_FAMILIES",
    "PdfHealth",
    "PdfLayout",
    "PdfResult",
    "PDFGenerationPort",
]

# Single source of truth for the degradation copy: the fallback list is defined
# by this port's failure semantics, so callers and UI copy must read it here.
SUPPORTED_EXPORT_FALLBACKS: tuple[str, ...] = ("csv", "xlsx")

MAX_SERIALIZED_PAYLOAD_BYTES: int = 10 * 1024 * 1024
MAX_CONTENT_BYTES: int = 512 * 1024 * 1024
MAX_COLUMNS: int = 200
MAX_TEXT_CHARS: int = 500

ALLOWED_FONT_FAMILIES: tuple[str, ...] = (
    "Helvetica",
    "Arial",
    "Times-Roman",
    "Noto Sans",
    "DejaVu Sans",
)

@dataclass(frozen=True)
class PdfResult:
    """Immutable rendering outcome returned by the PDF adapter.

    Invariants binding every adapter implementation:

    * ``integrity_hash`` is SHA-256 over ``content``, lowercase hex, exactly 64
      characters, no algorithm prefix. The algorithm is fixed at the contract
      level; an adapter returning any other digest breaks the contract.
    * ``integrity_hash`` provides transport integrity only -- it detects
      truncation or corruption between the vendor and this application. It does
      **not** authenticate the producer. Chain-of-custody consumers (board
      distribution, compliance exports) MUST independently verify the signature
      referenced by ``signature_id`` and MUST NOT rely on this hash alone.
    * Callers MUST recompute ``hashlib.sha256(content).hexdigest()`` and reject
      the artifact on mismatch *before* persisting it.
    * ``content`` must satisfy ``len(content) <= MAX_CONTENT_BYTES``; larger
      documents belong on the CSV/XLSX streaming path instead of this port.
    * ``page_count`` is vendor-supplied and untrusted: ``None`` when the vendor
      omits it, never ``0`` for a valid render.
    * ``signed`` is ``True`` only when ``signature_id`` is not ``None``.
      ``signature_id`` and ``service_request_id`` are opaque vendor tokens: never
      derived from user identity, entity name, report title, or any PII; never
      serialized to clients; never embedded in error messages.
    * ``rendered_at_utc`` is timezone-aware UTC, stamped by the adapter at
      response receipt.
    """

    content: bytes
    integrity_hash: str
    page_count: int | None
    signed: bool
    signature_id: str | None
    service_request_id: str | None
    rendered_at_utc: datetime

@dataclass(frozen=True)
class PdfLayout:
    """Vendor-independent rendering instructions.

    Frozen so the layout is safe to share across retries and worker threads.
    Validation is the calling use case's responsibility: the port trusts its
    caller and performs none of its own.

    * ``columns`` entries are ``(key, label, alignment)`` triples; at least one
      and at most ``MAX_COLUMNS``. ``alignment`` is vendor-specific; adapters map
      unknown values to their default and log a warning.
    * ``title``, ``subtitle``, and ``watermark`` are at most ``MAX_TEXT_CHARS``
      characters each and are literal display text only -- adapters MUST NOT
      interpret them as HTML, XML, or PostScript.
    * ``font_family`` MUST be one of ``ALLOWED_FONT_FAMILIES``; arbitrary
      strings reach the renderer's font resolver and are an injection vector.
    * ``header_logo_ref`` is a stored object key, not a URL: format allowlist
      ``^[A-Za-z0-9\\-_/.]+$``, no ``..`` traversal, no scheme prefix. If an
      implementation resolves it over the network it MUST apply an SSRF
      allowlist -- reject ``file://``, ``gopher://``, link-local/metadata hosts
      such as ``169.254.*``, ``localhost``, and RFC-1918 addresses, resolving and
      validating before connecting with no DNS-rebinding tolerance.
    * ``watermark`` conventionally carries ``'DRAFT — NOT APPROVED'`` on
      pre-approval exports.
    """

    orientation: Literal["portrait", "landscape"]
    page_size: Literal["A4", "Letter"]
    title: str
    subtitle: str | None
    columns: tuple[tuple[str, str, str], ...]
    show_footer_disclosures: bool = True
    negative_convention: Literal["parentheses", "sign"] = "parentheses"
    include_missing_data_flags: bool = True
    header_logo_ref: str | None = None
    watermark: str | None = None
    font_family: str = "Helvetica"

@dataclass(frozen=True)
class PdfHealth:
    """PDF-service readiness snapshot consumed only by health aggregation.

    Declared locally rather than importing the data-source port's health type:
    ports must not depend on other ports, and PDF-service health and
    data-source health are distinct concepts in different bounded contexts that
    are expected to evolve independently.

    ``breaker_state`` uses the adapter's vocabulary: ``'closed'``, ``'open'``, or
    ``'half-open'``. This detail is for internal readiness checks only -- the
    public ``GET /health`` surface MUST aggregate it into a binary
    available/unavailable value and MUST NOT expose ``breaker_state`` or
    ``latency_ms`` to unauthenticated callers.
    """

    state: Literal["ok", "degraded", "down"]
    checked_at_utc: datetime | None
    breaker_state: str
    latency_ms: int | None

class PDFGenerationPort(abc.ABC):
    """Port for signed-PDF rendering, implemented by an infrastructure adapter.

    The artifact crosses this boundary as a plain mapping rather than a domain
    object, so the adapter can never reach into aggregate state and the payload
    is directly serializable. No credentials travel through this interface: API
    key or mTLS material is resolved from the secret manager inside the adapter.
    No user-level or session context crosses it either -- only the report
    artifact, request/correlation identifiers, and layout parameters (section 4.6).
    """

    @abc.abstractmethod
    def render(
        self,
        artifact_payload: Mapping[str, Any],
        layout: PdfLayout,
    ) -> PdfResult:
        """Render ``artifact_payload`` under ``layout`` into a (optionally signed) PDF.

        Payload shape, produced by ``ExportReportUseCase`` from validated domain
        state -- a closed, typed key set; adapters MUST NOT accept arbitrary keys:

        * ``metadata``: ``report_id``, ``version_no``, ``generated_at_utc``,
          ``fiscal_calendar_ref``, ``precision_mode``, ``rounding_variance``,
          ``entity_id``, ``period_start``, ``period_end``, ``correlation_id``.
        * ``sections[]``: ``section_key``, ``title``, ``columns``, and ``rows``
          whose ``value`` cells are **string-encoded decimals** with a sign
          field; missing data points are the sentinels ``"—"``/``"N/A"`` and are
          never coerced to zero.
        * ``footer``: ``disclosures``, ``missing_data_flags``.

        Payload is never ORM rows, never session or PII data, and never carries
        IEEE-754 ``float`` values: fixed-point arithmetic is a Module A invariant
        and currency reaches this port as display text.

        Adapters MUST reject the following locally, without invoking the vendor:
        serialized size above ``MAX_SERIALIZED_PAYLOAD_BYTES``; non-JSON-safe
        values (callables, raw ``bytes``, ``float``); ``layout.columns`` longer
        than ``MAX_COLUMNS``; ``font_family`` outside ``ALLOWED_FONT_FAMILIES``.

        Idempotency: identical ``(report_id, version_no)`` payload plus identical
        layout MUST yield identical bytes and therefore an identical
        ``integrity_hash``. No per-call nonce, timestamp, or ``service_request_id``
        may leak into the rendered content -- correlation data stays outside the
        document. The calling use case MUST enforce ``Idempotency-Key``
        deduplication before invoking this method; otherwise a replayed export
        request issues duplicate ``signature_id`` values for one artifact and
        breaks the chain-of-custody trail.

        Blocking, whole-document call. Executes only in the export worker pool;
        never from a retrieval/read path.

        Raises:
            PDFServiceUnavailableError: on timeout, open circuit, or vendor error.
                ``PDFServiceUnavailableError`` accepts only ``message``,
                ``context``, and ``external_service``, so the resilience fields
                travel as ``context`` keys, which the adapter MUST populate:

                * ``retry_after_seconds`` (``int``) -- ``0`` when the breaker is
                  open; mirrored into the response's ``Retry-After`` header.
                * ``breaker_open`` (``bool``) -- ``True`` when the circuit is
                  open, so the caller does not retry into a tripped breaker.
                * ``suggested_formats`` (string tuple) -- defaults to
                  ``SUPPORTED_EXPORT_FALLBACKS``.

                Resilience parameters owned by the implementing adapter: retry
                base 1 s, factor 2, max 5 attempts, ≤ 30 s total, ±20 % jitter;
                breaker opens after 5 consecutive failures in a 30 s window,
                half-open probe every 60 s, closes after 3 consecutive successes;
                keep-alive pool max 10 connections per host, 60 s idle. Transport
                MUST be TLS 1.2+ with certificate validation enabled (no
                self-signed certificates in production), and the API key MUST be
                sent as a header (``Authorization: Bearer ...``), never as a query
                parameter.

                Error ``context`` MUST NOT contain vendor response bytes, and
                ``integrity_hash``, ``signature_id``, and ``service_request_id``
                MUST NEVER reach clients -- the API adapter maps the failure to
                user-appropriate copy and strips ``breaker_open`` from the body.

        Adapters MUST NOT log ``artifact_payload`` at any level. Loggable fields
        are ``report_id``, ``version_no``, ``service_request_id``,
        ``integrity_hash`` (first 8 characters), ``page_count``, and
        ``rendered_at_utc`` only; financial cell values, section content, and
        entity names are never logged.
        """

    @abc.abstractmethod
    def health(self) -> PdfHealth:
        """Return a cheap readiness snapshot; MUST NOT raise.

        Fold breaker state into ``state`` -- ``'degraded'`` when half-open,
        ``'down'`` when open -- so health aggregation never has to handle an
        exception from an already-failing dependency.
        """

    def aclose(self) -> None:
        """Release the adapter's HTTP connection pool; no-op for fakes and local adapters.

        Called once during graceful shutdown, inside the 30 s drain window
        (section 11). Implementations MUST terminate all in-flight vendor
        connections rather than leaving pooled sockets open.
        """
        return None
