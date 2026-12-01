"""Structured JSON logging: the single logging-configuration surface.

Framework/Drivers layer, cross-cutting. Inward dependency is ``app.config``
only; no domain, application or interface imports. Everything is emitted to
stdout as exactly one JSON object per line (12-factor "logs are events"); no
log files are written, matching containerized deployment.

Log-key contract (``LOG_KEYS``). Absent keys are simply omitted, never null,
so adding a key is non-breaking while renaming or removing one is a breaking
change for aggregator queries, dashboards and alerts:

    timestamp        str   RFC 3339 UTC. Logs are telemetry, so UTC always —
                           never a user-local or fiscal-calendar rendering.
    level            str   debug | info | warning | error | critical.
    logger           str   Dotted module path (e.g. ``app.application.generate_report``).
    event            str   Machine-readable snake_case event id, not free text.
    service          str   ``Settings.SERVICE_NAME``.
    environment      str   ``Settings.ENVIRONMENT``.
    correlation_id   str   Optional. Bound once per request by the
                           correlation-id middleware; equals ``X-Request-ID``.
    trace_id         str   Optional. W3C ``traceparent`` trace id, §8.2.
    user_id          str   Optional. From the JWT ``sub`` claim.
    report_id        str   Optional. The §4.5 IT-Support triage key.
    job_id           str   Optional. Async generation job correlation.
    template_id      str   Optional. Template-scheduled generation.
    duration_ms      float Optional. Emitted only by ``log_duration``.
    error_code       str   Optional. Upper-snake §3.4 error taxonomy id.

Two DEBUG-only diagnostic keys are added by ``_RuntimeContextProcessor``:
``thread`` and ``process``. They are deliberately outside ``LOG_KEYS`` because
they are not emitted at the production level (INFO).

Every call site must use ``get_logger`` / ``bind_context`` / ``log_duration``
from this module rather than importing ``structlog`` directly: the redaction
processor is the security control that keeps PII and financial figures out of
the log aggregator, which has weaker access controls than the database. The
immutable audit log — not the operational log — is the sanctioned record of
financial events.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sys
import threading
import time
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Iterator

import structlog
import structlog.contextvars
from structlog.stdlib import BoundLogger, ProcessorFormatter
from structlog.types import EventDict

from app.config import Settings, get_settings

__all__ = [
    "LOG_KEYS",
    "RedactProcessor",
    "bind_context",
    "clear_context",
    "configure_logging",
    "get_current_context",
    "get_logger",
    "log_duration",
]

# The documented output schema. Treat additions as additive and renames or
# removals as breaking changes for downstream log consumers.
LOG_KEYS: tuple[str, ...] = (
    "timestamp",
    "level",
    "logger",
    "event",
    "service",
    "environment",
    "correlation_id",
    "trace_id",
    "user_id",
    "report_id",
    "job_id",
    "template_id",
    "duration_ms",
    "error_code",
)

# Keys this module may bind; anything else warns at the call site so a
# middleware bug cannot smuggle arbitrary (possibly PII-bearing) keys onto
# every subsequent log line of the task/thread.
_ALLOWED_BIND_KEYS = frozenset(LOG_KEYS) | {"extra"}

# Structural keys are never key-redacted: redacting them would break the schema.
_STRUCTURAL_KEYS = frozenset(
    {"timestamp", "level", "logger", "event", "service", "environment"}
)

# Contract keys that are legitimately numeric but must survive the
# figure-typed catch-all in ``RedactProcessor._redact_value``.
_NUMERIC_CONTRACT_KEYS = frozenset({"duration_ms"})

REDACTED = "[REDACTED]"
REDACTED_AMOUNT = "[AMOUNT:redacted]"
REDACTED_FAILED = "[REDACTION_FAILED]"

# Blocklist-of-known-secrets: a matching key is always dropped, whatever its
# content. Covers the OAuth/JWT, ERP-credential and PII surface of this domain.
_SENSITIVE_KEY_RE = re.compile(
    r"(api_key|apikey|password|passwd|secret|token|credential|authorization"
    r"|cookie|refresh_token|access_token|id_token|client_secret|client_id"
    r"|private_key|bearer|x-api-key|connection_string|database_url|dsn"
    r"|email|pii|iban|account_number|ssn|tax_id|national_id|phone)",
    re.IGNORECASE,
)

# Financial-value surface: redaction is decided by key *and* value type so an
# amount logged under an ad-hoc key (``line_item_3_value``) is still caught.
_FINANCIAL_KEY_RE = re.compile(r"(amount|value|balance|total|variance)", re.IGNORECASE)

# Secrets embedded in rendered tracebacks (local-variable reprs, connection
# strings, captured Authorization headers in upstream-client exceptions).
_EXCEPTION_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|secret_key|api_key|apikey|token|access_token"
    r"|refresh_token|authorization|bearer|dsn|connection_string|database_url)"
    r"\s*[:=]\s*(?:\S|\\n)+"
)

_CORRELATION_ID_MAX_LEN = 64

# Third-party chatter: volume guard plus the SQL-echo bound-parameter leak.
# SQLAlchemy echo logs every bound value — account codes and financial figures.
_NOISY_LOGGERS = (
    "sqlalchemy.engine",
    "sqlalchemy.pool",
    "sqlalchemy.dialects",
    "uvicorn.access",
    "uvicorn.error",
    "httpx",
    "httpcore",
    "apscheduler",
)

_CONFIGURED = False


class RedactProcessor:
    """Structlog processor enforcing the PII / financial-value redaction policy.

    Runs before the renderer so redaction acts on typed values in the event
    dict, never after ``str()``/JSON coercion has already serialized them.
    """

    def __init__(
        self,
        *,
        redact_financial_values: bool = True,
        pii_hints: bool = False,
        pii_hint_salt: str = "",
    ) -> None:
        self._redact_financial_values = redact_financial_values
        self._pii_hints = pii_hints
        self._pii_hint_salt = pii_hint_salt

    def __call__(self, logger: Any, method_name: str, event_dict: EventDict) -> EventDict:
        try:
            self._redact(event_dict)
        except Exception:  # noqa: BLE001 - a logging failure must never fail a request
            # Conservative fallback: drop every non-structural value rather
            # than risk emitting one of them unredacted.
            for key in list(event_dict):
                if key not in _STRUCTURAL_KEYS:
                    event_dict[key] = REDACTED_FAILED
            event_dict["error_code"] = "REDACT_FAILURE"
        return event_dict

    def _redact(self, event_dict: EventDict) -> None:
        for key in list(event_dict):
            if key in _STRUCTURAL_KEYS:
                continue
            event_dict[key] = self._redact_value(key, event_dict[key])

    def _redact_value(self, key: str, value: Any, depth: int = 0) -> Any:
        if _SENSITIVE_KEY_RE.search(key):
            if self._pii_hints and "email" in key.lower() and isinstance(value, str):
                return self._pii_hint(value)
            return REDACTED

        if key == "correlation_id" and isinstance(value, str):
            # Opaque by contract: validated for length/printability only, never
            # parsed — predictable-id and log-injection guard.
            if len(value) > _CORRELATION_ID_MAX_LEN or not value.isprintable():
                return REDACTED
            return value

        if (
            self._redact_financial_values
            and _FINANCIAL_KEY_RE.search(key)
            and _is_financial(value)
        ):
            return REDACTED_AMOUNT

        # Nested payloads (e.g. a validation-error mapping) are scrubbed one
        # level deeper so a nested "account_number" is not passed through.
        if depth < 1 and isinstance(value, dict):
            return {
                str(child_key): self._redact_value(str(child_key), child_value, depth + 1)
                for child_key, child_value in value.items()
            }
        if depth < 1 and isinstance(value, (list, tuple)):
            return [self._redact_value(key, item, depth + 1) for item in value]

        if isinstance(value, str):
            if key in ("exception", "exc_text", "stack_info"):
                value = _EXCEPTION_SECRET_RE.sub(r"\1=" + REDACTED, value)
            return _one_line(value)

        if isinstance(value, BaseException):
            return _one_line(f"{type(value).__name__}: {value}")

        # A figure under a non-financial key name (an ad-hoc aggregate such as
        # ``sum_of_line_items``) is still a figure, so it is redacted too.
        if (
            self._redact_financial_values
            and key not in _NUMERIC_CONTRACT_KEYS
            and _is_financial(value)
        ):
            return REDACTED_AMOUNT

        return value

    def _pii_hint(self, value: str) -> str:
        """Salted, truncated, one-way digest: a stable join key, not the PII."""
        digest = hashlib.sha256(f"{self._pii_hint_salt}{value}".encode()).hexdigest()
        return f"[REDACTED:{digest[:12]}]"


class _RuntimeContextProcessor:
    """Add thread/process identity at DEBUG only, keeping the INFO path lean."""

    def __call__(self, logger: Any, method_name: str, event_dict: EventDict) -> EventDict:
        if event_dict.get("level") == "debug":
            event_dict["thread"] = threading.current_thread().name
            event_dict["process"] = os.getpid()
        return event_dict


@dataclass(frozen=True)
class _LoggingConfig:
    """Resolved logging switches, decoupled from the Settings field surface."""

    service: str
    environment: str
    level: str
    pretty: bool
    redact_financial_values: bool
    pii_hints: bool
    pii_hint_salt: str

    def safe_startup_fields(self) -> dict[str, Any]:
        """Non-secret subset for the single startup diagnostic line."""
        return {
            "service": self.service,
            "environment": self.environment,
            "log_level": self.level,
            "redact_financial_values": self.redact_financial_values,
        }


def _resolve_logging_config(settings: Settings | None) -> _LoggingConfig:
    """Map ``Settings`` onto logging behaviour with default-deny switches.

    ``LOG_PRETTY`` / ``LOG_FINANCIAL_VALUES`` / ``LOG_PII_HINTS`` are read
    defensively: they are not (yet) declared on ``Settings``, so an absent
    attribute resolves to the safe default rather than raising at boot.
    """
    if settings is None:
        try:
            settings = get_settings()
        except Exception:  # noqa: BLE001 - logging must work even when config is broken
            settings = None

    is_production = bool(getattr(settings, "is_production", False))
    service = str(getattr(settings, "SERVICE_NAME", None) or "finreport-backend")
    environment = str(getattr(settings, "ENVIRONMENT", None) or "development")
    level = str(getattr(settings, "LOG_LEVEL", None) or "INFO").upper()

    pretty = getattr(settings, "LOG_PRETTY", None)
    pretty = (not is_production) if pretty is None else bool(pretty)

    # Default-deny: figures are redacted unless explicitly opted in, and never
    # in production — a non-prod label pointed at production data must not
    # silently enable financial-value logging.
    financial_opt_in = bool(getattr(settings, "LOG_FINANCIAL_VALUES", False))

    return _LoggingConfig(
        service=service,
        environment=environment,
        level=level,
        pretty=pretty,
        redact_financial_values=not financial_opt_in or is_production,
        pii_hints=bool(getattr(settings, "LOG_PII_HINTS", False)),
        pii_hint_salt=str(getattr(settings, "LOG_PII_HINT_SALT", "") or service),
    )


def _quiet_third_party_loggers() -> None:
    """Pin chatty/noisy loggers to WARNING regardless of the app log level."""
    for name in _NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def _shared_pre_chain() -> list[Any]:
    """Processors applied to structlog *and* to foreign stdlib records."""
    return [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
    ]


def _renderer(pretty: bool) -> Any:
    if pretty:
        return structlog.dev.ConsoleRenderer()
    # ensure_ascii stays True (structlog default): it escapes CR/LF so a
    # user-controlled value cannot break the one-JSON-object-per-line invariant.
    return structlog.processors.JSONRenderer(sort_keys=True, default=str)


def configure_logging(settings: Settings | None = None, force: bool = False) -> None:
    """Configure structlog + stdlib logging; idempotent across entry points.

    Called exactly once per process from ``app.main``'s lifespan and
    ``app.workers.runner`` (and test fixtures). ``force=True`` re-runs
    configuration so a test can rebind a fresh ``Settings``.
    """
    global _CONFIGURED
    if _CONFIGURED and not force:
        return

    config = _resolve_logging_config(settings)
    redact_processor = RedactProcessor(
        redact_financial_values=config.redact_financial_values,
        pii_hints=config.pii_hints,
        pii_hint_salt=config.pii_hint_salt,
    )
    pre_chain = _shared_pre_chain()

    # Exception/stack-info rendering runs before redaction so the rendered
    # traceback string is available to be scrubbed of embedded secrets.
    structlog.configure(
        processors=[
            *pre_chain,
            _RuntimeContextProcessor(),
            structlog.processors.StackInfoRenderer(),
            ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=BoundLogger,
        cache_logger_on_first_use=True,
    )

    # ProcessorFormatter is the single render point for structlog-emitted *and*
    # foreign stdlib records, so redaction cannot be bypassed by a library
    # logging through plain ``logging.getLogger``.
    formatter = ProcessorFormatter(
        processors=[
            ProcessorFormatter.remove_processors_meta,
            structlog.processors.format_exc_info,
            redact_processor,
            _renderer(config.pretty),
        ],
        foreign_pre_chain=[
            *pre_chain,
            structlog.processors.format_exc_info,
            redact_processor,
        ],
        keep_exc_info=False,
        keep_stack_info=False,
        pass_foreign_args=True,
    )

    root = logging.root
    for handler in list(root.handlers):
        # Drop any previous stdout handler so a re-configuration (or a stray
        # framework default) cannot duplicate every log line.
        is_stdout_stream = getattr(handler, "stream", None) is sys.stdout
        if isinstance(handler, logging.StreamHandler) and is_stdout_stream:
            root.removeHandler(handler)
            handler.close()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root.addHandler(handler)

    level_no = logging.getLevelName(config.level)
    root.setLevel(level_no if isinstance(level_no, int) else logging.INFO)

    _quiet_third_party_loggers()

    structlog.contextvars.bind_contextvars(
        service=config.service,
        environment=config.environment,
    )

    _CONFIGURED = True

    # Non-secret subset only: Settings holds DB/JWT/OIDC secrets and must never
    # be spread into a log line.
    get_logger(__name__).info("logging_configured", **config.safe_startup_fields())


def get_logger(name: str, **initial_values: Any) -> BoundLogger:
    """Return a bound logger; always use this instead of ``structlog.get_logger``."""
    return structlog.get_logger(name, **initial_values)


def bind_context(**kwargs: Any) -> None:
    """Bind request-scoped keys onto the current task/thread context.

    The keys appear on every later log line — including inside the generation
    engine and repositories — without threading parameters through calls.
    Correct under both asyncio tasks and thread-pool execution.

    Callers MUST pair this with ``clear_context()`` in a ``finally`` block: if a
    pooled worker thread is recycled without clearing, its next request's log
    lines carry the previous user's ``user_id`` / ``report_id``.
    """
    unknown = [key for key in kwargs if key not in _ALLOWED_BIND_KEYS]
    if unknown:
        warnings.warn(
            f"bind_context: keys outside the LOG_KEYS contract: {sorted(unknown)}",
            stacklevel=2,
        )
    structlog.contextvars.bind_contextvars(**kwargs)


def clear_context() -> None:
    """Drop every context-bound key for the current task/thread."""
    structlog.contextvars.clear_contextvars()


def get_current_context() -> dict[str, Any]:
    """Return the currently bound context (response-header / triage affordance)."""
    return dict(structlog.contextvars.get_contextvars())


@contextmanager
def log_duration(logger: BoundLogger, event: str, **kw: Any) -> Iterator[None]:
    """Time a block and emit ``event`` with ``duration_ms`` (monotonic, 3 dp).

    Emits on both the success and the exception path, then re-raises. It only
    reads the existing context — it never binds or clears it, so the caller
    owns the ``clear_context()`` contract. Pass ``event``/``error_code`` style
    keys only; request/response bodies must not arrive in ``**kw``.
    """
    start = time.monotonic()
    succeeded = True
    try:
        yield
    except BaseException:
        succeeded = False
        raise
    finally:
        elapsed_ms = (time.monotonic() - start) * 1000.0
        duration_ms = round(min(elapsed_ms, sys.float_info.max), 3)
        if succeeded:
            logger.info(event, duration_ms=duration_ms, **kw)
        else:
            logger.warning(event, duration_ms=duration_ms, exc_info=True, **kw)


def _one_line(value: str) -> str:
    """Neutralize CR/LF so no value can forge an additional log line."""
    if "\n" in value or "\r" in value:
        return value.replace("\r", "\\r").replace("\n", "\\n")
    return value


def _is_financial(value: Any) -> bool:
    """True for figures: Decimal, float, or the CurrencyAmount value object.

    ``CurrencyAmount`` is detected by class name rather than by import, keeping
    the infrastructure layer free of inward domain dependencies.
    """
    return isinstance(value, (Decimal, float)) or type(value).__name__ == "CurrencyAmount"
