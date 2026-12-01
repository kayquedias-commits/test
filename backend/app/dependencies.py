"""Composition root: the API process's single dependency-injection surface.

Interface-layer module and the *documented* exception to section 3.1: this is the
only interface-layer module permitted to import ``app.infrastructure.*``, because
composition-root binding is what keeps driver, crypto and transport code out of
every router and middleware. Every other interface module imports
``app.application/*`` and ``app/domain/*`` only and resolves its collaborators
through the providers below.

Lifetime contract: ``AppContainer.build`` runs once per process inside the
lifespan in ``app/main.py`` and publishes the result through ``set_container``;
``aclose`` runs on shutdown. Per-request objects come from the providers — one
``SqlUnitOfWork`` per request via ``uow_dep`` (section 3.3: no transaction spans
an HTTP request) and one fresh use-case object per request bound to it. Stateless
singletons (engine, permission service, breaker-wrapped outbound ports, cache and
queue handles) live on the container.

``build`` performs no blocking network I/O beyond lazily-connecting clients: the
Redis/Postgres handles open their first socket on use, and the IdP's JWKS fetch
is scheduled by ``warm_up_auth`` from the lifespan, never by ``build``.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Annotated, Any

from fastapi import Depends, Request

from app.application.ports.cache_port import CachePort
from app.application.ports.identity_provider_port import (
    IdPHealth,
    IdentityProviderPort,
)
from app.application.ports.notification_port import NotificationPort
from app.application.ports.pdf_generation_port import PDFGenerationPort
from app.application.ports.queue_port import QueuePort
from app.application.ports.repositories import (
    IdempotencyKeyRepository,
    NotificationRepository,
    ReportArtifactRepository,
)
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.application.use_cases.annotate_report import AnnotateReportUseCase
from app.application.use_cases.approve_report import ApproveReportUseCase
from app.application.use_cases.configure_template import ConfigureTemplateUseCase
from app.application.use_cases.export_report import ExportReportUseCase
from app.application.use_cases.generate_report import GenerateReportUseCase
from app.application.use_cases.manage_configuration import ManageConfigurationUseCase
from app.application.use_cases.manage_user import ManageUserUseCase
from app.application.use_cases.query_audit_log import QueryAuditLogUseCase
from app.application.use_cases.reject_report import RejectReportUseCase
from app.application.use_cases.retrieve_report import RetrieveReportUseCase
from app.application.use_cases.schedule_report import ScheduleReportUseCase
from app.config import Settings
from app.generation.engine import ReportGenerationEngine
from app.infrastructure.auth.oidc_adapter import OidcIdentityProviderAdapter
from app.infrastructure.cache.redis_cache import RedisCache
from app.infrastructure.data_sources.mock_gl_source import MOCK_SOURCE_NAME, MockGlSource
from app.infrastructure.data_sources.registry import SourceRegistry
from app.infrastructure.db.repositories.audit_log_repository import (
    OutboxFlusher,
    SqlAuditLogRepository,
)
from app.infrastructure.db.repositories.idempotency_key_repository import (
    PostgresIdempotencyKeyRepository,
)
from app.infrastructure.db.repositories.report_artifact_repository import (
    SqlReportArtifactRepository,
)
from app.infrastructure.db.session import Database
from app.infrastructure.db.unit_of_work import SqlUnitOfWork
from app.infrastructure.exports.csv_serializer import CsvSerializer
from app.infrastructure.exports.xlsx_serializer import XlsxSerializer
from app.infrastructure.notifications.smtp_notification_adapter import (
    SmtpNotificationAdapter,
)
from app.infrastructure.pdf.external_pdf_adapter import ExternalPdfAdapter
from app.infrastructure.queue.redis_queue import RedisQueue
from app.interface.middleware.auth import (
    AuthenticatedPrincipal,
    RlsScope,
    current_principal,
    current_rls_scope,
)
from app.workers.audit_outbox_worker import AuditOutboxWorker

__all__ = [
    "AppContainer",
    "AnnotateReportDep",
    "ApproveReportDep",
    "ConfigureTemplateDep",
    "ContainerDep",
    "ExportReportDep",
    "GenerateReportDep",
    "IdempotencyKeysDep",
    "IdempotencyStoreDep",
    "IdentityProviderDep",
    "ManageConfigurationDep",
    "ManageUserDep",
    "NotificationRepositoryDep",
    "PermissionServiceDep",
    "PrincipalDep",
    "QueryAuditLogDep",
    "RejectReportDep",
    "ReportArtifactRepositoryDep",
    "RetrieveReportDep",
    "RlsScopeDep",
    "ScheduleReportDep",
    "SourceRegistryDep",
    "UnitOfWorkDep",
    "annotate_report",
    "approve_report",
    "configure_template",
    "current_principal",
    "current_rls_scope",
    "export_report",
    "generate_report",
    "get_container",
    "get_permission_service",
    "get_source_registry",
    "manage_configuration",
    "manage_user",
    "provide_idempotency_keys",
    "provide_idempotency_store",
    "provide_identity_provider",
    "provide_notification_repository",
    "provide_report_artifact_repository",
    "provide_rls_scope",
    "query_audit_log",
    "reject_report",
    "reset_container",
    "retrieve_report",
    "schedule_report",
    "set_container",
    "uow_dep",
]

logger = logging.getLogger(__name__)

# Adapter class-name spellings tolerated for the notification repository, which is
# authored in a sibling module: the port is the contract, the spelling is not.
_NOTIFICATION_ADAPTERS: tuple[str, ...] = (
    "SqlNotificationRepository",
    "PostgresNotificationRepository",
    "SqlAlchemyNotificationRepository",
    "NotificationRepositoryAdapter",
)

# Lifecycle verbs the IdP adapter may expose for its eager JWKS/revocation warm-up.
_WARM_UP_VERBS: tuple[str, ...] = ("start", "warm_up", "warmup", "prefetch", "prime")

# Teardown verbs probed on each outbound adapter; the first present one is invoked.
_CLOSE_VERBS: tuple[str, ...] = ("aclose", "close", "shutdown", "stop")

# Matrix-loader spellings on the configuration repository reached through the UoW.
_MATRIX_READER_VERBS: tuple[str, ...] = (
    "permission_matrix",
    "role_permission_matrix",
    "load",
    "role_matrix",
)

# IdP health field spellings, resolved defensively against the port's dataclass.
_ALLOWS_NEW_LOGINS_FIELDS: tuple[str, ...] = ("allows_new_logins", "new_logins_allowed")
_JWKS_AGE_FIELDS: tuple[str, ...] = ("jwks_age_seconds", "jwks_age_s", "keys_age_seconds")

# The audit use case is a *read* capability, so it receives this surface only.
# Handing it the write-capable repository would make the audit-mutation segregation
# of duties rule (section 5.2) unenforceable at the code-structure level.
_READ_ONLY_AUDIT_METHODS: frozenset[str] = frozenset(
    {"query", "export_sealed", "get", "list", "count"}
)

# Bounded JWKS warm-up: the generation SLA is 10 s, and boot must not be held
# longer than that by an unreachable issuer (verification stays fail-closed).
_WARM_UP_TIMEOUT_SECONDS: float = 10.0

# Reservation TTL window, mirroring the adapter's own accepted bounds.
_MIN_IDEMPOTENCY_TTL_SECONDS: int = 60
_MAX_IDEMPOTENCY_TTL_SECONDS: int = 604_800

_container: "AppContainer | None" = None


def _construct(cls: type, **candidates: Any) -> Any:
    """Instantiate ``cls`` with only the keyword parameters it actually declares.

    Collaborators are authored in sibling modules and name their parameters
    differently; offering every tolerated spelling and letting the signature
    select keeps a sibling rename from becoming a ``TypeError`` at boot. A
    required parameter nothing can name is reported by name.
    """
    parameters = inspect.signature(cls).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return cls(**{k: v for k, v in candidates.items() if v is not None})

    provided = {
        name: value
        for name, value in candidates.items()
        if name in parameters and value is not None
    }
    missing = sorted(
        name
        for name, parameter in parameters.items()
        if name not in provided and parameter.default is inspect.Parameter.empty
    )
    if missing:
        raise RuntimeError(f"{cls.__name__} requires unnamed parameters {missing}")
    return cls(**provided)


def _try_construct(cls: type, *candidate_pools: Mapping[str, Any]) -> Any:
    """Build ``cls`` from the first candidate pool whose parameters it accepts.

    Used where a collaborator's constructor shape is genuinely ambiguous (a
    stateless engine that may or may not take settings): trying a narrower pool
    first avoids handing an object to a parameter it never asked for.
    """
    last_error: Exception | None = None
    for pool in candidate_pools:
        try:
            return _construct(cls, **dict(pool))
        except (RuntimeError, TypeError) as exc:
            last_error = exc
    raise RuntimeError(
        f"{cls.__name__} could not be constructed: {last_error}"
    ) from last_error


def _member(target: Any, names: tuple[str, ...]) -> Callable[..., Any] | None:
    """Return the first callable attribute of ``target`` named in ``names``."""
    for name in names:
        candidate = getattr(target, name, None)
        if callable(candidate):
            return candidate
    return None


async def _invoke_maybe_async(callable_: Callable[..., Any] | None) -> bool:
    """Call ``callable_`` when present and await it when it returns an awaitable."""
    if callable_ is None:
        return False
    result = callable_()
    if inspect.isawaitable(result):
        await result
    return True


def _clamp_ttl_seconds(value: int) -> int:
    """Fit a configured reservation TTL into the store's accepted window."""
    return max(_MIN_IDEMPOTENCY_TTL_SECONDS, min(int(value), _MAX_IDEMPOTENCY_TTL_SECONDS))


class _ReadOnlyAuditLogRepository:
    """Read-only façade over the audit store for the query/export use case.

    An attribute allowlist rather than a subclass: the concrete repository gains
    methods over time, and an allowlist fails closed for anything newly added.
    """

    __slots__ = ("_target",)

    def __init__(self, target: Any) -> None:
        object.__setattr__(self, "_target", target)

    def __getattr__(self, name: str) -> Any:
        if name not in _READ_ONLY_AUDIT_METHODS:
            raise AttributeError(
                f"{name!r} is not available: the audit-log port exposed to the query "
                "use case is read-only (segregation of duties)"
            )
        return getattr(object.__getattribute__(self, "_target"), name)


class _CacheBackedIdempotencyStore:
    """Reservation store: authoritative Postgres, Redis as a replay fast path.

    Used only when ``app.interface.middleware.idempotency`` does not ship its own
    composite. Every claim decision goes to the repository — the cache is consulted
    only for already-completed responses — so a lost or poisoned cache entry costs
    latency and can never admit a duplicate artifact.
    """

    def __init__(self, repository: IdempotencyKeyRepository, cache: CachePort | None) -> None:
        self._repository = repository
        self._cache = cache

    @property
    def repository(self) -> IdempotencyKeyRepository:
        return self._repository

    def reserve(
        self,
        key: str,
        *,
        owner_scope: str,
        request_hash: str,
        ttl_seconds: int | None = None,
    ) -> Any:
        return self._repository.reserve(
            key,
            owner_scope=owner_scope,
            request_hash=request_hash,
            ttl_seconds=ttl_seconds,
        )

    def find_for_replay(self, key: str, *, owner_scope: str) -> Any:
        cached = self._replay_from_cache(key, owner_scope=owner_scope)
        if cached is not None:
            return cached
        reservation = self._repository.find_for_replay(key, owner_scope=owner_scope)
        self._remember(key, owner_scope=owner_scope, reservation=reservation)
        return reservation

    def record_response(
        self,
        key: str,
        *,
        owner_scope: str,
        status_code: int,
        body_json: Mapping[str, Any],
        **extra: Any,
    ) -> bool:
        recorded = self._repository.record_response(
            key,
            owner_scope=owner_scope,
            status_code=status_code,
            body_json=dict(body_json),
            **extra,
        )
        if recorded and self._cache is not None:
            # The cache mirrors completed responses only; never an in-flight claim,
            # which is exactly the state a stale mirror could misclassify.
            try:
                self._cache.evict(self._cache_key(key, owner_scope))
            except Exception:  # noqa: BLE001 - a lost mirror costs latency only
                logger.debug("idempotency_cache_evict_failed")
        return recorded

    def release(self, key: str, *, owner_scope: str) -> Any:
        released = self._repository.release(key, owner_scope=owner_scope)
        if self._cache is not None:
            try:
                self._cache.evict(self._cache_key(key, owner_scope))
            except Exception:  # noqa: BLE001
                logger.debug("idempotency_cache_evict_failed")
        return released

    def purge_expired(self, now_utc: Any, *, limit: int = 500) -> int:
        return int(self._repository.purge_expired(now_utc, limit=limit))

    @staticmethod
    def _cache_key(key: str, owner_scope: str) -> str:
        # CachePort enforces the ``idem:`` namespace grammar; the caller's key is a
        # server-issued opaque token and the owner is a verified subject.
        return f"idem:{owner_scope}:{key}"

    def _replay_from_cache(self, key: str, *, owner_scope: str) -> Any:
        if self._cache is None or self._cache.degraded:
            return None
        try:
            if self._cache.get(self._cache_key(key, owner_scope)) is not None:
                # The mirror proves a completed response exists; the body still comes
                # from Postgres, so a poisoned mirror cannot forge a replay payload.
                return self._repository.find_for_replay(key, owner_scope=owner_scope)
        except Exception:  # noqa: BLE001 - any cache fault falls through to the store
            logger.debug("idempotency_cache_read_failed")
        return None

    def _remember(self, key: str, *, owner_scope: str, reservation: Any) -> None:
        if self._cache is None or reservation is None:
            return
        if getattr(reservation, "stored_status_code", None) is None:
            return
        try:
            self._cache.set(self._cache_key(key, owner_scope), "1", ttl_seconds=3600)
        except Exception:  # noqa: BLE001
            logger.debug("idempotency_cache_write_failed")


def _resolve_idempotency_store(
    repository: IdempotencyKeyRepository, cache: CachePort | None
) -> Any:
    """Build the middleware-facing composite, preferring the middleware's own type.

    Imported inside the function: the middleware module is authored in the other
    half of this change, and a module-scope import would create a cycle through
    ``app.main``.
    """
    try:
        from app.interface.middleware.idempotency import IdempotencyStore  # noqa: PLC0415
    except ImportError:
        logger.info("idempotency_store_local_fallback")
        return _CacheBackedIdempotencyStore(repository, cache)
    try:
        return _construct(
            IdempotencyStore,
            repository=repository,
            repo=repository,
            keys=repository,
            idempotency_keys=repository,
            cache=cache,
            cache_port=cache,
        )
    except RuntimeError as exc:
        logger.error("idempotency_store_composition_failed", detail=str(exc))
        return _CacheBackedIdempotencyStore(repository, cache)


class _AuditOutboxThread:
    """Owns the in-process outbox thread so the lifespan can start and stop it.

    ``AuditOutboxWorker`` exposes ``run_forever`` plus an external stop signal and
    is shared with the standalone deployable; the thread therefore lives here so
    the API process can hand the lifespan a startable/stoppable object without
    changing the worker's contract.
    """

    def __init__(
        self,
        *,
        worker: AuditOutboxWorker,
        stop_event: threading.Event,
        name: str = "audit-outbox",
    ) -> None:
        self._worker = worker
        self.stop_event = stop_event
        self._name = name
        self._thread: threading.Thread | None = None

    @property
    def thread(self) -> threading.Thread | None:
        return self._thread

    def start(self) -> None:
        """Start the drain loop unless one is already running."""
        if self._thread is not None and self._thread.is_alive():
            return
        self.stop_event.clear()
        self._thread = threading.Thread(
            target=self._worker.run_forever, name=self._name, daemon=True
        )
        self._thread.start()

    def stop(self, *, timeout: float = 5.0) -> None:
        """Signal the loop and join inside the caller's drain window."""
        self.stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)


class _ConfigurationMatrixProvider:
    """Loads the config-as-data role matrix through a short, self-contained read.

    The service is a process singleton while repositories are request-scoped, so
    the provider opens its own short transaction at most once per cache TTL. It
    never raises: the service's documented fallback (the domain permission floor)
    is the correct answer for a configuration store that is briefly unreachable.
    """

    def __init__(self, uow_factory: Callable[[], SqlUnitOfWork]) -> None:
        self._uow_factory = uow_factory

    def __call__(self) -> Mapping[str, Sequence[str]]:
        try:
            with self._uow_factory() as unit_of_work:
                config = getattr(unit_of_work, "configuration", None)
                reader = _member(config, _MATRIX_READER_VERBS)
                if reader is None:
                    logger.warning("permission_matrix_reader_unavailable")
                    return {}
                loaded = reader()
        except Exception as exc:  # noqa: BLE001 - the service degrades to the domain floor
            logger.warning(
                "permission_matrix_load_failed", error_type=type(exc).__name__
            )
            return {}
        if isinstance(loaded, Mapping):
            return loaded
        logger.warning("permission_matrix_reader_shape_unsupported")
        return {}


class AppContainer:
    """Process-lifetime singletons plus the per-request unit-of-work factory.

    Collaborators are typed as *ports*, not adapters: this is where the Dependency
    Rule becomes observable, so no consumer can receive a SQLAlchemy or Redis type
    by asking this object for a dependency.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        uow_factory: Callable[[], SqlUnitOfWork],
        cache: CachePort,
        queue: QueuePort,
        pdf_port: PDFGenerationPort | None,
        source_registry: SourceRegistry,
        notifier: NotificationPort | None,
        audit_repo: Any,
        engine: ReportGenerationEngine,
        permissions: PermissionService,
        csv_serializer: Callable[..., Any],
        xlsx_serializer: Callable[..., Any],
        identity_provider: IdentityProviderPort,
        report_artifacts: ReportArtifactRepository,
        notifications: NotificationRepository,
        idempotency_keys: IdempotencyKeyRepository,
        idempotency_store: Any,
        audit_outbox_worker: _AuditOutboxThread | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.uow_factory = uow_factory
        self.cache = cache
        self.queue = queue
        self.pdf_port = pdf_port
        self.source_registry = source_registry
        self.notifier = notifier
        self.audit_repo = audit_repo
        self.engine = engine
        self.permissions = permissions
        # The auth middleware and ``require_permission`` resolve this exact name.
        self.permission_service = permissions
        self.csv_serializer = csv_serializer
        self.xlsx_serializer = xlsx_serializer
        self.identity_provider = identity_provider
        self.report_artifacts = report_artifacts
        self.notifications = notifications
        self.idempotency_keys = idempotency_keys
        self.idempotency_store = idempotency_store
        self.audit_outbox_worker = audit_outbox_worker
        self._closed = False

    # ------------------------------------------------------------------ build

    @classmethod
    def build(cls, settings: Settings) -> "AppContainer":
        """Construct every adapter and singleton, then publish the container.

        Leaves no global behind on failure: ``set_container`` runs only once the
        whole object exists, so a failed boot cannot publish a half-wired
        container that would then serve requests.
        """
        cls._assert_production_safe(settings)

        db = Database(settings)
        uow_factory: Callable[[], SqlUnitOfWork] = lambda: SqlUnitOfWork(db)

        cache = RedisCache(settings)
        if not cache.ping():
            # Boot continues: cache loss costs latency, reads fall back to the
            # database (section 3.4 graceful degradation).
            logger.warning("cache_unreachable_at_boot")

        queue = RedisQueue(settings)
        registry = SourceRegistry()
        cls._register_gl_source(registry, settings)

        # In-process TTL cache only: the service's own snapshot is the §7.1
        # in-process tier, and a dict could not round-trip the distributed tier.
        permissions = PermissionService(_ConfigurationMatrixProvider(uow_factory))
        engine = _try_construct(
            ReportGenerationEngine, {}, {"settings": settings, "cache": cache}
        )

        pdf_port = cls._build_pdf_port(settings)
        notifier = cls._build_notifier(settings, db)
        audit_repo = _construct(SqlAuditLogRepository, database=db, db=db)
        outbox_worker = cls._build_outbox_worker(settings, db)

        identity_provider = cls._build_identity_provider(settings, cache)
        report_artifacts = cls._build_report_artifacts(db)
        notifications = cls._build_notifications(db)
        # Write factory only, and no read factory at all: a replica-backed
        # reservation read would re-admit a key whose row has not replicated yet,
        # which is precisely the duplicate-artifact failure this store exists to
        # prevent.
        idempotency_keys = _construct(
            PostgresIdempotencyKeyRepository,
            session_factory=db.primary,
            default_ttl_seconds=_clamp_ttl_seconds(
                int(settings.IDEMPOTENCY_KEY_TTL_HOURS) * 3600
            ),
        )
        if not isinstance(idempotency_keys, IdempotencyKeyRepository):
            raise RuntimeError("idempotency key adapter does not implement its port")

        if not db.replica_configured:
            # Performance posture only, not a correctness fault: reads route to the
            # primary and the lag-aware fallback in ``Database`` never triggers.
            logger.warning("read_replica_not_configured")

        container = cls(
            settings=settings,
            db=db,
            uow_factory=uow_factory,
            cache=cache,
            queue=queue,
            pdf_port=pdf_port,
            source_registry=registry,
            notifier=notifier,
            audit_repo=audit_repo,
            engine=engine,
            permissions=permissions,
            csv_serializer=CsvSerializer,
            xlsx_serializer=XlsxSerializer,
            identity_provider=identity_provider,
            report_artifacts=report_artifacts,
            notifications=notifications,
            idempotency_keys=idempotency_keys,
            idempotency_store=_resolve_idempotency_store(idempotency_keys, cache),
            audit_outbox_worker=outbox_worker,
        )
        set_container(container)
        logger.info(
            "container_built",
            extra={
                "event": "container_built",
                "environment": settings.ENVIRONMENT,
                # Type names only: no DSN, URL or credential material is logged.
                "cache": type(cache).__name__,
                "queue": type(queue).__name__,
                "pdf_port": None if pdf_port is None else type(pdf_port).__name__,
                "notifier": None if notifier is None else type(notifier).__name__,
                "identity_provider": type(identity_provider).__name__,
                "replica_configured": bool(db.replica_configured),
            },
        )
        return container

    @staticmethod
    def _assert_production_safe(settings: Settings) -> None:
        """Refuse a production boot that would weaken a control (section 5.5, CWE-942).

        ``Settings`` validates most of this already; this is the independent net for
        a hand-built instance that skipped validation.
        """
        if not settings.is_production:
            return
        for origin in settings.CORS_ALLOWED_ORIGINS:
            if not origin or origin in {"*", "null"} or "://" not in origin:
                raise RuntimeError(
                    "CORS_ALLOWED_ORIGINS must list explicit scheme-qualified origins"
                )
        if settings.GL_SOURCE_KIND == "mock_gl":
            # Synthetic ledger data behind a production endpoint is a data-integrity
            # failure, not a configuration preference.
            raise RuntimeError(
                "GL_SOURCE_KIND=mock_gl is not permitted in production"
            )

    @staticmethod
    def _register_gl_source(registry: SourceRegistry, settings: Settings) -> None:
        """Bind the configured upstream adapter into the source registry."""
        if settings.GL_SOURCE_KIND != "mock_gl":
            raise RuntimeError(
                "no ERP/GL adapter implementation is available for "
                "GL_SOURCE_KIND=erp_gl; refusing to serve synthetic data"
            )
        registry.register(
            MOCK_SOURCE_NAME,
            MockGlSource(freshness_minutes=15),
            required_for_readiness=True,
        )

    @staticmethod
    def _build_pdf_port(settings: Settings) -> PDFGenerationPort | None:
        """Build the breaker-wrapped PDF client; an absent vendor must not block boot.

        In-app report viewing never touches this port, so an unconfigured or
        broken vendor degrades export only (section 4.5).
        """
        if settings.PDF_SERVICE_URL is None:
            logger.warning("pdf_service_not_configured", detail="export will degrade")
            return None
        try:
            return ExternalPdfAdapter(settings)
        except Exception as exc:  # noqa: BLE001 - degraded export, never a failed boot
            logger.error("pdf_adapter_construction_failed", error_type=type(exc).__name__)
            return None

    @staticmethod
    def _build_notifier(settings: Settings, db: Database) -> NotificationPort | None:
        """Build the SMTP/in-app notification port, or report it unavailable."""
        if settings.SMTP_URL is None:
            logger.info("smtp_not_configured", detail="in-app feed only")
        try:
            return _try_construct(
                SmtpNotificationAdapter,
                {"settings": settings, "database": db, "db": db},
                {"settings": settings},
            )
        except Exception as exc:  # noqa: BLE001 - notifications are best-effort
            logger.error(
                "notification_adapter_construction_failed", error_type=type(exc).__name__
            )
            return None

    @staticmethod
    def _build_outbox_worker(
        settings: Settings, db: Database
    ) -> _AuditOutboxThread | None:
        """Wire the audit drain only for deployments that use the outbox pattern."""
        if settings.AUDIT_SYNC_FLUSH_MODE == "synchronous":
            return None
        try:
            worker = AuditOutboxWorker(
                flusher=OutboxFlusher(db),
                uow_factory=lambda: SqlUnitOfWork(db),
                settings=settings,
                stop_event=threading.Event(),
            )
        except Exception as exc:  # noqa: BLE001 - rows stay pending; a later run drains
            logger.error(
                "audit_outbox_worker_construction_failed", error_type=type(exc).__name__
            )
            return None
        return _AuditOutboxThread(worker=worker, stop_event=threading.Event())

    @staticmethod
    def _build_identity_provider(
        settings: Settings, cache: CachePort
    ) -> IdentityProviderPort:
        """Construct the IdP adapter; its JWKS fetch is deferred to ``warm_up_auth``."""
        adapter = _construct(
            OidcIdentityProviderAdapter,
            settings=settings,
            cache=cache,
            cache_port=cache,
        )
        if not isinstance(adapter, IdentityProviderPort):
            raise RuntimeError("identity provider adapter does not implement its port")
        return adapter

    @staticmethod
    def _build_report_artifacts(db: Database) -> ReportArtifactRepository:
        """Bind the artifact store to the primary pool only.

        No replica is supplied: the version-chain pointer must be
        read-your-writes consistent immediately after a generation commits, so a
        lagging replica could answer "no such version" for a committed artifact.
        """
        adapter = _construct(
            SqlReportArtifactRepository,
            session_factory=db.primary,
            write_session_factory=db.primary,
            read_session_factory=db.primary,
            database=db,
            db=db,
        )
        if not isinstance(adapter, ReportArtifactRepository):
            raise RuntimeError("report artifact adapter does not implement its port")
        return adapter

    @staticmethod
    def _build_notifications(db: Database) -> NotificationRepository:
        """Bind the feed store, reading from the replica where one is configured.

        Feed rows are eventually-consistent-acceptable, so replication lag costs a
        briefly missing badge entry rather than a correctness failure.
        """
        adapter_class = _resolve_notification_adapter()
        replica_factory = db.replica if db.replica_configured else None
        adapter = _construct(
            adapter_class,
            session_factory=db.primary,
            write_session_factory=db.primary,
            read_session_factory=replica_factory,
            replica_factory=replica_factory,
            database=db,
            db=db,
        )
        if not isinstance(adapter, NotificationRepository):
            raise RuntimeError("notification adapter does not implement its port")
        return adapter

    # ------------------------------------------------------------- lifecycle

    async def warm_up_auth(self) -> None:
        """Eagerly fetch the IdP key set so the first request is not charged for it.

        Best-effort inside a bounded budget: an unreachable issuer must not become
        a boot-time outage. Token verification stays fail-closed while keys are
        absent, which is the safe direction for financial data.
        """
        starter = _member(self.identity_provider, _WARM_UP_VERBS)
        if starter is None:
            # health() is the only portable, never-raising entry point the port
            # guarantees, and adapters materialise their snapshot on first read.
            starter = _member(self.identity_provider, ("health",))
        if starter is None:
            logger.debug("identity_provider_has_no_warm_up_verb")
            return
        try:
            await asyncio.wait_for(
                _invoke_maybe_async(starter), timeout=_WARM_UP_TIMEOUT_SECONDS
            )
            logger.info("identity_provider_warmed_up")
        except asyncio.TimeoutError:
            logger.warning(
                "identity_provider_warm_up_timeout",
                timeout_seconds=int(_WARM_UP_TIMEOUT_SECONDS),
            )
        except Exception as exc:  # noqa: BLE001 - boot must succeed regardless
            logger.warning("identity_provider_warm_up_failed", error_type=type(exc).__name__)

    async def aclose(self) -> None:
        """Release every outbound resource; never raises (30 s drain budget).

        Order is load-bearing: the IdP's JWKS/revocation refresher loops are
        cancelled *before* the pools they would use are disposed, so a late
        refresh cannot raise into a half-torn-down process mid-drain.
        """
        if self._closed:
            return
        self._closed = True

        outbound = (
            ("identity_provider", self.identity_provider),
            ("notifier", self.notifier),
            ("pdf_port", self.pdf_port),
            ("queue", self.queue),
            ("cache", self.cache),
        )
        for label, target in outbound:
            if target is None:
                continue
            closer = _member(target, _CLOSE_VERBS)
            if closer is None:
                continue
            try:
                await _invoke_maybe_async(closer)
            except Exception:  # noqa: BLE001 - teardown never propagates
                logger.error("%s_close_failed", label, exc_info=True)

        try:
            self.db.dispose()
        except Exception:  # noqa: BLE001
            logger.error("database_dispose_failed", exc_info=True)

    # ---------------------------------------------------------------- health

    async def health_status(self) -> dict[str, Any]:
        """Aggregate per-dependency readiness; only the database gates 200-vs-503.

        An IdP outage reports ``degraded`` and never ``unavailable``: instances
        that can still validate cached tokens must stay in the load balancer, or a
        single IdP failure would remove every API instance at once (section 4.4).
        """
        dependencies: dict[str, Any] = {}
        db_ok = False
        try:
            db_ok = bool(self.db.check_health())
        except Exception:  # noqa: BLE001 - a failed probe is a status, not a crash
            logger.warning("database_health_probe_failed", exc_info=True)
        dependencies["db"] = {"status": "ok" if db_ok else "unavailable"}
        if not db_ok:
            # Critical dependency down: report nothing further and let the caller
            # answer 503. Deep dependency detail stays off the public probe.
            return {"status": "unavailable", "dependencies": dependencies}

        degraded = False

        cache_ok = True
        prober = _member(self.cache, ("ping",))
        if prober is not None:
            try:
                cache_ok = bool(prober())
            except Exception:  # noqa: BLE001
                cache_ok = False
        degraded = degraded or not cache_ok
        dependencies["cache"] = {"status": "ok" if cache_ok else "degraded"}

        queue_ok = True
        prober = _member(self.queue, ("ping", "health"))
        if prober is not None:
            try:
                queue_ok = _readiness(prober())
            except Exception:  # noqa: BLE001
                queue_ok = False
        degraded = degraded or not queue_ok
        dependencies["queue"] = {"status": "ok" if queue_ok else "degraded"}

        try:
            sources_ok, payload = self.source_registry.readiness()
            # Registry keys only: no endpoint, host or credential reference, which
            # would turn an unauthenticated probe into a topology map.
            dependencies["data_sources"] = {
                "status": "ok" if sources_ok else "degraded",
                "sources": sorted(payload),
            }
        except Exception:  # noqa: BLE001 - a broken probe is degraded, not fatal
            sources_ok = False
            dependencies["data_sources"] = {"status": "degraded"}
        degraded = degraded or not sources_ok

        idp_ok = True
        idp_detail: dict[str, Any] = {}
        health_reader = _member(self.identity_provider, ("health",))
        if health_reader is not None:
            try:
                idp_ok, idp_detail = _read_idp_health(await health_reader())
            except Exception as exc:  # noqa: BLE001 - never break the readiness probe
                idp_ok = False
                logger.warning(
                    "identity_provider_health_failed", error_type=type(exc).__name__
                )
        degraded = degraded or not idp_ok
        # No issuer, client id, JWKS URL or exception text (section 8.4, CWE-200).
        dependencies["idp"] = {
            "status": "ok" if idp_ok else "degraded",
            **({"detail": idp_detail["detail"]} if "detail" in idp_detail else {}),
        }

        return {
            "status": "degraded" if degraded else "ok",
            "dependencies": dependencies,
        }

    # ---------------------------------------------------------- use-case I/O

    def _candidates(self, uow: UnitOfWork, **extra: Any) -> dict[str, Any]:
        """Collaborator pool a use case draws from, keyed by spelling it may declare.

        Use cases select from this pool by signature, which keeps wiring changes
        here instead of in eleven application-layer files. Nothing
        transaction-bound or driver-shaped is offered: no session, engine or
        client object is in the pool, so a use case cannot reach the ORM.
        """
        pool: dict[str, Any] = {
            "uow": uow,
            "unit_of_work": uow,
            "settings": self.settings,
            "engine": self.engine,
            "generation_engine": self.engine,
            "cache": self.cache,
            "cache_port": self.cache,
            "queue": self.queue,
            "queue_port": self.queue,
            "pdf_port": self.pdf_port,
            "pdf_generation_port": self.pdf_port,
            "notifier": self.notifier,
            "notification_port": self.notifier,
            "permissions": self.permissions,
            "perms": self.permissions,
            "permission_service": self.permissions,
            "source_registry": self.source_registry,
            "report_artifacts": self.report_artifacts,
            "report_artifact_repository": self.report_artifacts,
            "artifacts": self.report_artifacts,
            "notifications": self.notifications,
            "notification_repository": self.notifications,
            "idempotency_keys": self.idempotency_keys,
            "idempotency_keys_repository": self.idempotency_keys,
            "identity_provider": self.identity_provider,
            # Factories, not instances: both serializers are configured per report
            # document (columns, precision policy, artifact identity).
            "csv_serializer": self.csv_serializer,
            "xlsx_serializer": self.xlsx_serializer,
            "csv_serializer_factory": self.csv_serializer,
            "xlsx_serializer_factory": self.xlsx_serializer,
        }
        if self.audit_repo is not None:
            read_only: Any = _ReadOnlyAuditLogRepository(self.audit_repo)
            pool["audit_repo"] = read_only
            pool["audit_repository"] = read_only
            pool["audit_log_repository"] = read_only
        pool.update({key: value for key, value in extra.items() if value is not None})
        return pool

    def generate_report(self, uow: UnitOfWork) -> GenerateReportUseCase:
        return _construct(GenerateReportUseCase, **self._candidates(uow))

    def retrieve_report(self, uow: UnitOfWork) -> RetrieveReportUseCase:
        return _construct(RetrieveReportUseCase, **self._candidates(uow))

    def approve_report(self, uow: UnitOfWork) -> ApproveReportUseCase:
        return _construct(ApproveReportUseCase, **self._candidates(uow))

    def reject_report(self, uow: UnitOfWork) -> RejectReportUseCase:
        """Rejection is wired with a generator: rejecting starts a re-generation cycle."""
        return _construct(
            RejectReportUseCase,
            **self._candidates(
                uow,
                generate_use_case=self.generate_report(uow),
                generate_report_usecase=self.generate_report(uow),
                generator=self.generate_report(uow),
            ),
        )

    def annotate_report(self, uow: UnitOfWork) -> AnnotateReportUseCase:
        return _construct(AnnotateReportUseCase, **self._candidates(uow))

    def export_report(self, uow: UnitOfWork) -> ExportReportUseCase:
        return _construct(ExportReportUseCase, **self._candidates(uow))

    def manage_user(self, uow: UnitOfWork) -> ManageUserUseCase:
        return _construct(ManageUserUseCase, **self._candidates(uow))

    def configure_template(self, uow: UnitOfWork) -> ConfigureTemplateUseCase:
        return _construct(ConfigureTemplateUseCase, **self._candidates(uow))

    def schedule_report(self, uow: UnitOfWork) -> ScheduleReportUseCase:
        """A scheduled run is the same generation command a human would submit."""
        return _construct(
            ScheduleReportUseCase,
            **self._candidates(
                uow,
                generate_use_case=self.generate_report(uow),
                generate_report_usecase=self.generate_report(uow),
            ),
        )

    def query_audit_log(self, uow: UnitOfWork) -> QueryAuditLogUseCase:
        return _construct(QueryAuditLogUseCase, **self._candidates(uow))

    def manage_configuration(self, uow: UnitOfWork) -> ManageConfigurationUseCase:
        return _construct(ManageConfigurationUseCase, **self._candidates(uow))


def _resolve_notification_adapter() -> type:
    """Return the notification repository adapter class by tolerated spelling.

    Resolved lazily and by name so the composition root binds the port rather than
    one class name authored in a sibling module.
    """
    try:
        module = __import__(
            "app.infrastructure.db.repositories.notification_repository",
            fromlist=["*"],
        )
    except ImportError as exc:
        raise RuntimeError("notification repository adapter is unavailable") from exc
    for name in _NOTIFICATION_ADAPTERS:
        candidate = getattr(module, name, None)
        if isinstance(candidate, type):
            return candidate
    raise RuntimeError("notification repository adapter is unavailable")


def _readiness(probe_result: Any) -> bool:
    """Interpret an adapter health probe as a boolean readiness answer."""
    if isinstance(probe_result, bool):
        return probe_result
    reported = getattr(probe_result, "is_healthy", None)
    if isinstance(reported, bool):
        return reported
    return getattr(probe_result, "state", None) == "ok"


def _read_idp_health(health: Any) -> tuple[bool, dict[str, Any]]:
    """Project ``IdPHealth`` onto ``(can_serve_new_logins, bounded_detail)``."""
    if isinstance(health, IdPHealth):
        allows: Any = health.allows_new_logins
    else:
        allows = next(
            (
                getattr(health, name, None)
                for name in _ALLOWS_NEW_LOGINS_FIELDS
                if getattr(health, name, None) is not None
            ),
            True,
        )
    detail: dict[str, Any] = {}
    if not allows:
        age = next(
            (
                getattr(health, name, None)
                for name in _JWKS_AGE_FIELDS
                if getattr(health, name, None) is not None
            ),
            None,
        )
        detail["detail"] = (
            f"jwks_age_seconds={int(age)}"
            if isinstance(age, (int, float)) and not isinstance(age, bool)
            else "key_set_stale"
        )
    return bool(allows), detail


# ---------------------------------------------------------------------------
# Module-level container publication
# ---------------------------------------------------------------------------

def set_container(container: "AppContainer") -> None:
    """Publish the process container, disposing any container it replaces.

    Replacing a live container is a misconfiguration that would leak its pools,
    so the replaced one is asked to close rather than dropped. Raising instead
    would break the supported pattern of building a fresh app per test.
    """
    global _container
    previous = _container
    if previous is not None and previous is not container:
        logger.error("container_replaced_before_shutdown")
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        try:
            if running_loop is None:
                asyncio.run(previous.aclose())
            else:
                running_loop.create_task(previous.aclose())
        except Exception:  # noqa: BLE001 - replacement must not fail the new build
            logger.error("previous_container_close_failed", exc_info=True)
    _container = container


def get_container() -> AppContainer:
    """Return the published container; an unwired container is a deployment fault."""
    if _container is None:
        raise RuntimeError("application container not built")
    return _container


def reset_container() -> None:
    """Clear the published container (test isolation, post-shutdown cleanup)."""
    global _container
    _container = None


# ---------------------------------------------------------------------------
# Per-request dependencies
# ---------------------------------------------------------------------------

def uow_dep(
    container: "AppContainer" = Depends(get_container),
) -> Iterator[UnitOfWork]:
    """Yield exactly one unit of work per request.

    The context manager commits on a clean exit and rolls back on any exception,
    so the transaction boundary is one handler invocation and a session can never
    be shared across requests.
    """
    with container.uow_factory() as unit_of_work:
        yield unit_of_work


def principal_dep(request: Request) -> AuthenticatedPrincipal:
    """Return the middleware-stamped principal; raises 401 when none was stamped.

    There is deliberately no fallback to a header, query or body value: identity
    exists only after verification (CWE-807).
    """
    return current_principal(request)


def provide_rls_scope(request: Request) -> RlsScope:
    """Return the claim-derived row-level scope for repository predicates.

    Fails closed when the middleware stamped none; an absent scope must never read
    as "unrestricted" (CWE-863).
    """
    return current_rls_scope(request)


def provide_identity_provider(
    container: "AppContainer" = Depends(get_container),
) -> IdentityProviderPort:
    return container.identity_provider


def provide_report_artifact_repository(
    container: "AppContainer" = Depends(get_container),
) -> ReportArtifactRepository:
    return container.report_artifacts


def provide_notification_repository(
    container: "AppContainer" = Depends(get_container),
) -> NotificationRepository:
    return container.notifications


def provide_idempotency_keys(
    container: "AppContainer" = Depends(get_container),
) -> IdempotencyKeyRepository:
    return container.idempotency_keys


def provide_idempotency_store(
    container: "AppContainer" = Depends(get_container),
) -> Any:
    """The single reservation object the idempotency middleware depends on."""
    return container.idempotency_store


def get_source_registry(
    container: "AppContainer" = Depends(get_container),
) -> SourceRegistry:
    return container.source_registry


def get_permission_service(
    container: "AppContainer" = Depends(get_container),
) -> PermissionService:
    return container.permissions


def _use_case_provider(
    factory: Callable[..., Any],
) -> Callable[..., Any]:
    """Bind a container factory as a request-scoped FastAPI dependency."""

    def provider(
        container: "AppContainer" = Depends(get_container),
        uow: UnitOfWork = Depends(uow_dep),
    ) -> Any:
        return factory(container, uow)

    provider.__name__ = getattr(factory, "__name__", "use_case_provider")
    return provider


generate_report = _use_case_provider(AppContainer.generate_report)
retrieve_report = _use_case_provider(AppContainer.retrieve_report)
approve_report = _use_case_provider(AppContainer.approve_report)
reject_report = _use_case_provider(AppContainer.reject_report)
annotate_report = _use_case_provider(AppContainer.annotate_report)
export_report = _use_case_provider(AppContainer.export_report)
manage_user = _use_case_provider(AppContainer.manage_user)
configure_template = _use_case_provider(AppContainer.configure_template)
schedule_report = _use_case_provider(AppContainer.schedule_report)
query_audit_log = _use_case_provider(AppContainer.query_audit_log)
manage_configuration = _use_case_provider(AppContainer.manage_configuration)

ContainerDep = Annotated[AppContainer, Depends(get_container)]
UnitOfWorkDep = Annotated[UnitOfWork, Depends(uow_dep)]
PrincipalDep = Annotated[AuthenticatedPrincipal, Depends(principal_dep)]
RlsScopeDep = Annotated[RlsScope, Depends(provide_rls_scope)]
SourceRegistryDep = Annotated[SourceRegistry, Depends(get_source_registry)]
PermissionServiceDep = Annotated[PermissionService, Depends(get_permission_service)]
IdentityProviderDep = Annotated[IdentityProviderPort, Depends(provide_identity_provider)]
ReportArtifactRepositoryDep = Annotated[
    ReportArtifactRepository, Depends(provide_report_artifact_repository)
]
NotificationRepositoryDep = Annotated[
    NotificationRepository, Depends(provide_notification_repository)
]
IdempotencyKeysDep = Annotated[
    IdempotencyKeyRepository, Depends(provide_idempotency_keys)
]
IdempotencyStoreDep = Annotated[Any, Depends(provide_idempotency_store)]
GenerateReportDep = Annotated[GenerateReportUseCase, Depends(generate_report)]
RetrieveReportDep = Annotated[RetrieveReportUseCase, Depends(retrieve_report)]
ApproveReportDep = Annotated[ApproveReportUseCase, Depends(approve_report)]
RejectReportDep = Annotated[RejectReportUseCase, Depends(reject_report)]
AnnotateReportDep = Annotated[AnnotateReportUseCase, Depends(annotate_report)]
ExportReportDep = Annotated[ExportReportUseCase, Depends(export_report)]
ManageUserDep = Annotated[ManageUserUseCase, Depends(manage_user)]
ConfigureTemplateDep = Annotated[ConfigureTemplateUseCase, Depends(configure_template)]
ScheduleReportDep = Annotated[ScheduleReportUseCase, Depends(schedule_report)]
QueryAuditLogDep = Annotated[QueryAuditLogUseCase, Depends(query_audit_log)]
ManageConfigurationDep = Annotated[
    ManageConfigurationUseCase, Depends(manage_configuration)
]
