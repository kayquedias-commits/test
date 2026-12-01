"""Template configuration as append-only versioned records (capabilities #10/#24).

A template is the strategy descriptor the generation engine resolves at run time
(§8: "standardize reporting across entities"), so editing one is a
configuration-management act, not a row update: every save produces a **new
version row** and stamps the prior row's ``superseded_by`` pointer (§2.5
immutability, §9 config-as-data). Reports generated earlier keep resolving the
version recorded on them, byte-for-byte.

Application layer (Dependency Rule, §3.1): depends only on ports
(``UnitOfWork``, ``CachePort``), the ``PermissionService``, the ``ReportTemplate``
aggregate and the framework-free pagination helper. No HTTP, ORM or Redis type
crosses inward; ``ReportTemplate.validate()`` stays the single invariant gate, so
this file never re-implements the dimension/operator allowlist or the precision
bounds and never bypasses them.

Three invariants are load-bearing here:

* Validate-before-persist. A rejected edit must leave the table untouched, so the
  candidate aggregate is constructed and validated *before* ``add_version`` runs
  (``supersede_with`` validates its own candidate before stamping the chain).
* One UoW transaction per mutation, containing the version write, the chain stamp
  and the audit-outbox row. The immutable store is reached only by the flush
  worker, so an audit-store outage cannot roll back committed configuration.
* Commit-before-evict. Evicting inside the transaction would let a concurrent
  reader miss the cache, re-read the *old* committed row and re-populate it — the
  write-through ordering below makes a stale strategy descriptor impossible.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import typing
import uuid
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.application.ports.cache_port import CacheKeys, CachePort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.domain.entities.audit_log_entry import (
    AuditAction,
    AuditEventType,
    AuditLogEntry,
    AuditOutcome,
)
from app.domain.entities.report_template import (
    FilterSchema,
    FormattingConfig,
    ReportTemplate,
    ScheduleConfig,
    TemplateValidationError,
)
from app.domain.errors import DomainError, InsufficientPermissionError

# ARCH-DEBT: upward reference (application -> interface). Acceptable only while
# interface/pagination.py stays stdlib-only; relocate Page/clamp_limit to
# app/shared/ so a boundary check cannot flag this edge silently.
from app.interface.pagination import (
    Page,
    clamp_limit,
    clamp_offset,
    decode_cursor,
    encode_cursor,
)

__all__ = [
    "ConfigureTemplateUseCase",
    "Principal",
    "TemplateData",
    "TemplatePatchData",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action/resource strings from the Permission enum; the free-form label
# "manage_templates" is outside ACTION_VOCABULARY and would deny every caller.
MANAGE_ACTION = "template.manage"
VIEW_ACTION = "template.view"
TEMPLATE_RESOURCE = "template"

# §7.1 template-tier TTL. The list page is keyed as one configuration entry so a
# create or patch invalidates the whole bounded collection in one eviction.
_TEMPLATE_TTL_SECONDS = 3600
_LIST_CACHE_KEY = "templates.list"

# Same alphabet the template router admits; checked before a value reaches a cache
# key or an audit resource_id, since CacheKeys cannot defend against raw text.
_TEMPLATE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,35}")
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Wire contract cap for ``TemplateDTO.name``; the aggregate tolerates 256 and the
# persistence column is wider, so a longer name would validate at create and fail
# at projection. Enforced here because it is the published API bound.
_NAME_MAX = 200

# Wire ceiling for the ``superseded_by`` identifier; the composite chain pointer is
# "<template_id>:v<n>", which a UUID identity cannot fit inside.
_WIRE_ID_MAX = 36

# Audit jurisdiction column ceiling.
_JURISDICTION_MAX = 10

# Unbounded patches would grow a version chain forever (CWE-400): every patch is an
# INSERT plus a stamp, and ``get_current``/history traversal cost grows with it.
_MAX_VERSIONS_PER_TEMPLATE = 1000

# Candidate container names for the aggregate's filter-schema collection.
_SCHEMA_CONTAINER_NAMES: tuple[str, ...] = (
    "fields",
    "dimensions",
    "filters",
    "items",
    "elements",
    "criteria",
)
_MATERIALIZE_MAX_DEPTH = 6

# Sequence origins a value-object annotation may declare for a collection field.
_SEQUENCE_ORIGINS: tuple[type, ...] = (tuple, list, frozenset, set, Sequence)

# Command keys the published contract carries; anything else is refused rather than
# merged, so an unexpected key cannot silently reach the supersede payload.
_COMMAND_KEYS: frozenset[str] = frozenset(
    {"name", "report_type", "filter_schema", "formatting", "schedule"}
)

_DENIED_MESSAGE = "Not authorized to access report templates."

@dataclass(frozen=True, slots=True)
class Principal:
    """Minimal actor identity a template operation is performed by.

    Mirrors the generation use case's principal shape without importing it (that
    module sits outside this file's import contract); ``from_value`` accepts any
    object exposing ``user_id``/``subject`` so adapter principals need no mapping
    layer. Authorization is *not* decided from these fields — it is re-derived from
    the persisted ``User`` row, which is what stops a forged role claim mattering.
    """

    user_id: str
    roles: tuple[str, ...] = ()
    jurisdiction: str | None = None
    mfa_verified: bool = False

    @classmethod
    def from_value(cls, value: Any) -> "Principal":
        """Coerce a principal object, a bare identifier, or ``None`` to a ``Principal``."""
        if isinstance(value, Principal):
            return value
        if isinstance(value, str):
            return cls(user_id=value)
        if isinstance(value, Mapping):
            return cls(
                user_id=str(value.get("user_id") or value.get("subject") or ""),
                roles=tuple(value.get("roles") or ()),
                jurisdiction=value.get("jurisdiction"),
                mfa_verified=bool(value.get("mfa_verified", False)),
            )
        user_id = getattr(value, "user_id", None) or getattr(value, "subject", None)
        return cls(
            user_id="" if user_id is None else str(user_id),
            roles=tuple(getattr(value, "roles", ()) or ()),
            jurisdiction=getattr(value, "jurisdiction", None),
            mfa_verified=bool(getattr(value, "mfa_verified", False)),
        )

@dataclass(frozen=True, slots=True)
class TemplateData:
    """Create command: one governed parameter preset at version 1.

    ``filter_schema`` stays a tuple (immutable at the DTO boundary) and
    ``formatting`` is never mutated — the aggregate validates the values it is
    handed, so this DTO is a command carrier, not a second validator.
    """

    name: str
    report_type: str
    filter_schema: tuple = ()
    formatting: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    schedule: Mapping[str, Any] | None = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "TemplateData":
        """Build the command from an adapter payload; shape checks stay in the aggregate."""
        if not isinstance(payload, Mapping):
            raise _invalid("Template payload must be a mapping.", field="body")
        _reject_unknown_keys(payload, _COMMAND_KEYS)
        return cls(
            name=payload.get("name", ""),
            report_type=payload.get("report_type", ""),
            filter_schema=_as_sequence(payload.get("filter_schema", ())),
            formatting=dict(payload.get("formatting") or {}),
            schedule=(
                None
                if payload.get("schedule") is None
                else dict(payload["schedule"])
            ),
        )

    def to_payload(self) -> dict[str, Any]:
        """Supersede-keyed payload for the aggregate's edit primitive."""
        return {
            "name": self.name,
            "report_type": self.report_type,
            "filter_schema": build_filter_schema(self.filter_schema),
            "formatting": build_formatting(self.formatting),
            "schedule": build_schedule(self.schedule),
        }

@dataclass(frozen=True, slots=True)
class TemplatePatchData:
    """Merge-patch command: ``None`` means unchanged, an empty sequence means reset."""

    name: str | None = None
    report_type: str | None = None
    filter_schema: tuple | None = None
    formatting: Mapping[str, Any] | None = None
    schedule: Mapping[str, Any] | None = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "TemplatePatchData":
        """Build the patch from an adapter payload, preserving absent-vs-empty."""
        if not isinstance(payload, Mapping):
            raise _invalid("Template payload must be a mapping.", field="body")
        _reject_unknown_keys(payload, _COMMAND_KEYS)
        if not _COMMAND_KEYS.intersection(payload):
            raise _invalid("Template patch is empty.", field="body")
        return cls(
            name=payload.get("name"),
            report_type=payload.get("report_type"),
            filter_schema=(
                None
                if payload.get("filter_schema") is None
                else _as_sequence(payload["filter_schema"])
            ),
            formatting=(
                None
                if payload.get("formatting") is None
                else dict(payload["formatting"])
            ),
            schedule=(
                None
                if payload.get("schedule") is None
                else dict(payload["schedule"])
            ),
        )

    def to_payload(self) -> dict[str, Any]:
        """Present-keys-only payload; absent keys inherit the prior version's value."""
        payload: dict[str, Any] = {}
        if self.name is not None:
            payload["name"] = self.name
        if self.report_type is not None:
            payload["report_type"] = self.report_type
        if self.filter_schema is not None:
            payload["filter_schema"] = build_filter_schema(self.filter_schema)
        if self.formatting is not None:
            payload["formatting"] = build_formatting(self.formatting)
        if self.schedule is not None:
            payload["schedule"] = build_schedule(self.schedule)
        return payload

class _NoUsers:
    """Null user repository for unit-of-work bindings that expose no users scope."""

    def get(self, user_id: str) -> None:
        """Always unresolved, which every caller here treats as a denial."""
        return None

class ConfigureTemplateUseCase:
    """Create, version, read and list report-template configuration records."""

    def __init__(
        self,
        uow: UnitOfWork | Callable[[], UnitOfWork],
        perms: PermissionService,
        cache: CachePort,
    ) -> None:
        """Accept a unit-of-work instance or a factory producing one.

        The factory form is what production wiring supplies: each mutation gets its
        own short transaction and cache eviction happens strictly outside it, which
        is what makes the commit-before-evict ordering real rather than aspirational.
        An injected instance joins the caller's transaction instead.
        """
        self._uow: Any = uow
        self._uow_factory: Callable[[], UnitOfWork] | None = (
            uow if callable(uow) else None
        )
        self._perms = perms
        self._cache = cache

    # -- writes ---------------------------------------------------------------

    def create(
        self,
        data: TemplateData | Mapping[str, Any] | None = None,
        actor: Principal | Any | None = None,
        *,
        payload: Mapping[str, Any] | None = None,
        actor_id: str | None = None,
        correlation_id: str | None = None,
    ) -> Mapping[str, Any]:
        """Persist a new template at version 1 as an admin or approver.

        Args:
            data: Template command, or its raw adapter payload (``payload=`` is the
                adapter's keyword spelling of the same argument).
            actor: Authenticated principal; ``actor_id=`` is the adapter spelling.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The persisted record in the template wire shape.

        Raises:
            InsufficientPermissionError: Missing template scope or unresolvable actor.
            DomainError: ``TEMPLATE_INVALID`` when the aggregate rejects the
                configuration (nothing is persisted), or ``TEMPLATE_NAME_CONFLICT``
                when a current template already carries the name.
        """
        command = self._as_command(data, payload)
        who = self._actor_id(actor, actor_id)
        correlation = self._correlation_id(correlation_id)

        with self._tx() as uow:
            actor_user = self._authorize(uow, who, MANAGE_ACTION)
            self._assert_name_available(uow, command.name, exclude_template_id=None)

            template = ReportTemplate(
                template_id=str(uuid.uuid4()),
                name=command.name,
                description="",
                report_type=command.report_type,
                filter_schema=build_filter_schema(command.filter_schema),
                formatting=build_formatting(command.formatting),
                schedule=build_schedule(command.schedule),
                version=1,
                superseded_by=None,
                created_by=who,
                created_at_utc=datetime.now(_UTC),
                updated_at_utc=datetime.now(_UTC),
                active=True,
            )
            # The authoritative gate runs before any write: an invalid precision or an
            # unknown filter dimension must not reach the INSERT.
            template.validate()

            persisted = uow.templates.add_version(template, who)
            uow.write_audit_outbox(
                self._audit_entry(
                    action=AuditAction.TEMPLATE_CREATE,
                    actor_id=who,
                    template_id=persisted.template_id,
                    correlation=correlation,
                    jurisdiction=getattr(actor_user, "jurisdiction", None),
                    payload={
                        "template_id": persisted.template_id,
                        "version": persisted.version,
                    },
                )
            )
            uow.commit()

        # Outside the transaction: committed data is what the next reader re-caches.
        self._cache.evict(_list_key())
        return self._record(persisted)

    def patch(
        self,
        template_id: str,
        data: TemplatePatchData | Mapping[str, Any] | None = None,
        actor: Principal | Any | None = None,
        *,
        payload: Mapping[str, Any] | None = None,
        actor_id: str | None = None,
        correlation_id: str | None = None,
    ) -> Mapping[str, Any]:
        """Supersede the current version with a new one; the prior row is never mutated.

        Returns:
            The new version's record; the prior row keeps its original bytes so a
            report generated from it re-resolves identically.

        Raises:
            InsufficientPermissionError: Missing scope, unknown actor, or a template
                outside the actor's jurisdiction — all three indistinguishable.
            DomainError: ``TEMPLATE_NOT_FOUND`` (unknown id), ``TEMPLATE_INVALID``
                (aggregate rejected the merged candidate), ``TEMPLATE_NAME_CONFLICT``,
                ``TEMPLATE_VERSION_LIMIT``, or ``TEMPLATE_CONCURRENT_EDIT`` when the
                single-current-version index rejects a losing writer.
        """
        patch_data = self._as_patch(data, payload)
        who = self._actor_id(actor, actor_id)
        correlation = self._correlation_id(correlation_id)
        checked_id = self._checked_id(template_id)

        with self._tx() as uow:
            actor_user = self._authorize(uow, who, MANAGE_ACTION)
            current = uow.templates.get(checked_id)
            self._assert_template_in_scope(actor_user, current, MANAGE_ACTION)

            if current.version >= _MAX_VERSIONS_PER_TEMPLATE:
                raise DomainError(
                    "Template has reached the maximum number of versions.",
                    "TEMPLATE_VERSION_LIMIT",
                    {
                        "template_id": checked_id,
                        "version": current.version,
                        "max_versions": _MAX_VERSIONS_PER_TEMPLATE,
                    },
                )

            candidate_payload = patch_data.to_payload()
            new_name = candidate_payload.get("name")
            if isinstance(new_name, str) and new_name != current.name:
                self._assert_name_available(uow, new_name, exclude_template_id=checked_id)

            # Aggregate-root write: validates the merged candidate *before* stamping
            # this row's superseded_by, so a rejected edit leaves it fully active.
            candidate = current.supersede_with(candidate_payload, changed_by=who)
            persisted = uow.templates.add_version(candidate, who)

            uow.write_audit_outbox(
                self._audit_entry(
                    action=AuditAction.TEMPLATE_UPDATE,
                    actor_id=who,
                    template_id=persisted.template_id,
                    correlation=correlation,
                    jurisdiction=getattr(actor_user, "jurisdiction", None),
                    payload={
                        "template_id": persisted.template_id,
                        "version": persisted.version,
                        "old_version": current.version,
                        "new_version": persisted.version,
                    },
                )
            )
            uow.commit()

        # Both key patterns, unconditionally, before returning: a stale definition or
        # a stale list page would equally feed the engine the wrong strategy.
        self._cache.evict(_snapshot_key(checked_id))
        self._cache.evict(_list_key())
        return self._record(persisted)

    # -- reads ----------------------------------------------------------------

    def get_template(
        self,
        template_id: str,
        actor_id: str | None = None,
        *,
        actor: Principal | Any | None = None,
    ) -> Mapping[str, Any]:
        """Return the current version of one template, cache-first.

        A cache hit is parsed, never executed, and a malformed payload falls through
        to the database; a degraded backend reads through and does *not* write back,
        so recovery from a cache outage does not become a warming stampede.
        """
        who = self._actor_id(actor, actor_id)
        checked_id = self._checked_id(template_id)
        key = _snapshot_key(checked_id)

        cached = self._cache.get(key)
        if cached is not None:
            hit = _decode_record(cached)
            if hit is not None:
                return hit

        with self._tx() as uow:
            actor_user = self._authorize(uow, who, VIEW_ACTION)
            template = uow.templates.get(checked_id)
            self._assert_template_in_scope(actor_user, template, VIEW_ACTION)
            record = self._record(template)

        if self._cache.degraded:
            logger.warning(
                "template cache degraded; serving database read",
                extra={"template_id": checked_id},
            )
            return record
        self._cache.set(
            key,
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            _TEMPLATE_TTL_SECONDS,
        )
        return record

    def get(
        self,
        template_id: str,
        actor: Principal | Any | None = None,
        *,
        actor_id: str | None = None,
    ) -> Mapping[str, Any]:
        """Spec-named alias of :meth:`get_template`."""
        return self.get_template(template_id, actor_id=actor_id, actor=actor)

    def list_templates(
        self,
        *,
        report_type: str | Enum | None = None,
        enabled: bool | None = None,
        include_superseded: bool = False,
        cursor: Mapping[str, Any] | str | None = None,
        limit: int | None = 50,
        actor_id: str | None = None,
        actor: Principal | Any | None = None,
    ) -> Page[Mapping[str, Any]]:
        """One bounded page of current template versions.

        ``include_superseded`` is accepted and never widens the result for any
        principal: the repository port lists current versions only, so history is not
        readable through this path and no scope can make it so. ``report_type`` and
        ``enabled`` narrow the fetched page in memory — at most ``limit`` aggregates
        are materialized either way, each from a single row, so no extra query runs.
        """
        who = self._actor_id(actor, actor_id)
        page_size = clamp_limit(limit)
        offset = clamp_offset(self._offset_from_cursor(cursor))

        with self._tx() as uow:
            self._authorize(uow, who, VIEW_ACTION)
            page = uow.templates.list_page(str(offset), page_size)
            rows = list(getattr(page, "items", ()) or ())
            has_more = bool(getattr(page, "has_more", False))

        wanted_type = report_type.value if isinstance(report_type, Enum) else report_type
        items = [
            self._record(template)
            for template in rows
            if self._matches(template, wanted_type, enabled)
        ]
        next_offset = offset + len(rows)
        return Page(
            items=items,
            next_cursor=encode_cursor({"offset": next_offset}) if has_more else None,
            has_more=has_more,
        )

    def list(
        self,
        actor: Principal | Any | None = None,
        cursor: Mapping[str, Any] | str | None = None,
        limit: int | None = 50,
        *,
        report_type: str | Enum | None = None,
        enabled: bool | None = None,
        include_superseded: bool = False,
        actor_id: str | None = None,
    ) -> Page[Mapping[str, Any]]:
        """Spec-named alias of :meth:`list_templates`."""
        return self.list_templates(
            report_type=report_type,
            enabled=enabled,
            include_superseded=include_superseded,
            cursor=cursor,
            limit=limit,
            actor_id=actor_id,
            actor=actor,
        )

    # -- authorization --------------------------------------------------------

    def _authorize(self, uow: Any, actor_id: str, action: str) -> Any:
        """Resolve the persisted user and gate ``action`` before any template state."""
        actor_user = self._uow_users(uow).get(actor_id) if actor_id else None
        if (
            actor_user is None
            or self._perms.can(actor_user, action, TEMPLATE_RESOURCE) is not True
        ):
            raise self._denied(action)
        return actor_user

    @staticmethod
    def _assert_template_in_scope(
        actor_user: Any, template: ReportTemplate, action: str
    ) -> None:
        """Deny an out-of-jurisdiction template exactly as a missing scope would."""
        user_jurisdiction = getattr(actor_user, "jurisdiction", None)
        template_jurisdiction = getattr(template, "jurisdiction", None) or getattr(
            getattr(template, "schedule", None), "jurisdiction", None
        )
        if (
            isinstance(user_jurisdiction, str)
            and user_jurisdiction.strip()
            and isinstance(template_jurisdiction, str)
            and template_jurisdiction.strip()
            and user_jurisdiction.strip().casefold()
            != template_jurisdiction.strip().casefold()
        ):
            raise ConfigureTemplateUseCase._denied(action)

    @staticmethod
    def _denied(action: str) -> InsufficientPermissionError:
        """One indistinguishable denial for missing scope, unknown actor, foreign scope."""
        return InsufficientPermissionError(
            _DENIED_MESSAGE,
            {"action": action, "resource": TEMPLATE_RESOURCE},
        )

    @staticmethod
    def _assert_name_available(
        uow: Any, name: str, exclude_template_id: str | None
    ) -> None:
        """Reject a name a current template already carries; the index is the backstop."""
        ConfigureTemplateUseCase._assert_name_shape(name)
        try:
            existing = uow.templates.get_current(name)
        except TemplateValidationError as exc:
            if exc.code != "TEMPLATE_NOT_FOUND":
                raise
            return
        if existing is None:
            return
        if exclude_template_id is None or existing.template_id != exclude_template_id:
            raise DomainError(
                "A template with that name already exists.",
                "TEMPLATE_NAME_CONFLICT",
                {"name": name, "template_id": existing.template_id},
            )

    @staticmethod
    def _assert_name_shape(name: Any) -> None:
        """Enforce the published name bounds; the aggregate permits a wider range."""
        if type(name) is not str or not name.strip() or len(name) > _NAME_MAX:
            raise _invalid(
                "Template name must be between 1 and 200 characters.",
                field="name",
                max_length=_NAME_MAX,
            )

    # -- records --------------------------------------------------------------

    def _record(self, template: ReportTemplate) -> dict[str, Any]:
        """Project the aggregate onto the template wire shape (single mapping source).

        The adapter's DTO filter accepts mappings and a cache value must be JSON, so
        one aggregate->wire projection lives here and is reused by reads and writes.
        """
        schedule = getattr(template, "schedule", None)
        pointer = getattr(template, "superseded_by", None)
        return {
            "template_id": str(template.template_id),
            "name": template.name,
            "report_type": template.report_type,
            "filter_schema": _filter_schema_payload(template.filter_schema),
            "formatting": _formatting_payload(template.formatting),
            "schedule": None if schedule is None else _schedule_payload(schedule),
            "version": template.version,
            # The composite chain pointer ("<id>:v<n>") exceeds the wire identifier
            # ceiling; current rows carry no pointer and history is not served here.
            "superseded_by": pointer
            if isinstance(pointer, str) and len(pointer) <= _WIRE_ID_MAX
            else None,
            "created_by": str(template.created_by),
            "created_at_utc": _iso(template.created_at_utc),
            "updated_at_utc": _iso(template.updated_at_utc),
        }

    @staticmethod
    def _matches(template: ReportTemplate, report_type: Any, enabled: bool | None) -> bool:
        """Whether a loaded template satisfies the listing's optional narrowing."""
        if report_type is not None and str(template.report_type) != str(report_type):
            return False
        if enabled is None:
            return True
        schedule = getattr(template, "schedule", None)
        return bool(getattr(schedule, "enabled", False)) is bool(enabled)

    def _audit_entry(
        self,
        *,
        action: AuditAction,
        actor_id: str,
        template_id: str,
        correlation: str,
        jurisdiction: Any,
        payload: Mapping[str, Any],
    ) -> AuditLogEntry:
        """Build one outbox-bound audit row; the flusher binds it to the hash chain."""
        return AuditLogEntry(
            # SECURITY_EVENT is the only published-language member that is neither a
            # report-lifecycle nor a role/calendar event; template governance edits are
            # identified precisely by their action and resource_id instead.
            event_type=AuditEventType.SECURITY_EVENT,
            actor_id=actor_id,
            resource_id=str(template_id),
            action=action,
            timestamp_utc=datetime.now(_UTC),
            correlation_id=correlation,
            outcome=AuditOutcome.SUCCESS,
            payload=dict(payload),
            prev_hash=None,
            jurisdiction=jurisdiction
            if isinstance(jurisdiction, str) and len(jurisdiction) <= _JURISDICTION_MAX
            else None,
            request_id=None,
        )

    # -- helpers --------------------------------------------------------------

    def _tx(self) -> AbstractContextManager[Any]:
        """One short transaction: a fresh unit of work from a factory, else the injected one."""
        return self._uow_factory() if self._uow_factory is not None else self._uow

    @staticmethod
    def _uow_users(uow: Any) -> Any:
        """The user repository, or a null object when the bound unit of work has none."""
        return getattr(uow, "users", None) or _NoUsers()

    @staticmethod
    def _as_command(
        data: TemplateData | Mapping[str, Any] | None, payload: Mapping[str, Any] | None
    ) -> TemplateData:
        """Accept the spec form (``data``) or the adapter form (``payload``)."""
        source: Any = data if data is not None else payload
        if source is None:
            raise _invalid("A template payload is required.", field="body")
        if isinstance(source, TemplateData):
            return source
        return TemplateData.from_payload(source)

    @staticmethod
    def _as_patch(
        data: TemplatePatchData | Mapping[str, Any] | None,
        payload: Mapping[str, Any] | None,
    ) -> TemplatePatchData:
        """Accept the spec form (``data``) or the adapter form (``payload``)."""
        source: Any = data if data is not None else payload
        if source is None:
            raise _invalid("A template patch payload is required.", field="body")
        if isinstance(source, TemplatePatchData):
            return source
        return TemplatePatchData.from_payload(source)

    @staticmethod
    def _actor_id(actor: Any, actor_id: str | None) -> str:
        """Resolve the acting identifier from either calling convention."""
        if actor_id is not None:
            return str(actor_id)
        return Principal.from_value(actor).user_id

    @staticmethod
    def _checked_id(template_id: Any) -> str:
        """Refuse a malformed identifier exactly as an absent one would be refused."""
        if type(template_id) is not str or _TEMPLATE_ID_RE.fullmatch(template_id) is None:
            raise DomainError("Template was not found.", "TEMPLATE_NOT_FOUND", {})
        return template_id

    @staticmethod
    def _offset_from_cursor(cursor: Mapping[str, Any] | str | None) -> int:
        """Extract the bounded-set offset; only the ``offset`` key is trusted."""
        if cursor is None:
            return 0
        if isinstance(cursor, Mapping):
            return _as_offset(cursor.get("offset", 0))
        if type(cursor) is str:
            try:
                decoded = decode_cursor(cursor)
            except ValueError:
                raise _invalid("Listing cursor is not valid.", field="cursor") from None
            return _as_offset(decoded.get("offset", 0))
        return _as_offset(cursor)

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

def _invalid(message: str, **context: Any) -> TemplateValidationError:
    """Raise-side helper so every local rejection uses the aggregate's own code."""
    return TemplateValidationError(message, "TEMPLATE_INVALID", context)

def _reject_unknown_keys(payload: Mapping[str, Any], allowed: frozenset[str]) -> None:
    """Refuse command keys outside the published contract (CWE-915 mass assignment)."""
    unknown = sorted({str(key) for key in payload} - set(allowed))
    if unknown:
        raise _invalid("Template payload contains unsupported fields.", field=unknown[0])

def _as_sequence(value: Any) -> tuple:
    """Normalize a payload sequence to a tuple; a mapping stays a one-element tuple."""
    if value is None:
        return ()
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(value)
    if isinstance(value, Mapping):
        return (value,)
    raise _invalid("Field must be a list.", field="filter_schema")

def _as_offset(value: Any) -> int:
    """Coerce a decoded cursor offset to a non-negative int, refusing garbage."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise _invalid("Listing cursor is not valid.", field="cursor")
    try:
        offset = int(value)
    except (TypeError, ValueError):
        raise _invalid("Listing cursor is not valid.", field="cursor") from None
    if offset < 0:
        raise _invalid("Listing cursor is not valid.", field="cursor")
    return offset

def build_filter_schema(value: Any) -> Any:
    """Materialize the aggregate's filter schema from wire structure, or refuse it.

    The container attribute and its element type are read off ``FilterSchema``'s own
    field declarations, so no guess about the aggregate's internal shape is baked in;
    a structure that does not resolve is a domain error, never a partial schema.
    """
    if isinstance(value, FilterSchema):
        return value
    items: list[Any] = (
        []
        if value is None
        else list(value)
        if isinstance(value, (tuple, list))
        else [value]
    )
    container = _schema_container_field()
    if container is not None:
        element_cls = _element_type(_field_hints(FilterSchema).get(container))
        try:
            return FilterSchema(
                **{container: tuple(_materialize(element_cls, item) for item in items)}
            )
        except TemplateValidationError:
            raise
        except TypeError:
            # The heuristic named a container the aggregate does not accept; fall
            # through to whole-object materialization, which uses its real fields.
            pass
    return _materialize(FilterSchema, {} if value is None else value)

def build_formatting(value: Any) -> Any:
    """Materialize the aggregate's formatting config from wire structure, or refuse it."""
    if isinstance(value, FormattingConfig):
        return value
    return _materialize(FormattingConfig, {} if value is None else value)

def build_schedule(value: Mapping[str, Any] | None) -> ScheduleConfig | None:
    """Materialize the schedule value object; its own constructor is the validator."""
    if value is None:
        return None
    if isinstance(value, ScheduleConfig):
        return value
    if not isinstance(value, Mapping):
        raise _invalid("Schedule must be a mapping.", field="schedule")
    try:
        return ScheduleConfig(
            cron=value.get("cron"),
            enabled=bool(value.get("enabled", True)),
            jurisdiction=value.get("jurisdiction"),
            timezone=value.get("timezone", "UTC") or "UTC",
            last_run_at_utc=_aware(value.get("last_run_at") or value.get("last_run_at_utc")),
            next_run_at_utc=_aware(
                value.get("next_run_at") or value.get("next_run_at_utc")
            ),
            last_outcome=value.get("last_outcome") or "idle",
        )
    except DomainError:
        raise
    except Exception as exc:
        raise _invalid(
            "Schedule configuration is not valid.",
            field="schedule",
            reason=type(exc).__name__,
        ) from None

def _schema_container_field() -> str | None:
    """Declared name of ``FilterSchema``'s field collection, if it declares one."""
    hints = _field_hints(FilterSchema)
    declared = {field.name for field in dataclasses.fields(FilterSchema)}
    for name in _SCHEMA_CONTAINER_NAMES:
        if name in declared and (
            _is_sequence_annotation(hints.get(name)) or name not in hints
        ):
            return name
    for name in sorted(declared):
        if _is_sequence_annotation(hints.get(name)):
            return name
    return None

def _is_sequence_annotation(annotation: Any) -> bool:
    """Whether an annotation's origin is a sequence type (a mapping does not count)."""
    return typing.get_origin(annotation) in _SEQUENCE_ORIGINS

def _materialize(cls: type, value: Any, depth: int = 0) -> Any:
    """Rebuild a frozen value object from wire structure using its own field names.

    Field allowlisting is the whole policy: a key the aggregate does not declare is a
    domain error, never a silently-dropped hint, and a structure that cannot be
    resolved is refused as ``TEMPLATE_INVALID`` rather than coerced — so this helper
    can neither weaken nor duplicate the aggregate's invariants.
    """
    if depth > _MATERIALIZE_MAX_DEPTH:
        raise _invalid("Template configuration is nested too deeply.", field="config")
    if not dataclasses.is_dataclass(cls):
        # Annotations resolve to primitives (int/str/Decimal/Enum) as often as to
        # value objects; only a dataclass target needs structural reconstruction.
        return value
    if isinstance(value, cls):
        return value
    if isinstance(value, Mapping):
        declared = {field.name for field in dataclasses.fields(cls)}
        unknown = sorted({str(key) for key in value} - declared)
        if unknown:
            raise _invalid(
                "Template configuration contains unknown fields.", field=unknown[0]
            )
        hints = _field_hints(cls)
        kwargs = {
            key: _materialize(_element_type(hints.get(key)), item, depth + 1)
            for key, item in value.items()
        }
        try:
            return cls(**kwargs)
        except DomainError:
            raise
        except Exception as exc:
            raise _invalid(
                "Template configuration is not valid.",
                field="config",
                reason=type(exc).__name__,
            ) from None
    if isinstance(value, (tuple, list, frozenset, set)):
        return tuple(_materialize(cls, item, depth + 1) for item in value)
    raise _invalid("Template configuration contains an unsupported value.", field="config")

def _field_hints(cls: type) -> Mapping[str, Any]:
    """Resolved annotations for a dataclass, or empty when they cannot be resolved."""
    try:
        return typing.get_type_hints(cls)
    except Exception:
        return {}

def _element_type(annotation: Any) -> type:
    """Innermost value-object element of an annotation, or ``object`` when there is none.

    ``object`` makes :func:`_materialize` a pass-through, which is the correct
    behaviour for primitives, enums and unresolvable annotations.
    """
    if annotation is None:
        return object
    for arg in typing.get_args(annotation):
        if arg is type(None):
            continue
        inner = [item for item in typing.get_args(arg) if item is not type(None)]
        candidate = inner[0] if inner else arg
        if dataclasses.is_dataclass(candidate) and isinstance(candidate, type):
            return candidate
    if dataclasses.is_dataclass(annotation) and isinstance(annotation, type):
        return annotation
    return object

def _schema_fields(schema: Any) -> tuple:
    """The schema's field descriptors, whichever container name the aggregate uses."""
    if schema is None:
        return ()
    for name in _SCHEMA_CONTAINER_NAMES:
        container = getattr(schema, name, None)
        if isinstance(container, (tuple, list)):
            return tuple(container)
    # Fall back to identity-by-content: a container of descriptors, under any name.
    for _, container in _instance_attrs(schema):
        if isinstance(container, (tuple, list)) and all(
            hasattr(item, "dimension") for item in container
        ):
            return tuple(container)
    return ()

def _instance_attrs(value: Any) -> tuple[tuple[str, Any], ...]:
    """Instance attribute pairs, or empty for slots objects without a ``__dict__``."""
    namespace = getattr(value, "__dict__", None)
    return tuple(namespace.items()) if isinstance(namespace, dict) else ()

def _filter_schema_payload(schema: Any) -> list[dict[str, Any]]:
    """Project the filter schema onto the wire shape, dimension-sorted."""
    payload: list[dict[str, Any]] = []
    for field_descriptor in _schema_fields(schema):
        dimension = str(getattr(field_descriptor, "dimension", ""))
        field_type = getattr(field_descriptor, "field_type", None)
        if field_type is None:
            operator = str(getattr(field_descriptor, "op", "") or "")
            field_type = (
                "account_range"
                if dimension == "account_range" or operator == "range"
                else "multi_select"
                if operator == "in"
                else "text"
            )
        defaults = getattr(field_descriptor, "default_values", None)
        payload.append(
            {
                "dimension": dimension,
                "field_type": str(field_type),
                "required": bool(getattr(field_descriptor, "required", False)),
                "default_values": (
                    None if defaults is None else [_render(item) for item in defaults]
                ),
            }
        )
    payload.sort(key=lambda item: item["dimension"])
    return payload

def _formatting_payload(config: Any) -> dict[str, Any]:
    """Project formatting onto the wire shape, canonicalizing rounding tokens."""
    columns = getattr(config, "column_defaults", None) or ()
    charts = getattr(config, "chart_directives", None) or ()
    return {
        "negative_convention": str(getattr(config, "negative_convention", "parentheses")),
        "column_defaults": [
            {
                "key": str(getattr(column, "key", "")),
                "visible": bool(getattr(column, "visible", True)),
                "width_px": int(getattr(column, "width_px", 120)),
            }
            for column in columns
        ],
        "chart_directives": [
            {
                "chart_type": str(getattr(chart, "chart_type", "none")),
                "section_key": str(getattr(chart, "section_key", "")),
            }
            for chart in charts
        ],
        "currency_dp": int(getattr(config, "currency_dp", 2)),
        "rate_dp": int(getattr(config, "rate_dp", 4)),
        "rounding": _rounding_token(getattr(config, "rounding", "half_even")),
    }

def _schedule_payload(schedule: ScheduleConfig) -> dict[str, Any]:
    """Project a schedule onto the wire shape; timestamps stay ISO-8601 UTC."""
    return {
        "cron": str(schedule.cron),
        "enabled": bool(schedule.enabled),
        "last_run_at": _iso(getattr(schedule, "last_run_at_utc", None)),
        "next_run_at": _iso(getattr(schedule, "next_run_at_utc", None)),
    }

def _rounding_token(value: Any) -> str:
    """Map a decimal rounding name onto the published wire token."""
    token = str(value)
    if token.startswith("ROUND_"):
        token = token[len("ROUND_"):].lower()
    # The wire vocabulary has no floor/ceiling spelling; both degrade to "down",
    # the nearest published token, rather than emitting a value the DTO rejects.
    return "down" if token in ("floor", "ceiling") else token

def _render(value: Any) -> str:
    """Render one default value deterministically; decimals never use exponent form."""
    if isinstance(value, datetime):
        return _iso(value)
    if hasattr(value, "as_tuple"):
        return format(value, "f")
    return str(value)

def _iso(value: Any) -> str | None:
    """ISO-8601 with an explicit UTC offset; naive stored timestamps are UTC by contract."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if not isinstance(value, datetime):
        return str(value)
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        value = value.replace(tzinfo=_UTC)
    return value.astimezone(_UTC).isoformat()

def _aware(value: Any) -> datetime | None:
    """Coerce an ISO string or naive datetime to a UTC-aware instant for value objects."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
            return value.replace(tzinfo=_UTC)
        return value
    if type(value) is str:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise _invalid("Schedule timestamp is not valid.", field="schedule") from None
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=_UTC)
    raise _invalid("Schedule timestamp is not valid.", field="schedule")

def _decode_record(raw: str) -> Mapping[str, Any] | None:
    """Parse a cached record; a malformed payload fails closed to the database."""
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(decoded, dict) or "template_id" not in decoded:
        return None
    return decoded

def _snapshot_key(template_id: str) -> str:
    """Current-version snapshot key; the identifier is shape-checked by the caller."""
    return CacheKeys.config(f"template.current.{template_id}")

def _list_key() -> str:
    """Key carrying the whole bounded template listing."""
    return CacheKeys.config(_LIST_CACHE_KEY)
