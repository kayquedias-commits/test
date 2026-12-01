"""Config-as-data governance: versioned configuration records and fiscal calendars.

Capability #24/#14 (§9). Precision rules, retention policies, jurisdiction rules,
the role-permission matrix and fiscal calendars are runtime configuration owned by
Module B, never compile-time constants. Every write here appends a new immutable
version to a per-key ``superseded_by`` chain (change-controlled, auditable,
reversible only by another write), stages its audit entry in the outbox inside the
same transaction, then invalidates the caches consuming the old value: matrix edits
emit ``RoleChanged`` (permission-map refetch), calendar upserts emit
``CalendarUpdated`` (fiscal-LRU invalidation, §7.1).

Application layer (Dependency Rule, §3.1): ports (``UnitOfWork``, ``CachePort``),
the ``PermissionService`` and domain types only. Reads are read-through LRU →
distributed → DB with the port's ``degraded`` flag making a cache miss
indistinguishable from a cache outage (§7.1 Redis-unavailable fallback). Writes
follow validate → authorize → version-insert → in-transaction audit → commit →
best-effort post-commit invalidation: a failed eviction costs at most the 300 s
TTL, while raising there would report a committed governance change as failed.

Read gating is split by sensitivity (§5.2): the matrix and jurisdiction rules are
admin-read-only because their values are a privilege-reconnaissance surface, while
precision/retention keys serve generation, and calendar reads serve the fiscal
period picker for any authenticated principal.

Expected caller contract (enforced by the API adapter, not here): config and
calendar writes carry a stricter write rate limit (5/min per admin) than reads.

Assumed: the matrix is stored as ``role -> sorted permission list`` over the four
canonical roles, and the domain event vocabulary (identifiers only) is the audit
payload — before/after matrix plaintext is deliberately not persisted, per the
events module's data-minimization contract.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from app.application.ports.cache_port import CacheKeys, CachePort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import ACTION_VOCABULARY, PermissionService
from app.domain.entities.fiscal_calendar import FiscalCalendar, FiscalPeriod
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    NotFoundError,
)
from app.domain.events import CalendarUpdated, ConfigurationChanged, RoleChanged

__all__ = ["ManageConfigurationUseCase", "Principal", "ConfigRecord"]

logger = logging.getLogger(__name__)

# Canonical action string: PermissionService denies anything outside the closed
# vocabulary, so a free-form label such as "manage_configuration" never grants.
CONFIGURATION_MANAGE_ACTION = "configuration.manage"
CONFIGURATION_RESOURCE = "configuration"

# Namespaced config keys owned here (§9): the single spelling generation, the
# admin console and this use case share.
KEY_PRECISION_CURRENCY_DP = "precision.currency_dp"
KEY_PRECISION_RATE_DP = "precision.rate_dp"
KEY_PRECISION_ROUNDING_MODE = "precision.rounding_mode"
KEY_RETENTION_APPROVED_YEARS = "retention.approved_years"
KEY_RETENTION_AUDIT_YEARS = "retention.audit_years"
KEY_JURISDICTION_RULES = "jurisdiction.rules"
KEY_ROLE_PERMISSION_MATRIX = "role_permission.matrix"

CONFIG_KEYS: frozenset[str] = frozenset(
    {
        KEY_PRECISION_CURRENCY_DP,
        KEY_PRECISION_RATE_DP,
        KEY_PRECISION_ROUNDING_MODE,
        KEY_RETENTION_APPROVED_YEARS,
        KEY_RETENTION_AUDIT_YEARS,
        KEY_JURISDICTION_RULES,
        KEY_ROLE_PERMISSION_MATRIX,
    }
)

# Exposing the privilege map or jurisdiction RLS routing to every authenticated
# principal is reconnaissance for privilege escalation; only these keys carry
# that risk and only these require admin scope on reads.
_ADMIN_READ_KEYS: frozenset[str] = frozenset(
    {KEY_ROLE_PERMISSION_MATRIX, KEY_JURISDICTION_RULES}
)

# Allowlists, never blocklists (§5.3). rate_dp <= 4 is the jurisdictional
# standard ceiling: 5 or beyond must be rejected before persistence.
_CURRENCY_DP: frozenset[int] = frozenset({0, 1, 2})
_RATE_DP: frozenset[int] = frozenset({0, 1, 2, 3, 4})
_ROUNDING_MODES: frozenset[str] = frozenset(
    {"ROUND_HALF_EVEN", "ROUND_HALF_UP", "ROUND_DOWN"}
)
_MIN_RETENTION_YEARS = 1
_MAX_RETENTION_YEARS = 30

# The four canonical roles, additively mapped to permission lists; the matrix
# may omit a role (inherits the domain floor) but never name a foreign one.
_CANONICAL_ROLES: frozenset[str] = frozenset(
    {"viewer", "generator", "approver", "admin"}
)
_MAX_MATRIX_ROLES = 8
_MAX_ROLE_PERMISSIONS = 50
_MAX_JURISDICTION_ENTRIES = 50

# Resource-exhaustion caps on heterogeneous config payloads (CWE-400/CWE-770):
# checked before serialization, so a hostile matrix never reaches the DB or the
# cache codec.
_MAX_VALUE_JSON_BYTES = 64_000
_MAX_VALUE_DEPTH = 5
_MAX_VALUE_STRING_CHARS = 256

# audit.mutate exists in the vocabulary solely to make the SoD rule meaningful;
# no matrix role may ever hold it — the audit store stays write-once.
_FORBIDDEN_GRANTS: frozenset[str] = frozenset({"audit.mutate"})

# In-process matrix entries owned by PermissionService/the caching design; both
# spellings are evicted rather than guessing which one a deployment writes.
_MATRIX_CACHE_KEYS = ("perms:matrix", CacheKeys.config("role_permission_map"))
_MATRIX_ROLE_LABEL = "role_permission_map"

# 300 s in-process TTL per §7.1; eviction is event-driven, the TTL only bounds
# staleness if an invalidation is lost.
_CONFIG_TTL_SECONDS = 300
_CALENDAR_TTL_SECONDS = 300

# Version component of a "current" cache entry: CacheKeys.calendar demands a
# version int, and 0 can never collide with a real version (versions start at 1).
_CURRENT_VERSION_SENTINEL = 0

_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_ACTOR_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
_CALENDAR_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_JURISDICTION_RE = re.compile(r"[A-Z]{2}(?:-[A-Z]{2})?")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

# Mirrors the fiscal-calendar adapter's JSONB period document shape exactly.
_PERIOD_KEYS = frozenset(
    {
        "period_code",
        "label",
        "fiscal_year",
        "quarter",
        "month_sequence",
        "start_utc",
        "end_utc",
    }
)


def _config_invalid(message: str, reason: str, key: str) -> DomainError:
    """One error factory for every value-shape rejection, so codes never drift."""
    return DomainError(message, "CONFIG_INVALID", {"key": key, "reason": reason})


class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally.

    Produced by the auth middleware from a verified JWT — ``mfa_verified`` from
    any other source would collapse the step-up control (CWE-287).
    """

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool


@dataclass(frozen=True, slots=True)
class ConfigRecord:
    """One immutable configuration version; the read/write carrier for this file.

    ``superseded_by`` is the forward pointer of the change-control chain (None on
    the current version). A version has identity — audit trails cite it — so this
    is an entity projection, not a value object, and it stays in the application
    layer: the domain must never import it.
    """

    key: str
    value: dict | int | str
    version: int
    updated_by: str
    updated_at_utc: datetime
    superseded_by: str | None


def _record_to_json(record: ConfigRecord) -> str:
    """Serialize a record for the cache boundary (opaque JSON string)."""
    return json.dumps(
        {
            "key": record.key,
            "value": record.value,
            "version": record.version,
            "updated_by": record.updated_by,
            "updated_at_utc": record.updated_at_utc.isoformat(),
            "superseded_by": record.superseded_by,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _record_from_json(raw: str) -> ConfigRecord | None:
    """Decode a cached record; malformed payloads read as a cache miss.

    A poisoned or half-written cache entry must degrade to a DB read, never
    crash the caller and never be trusted into an authorization decision.
    """
    try:
        data = json.loads(raw)
        return ConfigRecord(
            key=data["key"],
            value=data["value"],
            version=data["version"],
            updated_by=data["updated_by"],
            updated_at_utc=datetime.fromisoformat(data["updated_at_utc"]),
            superseded_by=data["superseded_by"],
        )
    except (TypeError, ValueError, KeyError, AttributeError):
        return None


def _record_from_row(row: object) -> ConfigRecord:
    """Project a configuration repository row onto the application record."""
    superseded_by = getattr(row, "superseded_by", None)
    return ConfigRecord(
        key=str(row.key),  # type: ignore[attr-defined]
        value=row.value,  # type: ignore[attr-defined,no-any-return]
        version=int(row.version),  # type: ignore[attr-defined]
        updated_by=str(row.updated_by),  # type: ignore[attr-defined]
        updated_at_utc=row.updated_at_utc,  # type: ignore[attr-defined,no-any-return]
        superseded_by=None if superseded_by is None else str(superseded_by),
    )


def _calendar_to_json(calendar: FiscalCalendar) -> str:
    """Serialize a calendar aggregate for the cache boundary."""
    return json.dumps(
        {
            "calendar_id": calendar.calendar_id,
            "jurisdiction": calendar.jurisdiction,
            "name": calendar.name,
            "fy_start_month": calendar.fy_start_month,
            "periods": [
                {
                    "period_code": period.period_code,
                    "label": period.label,
                    "fiscal_year": period.fiscal_year,
                    "quarter": period.quarter,
                    "month_sequence": period.month_sequence,
                    "start_utc": period.start_utc.isoformat(),
                    "end_utc": period.end_utc.isoformat(),
                }
                for period in calendar.periods
            ],
            "holidays": [day.isoformat() for day in calendar.holidays],
            "cutoff_tz": calendar.cutoff_tz,
            "currency_code": calendar.currency_code,
            "version": calendar.version,
            "active": calendar.active,
            "superseded_by": calendar.superseded_by,
            "effective_from_utc": (
                None
                if calendar.effective_from_utc is None
                else calendar.effective_from_utc.isoformat()
            ),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _calendar_from_json(raw: str) -> FiscalCalendar | None:
    """Decode a cached calendar; malformed payloads read as a cache miss."""
    try:
        data = json.loads(raw)
        periods = tuple(
            FiscalPeriod(
                period_code=item["period_code"],
                label=item["label"],
                fiscal_year=item["fiscal_year"],
                quarter=item["quarter"],
                month_sequence=item["month_sequence"],
                start_utc=datetime.fromisoformat(item["start_utc"]),
                end_utc=datetime.fromisoformat(item["end_utc"]),
            )
            for item in data["periods"]
        )
        if any(frozenset(item) != _PERIOD_KEYS for item in data["periods"]):
            return None
        from datetime import date  # local: only the holiday decode needs the type

        return FiscalCalendar(
            calendar_id=data["calendar_id"],
            jurisdiction=data["jurisdiction"],
            name=data["name"],
            fy_start_month=data["fy_start_month"],
            periods=periods,
            holidays=tuple(date.fromisoformat(day) for day in data["holidays"]),
            cutoff_tz=data["cutoff_tz"],
            currency_code=data["currency_code"],
            version=data["version"],
            active=data["active"],
            superseded_by=data["superseded_by"],
            effective_from_utc=(
                None
                if data.get("effective_from_utc") is None
                else datetime.fromisoformat(data["effective_from_utc"])
            ),
        )
    except (TypeError, ValueError, KeyError, AttributeError):
        return None


class ManageConfigurationUseCase:
    """Governance surface for versioned config keys and fiscal calendars.

    Every mutating method opens exactly one unit of work, stages its audit entry
    in the outbox inside that transaction, commits once, and invalidates caches
    best-effort after commit. Read paths never audit: a configuration lookup is a
    query, not a lifecycle event. No method updates in place, deletes a version,
    or clears a ``superseded_by`` pointer — the chain is append-only evidence.
    """

    def __init__(
        self,
        uow: UnitOfWork,
        perms: PermissionService,
        cache: CachePort,
    ) -> None:
        self._uow = uow
        self._perms = perms
        self._cache = cache
        self._validators: dict[str, Callable[[object, object], None]] = {
            KEY_PRECISION_CURRENCY_DP: self._validate_currency_dp,
            KEY_PRECISION_RATE_DP: self._validate_rate_dp,
            KEY_PRECISION_ROUNDING_MODE: self._validate_rounding_mode,
            KEY_RETENTION_APPROVED_YEARS: self._validate_approved_years,
            KEY_RETENTION_AUDIT_YEARS: self._validate_audit_years,
            KEY_JURISDICTION_RULES: self._validate_jurisdiction_rules,
            KEY_ROLE_PERMISSION_MATRIX: self._validate_matrix,
        }

    # ------------------------------------------------------------------ reads

    def get_configuration(
        self,
        key: str,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> ConfigRecord:
        """Read-through one key: LRU -> distributed -> DB current version.

        Privileged keys (matrix, jurisdiction rules) additionally require admin
        scope; operational keys serve any authenticated principal so generation
        and the admin console can resolve them.
        """
        self._require_known_key(key)
        actor_id = self._actor_id(actor)
        if key in _ADMIN_READ_KEYS:
            with self._uow:
                actor_user = self._load_actor(actor_id)
                self._assert_admin(actor_user)
        return self._read_current(key)

    def list_history(
        self,
        key: str,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> list[ConfigRecord]:
        """Full superseded chain for one key, newest first (SOX change evidence)."""
        self._require_known_key(key)
        actor_id = self._actor_id(actor)
        with self._uow:
            actor_user = self._load_actor(actor_id)
            self._assert_admin(actor_user)
            rows = self._uow.configuration.history(key)
        # Bounded by admin edit frequency; sorted defensively because the
        # repository contract does not fix the row order across adapters.
        return sorted(
            (_record_from_row(row) for row in rows),
            key=lambda record: record.version,
            reverse=True,
        )

    # ----------------------------------------------------------------- writes

    def put_configuration(
        self,
        key: str,
        value: dict | int | str,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> ConfigRecord:
        """Append a new validated version; the prior row is superseded atomically.

        Order is load-bearing: shape and key allowlist validation before any
        write, admin scope from the DB-loaded user, MFA step-up and SoD/self-edit
        guards for the matrix, then insert + in-transaction outbox audit + commit.
        Writing the current value again returns it unchanged (idempotent —
        retries must not burn version numbers or emit spurious audit rows).
        """
        self._require_known_key(key)
        self._validate_value_shape(value, key)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id)
            self._assert_admin(actor_user)

            current_row = self._uow.configuration.current(key)
            current = (
                _record_from_row(current_row) if current_row is not None else None
            )

            context = None
            if key == KEY_RETENTION_AUDIT_YEARS:
                # Cross-key floor read inside the same transaction: audit
                # retention can never be shortened below approved retention.
                approved_row = self._uow.configuration.current(
                    KEY_RETENTION_APPROVED_YEARS
                )
                context = getattr(approved_row, "value", None)
            self._validators[key](value, context)

            if key == KEY_ROLE_PERMISSION_MATRIX:
                self._check_matrix_guards(value, current, actor)

            if current is not None and current.value == value:
                return current

            new_row = self._uow.configuration.put_version(key, value, actor_id)
            new_record = _record_from_row(new_row)

            self._uow.write_audit_outbox(
                ConfigurationChanged(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    key=key,
                    version=new_record.version,
                    changed_by=actor_id,
                )
            )
            if key == KEY_ROLE_PERMISSION_MATRIX:
                self._uow.write_audit_outbox(
                    RoleChanged(
                        correlation_id=event_correlation,
                        actor_id=actor_id,
                        role=_MATRIX_ROLE_LABEL,
                        permission=None,
                        change="matrix_updated",
                        changed_by=actor_id,
                    )
                )
            self._uow.commit()

        self._invalidate_config_caches(key, actor_id)
        return new_record

    def upsert_calendar(
        self,
        calendar: FiscalCalendar,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> FiscalCalendar:
        """Version-supersede a jurisdiction's fiscal calendar.

        The aggregate owns its invariants (fy_start_month, non-overlapping
        periods, IANA cutoff_tz) and enforces them via ``validate()``; this
        method neither re-implements nor second-guesses them. The persisted
        version — never the caller's snapshot version — is what the audit event
        cites.
        """
        if not isinstance(calendar, FiscalCalendar):
            raise DomainError(
                "calendar must be a FiscalCalendar aggregate",
                "INVALID_FIELD_FORMAT",
                {"field": "calendar"},
            )
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        calendar.validate()

        with self._uow:
            actor_user = self._load_actor(actor_id)
            self._assert_admin(actor_user)

            persisted = self._uow.calendars.upsert(calendar, actor_id)

            self._uow.write_audit_outbox(
                CalendarUpdated(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    calendar_id=persisted.calendar_id,
                    jurisdiction=persisted.jurisdiction,
                    version=persisted.version,
                    changed_by=actor_id,
                )
            )
            self._uow.commit()

        self._invalidate_calendar_caches(persisted)
        return persisted

    # --------------------------------------------------- calendar read paths

    def get_calendar(
        self,
        calendar_id: str | None = None,
        jurisdiction: str | None = None,
    ) -> FiscalCalendar:
        """Cache-first calendar resolution; exactly one locator is required.

        No admin gate by design: the fiscal period picker needs period
        boundaries for every authenticated role, and calendars carry no
        credential or privilege data (data-source metadata lives on separate
        entities this path never touches).
        """
        if (calendar_id is None) == (jurisdiction is None):
            raise DomainError(
                "exactly one of calendar_id or jurisdiction is required",
                "CALENDAR_LOCATOR_REQUIRED",
            )

        if calendar_id is not None:
            if not isinstance(calendar_id, str) or not _CALENDAR_ID_RE.fullmatch(
                calendar_id
            ):
                raise NotFoundError(
                    "fiscal calendar not found",
                    {"resource_type": "fiscal_calendar", "resource_id": "invalid"},
                )
            cache_key = CacheKeys.calendar(calendar_id, _CURRENT_VERSION_SENTINEL)
        else:
            if not isinstance(jurisdiction, str) or not _JURISDICTION_RE.fullmatch(
                jurisdiction
            ):
                raise DomainError(
                    "jurisdiction must be an ISO-3166 style code (e.g. DE, US-DE)",
                    "INVALID_JURISDICTION_FORMAT",
                )
            cache_key = CacheKeys.calendar(jurisdiction, _CURRENT_VERSION_SENTINEL)

        cached = self._cache.get(cache_key)
        if cached is not None:
            calendar = _calendar_from_json(cached)
            if calendar is not None:
                return calendar

        with self._uow:
            if calendar_id is not None:
                calendar = self._uow.calendars.get(calendar_id)
            else:
                calendar = self._uow.calendars.get_for_jurisdiction(jurisdiction)

        self._cache.set(
            cache_key, _calendar_to_json(calendar), ttl_seconds=_CALENDAR_TTL_SECONDS
        )
        return calendar

    def list_calendars(self) -> list[FiscalCalendar]:
        """All calendars (newest version per jurisdiction); bounded, authenticated reads."""
        with self._uow:
            return list(self._uow.calendars.list_all())

    # ----------------------------------------------------- read-through paths

    def _read_current(self, key: str) -> ConfigRecord:
        """LRU/distributed hit, else the DB current version, then backfill.

        ``CachePort.get``/``set`` never raise (failures surface as ``degraded``),
        so a cache outage transparently becomes a DB read and a stale entry only
        costs its 300 s TTL — correctness always comes from the DB row where
        ``superseded_by IS NULL``.
        """
        cache_key = CacheKeys.config(key)
        cached = self._cache.get(cache_key)
        if cached is not None:
            record = _record_from_json(cached)
            if record is not None:
                return record

        with self._uow:
            row = self._uow.configuration.current(key)
        if row is None:
            raise NotFoundError(
                "configuration record not found",
                {"resource_type": "configuration", "resource_id": key},
            )
        record = _record_from_row(row)
        self._cache.set(
            cache_key, _record_to_json(record), ttl_seconds=_CONFIG_TTL_SECONDS
        )
        return record

    def _invalidate_config_caches(self, key: str, actor_id: str) -> None:
        """Post-commit eviction; failures cost the TTL window, never the write.

        The write is already durable when this runs: propagating an eviction
        failure would report a committed governance change as failed, so each
        tier is individually best-effort (WARN-logged, never re-raised).
        """
        try:
            self._cache.evict(CacheKeys.config(key))
        except Exception:
            logger.warning(
                "configuration cache eviction failed",
                extra={"config_key": key, "actor_id": actor_id},
                exc_info=True,
            )
        if key != KEY_ROLE_PERMISSION_MATRIX:
            return

        for matrix_key in _MATRIX_CACHE_KEYS:
            try:
                self._cache.evict(matrix_key)
            except Exception:
                logger.warning(
                    "permission matrix cache eviction failed",
                    extra={"cache_key": matrix_key, "actor_id": actor_id},
                    exc_info=True,
                )
        try:
            self._perms.invalidate_permission_cache(
                RoleChanged(
                    correlation_id=uuid.uuid4().hex,
                    actor_id=actor_id,
                    role=_MATRIX_ROLE_LABEL,
                    permission=None,
                    change="matrix_updated",
                    changed_by=actor_id,
                )
            )
        except Exception:
            logger.warning(
                "in-process permission cache invalidation failed",
                extra={"actor_id": actor_id},
                exc_info=True,
            )

    def _invalidate_calendar_caches(self, calendar: FiscalCalendar) -> None:
        """Evict the current-version entries for both locators after an upsert."""
        for cache_key in (
            CacheKeys.calendar(calendar.calendar_id, _CURRENT_VERSION_SENTINEL),
            CacheKeys.calendar(calendar.jurisdiction, _CURRENT_VERSION_SENTINEL),
        ):
            try:
                self._cache.evict(cache_key)
            except Exception:
                logger.warning(
                    "fiscal calendar cache eviction failed",
                    extra={"cache_key": cache_key, "calendar_id": calendar.calendar_id},
                    exc_info=True,
                )

    # ---------------------------------------------------- matrix write guards

    def _check_matrix_guards(
        self,
        matrix: object,
        current: ConfigRecord | None,
        actor: Principal,
    ) -> None:
        """Step-up, SoD and self-escalation guards for the highest-privilege write.

        The matrix key is the system's own permission source: editing it is
        mass role assignment, so MFA (§5.1) is mandatory, each proposed role set
        is SoD-checked through the single authorization authority (§5.2), and an
        actor may not rewrite the permission list of any role they themselves
        hold — self-escalation must be performed by a *different* admin to stay
        independent and auditable.
        """
        if not getattr(actor, "mfa_verified", False):
            raise InsufficientPermissionError(
                "MFA step-up is required to edit the role permission matrix.",
                {
                    "action": CONFIGURATION_MANAGE_ACTION,
                    "resource": CONFIGURATION_RESOURCE,
                    "reason": "mfa_required",
                },
            )

        assert isinstance(matrix, dict)  # preceding validator guarantees the shape
        for role_key, permissions in matrix.items():
            # Per-role evaluation is what this layer can decide; the aggregate
            # adds the role-class rule once grants materialize on a user.
            self._perms.assert_no_sod_violation(frozenset(permissions))

        old_matrix = current.value if current is not None and current.value else {}
        actor_roles = {
            role.strip().casefold()
            for role in getattr(actor, "roles", ())
            if isinstance(role, str)
        }
        for role_key in actor_roles:
            new_permissions = matrix.get(role_key, [])
            old_permissions = old_matrix.get(role_key, []) if isinstance(old_matrix, dict) else []
            if sorted(new_permissions) != sorted(old_permissions):
                raise InsufficientPermissionError(
                    "Cannot modify the permissions of a role you currently hold.",
                    {
                        "action": CONFIGURATION_MANAGE_ACTION,
                        "resource": CONFIGURATION_RESOURCE,
                        "reason": "no_self_role_edit",
                    },
                )

    # ------------------------------------------------------ value validators

    @staticmethod
    def _require_known_key(key: object) -> str:
        """Return ``key`` when it is one of the seven governed keys."""
        if not isinstance(key, str) or key not in CONFIG_KEYS:
            raise DomainError(
                "unknown configuration key",
                "CONFIG_KEY_UNKNOWN",
                {"key": key if isinstance(key, str) else "invalid"},
            )
        return key

    @staticmethod
    def _validate_value_shape(value: object, key: str, depth: int = 1) -> None:
        """Universal gate before key-specific validators: JSON-safe, bounded text.

        Rejects non-JSON types, floats (which would reintroduce IEEE-754 into a
        fixed-point platform), oversized or deeply nested documents, and control
        characters that survive into admin grids and audit exports (CWE-400,
        CWE-79 defense-in-depth).
        """
        if depth > _MAX_VALUE_DEPTH:
            raise _config_invalid(
                "configuration value is nested too deeply", "exceeds max depth", key
            )
        if value is None or isinstance(value, bool):
            if value is None:
                raise _config_invalid(
                    "configuration value must not be null", "null value", key
                )
            raise _config_invalid(
                "configuration value must not be a boolean", "boolean value", key
            )
        if isinstance(value, int):
            return
        if isinstance(value, float):
            raise _config_invalid(
                "configuration value must not be a float", "float value", key
            )
        if isinstance(value, str):
            if _CONTROL_CHARS_RE.search(value):
                raise _config_invalid(
                    "configuration value contains control characters",
                    "control characters",
                    key,
                )
            if not value.strip():
                raise _config_invalid(
                    "configuration value must not be blank", "blank value", key
                )
            if len(value) > _MAX_VALUE_STRING_CHARS:
                raise _config_invalid(
                    "configuration value string exceeds "
                    f"{_MAX_VALUE_STRING_CHARS} characters",
                    "string too long",
                    key,
                )
            return
        if isinstance(value, dict):
            try:
                size = len(json.dumps(value, separators=(",", ":")).encode("utf-8"))
            except (TypeError, ValueError):
                raise _config_invalid(
                    "configuration value is not JSON serializable",
                    "unserializable value",
                    key,
                ) from None
            if size > _MAX_VALUE_JSON_BYTES:
                raise _config_invalid(
                    f"configuration value exceeds {_MAX_VALUE_JSON_BYTES} bytes",
                    "value too large",
                    key,
                )
            for entry_key, entry_value in value.items():
                if not isinstance(entry_key, str):
                    raise _config_invalid(
                        "configuration value keys must be strings",
                        "non-string key",
                        key,
                    )
                ManageConfigurationUseCase._validate_value_shape(
                    entry_value, key, depth + 1
                )
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                ManageConfigurationUseCase._validate_value_shape(item, key, depth + 1)
            return
        raise _config_invalid(
            "configuration value has an unsupported type",
            type(value).__name__,
            key,
        )

    def _validate_currency_dp(self, value: object, _context: object) -> None:
        """Currency precision in decimal places, allowlisted to {0,1,2}."""
        if type(value) is not int or value not in _CURRENCY_DP:
            raise _config_invalid(
                f"{KEY_PRECISION_CURRENCY_DP} must be one of {sorted(_CURRENCY_DP)}",
                "currency_dp out of range",
                KEY_PRECISION_CURRENCY_DP,
            )

    def _validate_rate_dp(self, value: object, _context: object) -> None:
        """Rate/ratio precision capped at the jurisdictional standard (4 dp)."""
        if type(value) is not int or value not in _RATE_DP:
            raise _config_invalid(
                f"{KEY_PRECISION_RATE_DP} must be one of {sorted(_RATE_DP)}",
                "rate_dp beyond the jurisdictional standard",
                KEY_PRECISION_RATE_DP,
            )

    def _validate_rounding_mode(self, value: object, _context: object) -> None:
        """Exact, case-sensitive match against the permitted rounding modes."""
        if type(value) is not str or value not in _ROUNDING_MODES:
            raise _config_invalid(
                f"{KEY_PRECISION_ROUNDING_MODE} must be one of "
                f"{sorted(_ROUNDING_MODES)}",
                "unknown rounding mode",
                KEY_PRECISION_ROUNDING_MODE,
            )

    def _validate_approved_years(self, value: object, _context: object) -> None:
        """Approved-report retention in years, 1..30 (bool rejected)."""
        if type(value) is not int or not (
            _MIN_RETENTION_YEARS <= value <= _MAX_RETENTION_YEARS
        ):
            raise _config_invalid(
                f"{KEY_RETENTION_APPROVED_YEARS} must be an integer between "
                f"{_MIN_RETENTION_YEARS} and {_MAX_RETENTION_YEARS}",
                "retention years out of range",
                KEY_RETENTION_APPROVED_YEARS,
            )

    def _validate_audit_years(self, value: object, context: object) -> None:
        """Audit retention: 1..30 and never below the approved-report retention.

        Shorter audit retention than report retention would purge the evidence
        trail holding the reports' lifecycle records — a compliance inversion.
        """
        self._validate_approved_years(value, context)
        if isinstance(context, int) and type(context) is int and value < context:
            raise _config_invalid(
                f"{KEY_RETENTION_AUDIT_YEARS} cannot be shorter than "
                f"{KEY_RETENTION_APPROVED_YEARS}",
                "audit retention below approved retention",
                KEY_RETENTION_AUDIT_YEARS,
            )

    def _validate_jurisdiction_rules(self, value: object, _context: object) -> None:
        """Jurisdiction routing table keyed by canonical ISO-style codes."""
        if not isinstance(value, dict) or not value:
            raise _config_invalid(
                f"{KEY_JURISDICTION_RULES} must be a non-empty object",
                "expected a non-empty mapping",
                KEY_JURISDICTION_RULES,
            )
        if len(value) > _MAX_JURISDICTION_ENTRIES:
            raise _config_invalid(
                f"{KEY_JURISDICTION_RULES} exceeds {_MAX_JURISDICTION_ENTRIES} entries",
                "too many jurisdictions",
                KEY_JURISDICTION_RULES,
            )
        for code in value:
            if not isinstance(code, str) or _JURISDICTION_RE.fullmatch(code) is None:
                raise _config_invalid(
                    f"{KEY_JURISDICTION_RULES} contains a malformed jurisdiction code",
                    "invalid jurisdiction code",
                    KEY_JURISDICTION_RULES,
                )

    def _validate_matrix(self, value: object, _context: object) -> None:
        """Additive role -> permission-list map over the canonical role vocabulary.

        Every permission string must exist in the closed action vocabulary;
        anything else (typos, homoglyphs, invented privileges) is rejected
        outright rather than silently dropped at check time, because a stored
        unresolvable grant makes the config and the enforcement disagree.
        """
        if not isinstance(value, dict) or not value:
            raise _config_invalid(
                f"{KEY_ROLE_PERMISSION_MATRIX} must be a non-empty object",
                "expected a role -> permission-list mapping",
                KEY_ROLE_PERMISSION_MATRIX,
            )
        if len(value) > _MAX_MATRIX_ROLES:
            raise _config_invalid(
                f"{KEY_ROLE_PERMISSION_MATRIX} exceeds {_MAX_MATRIX_ROLES} roles",
                "too many roles",
                KEY_ROLE_PERMISSION_MATRIX,
            )
        for role_key, permissions in value.items():
            if (
                not isinstance(role_key, str)
                or role_key.strip().casefold() not in _CANONICAL_ROLES
            ):
                raise _config_invalid(
                    f"{KEY_ROLE_PERMISSION_MATRIX} names a non-canonical role",
                    "unknown role",
                    KEY_ROLE_PERMISSION_MATRIX,
                )
            if isinstance(permissions, (str, bytes)) or not isinstance(
                permissions, (list, tuple)
            ):
                raise _config_invalid(
                    f"{KEY_ROLE_PERMISSION_MATRIX} permission sets must be lists",
                    "permission set must be a list",
                    KEY_ROLE_PERMISSION_MATRIX,
                )
            if len(permissions) > _MAX_ROLE_PERMISSIONS:
                raise _config_invalid(
                    f"{KEY_ROLE_PERMISSION_MATRIX} role exceeds "
                    f"{_MAX_ROLE_PERMISSIONS} permissions",
                    "too many permissions for one role",
                    KEY_ROLE_PERMISSION_MATRIX,
                )
            for permission in permissions:
                if (
                    not isinstance(permission, str)
                    or permission not in ACTION_VOCABULARY
                    or permission in _FORBIDDEN_GRANTS
                ):
                    # The offending string is not echoed: it may itself be the
                    # payload and would land in the response body.
                    raise _config_invalid(
                        f"{KEY_ROLE_PERMISSION_MATRIX} contains an unknown or "
                        "forbidden permission",
                        "permission outside the closed vocabulary",
                        KEY_ROLE_PERMISSION_MATRIX,
                    )

    # ------------------------------------------------------- shared plumbing

    def _load_actor(self, actor_id: str) -> object:
        """Fetch the actor's persisted account; deny uniformly when unusable."""
        user = self._uow.users.get(actor_id)
        if user is None:
            raise InsufficientPermissionError(
                "Not authorized to manage configuration.",
                {
                    "action": CONFIGURATION_MANAGE_ACTION,
                    "resource": CONFIGURATION_RESOURCE,
                },
            )
        if not getattr(user, "active", True):
            raise InsufficientPermissionError(
                "Not authorized to manage configuration.",
                {
                    "action": CONFIGURATION_MANAGE_ACTION,
                    "resource": CONFIGURATION_RESOURCE,
                    "reason": "account_inactive",
                },
            )
        return user

    def _assert_admin(self, user: object) -> None:
        """Server-side admin scope — client role flags are never consulted."""
        if not self._perms.can(
            user, CONFIGURATION_MANAGE_ACTION, CONFIGURATION_RESOURCE
        ):
            raise InsufficientPermissionError(
                "Admin scope is required for this configuration operation.",
                {
                    "action": CONFIGURATION_MANAGE_ACTION,
                    "resource": CONFIGURATION_RESOURCE,
                },
            )

    @staticmethod
    def _actor_id(actor: Principal) -> str:
        """Return the caller's verified subject id or deny the request outright."""
        user_id = getattr(actor, "user_id", None)
        if not isinstance(user_id, str) or not _ACTOR_ID_RE.fullmatch(user_id):
            raise InsufficientPermissionError(
                "Not authorized to manage configuration.",
                {
                    "action": CONFIGURATION_MANAGE_ACTION,
                    "resource": CONFIGURATION_RESOURCE,
                },
            )
        return user_id

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(
            correlation_id
        ):
            return correlation_id
        return uuid.uuid4().hex
