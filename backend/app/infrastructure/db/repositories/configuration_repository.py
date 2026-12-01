"""SQLAlchemy adapter over the ``app_configuration`` supersession chain.

Config-as-data (section 9): precision rules, retention policies, jurisdiction
rules and the role-permission matrix are rows here, versioned through
``superseded_by`` so an audit entry can cite the exact version that produced an
artifact. Superseded rows are never updated or deleted; ``history`` is the
authoritative lineage view.

Two invariants shape the implementation:

* Transaction ownership. The chain close (``INSERT`` the new row + stamp the
  previous row) runs inside the caller's unit of work, so a version write and
  its audit-outbox entry commit or roll back together. This class never opens,
  commits or rolls back a transaction -- ``Database.transaction`` owns that, and
  a conflict raised here leaves the caller's transaction for the caller to
  unwind before retrying.
* Enforcement lives in the schema. The ``(key, version)`` unique constraint and
  the partial index on ``(key) WHERE superseded_by IS NULL`` are the
  single-current gate; the adapter reads the row lock, reports the violation as
  a typed error, and leaves the retry/backoff decision to the use case.

No caching here: the 5-minute LRU in front of configuration reads lives in the
use-case layer, so every call below is the authoritative store view.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
from typing import Any, Final, NoReturn

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    AppConfigurationRepository,
    ConfigurationRecord,
)
from app.domain.errors import DomainError
from app.infrastructure.db.models import AppConfigurationORM

__all__ = ["SECURITY_RELEVANT_KEYS", "SqlConfigurationRepository"]

# Consumed by the upstream MFA gate; this adapter stays indifferent to which key
# is written (authorization must not leak into the persistence tier).
SECURITY_RELEVANT_KEYS: Final[frozenset[str]] = frozenset(
    {"role_permission.matrix", "jurisdiction.rules"}
)

_PERMISSION_MATRIX_KEY: Final[str] = "role_permission.matrix"
_CANONICAL_ROLES: Final[frozenset[str]] = frozenset(
    {"viewer", "generator", "approver", "admin"}
)
# Segregation of duties (section 5.2): no role may hold the audit mutation
# grant, so it is unreachable through configuration even if written by hand.
_FORBIDDEN_GRANTS: Final[frozenset[str]] = frozenset({"audit.mutate"})
_MAX_MATRIX_ROLES: Final[int] = len(_CANONICAL_ROLES)
_MAX_ROLE_PERMISSIONS: Final[int] = 50

# Dots and hyphens are required: real keys are namespaced ("precision.rules").
_KEY_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9][a-z0-9._\-]{0,127}")
# Matches the persisted ``created_by`` width; rejects blank, whitespace-only and
# control-character-bearing actor ids, which would be an audit-trail gap.
_ACTOR_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._\-]{1,128}")

_KEY_INVALID: Final[str] = "CONFIG_KEY_INVALID"
_ACTOR_INVALID: Final[str] = "CONFIG_ACTOR_INVALID"
_VALUE_INVALID: Final[str] = "CONFIG_VALUE_INVALID"
_VERSION_CONFLICT: Final[str] = "CONFIG_VERSION_CONFLICT"
_INTEGRITY_VIOLATION: Final[str] = "CONFIGURATION_INTEGRITY_VIOLATION"

_REDACTED: Final[str] = "[REDACTED_CONFIG_VALUE]"

_LOGGER = logging.getLogger(__name__)

def _config_error(message: str, code: str, **context: Any) -> DomainError:
    """Build the typed adapter error; config payloads never ride in the message."""
    return DomainError(message, code, context)

def _canonical(value: Any) -> Any:
    """Round-trip ``value`` through canonical JSON so stored bytes are stable.

    Key order is pinned and separators collapsed, because report-footer
    provenance hashes are computed over this payload: insertion-order drift
    would make two byte-identical configs hash differently.
    """
    return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":")))

class SqlConfigurationRepository(AppConfigurationRepository):
    """Postgres adapter for the ``app_configuration`` key/value version chain."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_current(self, key: str) -> ConfigurationRecord | None:
        """Return the unsuperseded version of ``key``, or ``None`` when unconfigured.

        A missing key is not an error at this boundary; a caller that requires it
        (the permission matrix) raises on its own so an absent row can never read
        as an empty configuration.
        """
        self._require_key(key)
        row = self._session.execute(
            select(AppConfigurationORM)
            .where(
                AppConfigurationORM.key == key,
                AppConfigurationORM.superseded_by.is_(None),
            )
            .order_by(AppConfigurationORM.version.desc())
            .limit(1)
        ).scalars().one_or_none()
        return None if row is None else self._to_record(row)

    def put_version(
        self, key: str, value: Any, actor_id: str
    ) -> ConfigurationRecord:
        """Append one version of ``key`` and close the supersession chain behind it.

        Caller must enforce Admin scope (plus MFA step-up for the keys in
        ``SECURITY_RELEVANT_KEYS``) before invoking: this method performs no
        authorization checks, and ``actor_id`` is recorded for attribution, never
        inspected for access. Returns the new record, whose ``(key, version)`` is
        what audit entries and artifact provenance cite.

        Runs on the caller's transaction; a concurrent writer for the same key
        surfaces as ``CONFIG_VERSION_CONFLICT`` for the caller to retry with a
        freshly read chain head.
        """
        self._require_key(key)
        self._require_actor_id(actor_id)
        stored_value = self._require_serializable(value, key)

        current_count = self._session.execute(
            select(func.count())
            .select_from(AppConfigurationORM)
            .where(
                AppConfigurationORM.key == key,
                AppConfigurationORM.superseded_by.is_(None),
            )
        ).scalar_one()
        if current_count > 1:
            # Two "current" rows make every read of this key ambiguous, including
            # the permission-matrix read; abort rather than pick one.
            _LOGGER.error(
                "configuration_integrity_violation",
                extra={"key": key, "current_rows": int(current_count)},
            )
            raise _config_error(
                "Configuration state is ambiguous: more than one current version.",
                _INTEGRITY_VIOLATION,
                key=key,
            )

        previous = self._session.execute(
            select(AppConfigurationORM)
            .where(
                AppConfigurationORM.key == key,
                AppConfigurationORM.superseded_by.is_(None),
            )
            .order_by(AppConfigurationORM.version.desc())
            .limit(1)
            .with_for_update()
        ).scalars().one_or_none()

        highest_version = self._session.execute(
            select(func.coalesce(func.max(AppConfigurationORM.version), 0))
            .where(AppConfigurationORM.key == key)
        ).scalar_one()
        next_version = max(
            int(highest_version), int(previous.version) if previous is not None else 0
        ) + 1

        row = AppConfigurationORM(
            key=key,
            value=stored_value,
            version=next_version,
            superseded_by=None,
            created_by=actor_id,
            # Stamped explicitly so the returned record is complete without a
            # second round trip for the server-side default.
            created_at_utc=dt.datetime.now(dt.timezone.utc),
        )
        try:
            self._session.add(row)
            self._session.flush()
        except IntegrityError as exc:
            self._raise_conflict(key, exc)

        if previous is not None:
            previous.superseded_by = row.id
            try:
                self._session.flush()
            except IntegrityError as exc:
                self._raise_conflict(key, exc)

        return self._to_record(row)

    def history(self, key: str) -> list[ConfigurationRecord]:
        """Return every version of ``key`` oldest-first, including the current one."""
        self._require_key(key)
        rows = self._session.execute(
            select(AppConfigurationORM)
            .where(AppConfigurationORM.key == key)
            .order_by(AppConfigurationORM.version.asc())
        ).scalars().all()
        return [self._to_record(row) for row in rows]

    def permission_matrix(self) -> dict[str, list[str]]:
        """Return the current role-permission matrix, validated fail-closed.

        Last infrastructure-side gate before the domain: an absent, empty or
        malformed matrix raises instead of returning ``{}``, so a corrupted
        configuration narrows access to zero rather than widening it. Only the
        four canonical roles are accepted, and the forbidden audit-mutation grant
        can never be resolved from configuration.
        """
        record = self.get_current(_PERMISSION_MATRIX_KEY)
        if record is None:
            self._reject_matrix("permission configuration is not configured")

        raw = record.value
        if not isinstance(raw, dict) or not raw:
            self._reject_matrix("root must be a non-empty role to permission-list map")
        if len(raw) > _MAX_MATRIX_ROLES:
            self._reject_matrix("more roles than the canonical role set")

        matrix: dict[str, list[str]] = {}
        for role, grants in raw.items():
            if type(role) is not str or role.strip().casefold() not in _CANONICAL_ROLES:
                self._reject_matrix("unknown role")
            role_key = role.strip().casefold()
            if type(grants) is not list or not grants:
                self._reject_matrix("permissions must be a non-empty list", role=role_key)
            if len(grants) > _MAX_ROLE_PERMISSIONS:
                self._reject_matrix("too many permissions for role", role=role_key)
            permissions: list[str] = []
            for grant in grants:
                if type(grant) is not str or not grant.strip():
                    self._reject_matrix("permission entries must be strings", role=role_key)
                if grant in _FORBIDDEN_GRANTS:
                    self._reject_matrix("forbidden permission grant", role=role_key)
                permissions.append(grant)
            matrix[role_key] = permissions
        if len(matrix) != len(raw):
            # Case-variant duplicates of one role would otherwise last-one-wins
            # away a grant set the writer believed was in force.
            self._reject_matrix("duplicate role entries")
        return matrix

    def _require_key(self, key: str) -> None:
        """Reject keys outside the persisted namespace grammar, without echoing them."""
        if type(key) is not str or _KEY_RE.fullmatch(key) is None:
            raise _config_error(
                "Configuration key is not a valid identifier.",
                _KEY_INVALID,
                field="key",
            )

    def _require_actor_id(self, actor_id: str) -> None:
        """Require an attributable principal for the write path's audit column."""
        if type(actor_id) is not str or _ACTOR_ID_RE.fullmatch(actor_id) is None:
            raise _config_error(
                "Configuration changes require an attributed actor.",
                _ACTOR_INVALID,
                field="actor_id",
            )

    def _require_serializable(self, value: Any, key: str) -> Any:
        """Return the canonical JSON form of ``value`` or reject it before the DB sees it."""
        try:
            return _canonical(value)
        except (TypeError, ValueError) as exc:
            _LOGGER.error(
                "configuration_value_invalid", extra={"key": key, "detail": _REDACTED}
            )
            raise _config_error(
                "Configuration value is not JSON-serializable.",
                _VALUE_INVALID,
                key=key,
            ) from exc

    def _reject_matrix(self, reason: str, **context: str) -> NoReturn:
        """Fail closed on matrix parsing; structure only, never the payload."""
        _LOGGER.error(
            "configuration_integrity_violation",
            extra={
                "key": _PERMISSION_MATRIX_KEY,
                "reason": reason,
                "detail": _REDACTED,
                **context,
            },
        )
        raise _config_error(
            "Permission configuration failed integrity validation.",
            _INTEGRITY_VIOLATION,
            key=_PERMISSION_MATRIX_KEY,
            reason=reason,
            **context,
        )

    def _raise_conflict(self, key: str, exc: IntegrityError) -> NoReturn:
        """Translate a schema-level violation into the retryable conflict error."""
        _LOGGER.warning(
            "configuration_version_conflict",
            extra={"key": key, "retryable": True},
        )
        raise _config_error(
            "Another configuration version was committed concurrently.",
            _VERSION_CONFLICT,
            key=key,
            retryable=True,
        ) from exc

    def _to_record(self, row: AppConfigurationORM) -> ConfigurationRecord:
        """Map one ORM row to the port carrier (created_* columns are the persisted names)."""
        return ConfigurationRecord(
            key=str(row.key),
            value=row.value,
            version=int(row.version),
            updated_by=str(row.created_by),
            updated_at_utc=row.created_at_utc,
            superseded_by=None if row.superseded_by is None else str(row.superseded_by),
        )
