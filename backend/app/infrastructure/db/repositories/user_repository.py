"""SQL adapter for the ``User``/``Role``/``Permission`` aggregate (User, Role & Access).

Administration reads and writes only: token issuance never consults this adapter,
identity assertion lives in the IdP-issued token, and no credential column exists
anywhere in the mapped shape. Effective permissions are resolved *in the join*
against the seeded ``role_permissions`` matrix -- purely additive, so any deny
rule stays in ``PermissionService`` and never in SQL. Aggregate loads stay within
two statements (parent LEFT OUTER JOIN role rows, then one restriction read), and
listing loads the page plus one batched ``IN`` for role rows, so no per-user fan-out
is possible.

Commit/rollback ownership stays with the caller's Unit of Work: the adapter only
flushes inside the ambient transaction, which is what lets the SoD pre-flight read
and the junction-table mutation share one snapshot (CWE-367).
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    Page,
    UserFilters,
    UserRepository,
)
from app.domain.entities.user import DataRestriction, Role, User
from app.domain.errors import DomainError, NotFoundError
from app.infrastructure.db.models import (
    DataRestrictionORM,
    PermissionORM,
    RoleORM,
    RolePermissionORM,
    UserORM,
    UserRoleORM,
)

__all__ = ["SqlUserRepository"]

_LOGGER = logging.getLogger(__name__)

# Same opaque-identifier grammar the use case applies before a value can reach a
# bind parameter; a malformed id is answered as "not found", never as a parse
# error, so input shape never becomes an existence oracle (CWE-20, CWE-36, CWE-89).
_USER_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}")
_MAX_EMAIL_CHARS = 254

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

_INVALID_CURSOR = "INVALID_CURSOR"
_INVALID_PAGINATION = "PAGE_LIMIT_EXCEEDED"
_INVALID_USER_ID = "INVALID_USER_ID_FORMAT"
_EMAIL_TAKEN = "EMAIL_TAKEN"
_INVALID_EMAIL = "INVALID_EMAIL"
_UNKNOWN_ROLE = "UNKNOWN_ROLE"
_ROLE_GRANT_CONFLICT = "USER_ROLE_ASSIGNMENT_CONFLICT"

_CURSOR_TS = "ts"
_CURSOR_ID = "id"

def _violation(code: str, message: str, field: str) -> DomainError:
    """Build the port-level validation error for one malformed argument."""
    return DomainError(message, code, {"field": field})

def _require_bound_user_id(user_id: Any) -> uuid.UUID | None:
    """Return ``user_id`` as the UUID the persistence tier keys a principal by.

    ``None`` means the value cannot address a row: callers answer with their
    not-found/empty shape rather than letting an unusable value reach SQL.
    """
    if not isinstance(user_id, str) or _USER_ID_RE.fullmatch(user_id) is None:
        return None
    try:
        return uuid.UUID(user_id)
    except ValueError:
        return None

def _require_user_id(user_id: Any) -> uuid.UUID:
    """Return a bindable user id or raise the write-path format error."""
    parsed = _require_bound_user_id(user_id)
    if parsed is None:
        raise _violation(_INVALID_USER_ID, "user_id is not a valid identifier", "user_id")
    return parsed

def _require_email(email: Any) -> str:
    """Return a bindable email or refuse it (CWE-20).

    Values are bound verbatim: normalization is the DTO layer's single job, so
    nothing here lowercases, trims, or otherwise rewrites what was stored.
    """
    if (
        type(email) is not str
        or not email
        or len(email) > _MAX_EMAIL_CHARS
        or _CONTROL_CHARS_RE.search(email)
        or _EMAIL_RE.fullmatch(email) is None
    ):
        raise _violation(_INVALID_EMAIL, "email is not a valid email address", "email")
    return email

def _clamp_limit(limit: int | None) -> int:
    """Resolve a requested page size into the port's 1..200 window."""
    if limit is None:
        return DEFAULT_PAGE_SIZE
    if type(limit) is not int or limit < 1:
        raise _violation(_INVALID_PAGINATION, "page limit must be an integer >= 1", "limit")
    if limit > MAX_PAGE_SIZE:
        _LOGGER.warning("page_limit_clamped", extra={"requested": limit, "applied": MAX_PAGE_SIZE})
        return MAX_PAGE_SIZE
    return limit

def _as_utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware, assuming UTC for naive storage reads."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

def _encode_cursor(created_at_utc: datetime, user_id: str) -> str:
    """Encode the ``(created_at, id)`` keyset position as one opaque token."""
    payload = {_CURSOR_TS: _as_utc(created_at_utc).isoformat(), _CURSOR_ID: user_id}
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return encoded.decode("ascii").rstrip("=")

def _decode_cursor(cursor: Any) -> tuple[datetime, str]:
    """Decode one keyset token or reject it as malformed (never as a SQL error)."""
    if not isinstance(cursor, str) or not cursor.strip():
        raise _violation(_INVALID_CURSOR, "cursor is not a valid page cursor", "cursor")
    candidate = cursor.strip()
    try:
        payload = json.loads(
            base64.urlsafe_b64decode(candidate + "=" * (-len(candidate) % 4)).decode("utf-8")
        )
        created_at = datetime.fromisoformat(payload[_CURSOR_TS])
        row_id = payload[_CURSOR_ID]
    except (
        binascii.Error,
        UnicodeDecodeError,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
    ) as exc:
        raise _violation(_INVALID_CURSOR, "cursor is not a valid page cursor", "cursor") from exc
    if not isinstance(payload, dict) or not isinstance(row_id, str):
        raise _violation(_INVALID_CURSOR, "cursor is not a valid page cursor", "cursor")
    if _USER_ID_RE.fullmatch(row_id) is None:
        raise _violation(_INVALID_CURSOR, "cursor is not a valid page cursor", "cursor")
    return _as_utc(created_at), row_id

def _role_names(roles: Any) -> tuple[str, ...]:
    """Return canonical role names for an aggregate's role set.

    Enumeration members and raw values are both accepted; anything outside the
    canonical vocabulary is refused rather than silently dropped, so a stale
    deployment cannot write a junction row pointing at a role that does not exist.
    """
    names: list[str] = []
    for role in roles or ():
        name = role.value if isinstance(role, Role) else str(getattr(role, "value", role))
        try:
            names.append(Role(name).value)
        except ValueError:
            raise DomainError(
                "role assignment references a role outside the canonical vocabulary",
                _UNKNOWN_ROLE,
                {"field": "roles"},
            ) from None
    return tuple(sorted(set(names)))

def _restriction_from_row(row: DataRestrictionORM) -> DataRestriction:
    """Map one restriction row onto the tri-state value object.

    The id columns are NOT NULL with a ``'[]'`` default, so a stored empty list is
    the value object's explicit deny-all, never "unrestricted" (``None``): collapsing
    an empty stored list into ``None`` would silently widen access.
    """
    return DataRestriction(
        jurisdiction=row.jurisdiction,
        entity_ids=frozenset(str(item) for item in (row.entity_ids or [])),
        account_ids=frozenset(str(item) for item in (row.account_ids or [])),
        department_ids=None,
    )

class SqlUserRepository(UserRepository):
    """PostgreSQL-backed ``UserRepository`` (eager aggregate loads, additive grants).

    Callers are responsible for authorization: ``get``, ``get_by_email``, ``add``,
    ``update`` and ``list_page`` require the upstream guard to have confirmed admin
    scope (``user.manage`` / ``user.role_assign``), and ``list_page`` is a full
    cross-jurisdiction admin view by design. ``effective_permissions`` and ``roles_of``
    are scoped to exactly one user id and are reached by the permission service and the
    SoD pre-flight, never by an unauthenticated route.
    """

    def __init__(self, session: Session) -> None:
        # The caller's Unit of Work owns commit/rollback; this adapter only
        # flushes within the ambient transaction.
        self._session = session

    def get(self, user_id: str) -> User:
        """Load one user aggregate, inactive users included (audit provenance)."""
        requested = _require_user_id(user_id)
        pairs = self._session.execute(
            self._aggregate_statement().where(UserORM.user_id == requested)
        ).all()
        if not pairs:
            raise NotFoundError(
                "user not found",
                {"resource_type": "user", "resource_id": str(requested)},
            )
        return self._read_aggregate(pairs)

    def get_by_email(self, email: str) -> User | None:
        """Load one user aggregate by email, or ``None`` when no row matches.

        The caller must be admin-scoped: an unscoped lookup on this method is a
        registration oracle (CWE-203). No ``LIMIT`` is applied because the role join
        fans a single account out to one row per held role, and truncating it would
        under-report the role set.
        """
        try:
            bound_email = _require_email(email)
        except DomainError:
            return None
        pairs = self._session.execute(
            self._aggregate_statement().where(UserORM.email == bound_email)
        ).all()
        if not pairs:
            return None
        return self._read_aggregate(pairs)

    def add(self, user: User) -> None:
        """Insert the account and its role rows inside the caller's transaction.

        Uniqueness is decided by the database's unique constraint rather than by a
        preceding ``SELECT EXISTS``, which keeps the answer free of a detectable
        timing difference (CWE-208) and stays race-safe.
        """
        email = _require_email(user.email)
        role_names = _role_names(user.roles)

        row = UserORM(
            user_id=_require_user_id(user.user_id),
            email=email,
            full_name=user.full_name,
            active=bool(user.active),
        )
        self._session.add(row)
        try:
            self._session.flush()
        except IntegrityError as exc:
            _LOGGER.warning("user_email_conflict", extra={"field": "email"})
            raise DomainError(
                "an account with this email already exists", _EMAIL_TAKEN, {"field": "email"}
            ) from exc

        if role_names:
            self._session.add_all(
                UserRoleORM(user_id=row.id, role_id=role_id)
                for role_id in self._resolve_role_ids(role_names)
            )
            try:
                self._session.flush()
            except IntegrityError as exc:
                raise DomainError(
                    "role assignment could not be persisted",
                    _ROLE_GRANT_CONFLICT,
                    {"field": "roles"},
                ) from exc
        _LOGGER.info(
            "user_created",
            extra={"user_id": str(row.user_id), "role_count": len(role_names)},
        )

    def update(self, user: User) -> None:
        """Write profile, active flag, and the role-set diff relationally.

        Only ``user_roles`` junction rows change; the ``roles``/``permissions``/
        ``role_permissions`` catalog is never written from here, so a role name in the
        payload cannot fabricate a permission grant (CWE-269). The parent row is locked
        ``FOR UPDATE`` so the caller's ``roles_of`` pre-flight and this write share one
        snapshot (CWE-367). Deactivation is ``active=False``: there is no delete path,
        because actor linkage must survive the retention horizon.
        """
        user_id = _require_user_id(user.user_id)
        row = self._session.scalars(
            select(UserORM).where(UserORM.user_id == user_id).with_for_update()
        ).first()
        if row is None:
            raise NotFoundError(
                "user not found", {"resource_type": "user", "resource_id": str(user_id)}
            )

        row.email = _require_email(user.email)
        row.full_name = user.full_name
        row.active = bool(user.active)

        target_names = _role_names(user.roles)
        target_ids = set(self._resolve_role_ids(target_names)) if target_names else set()
        current_ids = set(
            self._session.scalars(
                select(UserRoleORM.role_id).where(UserRoleORM.user_id == row.id)
            ).all()
        )
        removed = current_ids - target_ids
        added = target_ids - current_ids

        if removed:
            self._session.execute(
                delete(UserRoleORM)
                .where(UserRoleORM.user_id == row.id, UserRoleORM.role_id.in_(removed))
                .execution_options(synchronize_session=False)
            )
        if added:
            self._session.add_all(
                UserRoleORM(user_id=row.id, role_id=role_id) for role_id in sorted(added)
            )

        try:
            self._session.flush()
        except IntegrityError as exc:
            _LOGGER.warning("user_update_conflict", extra={"field": "email"})
            raise DomainError(
                "an account with this email already exists", _EMAIL_TAKEN, {"field": "email"}
            ) from exc
        _LOGGER.info(
            "user_updated",
            extra={
                "user_id": str(row.user_id),
                "active": row.active,
                "roles_removed": len(removed),
                "roles_added": len(added),
            },
        )

    def list_page(
        self,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        *,
        filters: UserFilters | None = None,
    ) -> Page[User]:
        """One keyset page of accounts with roles batch-loaded.

        Returns every account matching ``filters`` regardless of jurisdiction -- the
        caller is responsible for admin-scope authorization, since narrowing here would
        make the admin grid unviewable rather than secure it. Deactivated accounts are
        excluded by default but stay resolvable through ``get`` for provenance.
        Restriction scopes are deliberately not loaded: hydrated aggregates carry an
        empty restriction tuple, so a listing must never be used to derive row-level
        access -- use ``get`` for an authorization decision.
        """
        page_size = _clamp_limit(limit)
        active = self._active_filter(filters)

        statement = select(UserORM).order_by(UserORM.created_at_utc, UserORM.user_id)
        if active is not None:
            statement = statement.where(UserORM.active.is_(active))
        if cursor is not None:
            cursor_ts, cursor_id = _decode_cursor(cursor)
            # Expanded two-term comparison rather than a row-value expression so the
            # (created_at, id) ordering index is usable on every dialect.
            statement = statement.where(
                or_(
                    UserORM.created_at_utc > cursor_ts,
                    or_(UserORM.created_at_utc == cursor_ts, UserORM.user_id > cursor_id),
                )
            )

        rows = list(self._session.scalars(statement.limit(page_size + 1)).all())
        has_more = len(rows) > page_size
        window = rows[:page_size]
        next_cursor = (
            _encode_cursor(window[-1].created_at_utc, str(window[-1].user_id))
            if has_more and window
            else None
        )
        role_names_by_user = self._roles_for_many([row.id for row in window])

        # Detach before mapping: loaded attributes stay readable on an expunged row,
        # and the whole page leaves the identity map in one pass.
        for row in rows:
            self._session.expunge(row)
        items = tuple(
            self._hydrate(row, role_names_by_user.get(row.id, frozenset()), ())
            for row in window
        )
        return Page(items=items, next_cursor=next_cursor, has_more=has_more)

    def effective_permissions(self, user_id: str) -> frozenset[str]:
        """Permission codes effectively held, as the additive union of role grants.

        One indexed ``user_roles -> role_permissions -> permissions`` join; no
        subtraction, no client-side resolution. An inactive principal resolves to the
        empty set, mirroring the aggregate's fail-closed ``can()``.
        """
        bound_id = _require_bound_user_id(user_id)
        if bound_id is None:
            return frozenset()
        codes = self._session.scalars(
            select(PermissionORM.code)
            .select_from(PermissionORM)
            .join(RolePermissionORM, RolePermissionORM.permission_id == PermissionORM.id)
            .join(RoleORM, RoleORM.id == RolePermissionORM.role_id)
            .join(UserRoleORM, UserRoleORM.role_id == RoleORM.id)
            .join(UserORM, UserORM.id == UserRoleORM.user_id)
            .where(UserORM.user_id == bound_id, UserORM.active.is_(True))
            .distinct()
        ).all()
        return frozenset(str(code) for code in codes)

    def roles_of(self, user_id: str) -> frozenset[str]:
        """Role names currently held -- the SoD pre-flight read for role assignment.

        Read-only and lock-free, and it answers for inactive accounts too: the
        pre-flight must see the real stored role set, and revoking back into compliance
        still has to be possible for a deactivated account. Callers must run it in the
        same transaction as the following ``update`` so the checked set and the written
        set share a snapshot (CWE-367).
        """
        bound_id = _require_bound_user_id(user_id)
        if bound_id is None:
            return frozenset()
        names = self._session.scalars(
            select(RoleORM.name)
            .select_from(RoleORM)
            .join(UserRoleORM, UserRoleORM.role_id == RoleORM.id)
            .join(UserORM, UserORM.id == UserRoleORM.user_id)
            .where(UserORM.user_id == bound_id)
        ).all()
        return frozenset(str(name) for name in names)

    # -- read helpers ---------------------------------------------------------

    def _aggregate_statement(self):
        """Parent LEFT OUTER JOIN role rows -- one plan for the aggregate's role set.

        No ``LIMIT`` may be applied by a caller: the join fans out one row per held
        role, so a limit truncates the role set rather than the account set.
        """
        return (
            select(UserORM, RoleORM)
            .outerjoin(UserRoleORM, UserRoleORM.user_id == UserORM.id)
            .outerjoin(RoleORM, RoleORM.id == UserRoleORM.role_id)
            .order_by(UserORM.id)
        )

    def _read_aggregate(self, pairs: list[tuple[UserORM, RoleORM | None]]) -> User:
        """Collapse a joined result into the aggregate and detach the parent row."""
        row = pairs[0][0]
        role_names = frozenset(
            str(role.name) for _, role in pairs if role is not None and role.name is not None
        )
        try:
            restrictions = self._restrictions_for(row.id)
        finally:
            self._session.expunge(row)
        return self._hydrate(row, role_names, restrictions)

    def _restrictions_for(self, surrogate_id: int) -> tuple[DataRestriction, ...]:
        """Restriction rows for one account -- the second and last statement."""
        return tuple(
            _restriction_from_row(row)
            for row in self._session.scalars(
                select(DataRestrictionORM)
                .where(DataRestrictionORM.user_id == surrogate_id)
                .order_by(DataRestrictionORM.jurisdiction)
            ).all()
        )

    def _roles_for_many(self, surrogate_ids: list[int]) -> dict[int, frozenset[str]]:
        """Role names for a whole page in one batched ``IN`` (no per-user fan-out)."""
        if not surrogate_ids:
            return {}
        grouped: dict[int, set[str]] = {}
        for user_row_id, name in self._session.execute(
            select(UserRoleORM.user_id, RoleORM.name)
            .join(RoleORM, RoleORM.id == UserRoleORM.role_id)
            .where(UserRoleORM.user_id.in_(surrogate_ids))
        ).all():
            if name is None:
                continue
            grouped.setdefault(int(user_row_id), set()).add(str(name))
        return {key: frozenset(value) for key, value in grouped.items()}

    def _resolve_role_ids(self, names: tuple[str, ...]) -> tuple[int, ...]:
        """Map role names onto catalog primary keys (never fabricated, CWE-269)."""
        rows = self._session.execute(
            select(RoleORM.id, RoleORM.name).where(RoleORM.name.in_(names))
        ).all()
        found = {str(role_name): int(role_id) for role_id, role_name in rows}
        if set(names) - set(found):
            raise DomainError(
                "role assignment references roles that are not in the catalog",
                _UNKNOWN_ROLE,
                {"field": "roles", "reason": "unresolved_role"},
            )
        return tuple(found[name] for name in names)

    @staticmethod
    def _active_filter(filters: UserFilters | None) -> bool | None:
        """Active flag predicate to apply, defaulting to active-only listings."""
        value = getattr(filters, "active", None) if filters is not None else None
        return True if value is None else bool(value)

    def _hydrate(
        self,
        row: UserORM,
        role_names: frozenset[str],
        restrictions: tuple[DataRestriction, ...],
    ) -> User:
        """Build the domain aggregate from an already-detached ORM row.

        Unknown role names in the catalog abort the read: silently dropping them would
        let a mis-seeded ``roles`` table masquerade as a revoked role instead of
        surfacing as a configuration fault.
        """
        roles: set[Role] = set()
        for name in sorted(role_names):
            try:
                roles.add(Role(name))
            except ValueError:
                _LOGGER.error(
                    "user_role_outside_vocabulary",
                    extra={"user_id": str(row.user_id), "field": "roles"},
                )
                raise DomainError(
                    "stored role assignment references a role outside the canonical vocabulary",
                    _UNKNOWN_ROLE,
                    {"field": "roles", "reason": "stored_role"},
                ) from None
        return User(
            user_id=str(row.user_id),
            email=row.email,
            full_name=row.full_name,
            roles=frozenset(roles),
            restrictions=restrictions,
            active=bool(row.active),
        )
