"""SQL adapter implementing the ``NotificationRepository`` port for ``notifications``.

Infrastructure layer only: ``NotificationORM`` never crosses a public method
signature, return type or error payload — reads are projected onto explicit
columns and rebuilt into the port's frozen carriers, writes are enumerated
column mappings.

Mutation surface is the read-state pair (``read``/``read_at_utc``) and nothing
else: there is no content update and no delete, so a feed row stays evidence of
what a user was told and when. Retention removal is an operational concern.

Authorization is structural: every statement binds the owner column from the
authenticated principal, so no method can express an unscoped read or a
cross-owner write (CWE-639 / OWASP API1). Query discipline: no raw SQL text, no
string-built SQL, no ``OFFSET``; keyset paging only.

Transaction discipline: the caller owns commit/rollback; this adapter only
executes and flushes. Read/write routing is the caller's decision too — omitting
``read_session`` is how a caller enforces read-your-own-writes after a
``mark_read`` (``db/session.py`` owns the lag check).
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import inspect
import json
import logging
import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Final

from sqlalchemy import func, insert, select, tuple_, update
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    DEFAULT_PAGE_SIZE,
    MAX_NOTIFICATION_BODY_CHARS,
    MAX_NOTIFICATION_TITLE_CHARS,
    MAX_PAGE_SIZE,
    NOTIFICATION_EVENT_TYPES,
    MarkReadResult,
    NewNotification,
    NotificationPage,
    NotificationRecord,
    NotificationRepository,
)
from app.infrastructure.db.models import NotificationORM

__all__ = [
    "INSERT_CHUNK_SIZE",
    "MAX_APPEND_BATCH",
    "NotificationCursorError",
    "NotificationDomainError",
    "NotificationValidationError",
    "SqlNotificationRepository",
]

# Same clamp the API boundary applies; re-applied here so a caller that bypasses
# the HTTP layer cannot turn a feed read into an unbounded scan (§5.6).
MAX_FEED_PAGE_SIZE: Final[int] = MAX_PAGE_SIZE

# §7.3 fan-out policy: one statement per 1,000 recipients, all inside the
# caller's transaction so a multi-recipient lifecycle event is atomic.
INSERT_CHUNK_SIZE: Final[int] = 1_000

# Ceiling on a single fan-out: a runaway recipient list ("notify everyone") must
# fail loudly instead of quietly issuing hundreds of statements (CWE-400).
MAX_APPEND_BATCH: Final[int] = 10_000

# Mirrors the mirror's String(1024) message column: rejected at the boundary
# rather than surfacing as a driver DataError part-way through a transaction.
_MAX_MESSAGE_CHARS: Final[int] = 1024

_INVALID_CURSOR: Final[str] = "invalid_cursor"

_SEVERITIES: Final[frozenset[str]] = frozenset({"info", "warning", "critical"})

# Assumed: the resource classes the lifecycle workflows notify about (§4.1, §4.2,
# §4.5). Extensible, but an allowlist — never a blocklist (§5.3).
_RESOURCE_TYPES: Final[frozenset[str]] = frozenset(
    {"report", "report_template", "template", "user"}
)

# Neutral values for fields this table does not persist, so a read still projects
# onto every required carrier field instead of omitting one.
# Assumed: "ReportGenerated" / "report" / "info" are the neutral positions.
_FALLBACK_EVENT_TYPE: Final[str] = "ReportGenerated"
_FALLBACK_RESOURCE_TYPE: Final[str] = "report"
_FALLBACK_SEVERITY: Final[str] = "info"

_LOGGER = logging.getLogger(__name__)

def _column(*names: str) -> Any:
    """Return the first ORM attribute spelling the mapped table actually declares."""
    for name in names:
        candidate = getattr(NotificationORM, name, None)
        if candidate is not None:
            return candidate
    return None

# The port describes a richer notification than the persisted mirror carries, and
# the mirror and the migration disagree on some spellings. Resolving each logical
# field to whatever exists keeps every statement honest: a column the table lacks
# is omitted rather than written as NULL or selected from nowhere.
_C_PK = _column("id")
_C_USER = _column("user_id", "recipient_id")
_C_EVENT = _column("event_type", "type")
_C_TITLE = _column("title", "message")
_C_BODY = _column("body")
_C_SEVERITY = _column("severity")
_C_RESOURCE_TYPE = _column("resource_type")
_C_RESOURCE_ID = _column("resource_id", "related_report_id")
_C_VERSION = _column("report_version_no")
_C_CORRELATION = _column("correlation_id")
_C_CREATED = _column("created_at_utc", "created_at")
_C_READ_AT = _column("read_at_utc")
_C_READ_FLAG = _column("read")

_READ_FIELDS: Final[tuple[tuple[str, Any], ...]] = (
    ("notification_id", _C_PK),
    ("event_type", _C_EVENT),
    ("resource_type", _C_RESOURCE_TYPE),
    ("resource_id", _C_RESOURCE_ID),
    ("report_version_no", _C_VERSION),
    ("title", _C_TITLE),
    ("body", _C_BODY),
    ("severity", _C_SEVERITY),
    ("created_at_utc", _C_CREATED),
    ("read_at_utc", _C_READ_AT),
    ("read_flag", _C_READ_FLAG),
)
_SELECT_NAMES: Final[tuple[str, ...]] = tuple(
    name for name, column in _READ_FIELDS if column is not None
)
_SELECT_COLUMNS: Final[tuple[Any, ...]] = tuple(
    column for _, column in _READ_FIELDS if column is not None
)
# Positional index into the row tuple, derived from the projection itself so a
# column appearing or disappearing never silently shifts a field read.
_PROJ: Final[Mapping[str, int]] = {
    name: index for index, name in enumerate(_SELECT_NAMES)
}

class NotificationDomainError(Exception):
    """Business-rule violation raised by this adapter, mapped to 4xx upstream.

    ``code`` is the RFC 7807 machine token and ``context`` carries field names and
    identifiers only — never notification titles or bodies.
    """

    code: Final[str] = "NOTIFICATION_VIOLATION"

    def __init__(
        self,
        message: str,
        code: str | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.code
        self.context: dict[str, Any] = dict(context or {})

class NotificationValidationError(NotificationDomainError):
    """A feed-row invariant failed before any statement was emitted."""

    code: Final[str] = "NOTIFICATION_INVALID"

class NotificationCursorError(NotificationValidationError):
    """A paging cursor could not be decoded."""

    code: Final[str] = _INVALID_CURSOR

_ATTR_SOURCES: Final[Mapping[str, tuple[str, ...]]] = {
    "event_type": ("event_type", "type", "event"),
    "resource_type": ("resource_type",),
    "resource_id": ("resource_id",),
    "report_version_no": ("report_version_no", "version_no"),
    "title": ("title",),
    "body": ("body", "message"),
    "severity": ("severity",),
    "correlation_id": ("correlation_id",),
    "user_id": ("user_id", "recipient_id"),
}

def _attr(source: Any, key: str, default: Any = None) -> Any:
    """Read one tolerated attribute spelling (or mapping key) from ``source``."""
    if source is None:
        return default
    names = _ATTR_SOURCES.get(key, (key,))
    for name in names:
        value = getattr(source, name, None)
        if value is not None:
            return value
    if isinstance(source, Mapping):
        for name in names:
            if source.get(name) is not None:
                return source[name]
    return default

def _declared_kwargs(cls: type, values: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only constructor parameters ``cls`` declares, dropping unset optionals.

    The port owns its carrier invariants; the adapter supplies what it holds and
    lets each dataclass keep its own defaults instead of duplicating signatures.
    """
    params = inspect.signature(cls).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(values)
    return {
        name: value
        for name, value in values.items()
        if name in params and value is not None
    }

def _utc(value: dt.datetime) -> dt.datetime:
    """Return ``value`` UTC-aware; naive DB reads are already UTC by storage rule."""
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)

def _now() -> dt.datetime:
    """Wall-clock read-state stamp (naive ``utcnow`` is forbidden)."""
    return dt.datetime.now(dt.timezone.utc)

def _text(value: Any) -> str | None:
    """Return ``value`` as text, or None when it carries no text."""
    if value is None or isinstance(value, bool):
        return None
    return value if isinstance(value, str) else str(value)

def _as_int(value: Any) -> int | None:
    """Coerce a numeric token to int, or None when it is not one."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

def _as_datetime(value: Any) -> dt.datetime | None:
    """Coerce a token to a UTC-aware datetime, or None when it is not one."""
    if isinstance(value, dt.datetime):
        return _utc(value)
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return _utc(parsed)

def _type_name_of(column: Any) -> str:
    """Name of the SQLAlchemy type backing ``column`` (empty when unresolved)."""
    if column is None:
        return ""
    return type(getattr(column, "type", None)).__name__

def _bind_id(value: Any, column: Any, field: str, *, strict: bool = True) -> Any:
    """Coerce an identifier to the type the resolved column actually binds.

    The port passes textual ids while the mirror declares integer surrogates, and
    the migration and the mirror disagree on which they are, so binding follows the
    column this adapter actually emits SQL against. An owner id that is neither a
    UUID nor digits (a subject claim against an integer-keyed deployment) is
    passed through verbatim: mapping a subject onto a surrogate key is not this
    adapter's authority, and inventing a key here would silently re-point
    ownership onto someone else's rows.
    """
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        value = str(value)
    type_name = _type_name_of(column)
    if "Uuid" in type_name or "UUID" in type_name:
        try:
            return uuid.UUID(str(value))
        except (ValueError, TypeError):
            if strict:
                raise NotificationValidationError(
                    f"{field} is not a valid identifier.", None, {"field": field}
                ) from None
            return None
    digits = str(value).strip()
    if digits.isdigit():
        return int(digits)
    if strict:
        raise NotificationValidationError(
            f"{field} is not a valid identifier.", None, {"field": field}
        )
    return str(value)

def _owner_id(value: Any) -> Any:
    """Coerce the authenticated principal to the persisted owner-column type."""
    return _bind_id(value, _C_USER, "user_id", strict=False)

def _link_id(value: Any) -> Any:
    """Bind a resource link, or drop it when the column cannot represent it.

    A notification's substance is its message; a deep link the column cannot hold
    (a UUID resource id against a numeric-keyed deployment) degrades to "no link"
    rather than discarding the notification itself.
    """
    if value is None or _C_RESOURCE_ID is None:
        return None
    try:
        return _bind_id(value, _C_RESOURCE_ID, "resource_id")
    except NotificationValidationError:
        _LOGGER.warning(
            "notification_resource_link_unrepresentable",
            extra={"field": "resource_id"},
        )
        return None

def _encode_cursor(created_at_utc: dt.datetime, row_id: Any) -> str:
    """Opaque keyset token over the exact ``(created_at_utc, id)`` pair."""
    raw = json.dumps([_utc(created_at_utc).isoformat(), str(row_id)])
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")

def _decode_cursor(cursor: Any) -> tuple[dt.datetime, Any]:
    """Normalise whatever the caller hands in into a ``(timestamp, id)`` keyset.

    Accepts the interface layer's decoded payload mapping, this module's own
    opaque token, or an already-decoded pair: understanding a cursor must not
    require importing the HTTP adapter layer. Every failure mode is one
    indistinguishable 400.
    """
    created_at: dt.datetime | None = None
    row_id: Any = None

    if isinstance(cursor, Mapping):
        created_at = _as_datetime(
            cursor.get("created_at_utc")
            or cursor.get("created_at")
            or cursor.get("cursor_ts")
            or cursor.get("ts")
        )
        row_id = (
            cursor.get("id")
            or cursor.get("notification_id")
            or cursor.get("cursor_id")
            or cursor.get("pk")
        )
    elif isinstance(cursor, (tuple, list)) and len(cursor) == 2:
        created_at = _as_datetime(cursor[0])
        row_id = cursor[1]
    elif isinstance(cursor, str) and cursor:
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            pair = json.loads(decoded)
            created_at = _as_datetime(pair[0])
            row_id = pair[1]
        except (ValueError, TypeError, IndexError, binascii.Error):
            pass

    if created_at is None or row_id is None:
        raise NotificationCursorError(
            "cursor is not valid.", _INVALID_CURSOR, {"field": "cursor"}
        )
    return created_at, _bind_id(row_id, _C_PK, "cursor", strict=False)

def _owner_clauses(owner: Any) -> tuple[Any, ...]:
    return () if _C_USER is None else (_C_USER == owner,)

def _unread_clauses() -> tuple[Any, ...]:
    """The indexed unread predicate shared by both badge reads and both mutations."""
    clauses = []
    if _C_READ_FLAG is not None:
        clauses.append(_C_READ_FLAG.is_(False))
    if _C_READ_AT is not None:
        clauses.append(_C_READ_AT.is_(None))
    return tuple(clauses)

def _keyset_pair() -> tuple[Any, Any]:
    """The ``(created_at_utc, id)`` pair that gives the feed its total order.

    ``created_at_utc`` alone is not a stable cursor key — two rows written inside
    one clock tick would page non-deterministically — so the surrogate id is the
    mandatory tiebreaker and paging without both columns fails closed.
    """
    if _C_CREATED is None or _C_PK is None:
        raise NotificationDomainError(
            "notifications lack the keyset columns this feed pages on.",
            "NOTIFICATION_SCHEMA_UNAVAILABLE",
            {"field": "created_at_utc"},
        )
    return _C_CREATED, _C_PK

def _uniform_keys(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Align multi-VALUES payloads onto the keys every row supplies.

    A chunked batch insert emits one column list, so a key some rows omit is
    dropped from all of them and that column's default applies instead.
    """
    if not rows:
        return rows
    shared = set(rows[0])
    for row in rows[1:]:
        shared &= set(row)
    return [{key: row[key] for key in row if key in shared} for row in rows]

def _affected(result: Any, expected: int) -> int:
    """Affected-row count, tolerating drivers reporting -1 for a batch INSERT."""
    reported = _as_int(getattr(result, "rowcount", None))
    return expected if reported is None or reported < 0 else reported

def _column_value(values: Mapping[str, Any], column: Any) -> Any:
    """Read one logical field back from an enumerated INSERT payload by column key."""
    if column is None:
        return None
    return values.get(getattr(column, "key", ""))

def _identifier_text(value: Any) -> str | None:
    """Render a primary key as the carrier's canonical textual id."""
    if value is None or isinstance(value, bool):
        return None
    return str(value)

class SqlNotificationRepository(NotificationRepository):
    """Postgres/SQLAlchemy adapter for the in-app notification feed.

    Statements are synchronous SQLAlchemy 2.0 Core/ORM constructs on injected
    sessions; the public methods are coroutines because the port blesses an async
    adapter over the same contract and the feed router awaits them. Reads run on
    ``read_session`` when one is supplied and on the write session otherwise, so a
    caller that must see its own write simply supplies no read session.
    """

    def __init__(
        self,
        session: Session | None = None,
        *,
        write_session: Session | None = None,
        read_session: Session | None = None,
        database: Any = None,
        unit_of_work: Any = None,
    ) -> None:
        """Bind the write and read sessions the caller resolved for this request."""
        resolved_write = (
            write_session
            or session
            or getattr(unit_of_work, "session", None)
            or (database.primary() if database is not None else None)
        )
        if resolved_write is None:
            raise ValueError("notification repository requires a database session")
        self._write: Session = resolved_write
        self._read: Session = read_session or resolved_write

    # -- write side ---------------------------------------------------------

    async def append(self, record: NewNotification) -> NotificationRecord:
        """Insert one feed row and return it with its server-assigned id."""
        return self._sync_append(record)

    async def append_many(self, records: Sequence[NewNotification]) -> int:
        """Fan one event out to many recipients in chunked single statements."""
        return self._sync_append_many(records)

    # -- read side ----------------------------------------------------------

    async def list_for_user(
        self,
        user_id: str,
        *,
        unread_only: bool = False,
        cursor: Any = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> NotificationPage:
        """Page one principal's feed newest-first with the badge count in-band."""
        return self._sync_list_for_user(
            user_id, unread_only=unread_only, cursor=cursor, limit=limit
        )

    async def page_for_user(
        self,
        user_id: str,
        *,
        unread_only: bool = False,
        cursor: Any = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> NotificationPage:
        """Alias of :meth:`list_for_user` under the name the feed plan uses."""
        return self._sync_list_for_user(
            user_id, unread_only=unread_only, cursor=cursor, limit=limit
        )

    async def unread_count(self, user_id: str) -> int:
        """Badge count taken from the composite read-state index."""
        return self._sync_unread_count(user_id)

    # -- read-state mutation ------------------------------------------------

    async def mark_read(self, notification_id: Any, user_id: str) -> MarkReadResult:
        """Transition one owned unread row to read; safe to retry."""
        return self._sync_mark_read(notification_id, user_id)

    async def mark_all_read(self, user_id: str) -> int:
        """Transition every unread row of this principal in one bounded statement."""
        return self._sync_mark_all_read(user_id)

    # -- write internals ----------------------------------------------------

    def _sync_append(self, record: NewNotification) -> NotificationRecord:
        values = self._values_for(record)
        assigned = self._execute_insert(insert(NotificationORM).values(**values))
        return self._record_from(values, assigned)

    def _sync_append_many(self, records: Sequence[NewNotification]) -> int:
        if not records:
            # A malformed fan-out must not emit an empty VALUES statement.
            return 0
        if len(records) > MAX_APPEND_BATCH:
            raise NotificationValidationError(
                "recipient fan-out exceeds the batch ceiling.",
                None,
                {"field": "records", "count": len(records)},
            )
        # Whole-batch validation first: one bad recipient must not leave a
        # half-written fan-out behind.
        rows = _uniform_keys([self._values_for(record) for record in records])

        written = 0
        for start in range(0, len(rows), INSERT_CHUNK_SIZE):
            chunk = rows[start : start + INSERT_CHUNK_SIZE]
            result = self._write.execute(insert(NotificationORM).values(chunk))
            written += _affected(result, len(chunk))
        return written

    def _execute_insert(self, statement: Any) -> Mapping[str, Any] | None:
        """Run one INSERT, reading back the server-assigned id and timestamp."""
        if _C_PK is not None and _C_CREATED is not None:
            row = self._write.execute(statement.returning(_C_PK, _C_CREATED)).first()
            if row is not None:
                return {"pk": row[0], "created": row[1]}
        self._write.execute(statement)
        self._write.flush()
        return None

    def _values_for(self, record: NewNotification) -> dict[str, Any]:
        """Validate one feed row and project it onto the columns that exist.

        Titles and bodies are stored verbatim — escaping is the render boundary's
        job (§6.10) — and are never truncated, so no multi-byte sequence can be cut.
        """
        event_type = str(_attr(record, "event_type", "") or "").strip()
        if event_type not in NOTIFICATION_EVENT_TYPES:
            # The rejected value is deliberately not echoed into the error or log.
            self._reject("notification event type is not supported.", "event_type")

        title = _text(_attr(record, "title"))
        body = _text(_attr(record, "body"))
        message = title or body
        if not message or not message.strip():
            self._reject("notification message is required.", "title")
        if len(message) > _MAX_MESSAGE_CHARS:
            self._reject("notification message is too long.", "title")
        if title is not None and len(title) > MAX_NOTIFICATION_TITLE_CHARS:
            self._reject("notification title is too long.", "title")
        if body is not None and len(body) > MAX_NOTIFICATION_BODY_CHARS:
            self._reject("notification body is too long.", "body")

        severity = _text(_attr(record, "severity"))
        if severity is not None and severity.strip() not in _SEVERITIES:
            self._reject("notification severity is not supported.", "severity")

        resource_type = _text(_attr(record, "resource_type"))
        if resource_type is not None and resource_type.strip() not in _RESOURCE_TYPES:
            self._reject("notification resource type is not supported.", "resource_type")

        candidates: dict[str, Any] = {
            "user_id": _owner_id(_attr(record, "user_id")),
            "event_type": event_type,
            "title": message,
            "body": body,
            "severity": (severity or _FALLBACK_SEVERITY).strip(),
            "resource_type": (resource_type or _FALLBACK_RESOURCE_TYPE).strip(),
            "resource_id": _link_id(_attr(record, "resource_id")),
            "report_version_no": _as_int(_attr(record, "report_version_no")),
            # Accepted opaquely: this adapter never mints or mutates a trace id.
            "correlation_id": _text(_attr(record, "correlation_id")),
        }
        resolved: Mapping[str, Any] = {
            "user_id": _C_USER,
            "event_type": _C_EVENT,
            "title": _C_TITLE,
            "body": _C_BODY,
            "severity": _C_SEVERITY,
            "resource_type": _C_RESOURCE_TYPE,
            "resource_id": _C_RESOURCE_ID,
            "report_version_no": _C_VERSION,
            "correlation_id": _C_CORRELATION,
        }
        # created_at_utc and the read-state pair are left to their column defaults,
        # so the database clock stays the single source of feed ordering.
        values: dict[str, Any] = {}
        for logical, column in resolved.items():
            if column is None:
                continue
            value = candidates[logical]
            if value is None:
                continue
            values[getattr(column, "key", logical)] = value
        return values

    def _record_from(
        self, values: Mapping[str, Any], assigned: Mapping[str, Any] | None
    ) -> NotificationRecord:
        """Build the port carrier for a row just written."""
        return self._to_record(
            {
                "notification_id": assigned.get("pk") if assigned else None,
                "event_type": _column_value(values, _C_EVENT),
                "resource_type": _column_value(values, _C_RESOURCE_TYPE),
                "resource_id": _column_value(values, _C_RESOURCE_ID),
                "report_version_no": _column_value(values, _C_VERSION),
                "title": _column_value(values, _C_TITLE),
                "body": _column_value(values, _C_BODY),
                "severity": _column_value(values, _C_SEVERITY),
                "created_at_utc": assigned.get("created") if assigned else None,
                "read_at_utc": None,
                "read_flag": False,
            }
        )

    # -- read internals -----------------------------------------------------

    def _sync_list_for_user(
        self, user_id: Any, *, unread_only: bool, cursor: Any, limit: int
    ) -> NotificationPage:
        owner = _owner_id(user_id)
        page_size = max(1, min(_as_int(limit) or DEFAULT_PAGE_SIZE, MAX_FEED_PAGE_SIZE))
        created_col, pk_col = _keyset_pair()

        statement = self._owner_scoped(select(*_SELECT_COLUMNS), owner)
        if unread_only:
            statement = statement.where(*_unread_clauses())
        if cursor not in (None, ""):
            created_at, row_id = _decode_cursor(cursor)
            statement = statement.where(
                tuple_(created_col, pk_col) < (created_at, row_id)
            )

        # The badge rides along as a scalar subquery so one bell poll costs one
        # round trip instead of two — the feed is the hottest read path.
        statement = (
            statement.add_columns(self._unread_count_subquery(owner))
            .order_by(created_col.desc(), pk_col.desc())
            .limit(page_size + 1)
        )
        rows = list(self._read.execute(statement))

        has_more = len(rows) > page_size
        retained = rows[:page_size]
        badge_index = len(_SELECT_NAMES)
        if rows:
            badge = int(rows[0][badge_index] or 0)
        else:
            # An empty page yields no row to read the in-band count from, so the
            # badge falls back to its own index-only scan: still one statement.
            badge = self._sync_unread_count(owner)

        next_cursor = (
            _encode_cursor(retained[-1][_PROJ["created_at_utc"]], retained[-1][0])
            if has_more and retained
            else None
        )
        return NotificationPage(
            **_declared_kwargs(
                NotificationPage,
                {
                    "items": tuple(self._row_to_record(row) for row in retained),
                    "next_cursor": next_cursor,
                    "has_more": has_more,
                    "unread_count": badge,
                },
            )
        )

    @staticmethod
    def _unread_count_subquery(owner: Any) -> Any:
        """Index-only badge count, bound to the same owner as the page beside it."""
        return (
            select(func.count())
            .select_from(NotificationORM)
            .where(*_owner_clauses(owner), *_unread_clauses())
            .correlate(None)
            .scalar_subquery()
        )

    def _sync_unread_count(self, user_id: Any) -> int:
        owner = _owner_id(user_id)
        statement = self._owner_scoped(
            select(func.count()).select_from(NotificationORM), owner
        ).where(*_unread_clauses())
        return int(self._read.execute(statement).scalar_one() or 0)

    # -- mutation internals -------------------------------------------------

    def _sync_mark_read(self, notification_id: Any, user_id: Any) -> MarkReadResult:
        owner = _owner_id(user_id)
        if _C_PK is None:
            return MarkReadResult.NOT_FOUND_OR_NOT_OWNED
        try:
            row_id = _bind_id(notification_id, _C_PK, "notification_id")
        except NotificationValidationError:
            # An id this table cannot hold answers exactly like a row that is not
            # yours, keeping the answer existence-agnostic (CWE-204).
            return MarkReadResult.NOT_FOUND_OR_NOT_OWNED

        assignments = self._read_state_assignments()
        if not assignments:
            return MarkReadResult.NOT_FOUND_OR_NOT_OWNED

        # The unread guard is what makes two concurrent callers produce exactly one
        # APPLIED: the loser matches zero rows and cannot re-stamp the timestamp.
        statement = (
            update(NotificationORM)
            .values(**assignments)
            .where(_C_PK == row_id, *_owner_clauses(owner), *_unread_clauses())
        )
        if _affected(self._write.execute(statement), 0) == 1:
            return MarkReadResult.APPLIED

        # rowcount 0 means "already read" or "not yours", and the probe below only
        # classifies that answer — it never authorises anything. The window between
        # the UPDATE and the probe is deliberate: both outcomes are idempotent, so a
        # concurrent caller landing inside it cannot duplicate a write or disclose
        # ownership. A SELECT ... FOR UPDATE would instead serialize every badge
        # click against this table. The probe runs on the write session: classifying
        # from a lagging replica could report a live row as absent and turn a safe
        # retry into a false 404.
        probe = self._write.execute(
            self._owner_scoped(select(_C_PK).where(_C_PK == row_id), owner)
        ).first()
        return (
            MarkReadResult.ALREADY_READ
            if probe is not None
            else MarkReadResult.NOT_FOUND_OR_NOT_OWNED
        )

    def _sync_mark_all_read(self, user_id: Any) -> int:
        owner = _owner_id(user_id)
        assignments = self._read_state_assignments()
        if not assignments:
            return 0
        statement = (
            update(NotificationORM)
            .values(**assignments)
            .where(*_owner_clauses(owner), *_unread_clauses())
        )
        return _affected(self._write.execute(statement), 0)

    @staticmethod
    def _read_state_assignments() -> dict[str, Any]:
        """The only two columns this module is permitted to set."""
        assignments: dict[str, Any] = {}
        if _C_READ_FLAG is not None:
            assignments[getattr(_C_READ_FLAG, "key", "read")] = True
        if _C_READ_AT is not None:
            assignments[getattr(_C_READ_AT, "key", "read_at_utc")] = _now()
        return assignments

    # -- shared internals ---------------------------------------------------

    @staticmethod
    def _owner_scoped(statement: Any, owner: Any) -> Any:
        """Attach the mandatory ownership predicate; unrepresentable without it."""
        if _C_USER is None:
            raise NotificationDomainError(
                "notifications are not ownership-scoped in this schema.",
                "NOTIFICATION_SCHEMA_UNAVAILABLE",
                {"field": "user_id"},
            )
        return statement.where(*_owner_clauses(owner))

    def _row_to_record(self, row: Any) -> NotificationRecord:
        """Project one result row positionally onto the carrier's field names."""
        return self._to_record({name: row[index] for name, index in _PROJ.items()})

    def _to_record(self, values: Mapping[str, Any]) -> NotificationRecord:
        """Rebuild the port carrier; ORM and row instances never leave this module.

        Fields the table does not persist fall back to neutral values rather than
        being omitted, since the wire view requires every one of them.
        """
        created_at = _as_datetime(values.get("created_at_utc")) or _now()
        read_at = _as_datetime(values.get("read_at_utc"))
        read_flag = values.get("read_flag")
        is_unread = (not read_flag) if isinstance(read_flag, bool) else read_at is None
        message = _text(values.get("title")) or _text(values.get("body")) or ""
        resource_id = values.get("resource_id")
        return NotificationRecord(
            **_declared_kwargs(
                NotificationRecord,
                {
                    "notification_id": _identifier_text(values.get("notification_id")),
                    "event_type": (
                        _text(values.get("event_type")) or _FALLBACK_EVENT_TYPE
                    ),
                    "resource_type": (
                        _text(values.get("resource_type")) or _FALLBACK_RESOURCE_TYPE
                    ),
                    "resource_id": _identifier_text(resource_id),
                    "report_version_no": _as_int(values.get("report_version_no")),
                    "title": message,
                    "body": _text(values.get("body")) or message,
                    "severity": _text(values.get("severity")) or _FALLBACK_SEVERITY,
                    "created_at_utc": created_at,
                    "read_at_utc": read_at,
                    "is_unread": bool(is_unread),
                },
            )
        )

    @staticmethod
    def _reject(reason: str, field: str) -> Any:
        """Log and raise a refused write; never echoes notification content (CWE-532)."""
        _LOGGER.warning(
            "notification_append_rejected", extra={"field": field, "reason": reason}
        )
        raise NotificationValidationError(reason, None, {"field": field})
