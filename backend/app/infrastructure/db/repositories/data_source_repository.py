"""SQLAlchemy adapter for the data-source connection-metadata repository port."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.application.ports.repositories import DataSourceConfigRepository
from app.domain.entities.data_source_config import DataSourceConfig
from app.infrastructure.db.models import DataSourceORM

SOURCE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,126}[a-z0-9]$")
CREDENTIAL_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-/:]{0,255}$")
ACTOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-:/]{0,255}$")

MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 120
MIN_BREAKER_THRESHOLD = 1
MAX_BREAKER_THRESHOLD = 20
MIN_FRESHNESS_MINUTES = 1


class DomainException(Exception):
    """Domain-level rule violation carrying a stable machine-readable error code."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


def _invalid(field: str, constraint: str) -> DomainException:
    # Offending values are never echoed back — only the field and the rule it broke.
    return DomainException(
        "DATASOURCE_CONFIG_INVALID", f"{field} violates constraint: {constraint}"
    )


class SqlDataSourceRepository(DataSourceConfigRepository):
    """Persists credential-REFERENCE-only data-source configuration."""

    def __init__(self, session: Session) -> None:
        # Transaction scope belongs to the calling use case; this adapter only flushes.
        self._session = session

    def list_all(self) -> list[DataSourceConfig]:
        """Return every data-source config ordered deterministically by source_id."""
        rows = (
            self._session.scalars(
                select(DataSourceORM).order_by(DataSourceORM.source_id)
            )
            .unique()
            .all()
        )
        return [self._to_domain(row) for row in rows]

    def get(self, source_id: str) -> DataSourceConfig:
        """Return the config registered under ``source_id``."""
        row = self._find(source_id)
        if row is None:
            raise DomainException("DATASOURCE_NOT_FOUND", "data source is not registered")
        return self._to_domain(row)

    def upsert(self, config: DataSourceConfig, actor_id: str) -> DataSourceConfig:
        """Insert or update-in-place the config keyed by ``source_id``, attributing the write."""
        self._validate(config)
        self._validate_actor(actor_id)

        row = self._find(config.source_id, lock=True)
        written_at = datetime.now(timezone.utc)

        if row is None:
            row = DataSourceORM(
                source_id=config.source_id,
                display_name=config.display_name,
                endpoint=config.endpoint,
                credential_reference=config.credential_reference,
                schema_contract_id=config.schema_contract_id,
                timeout_seconds=config.timeout_seconds,
                breaker_threshold=config.breaker_threshold,
                freshness_minutes=config.freshness_minutes,
                updated_by=actor_id,
                updated_at_utc=written_at,
                created_at_utc=written_at,
            )
            self._session.add(row)
        else:
            self._apply_mutable_columns(row, config, actor_id, written_at)

        self._session.flush()
        return self._to_domain(row)

    def _find(self, source_id: str, lock: bool = False) -> DataSourceORM | None:
        statement = select(DataSourceORM).where(DataSourceORM.source_id == source_id)
        if lock:
            # Row lock for the duration of the caller's transaction: concurrent admin
            # edits serialize here, while health probes touch only last_checked_at_utc.
            statement = statement.with_for_update()
        return self._session.scalars(statement).unique().first()

    @staticmethod
    def _apply_mutable_columns(
        row: DataSourceORM, config: DataSourceConfig, actor_id: str, written_at: datetime
    ) -> None:
        # last_checked_at_utc is deliberately absent: the adapter health probe owns it,
        # so a config edit must not reset the freshness timer.
        row.display_name = config.display_name
        row.endpoint = config.endpoint
        row.credential_reference = config.credential_reference
        row.schema_contract_id = config.schema_contract_id
        row.timeout_seconds = config.timeout_seconds
        row.breaker_threshold = config.breaker_threshold
        row.freshness_minutes = config.freshness_minutes
        row.updated_by = actor_id
        row.updated_at_utc = written_at

    @staticmethod
    def _to_domain(row: DataSourceORM) -> DataSourceConfig:
        return DataSourceConfig(
            id=row.id,
            source_id=row.source_id,
            display_name=row.display_name,
            endpoint=row.endpoint,
            credential_reference=row.credential_reference,
            schema_contract_id=row.schema_contract_id,
            timeout_seconds=row.timeout_seconds,
            breaker_threshold=row.breaker_threshold,
            freshness_minutes=row.freshness_minutes,
            last_checked_at=row.last_checked_at_utc,
            created_at=row.created_at_utc,
            updated_at=row.updated_at_utc,
            updated_by=row.updated_by,
        )

    @staticmethod
    def _validate(config: DataSourceConfig) -> None:
        SqlDataSourceRepository._validate_source_id(config.source_id)
        SqlDataSourceRepository._validate_endpoint(config.endpoint)
        SqlDataSourceRepository._validate_credential_reference(
            config.credential_reference
        )

        if not MIN_TIMEOUT_SECONDS <= config.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise _invalid(
                "timeout_seconds",
                f"must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}",
            )
        if not (
            MIN_BREAKER_THRESHOLD <= config.breaker_threshold <= MAX_BREAKER_THRESHOLD
        ):
            raise _invalid(
                "breaker_threshold",
                f"must be between {MIN_BREAKER_THRESHOLD} and {MAX_BREAKER_THRESHOLD}",
            )
        if config.freshness_minutes < MIN_FRESHNESS_MINUTES:
            raise _invalid(
                "freshness_minutes", f"must be >= {MIN_FRESHNESS_MINUTES}"
            )

    @staticmethod
    def _validate_source_id(source_id: str) -> None:
        if not SOURCE_ID_PATTERN.match(source_id or ""):
            raise _invalid(
                "source_id",
                "must be a lowercase identifier of 2-128 chars using [a-z0-9._-]",
            )

    @staticmethod
    def _validate_endpoint(endpoint: str) -> None:
        if not endpoint or len(endpoint) > 2048:
            raise _invalid("endpoint", "must be a non-empty URL of at most 2048 chars")
        if not endpoint.startswith("https://"):
            raise _invalid("endpoint", "must use the https scheme")
        if any(ch.isspace() for ch in endpoint):
            raise _invalid("endpoint", "must not contain whitespace or newlines")
        host = endpoint[len("https://") :].split("/", 1)[0]
        if "@" in host:
            raise _invalid("endpoint", "must not embed credentials in the URL")
        hostname = host.rsplit(":", 1)[0] if ":" in host else host
        try:
            literal = ipaddress.ip_address(hostname)
        except ValueError:
            return
        if (
            literal.is_private
            or literal.is_loopback
            or literal.is_link_local
            or literal.is_reserved
            or literal.is_multicast
        ):
            raise _invalid(
                "endpoint", "must not target a private, loopback or link-local address"
            )

    @staticmethod
    def _validate_credential_reference(credential_reference: str) -> None:
        # Colon is permitted for secret-manager paths (``vault:kv/finance/erp``) but a
        # scheme marker would indicate raw connection material was stored by mistake.
        if not credential_reference or "://" in credential_reference:
            raise _invalid(
                "credential_reference", "must be an opaque secret-manager reference"
            )
        if not CREDENTIAL_REF_PATTERN.match(credential_reference):
            raise _invalid(
                "credential_reference",
                "must match an opaque reference of at most 256 chars",
            )

    @staticmethod
    def _validate_actor(actor_id: str) -> None:
        if not actor_id or not ACTOR_ID_PATTERN.match(actor_id):
            raise _invalid(
                "actor_id", "must be a non-empty subject identifier of at most 256 chars"
            )
