"""Application-layer transaction seam shared by every use case.

The Unit of Work is the single place a use case obtains repositories and ends a
transaction, so the section 3.3 rules -- transaction scope at the use-case level,
never spanning an HTTP request -- are structural rather than per-use-case
convention. Concrete adapters (``app/infrastructure/db/unit_of_work.py``) bind all
repositories to one session and one transaction; this port names the contract and
imports standard library, sibling ports and domain entities only, so no session,
query or row-mapper type ever reaches application code (Dependency Rule,
section 3.1).

Commit policy: ``commit()`` is always explicit and ``__exit__`` never calls it.
On an exception the concrete ``__exit__`` template method below rolls back, which
is what makes section 7's "session timeout mid-generation persists no partial
artifact" a guarantee of the seam instead of a discipline. A failing rollback
propagates uncaught: swallowing it would return the connection to the pool with
its transaction-scoped row-level-security context still bound, leaking one
principal's scope into the next request.

Audit coupling (resolved open conflict: outbox pattern):

* ``write_audit_outbox`` inserts the entry on the *business* transaction, so an
  audit record and the state it describes become visible together or not at all.
  A rollback discards the outbox row, so no event exists for a change that never
  happened.
* A separate short transaction drains the outbox into the immutable audit store
  within ``AUDIT_OUTBOX_FLUSH_SECONDS`` (5 s), which keeps audit-store latency out
  of the <10 s generation SLA and stops an audit-store outage from rolling back
  business state. Entries whose ``is_security_sensitive()`` is true bypass the
  window and flush synchronously (section 7.3).
* Audit-before-commit: an implementation's ``commit()`` MUST raise when a
  repository mutation occurred in its scope with no corresponding
  ``write_audit_outbox`` call. Enforcement lives in the adapter (it is the only
  layer that sees the mutations); the contract is declared here so every
  implementation is bound by it and a new use case cannot silently commit an
  unaudited change.

``AuditLogRepository`` is deliberately **not** on this surface. The audit store is
write-once (see ``app/domain/entities/audit_log_entry.py``); exposing a general
repository through the seam every use case receives would put update/delete-shaped
reach for history in front of the whole application. Only the flush worker and the
security-sensitive synchronous-flush path are handed the real audit repository.

Transaction defaults: ``REPEATABLE READ``, giving section 2.4's determinism
(snapshot-consistent reads) for concurrent generation on the same entity/period.
Approval and rejection escalate to ``SELECT ... FOR UPDATE`` on the report row to
close the double-approval race (section 3.3); that escalation is expressed as a
repository method on ``reports``, never as a parameter here, so the port stays
mechanism-agnostic.

Use cases must not hold a UoW open across external I/O (PDF service, SMTP, queue
publish) beyond the reads the transaction itself needs: the held connection is
drawn from a pool sized for compute-bound transactions, so an external call turns
one slow dependency into pool exhaustion for every other request.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from types import TracebackType

from app.application.ports.repositories import (
    AppConfigurationRepository,
    DataSourceConfigRepository,
    FiscalCalendarRepository,
    GenerationJobRepository,
    IdempotencyKeyRepository,
    ReportRepository,
    ReportTemplateRepository,
    UserRepository,
)
from app.domain.entities.audit_log_entry import AuditLogEntry

__all__ = ["UnitOfWork"]


class UnitOfWork(ABC):
    """Transactional envelope over one session and the repositories on it.

    Constructed by the composition root (``app/dependencies.py``) per use-case
    invocation, never per request cycle, and never with behavior in a subclass
    constructor beyond wiring the session in.
    """

    # Annotated only, never assigned: each attribute is the access contract of the
    # same-named port ABC, so the only mutation surface a use case can reach for an
    # aggregate is that aggregate root's own write operations.
    reports: ReportRepository
    templates: ReportTemplateRepository
    users: UserRepository
    calendars: FiscalCalendarRepository
    configuration: AppConfigurationRepository
    jobs: GenerationJobRepository
    data_sources: DataSourceConfigRepository
    idempotency: IdempotencyKeyRepository

    # Declared here so the __exit__ template method below is correct for every
    # implementation; commit() flips it to True once the transaction is durable.
    _committed: bool = False

    @abstractmethod
    def __enter__(self) -> "UnitOfWork":
        """Begin the transaction (default isolation ``REPEATABLE READ``).

        Implementations additionally bind the caller's row-level-security scope
        (authorized accounts, jurisdiction) to the session here, before any
        repository read runs, so an unscoped read is not expressible.
        """
        ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Roll back on exception unless ``commit()`` already ran; never auto-commit."""
        # No try/except around rollback(): a failing rollback must propagate so the
        # request fails loudly with a correlation id rather than returning a
        # connection whose transaction state (and RLS scope) is undefined.
        if exc_type is not None and not self._committed:
            self.rollback()

    @abstractmethod
    def write_audit_outbox(self, entry: AuditLogEntry) -> None:
        """Enqueue ``entry`` for the immutable audit store on this transaction.

        The row becomes visible exactly when this transaction commits and is
        discarded by ``rollback()``; the flush worker drains it within
        ``AUDIT_OUTBOX_FLUSH_SECONDS``. Entries reporting
        ``is_security_sensitive()`` are flushed synchronously by the adapter before
        the response returns. ``AuditLogEntry`` is frozen, so enqueued content
        cannot be edited afterwards within the same scope.
        """
        ...

    @abstractmethod
    def commit(self) -> None:
        """Commit the transaction and set ``_committed``.

        MUST raise a domain error if this scope mutated any repository without a
        corresponding ``write_audit_outbox`` call, and MUST NOT swallow an error
        raised while rolling back that rejected commit.
        """
        ...

    @abstractmethod
    def rollback(self) -> None:
        """Discard every write in scope, including outbox rows enqueued here."""
        ...
