"""Module A report-generation engine: the deterministic generation orchestrator (§2.3).

Stateless domain service that funnels every promise the business makes about
generation through one fixed pipeline order::

    parameter_hash -> fiscal boundary -> aggregation -> hierarchy rollup
                   -> uniform precision -> null policy -> assembly -> snapshot hash

Each stage is a pure transformation from domain types to domain types; the engine
performs no I/O of any kind, reads no clock (``taken_at_utc`` arrives on the snapshot
descriptor) and generates no random values (artifact identity is created inside
``Report.from_assembly``, which owns that seam). Two calls with equal inputs therefore
produce byte-identical artifacts (§2.4), and one instance may be shared freely across
threads and async workers (§11 horizontal scale-out).

Hard dependency invariant: this module imports ``app.domain.*``, ``app.generation.*``
and the standard library only — never an HTTP framework, ORM, network client or cache
driver (§3.1 framework isolation). ``_assert_import_purity`` re-checks the wiring at
construction, so a transitive framework import inside a sibling generation module fails
fast in production rather than only in CI.

Fixed-point invariant: every figure is a ``Decimal``-backed ``CurrencyAmount``; no
IEEE-754 value may enter the arithmetic (§2.2). ``_assert_fixed_point`` is the engine's
own scan, layered over the value object's constructor guard.

Authorization boundary (documented, not enforced here): row-level security,
jurisdiction scoping and RBAC are applied upstream at the ACL read and in the calling
use case (``GenerateReportUseCase`` + Module D middleware). The engine trusts the record
set it is handed and holds no authorization logic; a command whose ``entity_id`` falls
outside the caller's token scope must be rejected before ``generate()`` runs. No user
token, PII or credential traverses this module (bulkhead isolation).

All-or-nothing contract (§7 "session timeout mid-generation"): the engine returns a
complete ``Report`` or raises. Cancellation is checked before every stage, and
intermediate accumulators live only in the call frame, so a cancelled generation can
never yield a partial artifact — discarding the write is the use case's job, stopping
early is this module's.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from typing import Any, Protocol

from app.domain.entities.financial_record import AccountNode, FinancialTransaction
from app.domain.entities.fiscal_calendar import FiscalCalendar
from app.domain.entities.report import MissingDataFlag, Report
from app.domain.errors import (
    DomainError,
    EmptyResultError,
    InvalidDateRangeError,
    PrecisionOverflowError,
)
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.precision_config import PrecisionConfig
from app.generation import account_rollup
from app.generation import aggregation
from app.generation import determinism
from app.generation import null_handling
from app.generation import precision as precision_stage
from app.generation.fiscal_calendar_resolver import FiscalCalendarResolver
from app.generation.report_assembly import build_report
from app.generation.snapshot import DataSnapshot
from app.generation.templates_registry import REGISTRY
from app.generation.templates_registry import AggregatedGroup as RegistryGroup
from app.generation.templates_registry import CellValue as RegistryCellValue
from app.generation.templates_registry import ReportStrategy
from app.generation.templates_registry import RollupRow as RegistryRollupRow

__all__ = [
    "MAX_ACCOUNT_NODES",
    "MAX_FILTER_ITEMS",
    "MAX_FORMATTING_DEPTH",
    "MAX_FORMATTING_KEYS",
    "MAX_RECORDS_PER_GENERATION",
    "AccountHierarchyError",
    "ArchitecturalImportViolation",
    "CancellationToken",
    "GenerationCancelled",
    "GenerationCommand",
    "GenerationInputExceedsLimit",
    "ReportGenerationEngine",
]

logger = logging.getLogger(__name__)

# Cardinality ceilings (CWE-400/CWE-770). The record ceiling deliberately matches the
# sync/async routing threshold (generation/snapshot.SYNC_MAX_ROWS, §7.2): anything
# larger belongs to the async worker, which re-enters this same code path with its own
# budget. The guards convert an upstream validation gap into an auditable typed failure
# instead of an OOM kill of a 512 MB worker.
MAX_RECORDS_PER_GENERATION = 100_000
MAX_ACCOUNT_NODES = 10_000
MAX_FILTER_ITEMS = 50
MAX_FORMATTING_KEYS = 32

# Hostile nesting inside the free-form ``formatting`` mapping must not be able to drive
# the engine's own recursion (CWE-674).
MAX_FORMATTING_DEPTH = 8

# Module-local codes: a correctly wired, well-formed request never produces them, so
# they are intentionally absent from errors.CODES — the same convention as
# templates_registry's UNKNOWN_REPORT_TYPE and report_assembly's assembly codes.
_ARCHITECTURAL_VIOLATION = "ARCHITECTURAL_VIOLATION"
_INPUT_LIMIT_EXCEEDED = "GENERATION_INPUT_EXCEEDS_LIMIT"
_CANCELLED = "GENERATION_CANCELLED"
_MALFORMED_HIERARCHY = "MALFORMED_ACCOUNT_HIERARCHY"
_INVALID_PARAMETER = "INVALID_PARAMETER"

# Import-purity bulkhead (§3.1). Third-party and I/O-capable roots are named
# explicitly, so a sibling generation module that quietly imports one is reported as an
# architectural fault rather than silently granting this compute pool network,
# persistence or credential access. Other stdlib roots stay allowed.
_ALLOWED_APP_SCOPES = frozenset({"app.domain", "app.generation"})
_FORBIDDEN_ROOTS = frozenset(
    {
        "fastapi",
        "flask",
        "django",
        "starlette",
        "sqlalchemy",
        "alembic",
        "psycopg2",
        "asyncpg",
        "httpx",
        "requests",
        "urllib3",
        "aiohttp",
        "redis",
        "aioredis",
        "kombu",
        "celery",
        "pika",
        "boto3",
        "jwt",
        "jose",
        "passlib",
        "socket",
        "socketserver",
        "subprocess",
        "multiprocessing",
        "ctypes",
        "importlib",
        "os",
        "pathlib",
        "shutil",
        "tempfile",
    }
)

# Label- and ratio-shaped column tokens, mirroring report_assembly's own classification
# so the engine flags figures against a column that actually renders money.
_LABEL_TOKENS: tuple[str, ...] = ("account", "name", "label", "group", "description")
_RATE_TOKENS: tuple[str, ...] = ("pct", "percent", "ratio", "rate", "margin")


class ArchitecturalImportViolation(DomainError):
    """A collaborator's wiring crosses the generation bulkhead (§3.1, CWE-1059)."""

    code = _ARCHITECTURAL_VIOLATION

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class GenerationInputExceedsLimit(DomainError):
    """Input cardinality breaches a resource ceiling (CWE-400).

    Context carries a field name and a configured limit only — never the offending
    values, which may be account or entity identifiers (CWE-209).
    """

    code = _INPUT_LIMIT_EXCEEDED

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class GenerationCancelled(DomainError):
    """Cancellation observed between pipeline stages; nothing was produced.

    Deliberately a pure signal: the payload is the stage ordinal plus the caller's
    correlation id — no ``Report``, no rows, no accumulators, no figures (errors.py
    additionally refuses Decimal/float context values outright). The API mapper must
    serialize only ``code``, ``message`` and ``correlation_id`` (CWE-665).
    """

    code = _CANCELLED

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class AccountHierarchyError(DomainError):
    """The upstream account tree could not be rolled up.

    Wraps ``account_rollup``'s structural faults (duplicate codes, cycles, missing
    root, depth/visit overflow) as one actionable failure. Context keeps the source
    reason code and the offending field name; the chained traceback is suppressed so
    upstream account codes cannot reach an error serializer (CWE-209).
    """

    code = _MALFORMED_HIERARCHY

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class CancellationToken(Protocol):
    """Port for cooperative cancellation of an in-flight generation.

    Only the contract lives here: the mechanism (``threading.Event``,
    ``asyncio.Event``, a worker job-cancel flag) belongs to the outer layer that owns
    the session timeout or job lifecycle. ``cancelled()`` must be non-blocking and
    side-effect free; ``raise_if_cancelled()`` must raise the owner's own cancellation
    signal. The engine also evaluates the predicate itself, so a token implementing
    only ``cancelled()`` still produces a typed cancellation result.
    """

    def cancelled(self) -> bool:
        """True once the owner has requested abandonment of this generation."""
        ...

    def raise_if_cancelled(self) -> None:
        """Raise the owner's cancellation signal when cancellation was requested."""
        ...


@dataclass(frozen=True)
class GenerationCommand:
    """Immutable generation input key: the validated, canonicalized parameter set.

    Assembled by the use case after API-layer validation; the engine reads it and never
    mutates it. ``filters`` is the domain ``FilterCriteria`` value object — its module
    sits outside this file's import contract, so it travels as an opaque argument and is
    re-validated by both ``determinism.parameter_hash`` and
    ``report_assembly.build_report``. ``generated_by`` is the authenticated principal
    (JWT ``sub``) the aggregate requires; ``correlation_id`` is the request trace id
    echoed on the cancellation path.
    """

    report_type: str
    period_start: date
    period_end: date
    entity_id: str
    filters: Any
    formatting: Mapping[str, Any]
    entity_account_tree: list[AccountNode]
    generated_by: str
    correlation_id: str | None = None
    version_no: int = 1
    lineage_root_id: str | None = None
    execution_mode: str = "sync"
    job_id: str | None = None
    jurisdiction: str | None = None

    def __post_init__(self) -> None:
        """Reject structurally invalid commands before any computation begins."""
        # Exact-type rule mirrors DateRange.__post_init__: a datetime would smuggle
        # time/tz state into the parameter hash (§2.4 no user-local timezone).
        for name in ("period_start", "period_end"):
            value = getattr(self, name)
            if type(value) is not date:
                raise TypeError(
                    f"GenerationCommand.{name} must be a datetime.date, "
                    f"got {type(value).__name__}"
                )
        if self.period_start > self.period_end:
            raise InvalidDateRangeError(
                "Report period start is after end.",
                {
                    "reason": "inverted",
                    "start": self.period_start.isoformat(),
                    "end": self.period_end.isoformat(),
                },
            )
        if not isinstance(self.formatting, Mapping):
            raise TypeError("GenerationCommand.formatting must be a mapping")
        if not isinstance(self.entity_account_tree, list):
            raise TypeError(
                "GenerationCommand.entity_account_tree must be a list of AccountNode"
            )
        if self.filters is None:
            raise TypeError("GenerationCommand.filters is required")


class ReportGenerationEngine:
    """Orchestrates the staged, deterministic generation pipeline (§2.3, Module A).

    Carries no state: no attributes, no cache, no clock, no randomness. Every
    collaborator is a pure function resolved at module level and invoked inside
    ``generate``, so one instance is safe to share across threads and async workers and
    the async deployable unit (§11) replicates this exact code path.
    """

    __slots__ = ()

    def __init__(self) -> None:
        """Verify the dependency-rule wiring; the engine stores nothing."""
        _assert_import_purity()

    def generate(
        self,
        *,
        request: GenerationCommand,
        snapshot: DataSnapshot,
        records: Sequence[FinancialTransaction],
        calendar: FiscalCalendar,
        precision: PrecisionConfig,
        cancellation_token: CancellationToken,
    ) -> Report:
        """Produce the complete ``Report`` aggregate, or fail typed — never partially.

        Args:
            request: Validated parameter set; its ``entity_id`` must already have been
                authorized against the caller's token scope (CWE-863 caller contract —
                this method performs no authorization).
            snapshot: Provenance descriptor of the consistent read; supplies the only
                timestamp the artifact carries.
            records: ACL-canonical, row-level-security-filtered ledger lines. The engine
                never re-queries, re-joins or widens this set.
            calendar: Already-authorized fiscal calendar; the sole period authority.
            precision: Frozen per-document precision standard, applied uniformly.
            cancellation_token: Owner of the session-timeout / job-cancel signal.

        Returns:
            The assembled ``Report`` in ``DRAFT`` state, ready for the use case's
            transaction. This method writes nothing anywhere.

        Raises:
            GenerationCancelled: Cancellation observed before assembly completed.
            GenerationInputExceedsLimit: A cardinality ceiling was breached.
            AccountHierarchyError: The account tree is structurally malformed.
            PrecisionOverflowError: A non-Decimal figure reached the pipeline.
            DomainError: Strategy lookup or a downstream stage failed, typed.
        """
        correlation_id = request.correlation_id

        # -- stage 1: guards, strategy resolution and command identity -------
        # The strategy is resolved before stage 4 because rollup_enabled selects the
        # pipeline shape there; assembly re-validates it by registry identity.
        _check_cancellation(cancellation_token, 1, correlation_id)
        _assert_input_bounds(request, records)
        _assert_fixed_point(request)
        if not isinstance(snapshot, DataSnapshot):
            raise DomainError(
                "A consistent-read snapshot descriptor is required.",
                _INVALID_PARAMETER,
                {"field": "snapshot"},
            )

        report_range = DateRange(request.period_start, request.period_end)
        strategy = REGISTRY.resolve(request.report_type)
        currency_column = _currency_column(strategy)
        parameter_hash = determinism.parameter_hash(
            request.report_type,
            report_range,
            request.entity_id,
            request.filters,
            request.formatting,
        )

        # -- stage 2: fiscal-period authority --------------------------------
        # Deliberately not range.validate(): that reads date.today(), which would make
        # the artifact depend on when it runs (§2.4). Span and future-window bounds are
        # API-layer policy; the resolver re-asserts the clock-free ordering rule.
        _check_cancellation(cancellation_token, 2, correlation_id)
        boundary = FiscalCalendarResolver().resolve(calendar, report_range)

        # -- stage 3: aggregation -------------------------------------------
        # Also the criteria-validation and group-cardinality gate (aggregation owns
        # both). An empty result set is a supported outcome, not a fault: the contract
        # is a zero-value artifact (§7), which assembly builds from an empty row set.
        _check_cancellation(cancellation_token, 3, correlation_id)
        try:
            groups = aggregation.aggregate(
                records, request.filters, precision.currency_dp
            )
        except EmptyResultError:
            groups = []

        # -- stage 4: leaf folds and account-hierarchy rollup ----------------
        _check_cancellation(cancellation_token, 4, correlation_id)
        zero_value_result = not groups
        if zero_value_result:
            codes: list[str] = []
            exact_totals: list[Decimal] = []
            folded: list[Any] = []
            tree_rows: list[account_rollup.RollupRow] = []
        else:
            codes, exact_totals, folded = _leaf_totals(records, precision.currency_dp)
            if strategy.rollup_enabled:
                tree_rows = _rollup(request, codes, folded, precision)
            else:
                # Flat listings present the folds directly; forcing a hierarchy onto a
                # report type whose descriptor declines rollup would be semantically
                # wrong. One leaf row per account, canonical code order (§2.4).
                tree_rows = [
                    account_rollup.RollupRow(
                        code=code,
                        label=code,
                        level=1,
                        is_subtotal=False,
                        amount=amount,
                        parent_code=None,
                    )
                    for code, amount in zip(codes, folded)
                ]

        # -- stage 5: uniform precision and variance disclosure --------------
        # Every figure reaches the single rounding authority exactly once, in one batch,
        # so an admin edit to the global standard cannot split one document across two
        # precision regimes (§7). The folds are already at ``currency_dp``, so this call
        # is value-idempotent; it is the traceable authority, not a second rounding.
        _check_cancellation(cancellation_token, 5, correlation_id)
        scaled = precision_stage.apply_precision(folded, precision)
        variance = precision_stage.rounding_variance(exact_totals, scaled, precision)

        registry_rows = _to_registry_groups(tree_rows)
        if not registry_rows:
            # Assembly rejects a non-zero variance on an empty artifact: two "empty"
            # reports must be byte-identical, so the disclosure is exactly zero (§2.4).
            variance = Decimal(0)

        # -- stage 6: null policy and machine-readable disclosures ----------
        _check_cancellation(cancellation_token, 6, correlation_id)
        flags = _missing_flags(tree_rows, registry_rows, currency_column)

        # -- stage 7: assembly (the aggregate root owns its own invariants) --
        _check_cancellation(cancellation_token, 7, correlation_id)
        report = build_report(
            strategy,
            boundary,
            parameter_hash,
            snapshot.snapshot_id,
            registry_rows,
            precision,
            flags,
            variance,
            entity_id=request.entity_id,
            period=report_range,
            filters=request.filters,
            generated_by=request.generated_by,
            version_no=request.version_no,
            lineage_root_id=request.lineage_root_id,
            execution_mode=request.execution_mode,
            job_id=request.job_id,
            jurisdiction=request.jurisdiction,
            # Snapshot instant rather than the aggregate's clock: the artifact stays a
            # pure function of its inputs and stays byte-reproducible (§2.4).
            created_at_utc=snapshot.taken_at_utc,
        )

        # -- stage 8: reproduction fingerprint (post-assembly, not cancellable) --
        # A fully formed artifact is returned atomically; there is no check after this
        # point because there is nothing left to abandon — persistence decides.
        reproduction_hash = _reproduction_hash(snapshot, registry_rows, currency_column)
        # Ids, digests, counts and booleans only: no figures, account labels or entity
        # names reach the log pipeline (§8.1, CWE-532).
        logger.info(
            "generation complete: snapshot_id=%s parameter_hash=%s snapshot_hash=%s"
            " groups=%d rows=%d flags=%d zero_value=%s",
            snapshot.snapshot_id,
            parameter_hash,
            reproduction_hash,
            len(groups),
            len(registry_rows),
            len(flags),
            zero_value_result,
        )
        return report


# -- guards -------------------------------------------------------------------


def _assert_import_purity() -> None:
    """Fail fast if this module's wiring reaches outside the generation bulkhead.

    Complements the AST import-purity test: every class and function bound at module
    level is inspected through its ``__module__``, so a framework import hiding behind a
    generation-layer alias is still detected at runtime.
    """
    for value in list(globals().values()):
        module = getattr(value, "__module__", None)
        if not isinstance(module, str) or not module:
            continue
        parts = module.split(".")
        scope = ".".join(parts[:2]) if parts[0] == "app" else parts[0]
        if scope in _FORBIDDEN_ROOTS or (
            parts[0] == "app" and scope not in _ALLOWED_APP_SCOPES
        ):
            # Only the offending root travels; member names stay internal.
            raise ArchitecturalImportViolation(
                "Generation engine wiring violates the import-purity contract.",
                {"root": scope},
            )


def _check_cancellation(
    token: CancellationToken, step: int, correlation_id: str | None
) -> None:
    """Stop before stage ``step`` when the owner has requested abandonment.

    The predicate is evaluated first so the engine's own typed result carries the stage
    ordinal; the token's exception-based signal is consulted afterwards, so owners that
    communicate cancellation solely by raising are still honoured.
    """
    if token is None or not callable(getattr(token, "cancelled", None)):
        raise TypeError("A cancellation token is required for generation.")
    if token.cancelled():
        raise GenerationCancelled(
            "Report generation was cancelled before completion.",
            {"cancelled_at_step": step, "correlation_id": correlation_id},
        )
    raise_if_cancelled = getattr(token, "raise_if_cancelled", None)
    if callable(raise_if_cancelled):
        raise_if_cancelled()


def _assert_input_bounds(
    request: GenerationCommand, records: Sequence[FinancialTransaction]
) -> None:
    """Fail closed on cardinality before any accumulation allocates (CWE-400).

    Messages are literals and context carries a field name plus a configured limit:
    entity and account identifiers never enter an error payload (CWE-209).
    """
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise DomainError(
            "Records must be provided as a sequence.",
            _INVALID_PARAMETER,
            {"field": "records"},
        )
    if len(records) > MAX_RECORDS_PER_GENERATION:
        raise GenerationInputExceedsLimit(
            "Record count exceeds the per-generation ceiling.",
            {"field": "records", "limit": MAX_RECORDS_PER_GENERATION},
        )
    if len(request.entity_account_tree) > MAX_ACCOUNT_NODES:
        raise GenerationInputExceedsLimit(
            "Account hierarchy exceeds the per-generation node ceiling.",
            {"field": "entity_account_tree", "limit": MAX_ACCOUNT_NODES},
        )
    filter_items = getattr(request.filters, "items", None)
    if filter_items is not None and len(filter_items) > MAX_FILTER_ITEMS:
        raise GenerationInputExceedsLimit(
            "Filter dimension count exceeds the per-generation ceiling.",
            {"field": "filters", "limit": MAX_FILTER_ITEMS},
        )
    if len(request.formatting) > MAX_FORMATTING_KEYS:
        raise GenerationInputExceedsLimit(
            "Formatting option count exceeds the per-generation ceiling.",
            {"field": "formatting", "limit": MAX_FORMATTING_KEYS},
        )


def _assert_fixed_point(request: GenerationCommand) -> None:
    """Scan the free-form command surface for IEEE-754 contamination (§2.2).

    Record amounts are covered by ``FinancialTransaction``'s own ``CurrencyAmount``
    requirement and re-scanned during folding; ``formatting`` is the one untyped
    mapping the engine forwards, so it is walked here. ``isinstance`` is used
    deliberately over ``type(value) is float``: a float *subclass* would slip past an
    exact-type check while still carrying binary drift.
    """
    _walk_numeric(request.formatting, "formatting", 0)


def _walk_numeric(value: Any, location: str, depth: int) -> None:
    """Reject floats and over-deep nesting in a formatting payload (CWE-674)."""
    if value is None or isinstance(value, (bool, str, int, Decimal)):
        return
    if isinstance(value, float):
        # Field path only — the offending number itself is never echoed.
        raise PrecisionOverflowError(
            "Float is not permitted in the generation pipeline.",
            {"field": location, "expected_type": "Decimal"},
        )
    if depth >= MAX_FORMATTING_DEPTH:
        raise PrecisionOverflowError(
            "Formatting payload nesting exceeds the allowed depth.",
            {"field": location, "max_depth": MAX_FORMATTING_DEPTH},
        )
    if isinstance(value, Mapping):
        for key, item in value.items():
            _walk_numeric(item, f"formatting[{_path_segment(key)}]", depth + 1)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _walk_numeric(item, f"{location}[]", depth + 1)


def _path_segment(key: Any) -> str:
    """Readable formatting path segment that never echoes an arbitrary repr."""
    return key if isinstance(key, str) and len(key) <= 64 else "<key>"


# -- staged computations ------------------------------------------------------


def _leaf_totals(
    records: Sequence[FinancialTransaction], currency_dp: int
) -> tuple[list[str], list[Decimal], list[Any]]:
    """Fold records into per-leaf-account totals in a single pass.

    Returns the account codes that carry at least one posted amount in canonical
    (sorted) order, their exact unrounded sums, and the same totals once rounded to the
    document's currency scale — the pair the footer's rounding-variance disclosure is
    computed from (§7). Bucketing is one pass over the records, mirroring
    ``aggregation.aggregate``, so state stays O(unique accounts) buckets.

    A leaf whose every amount is missing contributes nothing, letting
    ``account_rollup`` report it as ``MISSING`` instead of as a zero balance (§7
    no-silent-coercion). Exact sums use ``Decimal`` addition directly because
    ``aggregation.accumulate`` always quantizes at its terminal scale, which would erase
    the very residue the variance disclosure exists to document.
    """
    members: dict[str, list[Any]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, FinancialTransaction):
            raise DomainError(
                "Records must contain FinancialTransaction instances.",
                _INVALID_PARAMETER,
                {"field": f"records[{index}]"},
            )
        amount = record.amount
        if isinstance(amount.value, float):
            raise PrecisionOverflowError(
                "Float-tainted amount reached the generation pipeline.",
                {"field": "amount", "expected_type": "Decimal"},
            )
        members.setdefault(record.account_code, []).append(amount)

    codes: list[str] = []
    exact_totals: list[Decimal] = []
    folded: list[Any] = []
    for code in sorted(members):
        amounts = members[code]
        if all(amount.is_missing for amount in amounts):
            continue
        codes.append(code)
        exact_totals.append(
            sum(
                (amount.value for amount in amounts if not amount.is_missing),
                start=Decimal(0),
            )
        )
        folded.append(aggregation.accumulate(amounts, currency_dp))
    return codes, exact_totals, folded


def _rollup(
    request: GenerationCommand,
    codes: list[str],
    folded: list[Any],
    precision: PrecisionConfig,
) -> list[account_rollup.RollupRow]:
    """Roll leaf folds up the account tree, translating structural faults.

    A malformed upstream hierarchy is an actionable data fault, not a 500:
    ``account_rollup``'s typed ``DomainError``s become one ``AccountHierarchyError``
    carrying the source reason code, with the chain suppressed so upstream codes stay
    out of serializers. Codes absent from the folded set are simply not in ``balances``,
    which is how the rollup distinguishes an unposted leaf (MISSING) from a zero one.
    """
    balances = dict(zip(codes, folded))
    try:
        return account_rollup.rollup(
            request.entity_account_tree, balances, precision.currency_dp
        )
    except DomainError as exc:
        raise AccountHierarchyError(
            "Account hierarchy could not be rolled up.",
            {"reason_code": exc.code, "field": "entity_account_tree"},
        ) from None


def _to_registry_groups(
    tree_rows: Sequence[account_rollup.RollupRow],
) -> list[RegistryGroup]:
    """Project rollup rows onto the shapes ``report_assembly`` accepts.

    Assembly requires a homogeneous list of its own types, so the hierarchy is collapsed
    into groups keyed by top-level account: groups are ordered by key and rows by
    ``(level, code)`` — never by traversal or dict insertion order (§2.4). Debit/credit
    carry the sign-decomposed view the trial-balance strategy reconstructs as
    ``debit - credit``; the decomposition is exact, so the reconstructed figure equals
    the original sign and magnitude (CWE-682).
    """
    parents = {row.code: row.parent_code for row in tree_rows}
    by_group: dict[str, list[account_rollup.RollupRow]] = {}
    for row in tree_rows:
        by_group.setdefault(_root_code(row.code, parents), []).append(row)

    groups: list[RegistryGroup] = []
    for group_key in sorted(by_group):
        members = by_group[group_key]
        root_row = next((row for row in members if row.code == group_key), None)
        groups.append(
            RegistryGroup(
                group_key=group_key,
                label=root_row.label if root_row is not None else group_key,
                cells=(_cell(root_row.amount) if root_row is not None else _cell(None),),
                rows=tuple(
                    RegistryRollupRow(
                        account_code=row.code,
                        account_name=row.label,
                        group_key=group_key,
                        level=row.level,
                        cells=(_cell(row.amount),),
                        debit=_debit(row.amount),
                        credit=_credit(row.amount),
                    )
                    for row in sorted(members, key=lambda row: (row.level, row.code))
                ),
            )
        )
    return groups


def _root_code(code: str, parents: Mapping[str, str | None]) -> str:
    """Top-level ancestor of a rolled-up row, found by an iterative parent walk.

    ``account_rollup`` has already rejected cycles and re-attached dangling parents, so
    the walk terminates by construction; the visited set bounds it defensively
    (CWE-674). A leaf under no root falls back to its own code as the group key.
    """
    current: str = code
    visited: set[str] = set()
    while True:
        parent = parents.get(current)
        if parent is None or parent not in parents or parent in visited:
            return current
        visited.add(current)
        current = parent


def _cell(amount: Any) -> RegistryCellValue:
    """Render one amount as a strategy cell; absence stays the null sentinel."""
    if amount is None or amount.is_missing:
        return RegistryCellValue()
    return RegistryCellValue(amount.value)


def _debit(amount: Any) -> RegistryCellValue:
    """Debit side of a figure: the value when non-negative, else the sentinel."""
    if amount is None or amount.is_missing or amount.value < 0:
        return RegistryCellValue()
    return RegistryCellValue(amount.value)


def _credit(amount: Any) -> RegistryCellValue:
    """Credit side of a figure: the magnitude when negative, else the sentinel."""
    if amount is None or amount.is_missing or amount.value >= 0:
        return RegistryCellValue()
    return RegistryCellValue(-amount.value)


def _currency_column(strategy: ReportStrategy) -> str:
    """Primary monetary column of a strategy, for null disclosures and hashing.

    Label and ratio columns are skipped so a missing figure is disclosed against a
    currency column the strategy actually renders — assembly rejects a flag naming a
    column that never appeared.
    """
    for key in strategy.column_keys:
        lowered = key.lower()
        if any(token in lowered for token in _LABEL_TOKENS):
            continue
        if any(token in lowered for token in _RATE_TOKENS):
            continue
        return key
    return strategy.column_keys[0]


def _missing_flags(
    tree_rows: Sequence[account_rollup.RollupRow],
    registry_rows: Sequence[RegistryGroup],
    currency_column: str,
) -> list[MissingDataFlag]:
    """Resolve missing cells into the aggregate's disclosure flags (§7 edge cases).

    The scan uses the same group/row coordinates that reach assembly, so a flag can
    never annotate a figure the reader cannot see. ``null_handling`` de-duplicates and
    value-sorts its findings; that order is preserved verbatim to keep the artifact
    byte-deterministic (§2.4). Its flag shape is section/row/column while the aggregate's
    is account/field/reason, so each finding is translated one-for-one. Amounts are read
    from the rollup projection by account code — the authority for whether a leaf is
    posted, zero or unposted — and an unknown code resolves to the sentinel, never zero.
    """
    amounts = {row.code: row.amount for row in tree_rows}
    scan: list[tuple[str, str, Mapping[str, Any]]] = []
    for group in registry_rows:
        for row in group.rows:
            scan.append(
                (
                    group.group_key,
                    row.account_code,
                    {currency_column: null_handling.resolve_cell(amounts.get(row.account_code))},
                )
            )
    return [
        MissingDataFlag(
            account_code=flag.row_key,
            field_name=flag.column_key,
            reason=flag.reason,
        )
        for flag in null_handling.missing_flags(
            scan, None, null_handling.DEFAULT_MAX_FLAGS
        )
    ]


def _reproduction_hash(
    snapshot: DataSnapshot,
    registry_rows: Sequence[RegistryGroup],
    currency_column: str,
) -> str:
    """SHA-256 fingerprint of the generated figures for independent verification.

    An auditor replays a stored ``parameter_hash`` + ``snapshot_id`` pair and compares
    this digest to confirm the artifact is reproducible (§2.5, §4.4). Row payloads are
    ``Decimal`` or ``None`` only, so ``canonical_json``'s fail-closed float rejection is
    this path's last fixed-point check.
    """
    rows: list[Mapping[str, Any]] = []
    for group in registry_rows:
        for row in group.rows:
            cell = row.cells[0] if row.cells else None
            rows.append(
                {
                    "section_id": group.group_key,
                    "row_key": row.account_code,
                    "column_key": currency_column,
                    "amount": None if cell is None else cell.value,
                }
            )
    return determinism.snapshot_hash(snapshot.snapshot_id, rows)
