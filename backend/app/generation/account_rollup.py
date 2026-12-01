"""Deterministic account-hierarchy rollup for balance-sheet and trial-balance reports.

Sub-totals are computed bottom-up (post-order) from leaf balances and emitted
top-down (pre-order) with children in ascending code order, so an identical node set
and balance snapshot always produce an identical row sequence (section 2.4). Totals are
accumulated with exact ``Decimal`` addition and quantized once per subtotal node with
banker's rounding; no intermediate rounding is performed (section 2.2).

Upstream trees arrive through the Anti-Corruption Layer and may be structurally
malformed: duplicate codes, parent cycles, dangling parent references and degenerate
depth are rejected here as typed ``DomainError``s before any arithmetic begins, so a
corrupted hierarchy fails loudly instead of hanging or silently dropping accounts
(CWE-835, CWE-674, CWE-770). Traversal uses explicit stacks only. A leaf without a
balance yields the ``MISSING`` sentinel and is never coerced to zero (section 7).
Standard library only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal

from app.domain.entities.financial_record import AccountNode
from app.domain.errors import DomainError
from app.domain.value_objects.currency_amount import CurrencyAmount

__all__ = ["RollupRow", "rollup"]

# Mirrors the AccountNode level bound: the derived tree depth is the authority, since
# an upstream ``level`` field is redundant metadata that may disagree with the edges.
_MAX_DEPTH = 20

# DomainError rejects context sequences longer than this; a cycle path is truncated
# rather than dropped so the offending codes still reach the operator log.
_MAX_PATH_ITEMS = 20

_GRAY = "gray"
_BLACK = "black"

@dataclass(frozen=True, slots=True)
class RollupRow:
    """One emitted report line: a leaf balance or an aggregated sub-total.

    ``level`` is the derived tree depth (roots are 1) rather than the upstream
    ``AccountNode.level``, and ``parent_code`` is the *resolved* attach point, so a
    re-attached orphan reports the hierarchy the rollup actually used. Frozen so a
    published row sequence cannot be mutated after materialization.
    """

    code: str
    label: str
    level: int
    is_subtotal: bool
    amount: CurrencyAmount
    parent_code: str | None
    orphan: bool = False
    has_missing: bool = False

    def __post_init__(self) -> None:
        """Re-check the projection at construction; absence stays a sentinel."""
        if not isinstance(self.amount, CurrencyAmount):
            raise TypeError(
                "amount must be CurrencyAmount; use CurrencyAmount.MISSING for an "
                "absent total, never None"
            )
        if self.level < 1:
            raise ValueError("level must be a positive derived depth")

def rollup(
    nodes: list[AccountNode],
    balances: Mapping[str, CurrencyAmount],
    precision: int,
) -> list[RollupRow]:
    """Roll leaf balances up the account tree into an ordered subtotal/leaf row list.

    ``precision`` is the document-wide currency decimal places
    (``PrecisionConfig.currency_dp``) and is applied exactly once per subtotal, at
    materialization. Leaf amounts pass through as stored: the debit/credit statement
    orientation flip is applied by the strategy descriptor that builds ``balances`` via
    ``AccountNode.sign_convention()``, so this module never derives a sign from data
    (CWE-682). Balances keyed by codes absent from ``nodes`` contribute nothing,
    keeping an injected code out of the reported totals.
    """
    if not nodes:
        # An empty hierarchy is a legitimate empty result set, not a data fault.
        return []

    by_code = _index_nodes(nodes)
    _detect_cycles(by_code)
    attach, orphan_codes = _attach_points(by_code)
    children = _children_map(by_code, attach)
    ordered, depth_of = _preorder(attach, children, len(by_code))
    totals, has_missing = _postorder_totals(ordered, children, balances)

    rows: list[RollupRow] = []
    for code in ordered:
        total = totals[code]
        if children[code]:
            amount = (
                CurrencyAmount.MISSING
                if total is None
                else CurrencyAmount(total, precision).scale(
                    precision, "ROUND_HALF_EVEN"
                )
            )
        else:
            amount = _leaf_amount(balances, code)
        rows.append(
            RollupRow(
                code=code,
                label=by_code[code].name,
                level=depth_of[code],
                is_subtotal=bool(children[code]),
                amount=amount,
                parent_code=attach[code],
                orphan=code in orphan_codes,
                has_missing=has_missing[code],
            )
        )
    return rows

def _index_nodes(nodes: list[AccountNode]) -> dict[str, AccountNode]:
    """Map each node by code, rejecting codes that appear twice."""
    by_code: dict[str, AccountNode] = {}
    for node in nodes:
        if not isinstance(node, AccountNode):
            raise TypeError("nodes must contain AccountNode instances")
        if node.code in by_code:
            # Ambiguous identity would make tree shape depend on input order.
            raise DomainError(
                message="Duplicate account code in hierarchy",
                code="DUPLICATE_ACCOUNT_CODE",
                context={"code": node.code},
            )
        by_code[node.code] = node
    return by_code

def _detect_cycles(by_code: Mapping[str, AccountNode]) -> None:
    """Walk every parent chain with gray/black coloring; a gray re-entry is a cycle.

    Reads raw ``parent`` links restricted to known codes and runs before orphan
    re-attachment, so a closed cycle is reported as a cycle rather than as a missing
    root. It is a pre-pass over edges only: a malformed tree is rejected before any
    aggregation state exists.
    """
    state: dict[str, str] = {}
    for start in sorted(by_code):
        if state.get(start) == _BLACK:
            continue
        path: list[str] = []
        position: dict[str, int] = {}
        current: str | None = start
        while current is not None and current in by_code and state.get(current) is None:
            state[current] = _GRAY
            position[current] = len(path)
            path.append(current)
            current = by_code[current].parent
        if current is not None and current in by_code and state.get(current) == _GRAY:
            # Gray nodes only ever come from the current path, so the slice is the cycle.
            cycle = path[position[current]:]
            raise DomainError(
                message="Account hierarchy contains a cycle",
                code="ACCOUNT_CYCLE",
                # Truncated, never echoed in full: codes are identifiers only.
                context={"path": cycle[:_MAX_PATH_ITEMS]},
            )
        for code in path:
            state[code] = _BLACK

def _attach_points(
    by_code: Mapping[str, AccountNode],
) -> tuple[dict[str, str | None], set[str]]:
    """Resolve every node's effective parent, re-attaching dangling references."""
    roots = sorted(code for code, node in by_code.items() if node.parent is None)
    if not roots:
        # Acyclic yet no anchor: every reference points outside the node set.
        # Continuing would drop the whole chart of accounts rather than fail.
        raise DomainError(
            message="Account hierarchy has no root node",
            code="NO_VALID_ROOT",
            context={"node_count": len(by_code)},
        )

    # Lexicographically-first root keeps the attach point independent of input order.
    default_root = roots[0]
    attach: dict[str, str | None] = {}
    orphans: set[str] = set()
    for code, node in by_code.items():
        if node.parent is None:
            attach[code] = None
        elif node.parent in by_code:
            attach[code] = node.parent
        else:
            # Reported and flagged rather than silently omitted, so a missing
            # intermediate group never hides a posted balance.
            attach[code] = default_root
            orphans.add(code)
    return attach, orphans

def _children_map(
    by_code: Mapping[str, AccountNode],
    attach: Mapping[str, str | None],
) -> dict[str, list[str]]:
    """Build parent -> child-code lists in ascending code order."""
    children: dict[str, list[str]] = {code: [] for code in by_code}
    for code, parent in attach.items():
        if parent is not None:
            children[parent].append(code)
    # Lexicographic code order is the sole ordering authority; the caller's list
    # permutation must not reach the output (determinism, section 2.4).
    for codes in children.values():
        codes.sort()
    return children

def _preorder(
    attach: Mapping[str, str | None],
    children: Mapping[str, list[str]],
    node_count: int,
) -> tuple[list[str], dict[str, int]]:
    """Iterative pre-order walk from roots; returns visit order and derived depths."""
    roots = sorted(code for code, parent in attach.items() if parent is None)
    ordered: list[str] = []
    depth_of: dict[str, int] = {}
    # Children are pushed in reverse so pops ascend by code; roots are pre-reversed
    # for the same reason.
    stack: list[tuple[str, int]] = [(code, 1) for code in reversed(roots)]
    while stack:
        code, depth = stack.pop()
        if depth > _MAX_DEPTH:
            # Raised here rather than by the interpreter: RecursionError would be an
            # infrastructure fault, not the actionable data fault this is (CWE-674).
            raise DomainError(
                message="Account hierarchy exceeds the maximum depth",
                code="ACCOUNT_DEPTH_EXCEEDED",
                context={"max_depth": _MAX_DEPTH, "code": code},
            )
        ordered.append(code)
        depth_of[code] = depth
        if len(ordered) > node_count:
            # Unreachable on the acyclic graph the pre-pass guarantees; kept as a
            # backstop against a traversal that would never terminate (CWE-835).
            raise DomainError(
                message="Account hierarchy traversal exceeded its visit budget",
                code="ROLLUP_ITERATION_OVERFLOW",
                context={"node_count": node_count},
            )
        for child in reversed(children[code]):
            stack.append((child, depth + 1))
    return ordered, depth_of

def _postorder_totals(
    ordered: list[str],
    children: Mapping[str, list[str]],
    balances: Mapping[str, CurrencyAmount],
) -> tuple[dict[str, Decimal | None], dict[str, bool]]:
    """Sum each subtree exactly, unrounded; ``None`` marks a wholly missing subtree.

    Reversing the pre-order visits every child before its parent, which replaces
    recursion with a single linear pass. ``CurrencyAmount.add`` cannot be used here: it
    collapses on *any* missing operand, whereas a parent with some present children
    must still report their partial sum alongside the missing flag.
    """
    totals: dict[str, Decimal | None] = {}
    has_missing: dict[str, bool] = {}
    for code in reversed(ordered):
        child_codes = children[code]
        if not child_codes:
            amount = _leaf_amount(balances, code)
            totals[code] = None if amount.is_missing else amount.value
            has_missing[code] = amount.is_missing
            continue
        present = [totals[child] for child in child_codes if totals[child] is not None]
        if present:
            # Exact accumulation: rounding belongs to materialization alone, so a
            # crafted spread of amounts cannot be exploited through per-step rounding.
            totals[code] = sum(present, start=Decimal(0))
        else:
            totals[code] = None
        has_missing[code] = any(has_missing[child] for child in child_codes)
    return totals, has_missing

def _leaf_amount(
    balances: Mapping[str, CurrencyAmount],
    code: str,
) -> CurrencyAmount:
    """Read a leaf's posted amount, defaulting to the MISSING sentinel."""
    amount = balances.get(code)
    if amount is None or amount.is_missing:
        # Zero is a posted position; absence renders as an em dash and is flagged in
        # report metadata (section 7).
        return CurrencyAmount.MISSING
    return amount
