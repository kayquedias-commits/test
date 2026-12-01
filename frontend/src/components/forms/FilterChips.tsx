import { type FocusEvent, type KeyboardEvent, type MouseEvent, memo, useCallback, useEffect, useRef, useState } from 'react';
import type { FilterCriterion } from '../../types/report';

// Presentational component: layout/skin live in the application stylesheet
// (classes prefixed `filter-chips__`). Renders labels as JSX text only —
// criterion values are untrusted and must never reach an HTML sink or a
// href/title/alt attribute (see the contract note in types/report.ts).

export interface FilterChipsProps {
  value: FilterCriterion[];
  onRemove?: (index: number) => void;
  readOnly?: boolean;
  label?: string;
  maxVisible?: number;
}

const DIMENSION_LABELS: Record<FilterCriterion['dimension'], string> = {
  department: 'Department',
  cost_center: 'Cost Center',
  account_range: 'Account Range',
};

function humanValue(criterion: FilterCriterion): string {
  return criterion.values.join(', ');
}

function chipText(criterion: FilterCriterion): string {
  return `${DIMENSION_LABELS[criterion.dimension]}: ${humanValue(criterion)}`;
}

interface FilterChipProps {
  criterion: FilterCriterion;
  index: number;
  editable: boolean;
  isFocused: boolean;
  hidden: boolean;
  registerRef: (index: number, node: HTMLButtonElement | null) => void;
}

const FilterChip = memo(function FilterChip({
  criterion,
  index,
  editable,
  isFocused,
  hidden,
  registerRef,
}: FilterChipProps) {
  return (
    <li
      className={hidden ? 'filter-chips__item filter-chips__item--hidden' : 'filter-chips__item'}
      aria-hidden={hidden || undefined}
    >
      <span className="filter-chips__dimension">{DIMENSION_LABELS[criterion.dimension]}:</span>
      <span className="filter-chips__label">{humanValue(criterion)}</span>
      {editable && (
        <button
          type="button"
          ref={(node) => registerRef(index, node)}
          className="filter-chips__remove"
          data-chip-index={index}
          aria-label={`Remove filter ${chipText(criterion).replace(': ', ' ')}`}
          tabIndex={isFocused && !hidden ? 0 : -1}
        >
          <span aria-hidden="true">&times;</span>
        </button>
      )}
    </li>
  );
});

/**
 * Controlled, presentation-only display of applied report filters as
 * individually removable chips. Owns no filter state; reports removals
 * upward via `onRemove(index)` into the parent's `FilterCriterion[]`.
 */
export default function FilterChips({
  value,
  onRemove,
  readOnly = false,
  label,
  maxVisible = 7,
}: FilterChipsProps) {
  const editable = !readOnly && typeof onRemove === 'function';
  const [focusedIndex, setFocusedIndex] = useState(0);
  const [isExpanded, setIsExpanded] = useState(false);
  const buttonRefs = useRef(new Map<number, HTMLButtonElement>());

  const registerRef = useCallback((index: number, node: HTMLButtonElement | null) => {
    if (node) {
      buttonRefs.current.set(index, node);
    } else {
      buttonRefs.current.delete(index);
    }
  }, []);

  const collapsedVisible = Math.max(1, maxVisible - 1);
  const hasOverflow = value.length > collapsedVisible;
  const overflowCount = Math.max(0, value.length - collapsedVisible);
  const visibleCount = hasOverflow && !isExpanded ? collapsedVisible : value.length;

  const focusChip = useCallback((index: number) => {
    setFocusedIndex(index);
    buttonRefs.current.get(index)?.focus();
  }, []);

  // Keep roving focus inside the visible range after removals or collapse.
  useEffect(() => {
    if (!editable || visibleCount === 0) return;
    if (focusedIndex >= visibleCount) {
      focusChip(Math.max(0, visibleCount - 1));
    }
  }, [editable, focusChip, focusedIndex, visibleCount]);

  const resolveChipIndex = (eventTarget: EventTarget | null): number | null => {
    const node = (eventTarget as HTMLElement | null)?.closest?.('[data-chip-index]');
    if (!node) return null;
    const index = Number(node.getAttribute('data-chip-index'));
    return Number.isInteger(index) ? index : null;
  };

  const handleClick = useCallback(
    (event: MouseEvent<HTMLUListElement>) => {
      if (!editable) return;
      const index = resolveChipIndex(event.target);
      if (index !== null) onRemove?.(index);
    },
    [editable, onRemove],
  );

  const handleFocus = useCallback(
    (event: FocusEvent<HTMLUListElement>) => {
      const index = resolveChipIndex(event.target);
      if (index !== null && index !== focusedIndex) setFocusedIndex(index);
    },
    [focusedIndex],
  );

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLUListElement>) => {
      if (event.key === 'Escape') {
        if (isExpanded) setIsExpanded(false);
        return;
      }
      if (!editable || visibleCount === 0) return;
      if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
        event.preventDefault();
        const delta = event.key === 'ArrowRight' ? 1 : -1;
        focusChip((focusedIndex + delta + visibleCount) % visibleCount);
      } else if (event.key === 'Backspace') {
        // Supplementary removal shortcut; don't leak to wizard step handlers.
        event.preventDefault();
        event.stopPropagation();
        onRemove?.(focusedIndex);
      }
    },
    [editable, focusChip, focusedIndex, isExpanded, onRemove, visibleCount],
  );

  if (value.length === 0) {
    return (
      <p className="filter-chips__empty" role="status">
        No filters applied &mdash; the full entity scope will be used
      </p>
    );
  }

  return (
    <ul
      className="filter-chips"
      aria-label={label ?? 'Applied filters'}
      aria-live="polite"
      onClick={handleClick}
      onFocus={handleFocus}
      onKeyDown={handleKeyDown}
    >
      {value.map((criterion, index) => (
        <FilterChip
          key={`${criterion.dimension}-${index}`}
          criterion={criterion}
          index={index}
          editable={editable}
          isFocused={index === focusedIndex}
          hidden={index >= visibleCount}
          registerRef={registerRef}
        />
      ))}
      {hasOverflow && (
        <li className="filter-chips__item filter-chips__item--overflow">
          <button
            type="button"
            className="filter-chips__overflow"
            aria-expanded={isExpanded}
            aria-label={isExpanded ? 'Show fewer filters' : `Show ${overflowCount} additional filters`}
            onClick={() => setIsExpanded((prev) => !prev)}
          >
            {isExpanded ? 'Show fewer' : `+${overflowCount} more`}
          </button>
        </li>
      )}
    </ul>
  );
}
