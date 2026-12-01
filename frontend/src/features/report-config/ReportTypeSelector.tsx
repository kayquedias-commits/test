import { useCallback, useMemo, useRef } from 'react';
import type { ComponentType, ReactElement } from 'react';

import { Select } from '../../components/forms/Select';
import type { SelectOption } from '../../components/forms/Select';
import { Tooltip } from '../../components/ui/Tooltip';

const DEFAULT_ID = 'report-type';
const VALID_ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]*$/;

// Above this many choices the registry needs search + category grouping (Hick's Law); below it the
// control collapses to a plain single-select with no search field.
const HICKS_SEARCH_THRESHOLD = 7;

const LABEL_TEXT = 'Report type';
const PLACEHOLDER = 'Select a report type…';
const HELP_TEXT =
  'The report type determines the sections and aggregation strategy applied by the generation engine.';
const LOADING_MESSAGE = 'Loading report types…';
const EMPTY_REGISTRY_MESSAGE =
  'No report types are available for your role. Contact your administrator.';
// The search string lives inside Select and is never handed back out, so the no-match guidance is
// static rather than an echo of the live query.
const NO_MATCH_MESSAGE = 'No report types match your search — try a different term.';

/** A report type as published by the backend template/report-type registry. */
export interface ReportTypeOption {
  value: string;
  label: string;
  category: 'Statements' | 'Balances & Positions' | 'Cash & Liquidity' | 'Ad hoc';
  description?: string;
  icon?: 'statement' | 'balance' | 'cash' | 'ledger';
}

export interface ReportTypeSelectorProps {
  /** Raw `value` of the chosen type, or null while nothing is selected. */
  value: string | null;
  /** Receives the unmodified `option.value`; validation stays with the API. */
  onChange: (reportTypeId: string) => void;
  /** Registry entries supplied by the service layer — never hard-coded here. */
  options: ReportTypeOption[];
  error?: string | null;
  disabled?: boolean;
  /** True while the registry is still being fetched; renders a reserved-height skeleton. */
  loading?: boolean;
  /** Base DOM id for the control and its `-hint` / `-error` companions. */
  id?: string;
}

/**
 * Step 1 of the report wizard: pick the template-driven report type (income statement, balance
 * sheet, cash flow, trial balance, …) that decides which sections and aggregation strategy the
 * generation engine applies.
 *
 * Selection itself is delegated entirely to the canonical `Select` primitive — search, debounce,
 * category grouping, keyboard behavior and error wiring are its responsibility, not this file's.
 * This component adds the domain shape: the `ReportTypeOption` contract, the category mapping, a
 * persistent summary card that keeps the choice visible after selection, and the contextual help.
 *
 * @param options Registry entries; labels, descriptions and categories are untrusted API strings
 *                rendered as text nodes only.
 * @param onChange Emits the raw registry identifier so the generation request keeps its integrity.
 */
export function ReportTypeSelector({
  value,
  onChange,
  options,
  error = null,
  disabled = false,
  loading = false,
  id,
}: ReportTypeSelectorProps): ReactElement {
  // An id reaching the DOM as an attribute and as an aria-describedby target must not carry
  // markup-significant characters, so non-conforming values fall back to the default.
  const controlId = id !== undefined && VALID_ID_PATTERN.test(id) ? id : DEFAULT_ID;

  const selectRef = useRef<HTMLButtonElement | HTMLSelectElement | null>(null);

  const selectOptions = useMemo<SelectOption[]>(
    () =>
      options.map((option) => ({
        value: option.value,
        label: option.label,
        description: option.description,
        group: option.category,
      })),
    [options],
  );

  const selected = useMemo(
    () =>
      value === null || value === ''
        ? null
        : options.find((option) => option.value === value) ?? null,
    [options, value],
  );

  // Evaluated per render: an admin registering or retiring templates changes the disclosure mode
  // without a code change.
  const showSearch = options.length > HICKS_SEARCH_THRESHOLD;

  const noOptions = !loading && options.length === 0;

  const handleChange = useCallback(
    (next: string | string[]) => {
      // Single-select control: a list value can only come from a misuse of the primitive, so it is
      // ignored rather than coerced into a meaningless identifier.
      if (typeof next === 'string') {
        onChange(next);
      }
    },
    [onChange],
  );

  // Reopening through the primitive's own trigger keeps one keyboard model; in native mode the
  // same call opens the platform picker.
  const openSelectionControl = () => {
    selectRef.current?.click();
  };

  const SelectedIcon = selected?.icon !== undefined ? ICONS[selected.icon] : undefined;
  const cardDisabled = disabled || loading || noOptions;

  return (
    <div className="report-type-selector">
      {loading ? (
        <div className="report-type-selector__skeleton" role="status" aria-busy="true">
          <span className="visually-hidden">{LOADING_MESSAGE}</span>
          <span className="report-type-selector__skeleton-bar" aria-hidden="true" />
          <span
            className="report-type-selector__skeleton-bar report-type-selector__skeleton-bar--card"
            aria-hidden="true"
          />
        </div>
      ) : (
        <Select
          ref={selectRef}
          id={controlId}
          label={LABEL_TEXT}
          options={selectOptions}
          value={value}
          onChange={handleChange}
          searchable={showSearch}
          error={error}
          hint={HELP_TEXT}
          disabled={disabled}
          required
          placeholder={PLACEHOLDER}
          emptyMessage={noOptions ? EMPTY_REGISTRY_MESSAGE : NO_MATCH_MESSAGE}
        />
      )}

      {/* The card carries no aria-expanded: the listbox's open state belongs to Select and cannot
          be observed from here, so claiming one would misreport state to assistive tech. */}
      <button
        type="button"
        className={`report-type-card${
          selected === null ? ' report-type-card--placeholder' : ''
        }`}
        aria-label={
          selected === null
            ? PLACEHOLDER
            : `Report type: ${selected.label}, ${selected.category}. Change selection.`
        }
        aria-haspopup="listbox"
        disabled={cardDisabled}
        onClick={openSelectionControl}
      >
        {selected !== null ? (
          <>
            {SelectedIcon !== undefined && (
              <span className="report-type-card__icon">
                <SelectedIcon />
              </span>
            )}
            <span className="report-type-card__content">
              <span className="report-type-card__title">{selected.label}</span>
              <span className="report-type-card__meta">{selected.category}</span>
            </span>
            <span className="report-type-card__check">
              <CheckGlyph />
            </span>
          </>
        ) : (
          <span className="report-type-card__placeholder-text">{PLACEHOLDER}</span>
        )}
      </button>

      {noOptions && (
        <p className="report-type-selector__empty" role="status">
          <MagnifierGlyph />
          {EMPTY_REGISTRY_MESSAGE}
        </p>
      )}

      <p className="report-type-selector__help">
        <Tooltip
          id={`${controlId}-help`}
          content={HELP_TEXT}
          showHelpIcon
          disabled={disabled}
        >
          {null}
        </Tooltip>
      </p>
    </div>
  );
}

/**
 * Icon per registry `icon` key. Keys are mapped to statically authored components: building a class
 * name or asset path from a runtime string would let registry data steer resource loading.
 */
const ICONS: Record<NonNullable<ReportTypeOption['icon']>, ComponentType> = {
  statement: StatementGlyph,
  balance: BalanceGlyph,
  cash: CashGlyph,
  ledger: LedgerGlyph,
};

/** Decorative by design: the adjacent option/card label already names the type. */
function StatementGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" />
      <polyline points="14 3 14 8 19 8" />
      <line x1="9" y1="13" x2="15" y2="13" />
      <line x1="9" y1="17" x2="13" y2="17" />
    </svg>
  );
}

function BalanceGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 3v18" />
      <path d="M5 7h14" />
      <path d="M5 7 2 14a3 3 0 0 0 6 0z" />
      <path d="M19 7l-3 7a3 3 0 0 0 6 0z" />
      <path d="M8 21h8" />
    </svg>
  );
}

function CashGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 2.5s6 6.2 6 10.2a6 6 0 0 1-12 0c0-4 6-10.2 6-10.2z" />
      <path d="M9.5 13.5a2.5 2.5 0 0 0 2.5 2.5" />
    </svg>
  );
}

function LedgerGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <line x1="3" y1="10" x2="21" y2="10" />
      <line x1="10" y1="10" x2="10" y2="20" />
    </svg>
  );
}

function CheckGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={3}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

function MagnifierGlyph(): ReactElement {
  return (
    <svg
      className="report-type-selector__empty-icon"
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <circle cx="11" cy="11" r="7" />
      <line x1="21" y1="21" x2="16.5" y2="16.5" />
    </svg>
  );
}
