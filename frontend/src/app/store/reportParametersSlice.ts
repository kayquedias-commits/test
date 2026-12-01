/**
 * In-progress report-generation parameter draft store.
 *
 * The Generator wizard (type → period → entity → filters → formatting) spans
 * several interactions; a session timeout mid-composition must lose nothing
 * user-visible (§7, §6.6). Every field edit lands here via `setParams`,
 * auto-persists to sessionStorage on a debounce, and is rehydrated by
 * `restore()` when the wizard is re-entered after re-auth. The slice persists
 * WHAT the analyst selected, never WHERE they were — wizard step state stays
 * in the wizard component so a reordered or sidebar-navigated flow never
 * reads a stale step index from storage.
 *
 * @security Values rehydrated from sessionStorage are untrusted: any
 * same-origin script, browser extension, or devtools session can write them.
 * `restore()` therefore rebuilds the draft from a strict allowlist of fields,
 * enum values, ID/date patterns, and length caps, and rejects any object
 * carrying `__proto__`/`constructor`/`prototype` keys (CWE-1321). This file
 * performs STRUCTURAL validation only — no HTML encoding: neutralization at
 * render time is the presentation layer's responsibility (CWE-79), and
 * restored strings must reach the DOM exclusively via framework text nodes,
 * never dangerouslySetInnerHTML or innerHTML. The draft holds query
 * parameters only — entity ids, ISO dates, filter bounds, formatting
 * toggles — never tokens, result rows, or financial values. The idempotency
 * key lives with the generation flow (`Idempotency-Key` header), not here;
 * `GenerateRequest` structurally excludes it.
 */

import { create } from 'zustand';

import type { FilterCriterion, GenerateRequest, PrecisionMode } from '@/types/report';
import { clearDraft, loadDraftResult, saveDraft } from '@/utils/formPersistence';

/** Partial-typed draft: a mid-wizard user has completed only some steps. */
export type ReportParameterDraft = Partial<GenerateRequest>;

/**
 * Discriminated restore outcome so the recovery UI can render specific copy:
 * `'restored'` → confirmation toast; `'corrupt'` → "previous draft was
 * invalid" notice (the draft existed and was discarded — a trust event,
 * never silent); `'empty'` → normal first visit, no toast.
 */
export type RestoreResult = 'restored' | 'corrupt' | 'empty';

export interface ReportParametersState {
  params: ReportParameterDraft;
  /** Shallow-merges an allowlisted patch; `filters`/`formatting_options` replace wholesale when present. Auto-persists (debounced). */
  setParams(patch: Partial<GenerateRequest>): void;
  /** Returns to the empty baseline and clears storage (the "Start Over" / logout path). */
  reset(): void;
  /** Cancels any pending debounce and writes the current draft synchronously. */
  persist(): void;
  /** Rehydrates the stored draft; never throws. See the identity contract on the implementation. */
  restore(): RestoreResult;
}

// Matches the documented wizard-draft key in formPersistence.ts.
const DRAFT_KEY = 'report-parameters';

// The generation spec pins 300 ms (typing stays off the write path, INP
// budget); the write itself is a single small sessionStorage setItem.
const PERSIST_DEBOUNCE_MS = 300;

const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

// Opaque UUIDv4/ULID-style charset: excludes HTML metacharacters by
// construction, so no escaping gap exists at downstream text-node render.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const KNOWN_REPORT_TYPES = new Set([
  'income_statement',
  'balance_sheet',
  'cash_flow',
  'trial_balance',
  'ad_hoc',
]);

const FILTER_DIMENSIONS = new Set(['department', 'cost_center', 'account_range']);
const FILTER_OPS = new Set(['in', 'between', 'eq']);
const NEGATIVE_CONVENTIONS = new Set(['parentheses', 'sign']);
const ROUNDING_MODES = new Set(['half_even']);

const MAX_FILTERS = 50;
const MAX_FILTER_VALUES = 100;
const MAX_VALUE_LENGTH = 256;
const MAX_VISIBLE_COLUMNS = 64;
const MAX_DP = 8;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const PATCHABLE_FIELDS: readonly (keyof GenerateRequest)[] = [
  'report_type',
  'period_start',
  'period_end',
  'entity_id',
  'fiscal_calendar_id',
  'filters',
  'formatting_options',
];

/** Single source of truth for wizard defaults — import this, never re-literal it (Nielsen #4). */
export const emptyDraft: ReportParameterDraft = Object.freeze({
  filters: [] as FilterCriterion[],
  formatting_options: Object.freeze({
    precision: Object.freeze<Partial<PrecisionMode>>({ negative_convention: 'parentheses' }),
  }),
});

function emptyDraftCopy(): ReportParameterDraft {
  return {
    filters: [],
    formatting_options: { precision: { negative_convention: 'parentheses' } },
  };
}

export const initialReportParametersState: Readonly<{ params: ReportParameterDraft }> =
  Object.freeze({ params: emptyDraftCopy() });

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasForbiddenKey(value: unknown, depth: number): boolean {
  if (depth > 3) return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKey(item, depth + 1));
  }
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasForbiddenKey(value[key], depth + 1)) return true;
  }
  return false;
}

function isBoundedStringArray(value: unknown, maxItems: number, maxLength: number): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= maxItems &&
    value.every((item) => typeof item === 'string' && item.length > 0 && item.length <= maxLength)
  );
}

function sanitizeFilters(value: unknown): FilterCriterion[] | null {
  if (!Array.isArray(value) || value.length > MAX_FILTERS) return null;
  const filters: FilterCriterion[] = [];
  for (const raw of value) {
    if (!isPlainObject(raw)) return null;
    const keys = Object.keys(raw);
    if (keys.length !== 3 || !keys.every((k) => k === 'dimension' || k === 'op' || k === 'values')) {
      return null;
    }
    const { dimension, op, values } = raw;
    if (typeof dimension !== 'string' || !FILTER_DIMENSIONS.has(dimension)) return null;
    if (typeof op !== 'string' || !FILTER_OPS.has(op)) return null;
    if (!isBoundedStringArray(values, MAX_FILTER_VALUES, MAX_VALUE_LENGTH)) return null;
    filters.push({ dimension: dimension as FilterCriterion['dimension'], op: op as FilterCriterion['op'], values });
  }
  return filters;
}

function sanitizeFormattingOptions(value: unknown): GenerateRequest['formatting_options'] | null {
  if (!isPlainObject(value)) return null;
  for (const key of Object.keys(value)) {
    if (key !== 'precision' && key !== 'column_visibility') return null;
  }
  const options: GenerateRequest['formatting_options'] = {};

  if (value.precision !== undefined) {
    if (!isPlainObject(value.precision)) return null;
    const precision: Partial<PrecisionMode> = {};
    for (const key of Object.keys(value.precision)) {
      if (key !== 'currency_dp' && key !== 'rate_dp' && key !== 'rounding' && key !== 'negative_convention') {
        return null;
      }
    }
    const { currency_dp, rate_dp, rounding, negative_convention } = value.precision;
    if (currency_dp !== undefined) {
      if (typeof currency_dp !== 'number' || !Number.isInteger(currency_dp) || currency_dp < 0 || currency_dp > MAX_DP) {
        return null;
      }
      precision.currency_dp = currency_dp;
    }
    if (rate_dp !== undefined) {
      if (typeof rate_dp !== 'number' || !Number.isInteger(rate_dp) || rate_dp < 0 || rate_dp > MAX_DP) {
        return null;
      }
      precision.rate_dp = rate_dp;
    }
    if (rounding !== undefined) {
      if (typeof rounding !== 'string' || !ROUNDING_MODES.has(rounding)) return null;
      precision.rounding = 'half_even';
    }
    if (negative_convention !== undefined) {
      if (typeof negative_convention !== 'string' || !NEGATIVE_CONVENTIONS.has(negative_convention)) return null;
      precision.negative_convention = negative_convention as PrecisionMode['negative_convention'];
    }
    options.precision = precision;
  }

  if (value.column_visibility !== undefined) {
    if (!isBoundedStringArray(value.column_visibility, MAX_VISIBLE_COLUMNS, 64)) return null;
    if (!value.column_visibility.every((id) => OPAQUE_ID_PATTERN.test(id))) return null;
    options.column_visibility = value.column_visibility;
  }

  return options;
}

/**
 * Rebuild (never merge) a draft from only allowlisted, validated fields —
 * unknown keys can never reach the store or the prototype chain. A draft
 * with zero valid fields is still valid: restore is permissive on field
 * presence (a partial mid-wizard draft is normal) and strict only on
 * corruption.
 */
function sanitizeDraft(value: unknown): ReportParameterDraft | null {
  try {
    if (!isPlainObject(value)) return null;
    if (hasForbiddenKey(value, 0)) return null;

    const draft: ReportParameterDraft = {};

    if (value.report_type !== undefined) {
      if (typeof value.report_type !== 'string' || !KNOWN_REPORT_TYPES.has(value.report_type)) return null;
      draft.report_type = value.report_type;
    }
    if (value.period_start !== undefined) {
      if (typeof value.period_start !== 'string' || !ISO_DATE_PATTERN.test(value.period_start)) return null;
      draft.period_start = value.period_start;
    }
    if (value.period_end !== undefined) {
      if (typeof value.period_end !== 'string' || !ISO_DATE_PATTERN.test(value.period_end)) return null;
      draft.period_end = value.period_end;
    }
    if (value.entity_id !== undefined) {
      if (typeof value.entity_id !== 'string' || !OPAQUE_ID_PATTERN.test(value.entity_id)) return null;
      draft.entity_id = value.entity_id;
    }
    if (value.fiscal_calendar_id !== undefined) {
      if (typeof value.fiscal_calendar_id !== 'string' || !OPAQUE_ID_PATTERN.test(value.fiscal_calendar_id)) return null;
      draft.fiscal_calendar_id = value.fiscal_calendar_id;
    }
    if (value.filters !== undefined) {
      const filters = sanitizeFilters(value.filters);
      if (filters === null) return null;
      draft.filters = filters;
    }
    if (value.formatting_options !== undefined) {
      const options = sanitizeFormattingOptions(value.formatting_options);
      if (options === null) return null;
      draft.formatting_options = options;
    }
    return draft;
  } catch {
    return null;
  }
}

let persistTimer: ReturnType<typeof setTimeout> | null = null;

function cancelPendingPersist(): void {
  if (persistTimer !== null) {
    clearTimeout(persistTimer);
    persistTimer = null;
  }
}

function schedulePersist(params: ReportParameterDraft): void {
  cancelPendingPersist();
  persistTimer = setTimeout(() => {
    persistTimer = null;
    saveDraft(DRAFT_KEY, params);
  }, PERSIST_DEBOUNCE_MS);
}

if (typeof window !== 'undefined') {
  // Flush synchronously on unload — an awaited write may not complete, and
  // a lost final edit is exactly the loss this slice exists to prevent.
  window.addEventListener('beforeunload', () => {
    if (persistTimer === null) return;
    persistTimer = null;
    try {
      saveDraft(DRAFT_KEY, useReportParametersStore.getState().params);
    } catch {
      // Fire-and-forget: unload must never be blocked by a failed write.
    }
  });
}

export const useReportParametersStore = create<ReportParametersState>((set, get) => ({
  ...initialReportParametersState,

  setParams(patch: Partial<GenerateRequest>): void {
    const source = patch as Record<string, unknown>;
    const merged: ReportParameterDraft = { ...get().params };
    const target = merged as Record<string, unknown>;
    for (const field of PATCHABLE_FIELDS) {
      // Key-presence copy, not raw spread: an untyped object at a consumer
      // site cannot smuggle foreign keys (e.g. a stale idempotency key) in.
      if (Object.prototype.hasOwnProperty.call(source, field)) {
        target[field] = source[field];
      }
    }
    set({ params: merged });
    schedulePersist(merged);
  },

  reset(): void {
    // Order is load-bearing: cancel the debounce BEFORE clearing storage,
    // or a write armed by a recent edit re-seeds the draft the user just
    // discarded (silent resurrection of explicitly thrown-away parameters).
    cancelPendingPersist();
    clearDraft(DRAFT_KEY);
    set({ params: emptyDraftCopy() });
  },

  persist(): void {
    cancelPendingPersist();
    saveDraft(DRAFT_KEY, get().params);
  },

  /**
   * Rehydrate the stored draft. Identity contract: callers
   * (ReportWizardPage mount, SessionExpiredPage, RedirectContextReplay) MUST
   * confirm the same authenticated principal (JWT `sub`) created the draft
   * before calling — sessionStorage is per-tab, not per-user, and a shared
   * finance terminal can hand the next analyst the previous analyst's
   * entity selections.
   */
  restore(): RestoreResult {
    try {
      const result = loadDraftResult<unknown>(DRAFT_KEY);
      if (result.status === 'missing' || result.status === 'unavailable') return 'empty';
      if (result.status === 'corrupt' || result.status === 'version_mismatch') {
        // Purge before returning so a poisoned key cannot loop through the
        // discard path on every subsequent mount.
        clearDraft(DRAFT_KEY);
        return 'corrupt';
      }
      const draft = sanitizeDraft(result.value);
      if (draft === null) {
        clearDraft(DRAFT_KEY);
        return 'corrupt';
      }
      set({ params: draft });
      return 'restored';
    } catch {
      // Never throw: an exception here at wizard mount would crash the
      // React tree at the exact moment the user is trying to recover.
      return 'empty';
    }
  },
}));

/** Field-level selectors are preferred over this whole-params selector to avoid cascade re-renders. */
export const selectReportParams = (state: ReportParametersState): ReportParameterDraft => state.params;
