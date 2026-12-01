/**
 * Admin/Approver report-template editor (Workflow §4.3): create and edit the
 * strategy descriptors that standardize reporting. Every save produces a new
 * configuration version on the `superseded_by` chain, recorded in the audit
 * log, so the editor keeps versioning visible (read-only history, restore
 * re-enters the save flow, never mutates it).
 *
 * Architecture notes:
 * - All reads/writes go through `useTemplates` hooks; the page performs zero
 *   direct fetches (service-layer rule). Errors arrive as `TemplateError`
 *   whose display fields are static errorCopy strings — safe to render.
 * - The optimistic-concurrency token is read live from `template.version_no`
 *   at save time, never cached in a closure, so a post-409 retry can never
 *   resend a stale `If-Match` (CWE-362 lost-update guard).
 * - Route-level `RequireRole roles={['admin','approver']}` wiring lives in
 *   the router; this page assumes the server re-validates roles on every
 *   mutation. No credential or data-source fields belong here.
 * - All API/user-sourced strings render as JSX text only (CWE-79): no
 *   raw-HTML sinks, no `console.*` of DTOs.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { MouseEvent as ReactMouseEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import {
  useCreateTemplate,
  useDeleteSchedule,
  usePatchTemplate,
  useTemplate,
} from '../../api/hooks/useTemplates';
import type { TemplateError } from '../../api/hooks/useTemplates';
import { FormRow } from '../../components/forms/FormRow';
import { Select } from '../../components/forms/Select';
import type { SelectOption } from '../../components/forms/Select';
import { PrecisionSelect } from '../../components/forms/PrecisionSelect';
import type {
  NegativeConvention,
  PrecisionOptionSet,
  PrecisionPatch,
  RoundingMode,
} from '../../components/forms/PrecisionSelect';
import { Button } from '../../components/ui/Button';
import { Modal, useModalTrigger } from '../../components/ui/Modal';
import { toastBus } from '../../components/ui/Toast';
import { DIMENSION_LABELS, validateParameters } from '../report-config/validation';
import type {
  FilterSchemaField,
  PrecisionConfig,
  ReportTemplate,
} from '../../types/config';
import type { FilterCriterion, GenerateRequest } from '../../types/report';
import { formatTimestampUTC } from '../../utils/dates';

const MAX_NAME_LEN = 120;
const MAX_DESC_LEN = 500;
// Assumed calendar-span bound for the default-period offset until the fiscal
// calendar exposes its own span; mirrors the wizard's bounded-input posture.
const OFFSET_BOUNDS = 24;
const MAX_FILTER_ROWS = 5;
const HISTORY_VISIBLE_ROWS = 7;
// Peak-End: the "Saved as v{n}" badge lives ~3s before navigation.
const REDIRECT_AFTER_SAVE_MS = 3000;

type PeriodKind = ReportTemplate['default_period']['kind'];
type Frequency = 'daily' | 'weekly' | 'monthly' | 'quarterly' | 'semiannual' | 'annual';

type FormErrorKey = 'name' | 'description' | 'reportType' | 'offset' | 'filters' | 'precision';

// Canonical order drives the Save-button reason text and error-first flow.
const ERROR_ORDER: FormErrorKey[] = ['name', 'reportType', 'filters', 'precision', 'offset', 'description'];

const REPORT_TYPE_OPTIONS: SelectOption[] = [
  { value: 'income_statement', label: 'Income statement' },
  { value: 'balance_sheet', label: 'Balance sheet' },
  { value: 'cash_flow', label: 'Cash flow statement' },
  { value: 'trial_balance', label: 'Trial balance' },
];

const PERIOD_KIND_OPTIONS: SelectOption[] = [
  { value: 'fiscal_quarter', label: 'Fiscal quarter' },
  { value: 'fiscal_year', label: 'Fiscal year' },
  { value: 'month', label: 'Calendar month' },
  { value: 'custom', label: 'Custom range' },
];

// Six cadences — inside the Hick's-Law budget, so a plain select suffices.
const FREQUENCY_OPTIONS: SelectOption[] = [
  { value: 'daily', label: 'Every day' },
  { value: 'weekly', label: 'Weekly (Mondays)' },
  { value: 'monthly', label: 'Monthly' },
  { value: 'quarterly', label: 'Quarterly' },
  { value: 'semiannual', label: 'Twice a year' },
  { value: 'annual', label: 'Annually' },
];

const HOUR_OPTIONS: SelectOption[] = [
  { value: '0', label: '12:00 AM' },
  { value: '6', label: '6:00 AM' },
  { value: '8', label: '8:00 AM' },
  { value: '9', label: '9:00 AM' },
  { value: '12', label: '12:00 PM' },
  { value: '17', label: '5:00 PM' },
];

// Day-of-period options are constrained to the 5-field cron grammar the
// service layer accepts (digits only) — "last day" would produce an `L` token.
const DAY_OPTIONS: SelectOption[] = [
  { value: '1', label: 'On the 1st' },
  { value: '8', label: 'On the 8th' },
  { value: '15', label: 'On the 15th' },
  { value: '21', label: 'On the 21st' },
];

const DIMENSION_OPTIONS: SelectOption[] = (
  Object.entries(DIMENSION_LABELS) as Array<[FilterCriterion['dimension'], string]>
).map(([value, label]) => ({ value, label }));

const DEFAULT_PRECISION: PrecisionConfig = {
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
};

interface FilterDefaultRow {
  id: string;
  dimension: FilterCriterion['dimension'];
  value: string;
}

interface FormState {
  name: string;
  description: string;
  reportType: string;
  periodKind: PeriodKind;
  offsetText: string;
  filterRows: FilterDefaultRow[];
  precision: PrecisionConfig;
  scheduleEnabled: boolean;
  frequency: Frequency;
  hour: number;
  day: string;
}

const EMPTY_FORM: FormState = {
  name: '',
  description: '',
  reportType: '',
  periodKind: 'fiscal_quarter',
  offsetText: '',
  filterRows: [],
  precision: DEFAULT_PRECISION,
  scheduleEnabled: false,
  frequency: 'monthly',
  hour: 9,
  day: '1',
};

function hourLabel(hour: number): string {
  if (hour === 0) return '12:00 AM';
  if (hour === 12) return '12:00 PM';
  return hour < 12 ? `${hour}:00 AM` : `${hour - 12}:00 PM`;
}

function dayLabel(day: string): string {
  const option = DAY_OPTIONS.find((candidate) => candidate.value === day);
  return option ? option.label.replace(/^On the /, 'the ') : 'the 1st';
}

function labelOf(options: SelectOption[], value: string): string {
  const option = options.find((candidate) => candidate.value === value);
  return option ? option.label : value;
}

/**
 * Composes the canonical 5-field cron the scheduler stores. Display-only in
 * the browser — the string is inert data, never parsed or executed client-side,
 * and the server owns `next_run_at` evaluation.
 */
function composeCron(frequency: Frequency, hour: number, day: string): string {
  const hourText = String(hour);
  switch (frequency) {
    case 'daily':
      return `0 ${hourText} * * *`;
    case 'weekly':
      return `0 ${hourText} * * 1`;
    case 'monthly':
      return `0 ${hourText} ${day} * *`;
    case 'quarterly':
      return `0 ${hourText} ${day} 1,4,7,10 *`;
    case 'semiannual':
      return `0 ${hourText} ${day} 1,7 *`;
    case 'annual':
      return `0 ${hourText} ${day} 1 *`;
    default:
      return `0 ${hourText} ${day} * *`;
  }
}

/** Inverse of composeCron for the supported shapes; null = "unknown, use defaults". */
function parseCronToForm(cron: string): { frequency: Frequency; hour: number; day: string } | null {
  const parts = cron.trim().split(/\s+/);
  if (parts.length !== 5 || parts[0] !== '0') return null;
  const hour = Number(parts[1]);
  if (!Number.isInteger(hour) || hour < 0 || hour > 23) return null;
  if (!HOUR_OPTIONS.some((option) => Number(option.value) === hour)) return null;
  const [, , dayField, monthField, dowField] = parts;
  if (dayField === '*' && dowField === '*') return { frequency: 'daily', hour, day: '1' };
  if (dayField === '*' && dowField === '1') return { frequency: 'weekly', hour, day: '1' };
  if (!DAY_OPTIONS.some((option) => option.value === dayField)) return null;
  if (monthField === '*') return { frequency: 'monthly', hour, day: dayField };
  if (monthField === '1,4,7,10') return { frequency: 'quarterly', hour, day: dayField };
  if (monthField === '1,7') return { frequency: 'semiannual', hour, day: dayField };
  if (monthField === '1') return { frequency: 'annual', hour, day: dayField };
  return null;
}

function friendlySchedule(form: FormState): string {
  const time = `${hourLabel(form.hour)} UTC`;
  const when = dayLabel(form.day);
  switch (form.frequency) {
    case 'daily':
      return `Runs every day at ${time}`;
    case 'weekly':
      return `Runs every Monday at ${time}`;
    case 'monthly':
      return `Runs monthly, ${when}, at ${time}`;
    case 'quarterly':
      return `Runs quarterly, ${when}, at ${time}`;
    case 'semiannual':
      return `Runs twice a year, ${when}, at ${time}`;
    case 'annual':
      return `Runs annually, ${when}, at ${time}`;
    default:
      return `Runs on schedule ${time}`;
  }
}

function periodSummary(form: FormState): string {
  const kind = labelOf(PERIOD_KIND_OPTIONS, form.periodKind);
  const trimmed = form.offsetText.trim();
  const offset = Number(trimmed);
  if (trimmed !== '' && Number.isInteger(offset) && offset !== 0) {
    const direction = offset < 0 ? `${Math.abs(offset)} period(s) earlier` : `${offset} period(s) later`;
    return `${kind}, ${direction} than the current period`;
  }
  return kind;
}

function offsetIssue(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed === '') return null;
  const value = Number(trimmed);
  const message = `Period offset must be a whole number between −${OFFSET_BOUNDS} and +${OFFSET_BOUNDS}.`;
  if (!Number.isFinite(value) || !Number.isInteger(value)) return message;
  if (value < -OFFSET_BOUNDS || value > OFFSET_BOUNDS) return message;
  return null;
}

function probeFilters(form: FormState): FilterCriterion[] {
  return form.filterRows
    .filter((row) => row.value.trim() !== '')
    .map((row) => ({ dimension: row.dimension, op: 'in' as const, values: [row.value.trim()] }));
}

/**
 * Runs editor rules plus the shared preset validator over a generation-request
 * shaped probe. Only `report_type` / `filters` / `precision` from the shared
 * result apply: templates carry default-period logic instead of a concrete
 * period and entity, so those rule outputs would be false positives.
 */
function computeFormErrors(form: FormState): Partial<Record<FormErrorKey, string>> {
  const errors: Partial<Record<FormErrorKey, string>> = {};
  const name = form.name.trim();
  if (name.length === 0) errors.name = 'Template name is required.';
  else if (name.length > MAX_NAME_LEN) errors.name = `Name must be ${MAX_NAME_LEN} characters or fewer.`;
  if (form.description.length > MAX_DESC_LEN) {
    errors.description = `Description must be ${MAX_DESC_LEN} characters or fewer.`;
  }

  const probe: GenerateRequest = {
    report_type: form.reportType,
    period_start: '',
    period_end: '',
    entity_id: '',
    filters: probeFilters(form),
    formatting_options: { precision: form.precision },
  };
  const shared = validateParameters(probe);
  if (shared.report_type) errors.reportType = shared.report_type;
  if (shared.filters) errors.filters = shared.filters;
  if (shared.precision) errors.precision = shared.precision;

  const offset = offsetIssue(form.offsetText);
  if (offset) errors.offset = offset;
  return errors;
}

function firstErrorKey(errors: Partial<Record<FormErrorKey, string>>): FormErrorKey | null {
  for (const key of ERROR_ORDER) {
    if (errors[key]) return key;
  }
  return null;
}

function filterDefaultsToDraft(rows: FilterDefaultRow[]): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (const row of rows) {
    const value = row.value.trim();
    if (value !== '') result[row.dimension] = [value];
  }
  return result;
}

/** Wire DTO composed from editor state; structurally satisfies `TemplateDraft`. */
function composeDraft(form: FormState) {
  return {
    name: form.name.trim(),
    description: form.description.trim() === '' ? undefined : form.description.trim(),
    report_type: form.reportType,
    default_period: {
      kind: form.periodKind,
      ...(form.offsetText.trim() === ''
        ? {}
        : { offset: String(Number(form.offsetText.trim())) }),
    },
    filter_defaults: filterDefaultsToDraft(form.filterRows),
    formatting: { precision: form.precision },
    enabled: true,
    // An OFF schedule is omitted, not nulled: removal for a persisted schedule
    // is the dedicated DELETE path behind its own confirmation, so a PATCH
    // never silently drops a live recurring job as a side effect of Save.
    schedule: form.scheduleEnabled
      ? { cron: composeCron(form.frequency, form.hour, form.day), enabled: true, timezone: 'UTC' }
      : undefined,
  };
}

function snapshotOf(form: FormState): string {
  return JSON.stringify(form);
}

function singleValue(raw: string | string[]): string {
  return Array.isArray(raw) ? (raw[0] ?? '') : raw;
}

let filterRowSeq = 0;
function nextFilterRowId(): string {
  filterRowSeq += 1;
  return `filter-row-${filterRowSeq}`;
}

const EDITOR_STYLE_ID = 'frga-template-editor-styles';

// Same injected-<style> pattern as Modal.tsx (media queries and responsive
// table collapse are unreachable via style attributes; textContent keeps the
// write out of any HTML parser). Tokens carry fallbacks for non-themed hosts.
const EDITOR_CSS = `
.template-editor {
  max-width: var(--template-editor-max-width, 720px);
  margin-inline: auto;
  padding: var(--space-4, 16px);
  display: flex;
  flex-direction: column;
  gap: var(--space-6, 24px);
  font-family: var(--font-sans, system-ui, sans-serif);
  color: var(--color-ink, #1A1A2E);
}

.template-editor__skip-link {
  position: absolute;
  inline-size: 1px;
  block-size: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  color: var(--color-primary, #1D4ED8);
  background: var(--color-surface-raised, #FFFFFF);
}

.template-editor__skip-link:focus {
  position: static;
  inline-size: auto;
  block-size: auto;
  clip-path: none;
  padding: var(--space-2, 8px) var(--space-3, 12px);
  border-radius: var(--radius-md, 8px);
  outline: 2px solid var(--color-focus-ring, #1D4ED8);
  outline-offset: 2px;
}

.template-editor__breadcrumb {
  display: flex;
  align-items: center;
  gap: var(--space-3, 12px);
  flex-wrap: wrap;
}

.template-editor__header-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-3, 12px);
}

.template-editor__title {
  margin: 0;
  font-size: var(--text-2xl, 24px);
  font-weight: var(--font-bold, 700);
  line-height: var(--leading-tight, 1.25);
}

.template-editor__chip {
  display: inline-flex;
  align-items: center;
  gap: var(--space-1, 4px);
  padding: 2px var(--space-2, 8px);
  border-radius: var(--radius-full, 9999px);
  font-size: var(--text-xs, 12px);
  font-weight: var(--font-medium, 500);
}

.template-editor__chip--dirty {
  background: var(--color-surface-sunken, #FEF3C7);
  color: var(--color-ink, #92400E);
}

.template-editor__chip--saved {
  background: var(--color-primary, #1D4ED8);
  color: var(--color-primary-contrast, #FFFFFF);
  animation: te-badge-pop var(--transition-base, 200ms) cubic-bezier(0.34, 1.56, 0.64, 1);
}

@keyframes te-badge-pop {
  from { transform: scale(0.8); opacity: 0; }
  to { transform: scale(1); opacity: 1; }
}

.template-editor__sections {
  display: flex;
  flex-direction: column;
  gap: var(--space-8, 32px);
  padding-block-end: var(--space-4, 16px);
}

.template-editor__section {
  background: var(--color-surface-raised, #FFFFFF);
  border: 1px solid var(--color-border, #E2E4EA);
  border-radius: var(--radius-lg, 12px);
  padding: var(--space-6, 24px);
  box-shadow: var(--shadow-sm, 0 1px 2px rgba(0, 0, 0, 0.05));
  display: flex;
  flex-direction: column;
  gap: var(--space-4, 16px);
  animation: te-enter var(--transition-base, 250ms) cubic-bezier(0, 0, 0.2, 1) both;
}

@keyframes te-enter {
  from { transform: translateY(8px); opacity: 0; }
  to { transform: translateY(0); opacity: 1; }
}

.template-editor__section > h2 {
  margin: 0;
  font-size: var(--text-lg, 18px);
  font-weight: var(--font-semibold, 600);
  line-height: var(--leading-tight, 1.25);
}

.template-editor__help {
  margin: 0;
  font-size: var(--text-sm, 14px);
  color: var(--color-ink-muted, #4A4A68);
}

.template-editor__counter {
  display: block;
  text-align: end;
  font-size: var(--text-xs, 12px);
  color: var(--color-ink-muted, #8888A4);
  min-block-size: 1.25em;
}

.template-editor__counter--limit {
  color: var(--color-danger, #B91C1C);
}

.template-editor__grid-row {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-4, 16px);
}

.template-editor__grid-row > * {
  flex: 1 1 240px;
  min-inline-size: 0;
}

.template-editor__offset-input {
  inline-size: 120px;
  text-align: center;
}

.template-editor__filter-defaults {
  border: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: var(--space-3, 12px);
}

.template-editor__filter-legend {
  font-weight: var(--font-semibold, 600);
  padding: 0;
}

.template-editor__filter-row {
  display: flex;
  align-items: flex-end;
  gap: var(--space-3, 12px);
}

.template-editor__filter-row > :first-child { flex: 1 1 200px; }
.template-editor__filter-row > :nth-child(2) { flex: 1 1 220px; }

.template-editor__filter-remove {
  flex: 0 0 auto;
  inline-size: var(--touch-target, 44px);
  block-size: var(--touch-target, 44px);
  display: inline-grid;
  place-items: center;
  border: 1px solid var(--color-ink-muted, #4A4A68);
  border-radius: var(--radius-md, 8px);
  background: var(--color-surface-raised, #FFFFFF);
  color: var(--color-ink, #1A1A2E);
  cursor: pointer;
}

.template-editor__switch {
  display: inline-flex;
  align-items: center;
  gap: var(--space-3, 12px);
  min-block-size: var(--touch-target, 44px);
  min-inline-size: var(--touch-target, 44px);
  padding: 0 var(--space-3, 12px);
  border: 1px solid var(--color-ink-muted, #4A4A68);
  border-radius: var(--radius-md, 8px);
  background: var(--color-surface-raised, #FFFFFF);
  color: var(--color-ink, #1A1A2E);
  font: inherit;
  font-weight: var(--font-medium, 500);
  cursor: pointer;
}

.template-editor__switch:focus-visible {
  outline: 2px solid var(--color-focus-ring, #1D4ED8);
  outline-offset: 2px;
}

.template-editor__switch-track {
  position: relative;
  inline-size: 44px;
  block-size: 24px;
  border-radius: var(--radius-full, 9999px);
  background: var(--color-surface-sunken, #E5E7EB);
  transition: background-color var(--transition-fast, 150ms ease-out);
}

.template-editor__switch-thumb {
  position: absolute;
  inset-block-start: 2px;
  inset-inline-start: 2px;
  inline-size: 20px;
  block-size: 20px;
  border-radius: var(--radius-full, 9999px);
  background: var(--color-surface-raised, #FFFFFF);
  box-shadow: var(--shadow-sm, 0 1px 2px rgba(0, 0, 0, 0.05));
  transition: transform var(--transition-fast, 150ms ease-out);
}

.template-editor__switch[aria-checked='true'] .template-editor__switch-track {
  background: var(--color-primary, #1D4ED8);
}

.template-editor__switch[aria-checked='true'] .template-editor__switch-thumb {
  transform: translateX(20px);
}

.template-editor__cron {
  display: block;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-sm, 14px);
  background: var(--color-surface-sunken, #F3F4F6);
  color: var(--color-ink, #1A1A2E);
  padding: var(--space-2, 8px) var(--space-3, 12px);
  border-radius: var(--radius-sm, 4px);
  overflow-x: auto;
  min-block-size: var(--touch-target, 44px);
}

.template-editor__next-run {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2, 8px);
  align-self: flex-start;
  padding: var(--space-1, 4px) var(--space-3, 12px);
  border-radius: var(--radius-full, 9999px);
  background: var(--color-surface-sunken, #EBF8FF);
  font-size: var(--text-xs, 12px);
  font-weight: var(--font-medium, 500);
}

.template-editor__notice {
  border: 1px solid var(--color-border, #E2E4EA);
  border-inline-start: 4px solid var(--color-ink-muted, #4A4A68);
  border-radius: var(--radius-md, 8px);
  background: var(--color-surface-raised, #FFFFFF);
  padding: var(--space-4, 16px);
  display: flex;
  flex-direction: column;
  gap: var(--space-2, 8px);
  animation: te-enter var(--transition-base, 250ms) ease-out both;
}

.template-editor__notice--conflict {
  border-inline-start-color: var(--color-warning, #C05621);
  background: var(--color-surface-sunken, #FFFAF0);
}

.template-editor__notice--error {
  border-inline-start-color: var(--color-danger, #B91C1C);
  background: var(--color-surface-sunken, #FFF5F5);
}

.template-editor__notice-title {
  margin: 0;
  font-weight: var(--font-semibold, 600);
}

.template-editor__notice-body {
  margin: 0;
  font-size: var(--text-sm, 14px);
}

.template-editor__notice-actions {
  display: flex;
  gap: var(--space-3, 12px);
  flex-wrap: wrap;
}

.template-editor__footer {
  position: sticky;
  inset-block-end: 0;
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--space-3, 12px);
  padding: var(--space-4, 16px) 0;
  background: var(--color-surface-raised, #FFFFFF);
  border-block-start: 1px solid var(--color-border, #E2E4EA);
}

.template-editor__save-reason {
  margin: 0;
  flex: 1 1 auto;
  font-size: var(--text-sm, 14px);
  color: var(--color-ink-muted, #4A4A68);
}

.template-editor__version-table {
  inline-size: 100%;
  border-collapse: collapse;
  font-size: var(--text-sm, 14px);
}

.template-editor__version-table th,
.template-editor__version-table td {
  text-align: start;
  padding: var(--space-3, 12px);
  border-block-end: 1px solid var(--color-border, #E2E4EA);
}

.template-editor__version-table tbody tr {
  transition: background-color var(--transition-fast, 150ms ease-out);
}

.template-editor__version-table tbody tr:hover {
  background: var(--color-surface-sunken, #F3F4F6);
}

.template-editor__version-table .is-current > th {
  border-inline-start: 3px solid var(--color-primary, #1D4ED8);
}

.template-editor__visually-hidden {
  clip-path: inset(50%);
  clip: rect(0 0 0 0);
  overflow: hidden;
  position: absolute;
  white-space: nowrap;
  inline-size: 1px;
  block-size: 1px;
}

.template-editor__skeleton-block {
  background: var(--color-surface-sunken, #F3F4F6);
  border-radius: var(--radius-md, 8px);
  min-block-size: 44px;
  animation: te-pulse 1.2s ease-in-out infinite alternate;
}

@keyframes te-pulse {
  from { opacity: 0.6; }
  to { opacity: 1; }
}

.template-editor__summary {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: var(--space-2, 8px);
  font-size: var(--text-sm, 14px);
}

.template-editor__summary > div {
  display: flex;
  gap: var(--space-2, 8px);
}

.template-editor__summary dt {
  font-weight: var(--font-semibold, 600);
  min-inline-size: 96px;
}

.template-editor__audit-notice {
  margin: var(--space-4, 16px) 0 0;
  padding: var(--space-3, 12px);
  border-radius: var(--radius-sm, 4px);
  background: var(--color-surface-sunken, #EBF8FF);
  font-size: var(--text-xs, 12px);
}

@media (min-width: 768px) {
  .template-editor { padding-inline: var(--space-8, 32px); }
}

@media (max-width: 767px) {
  .template-editor__filter-row { flex-wrap: wrap; }
  .template-editor__filter-remove { flex: 1 0 100%; }
  .template-editor__footer > .ui-button { flex: 1 1 auto; }
  .template-editor__version-table thead {
    position: absolute;
    clip-path: inset(50%);
  }
  .template-editor__version-table,
  .template-editor__version-table tbody,
  .template-editor__version-table tr,
  .template-editor__version-table th,
  .template-editor__version-table td {
    display: block;
  }
  .template-editor__version-table tr {
    border: 1px solid var(--color-border, #E2E4EA);
    border-radius: var(--radius-md, 8px);
    padding: var(--space-4, 16px);
    margin-block-end: var(--space-3, 12px);
  }
  .template-editor__version-table td::before {
    content: attr(data-label);
    font-weight: var(--font-semibold, 600);
    display: block;
  }
  .template-editor__version-table th,
  .template-editor__version-table td {
    border-block-end: none;
    padding: var(--space-1, 4px) 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  .template-editor__section,
  .template-editor__chip--saved,
  .template-editor__notice,
  .template-editor__skeleton-block {
    animation: none;
  }
  .template-editor__switch-track,
  .template-editor__switch-thumb,
  .template-editor__version-table tbody tr {
    transition: none;
  }
}
`;

/** Adds the editor stylesheet once per document (Modal.tsx precedent). */
function ensureEditorStyles(): void {
  if (typeof document === 'undefined') return;
  if (document.getElementById(EDITOR_STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = EDITOR_STYLE_ID;
  style.textContent = EDITOR_CSS;
  document.head.appendChild(style);
}

/**
 * Create/edit surface for report templates at `/templates/new` and
 * `/templates/:templateId/edit` (role-guarded at the router). Saving always
 * creates a new version; the schedule toggle-off and the save itself are
 * Modal-confirmed, and a 409 keeps form contents intact for a merge.
 */
export function TemplateEditorPage() {
  const { templateId } = useParams<{ templateId?: string }>();
  const navigate = useNavigate();
  const isEdit = Boolean(templateId?.trim());

  const {
    data: template,
    isLoading,
    error: loadError,
    refetch,
  } = useTemplate(templateId ?? '', { enabled: isEdit });

  const createMut = useCreateTemplate();
  const patchMut = usePatchTemplate();
  const deleteScheduleMut = useDeleteSchedule();

  const [values, setValues] = useState<FormState>(EMPTY_FORM);
  const [touched, setTouched] = useState<Partial<Record<FormErrorKey, boolean>>>({});
  const [saveAttempted, setSaveAttempted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [saveFailure, setSaveFailure] = useState<{ title: string; detail: string; hint?: string } | null>(null);
  const [savedVersion, setSavedVersion] = useState<number | null>(null);
  const [showAllVersions, setShowAllVersions] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<number | null>(null);
  const [restoreTrigger, setRestoreTrigger] = useState<HTMLElement | null>(null);
  const [saveTrigger, setSaveTrigger] = useState<HTMLElement | null>(null);
  const [scheduleOffTrigger, setScheduleOffTrigger] = useState<HTMLElement | null>(null);

  const nameInputRef = useRef<HTMLInputElement | null>(null);
  const baselineRef = useRef<string>(snapshotOf(EMPTY_FORM));
  const hydratedRef = useRef(false);
  const redirectTimerRef = useRef<number | null>(null);
  const valuesRef = useRef(values);
  valuesRef.current = values;
  const templateRef = useRef(template);
  templateRef.current = template;
  const savingRef = useRef(saving);
  savingRef.current = saving;

  const saveModal = useModalTrigger();
  const dirtyModal = useModalTrigger();
  const scheduleOffModal = useModalTrigger();
  const restoreModal = useModalTrigger();

  useEffect(() => {
    ensureEditorStyles();
  }, []);

  // Hydrate once from the loaded template; later refetches (409 invalidation)
  // must never overwrite in-flight edits — the user's data survives conflicts.
  useEffect(() => {
    if (!isEdit || hydratedRef.current || !template) return;
    hydratedRef.current = true;
    const scheduleForm = parseCronToForm(template.schedule?.cron ?? '');
    const hydrated: FormState = {
      name: template.name,
      description: template.description ?? '',
      reportType: template.report_type,
      periodKind: template.default_period.kind,
      offsetText: template.default_period.offset ?? '',
      filterRows: (template.filter_schema ?? []).slice(0, MAX_FILTER_ROWS).map(
        (field: FilterSchemaField) => ({
          id: nextFilterRowId(),
          dimension: field.dimension as FilterCriterion['dimension'],
          value: field.allowed_values?.[0] ?? '',
        }),
      ),
      precision: template.formatting.precision,
      scheduleEnabled: Boolean(template.schedule),
      frequency: scheduleForm?.frequency ?? 'monthly',
      hour: scheduleForm?.hour ?? 9,
      day: scheduleForm?.day ?? '1',
    };
    setValues(hydrated);
    baselineRef.current = snapshotOf(hydrated);
  }, [isEdit, template]);

  useEffect(() => {
    return () => {
      if (redirectTimerRef.current !== null) window.clearTimeout(redirectTimerRef.current);
    };
  }, []);

  const errors = useMemo(() => computeFormErrors(values), [values]);
  const firstInvalidKey = useMemo(() => firstErrorKey(errors), [errors]);
  const isValid = firstInvalidKey === null;
  const isValidRef = useRef(isValid);
  isValidRef.current = isValid;

  const isDirty = useMemo(() => snapshotOf(values) !== baselineRef.current, [values]);

  useEffect(() => {
    if (!isDirty || saving) return undefined;
    const handler = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      // Chrome still requires a truthy returnValue for the native prompt.
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [isDirty, saving]);

  const patchForm = useCallback((partial: Partial<FormState>) => {
    setValues((prev) => ({ ...prev, ...partial }));
  }, []);

  const markTouched = useCallback((key: FormErrorKey) => {
    setTouched((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
  }, []);

  const shownError = useCallback(
    (key: FormErrorKey): string | undefined => {
      if (!errors[key]) return undefined;
      return touched[key] || saveAttempted ? errors[key] : undefined;
    },
    [errors, touched, saveAttempted],
  );

  const handlePrecisionChange = useCallback(
    (precisionPatch: PrecisionPatch) => {
      setValues((prev) => ({
        ...prev,
        precision: {
          ...prev.precision,
          currency_dp: precisionPatch.currency_dp ?? prev.precision.currency_dp,
          rate_dp: precisionPatch.rate_dp ?? prev.precision.rate_dp,
          negative_convention:
            precisionPatch.negative_convention ?? prev.precision.negative_convention,
          // The template DTO pins rounding to half_even; the widened UI mode is
          // accepted locally but never reaches the wire shape.
          rounding: 'half_even',
        },
      }));
      markTouched('precision');
    },
    [markTouched],
  );

  const precisionOptions = useMemo<PrecisionOptionSet>(
    () => ({
      currencyDp: [2],
      rateDp: [0, 1, 2, 3, 4],
      roundingModes: ['half_even'] as RoundingMode[],
      negativeConventions: ['parentheses', 'sign'] as NegativeConvention[],
    }),
    [],
  );

  const goToList = useCallback(() => {
    navigate('/templates');
  }, [navigate]);

  const requestSave = useCallback(() => {
    if (savingRef.current) return;
    if (!isValidRef.current) {
      // Surface every hidden validation message instead of failing silently.
      setSaveAttempted(true);
      return;
    }
    setSaveFailure(null);
    saveModal.open();
  }, [saveModal]);

  // Ctrl+S / Cmd+S for expert admins; browser "Save page" is suppressed.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
        event.preventDefault();
        requestSave();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [requestSave]);

  const handleSaveSuccess = useCallback(
    (saved: ReportTemplate) => {
      setSaving(false);
      setConflict(false);
      setSaveFailure(null);
      baselineRef.current = snapshotOf(valuesRef.current);
      setSavedVersion(saved.version_no);
      toastBus.push({
        tone: 'success',
        title: `Template "${saved.name}" saved as v${saved.version_no}`,
        description: 'Previous version marked as superseded and recorded in the audit log.',
      });
      // Peak-End: the badge/toast land first, navigation follows.
      redirectTimerRef.current = window.setTimeout(goToList, REDIRECT_AFTER_SAVE_MS);
    },
    [goToList],
  );

  const handleSaveError = useCallback(
    (err: unknown) => {
      setSaving(false);
      const failure = err as TemplateError;
      if (failure.code === 'CONFLICT') {
        // The hook already invalidated the detail query, so the live
        // template.version_no refreshes for the next attempt — no stale token.
        setConflict(true);
      } else {
        setSaveFailure({
          title: failure.title,
          detail: failure.detail,
          hint: failure.nextSteps?.[0],
        });
      }
      saveModal.close();
    },
    [saveModal],
  );

  const confirmSave = useCallback(() => {
    if (savingRef.current || !isValidRef.current) return;
    const form = valuesRef.current;
    setSaving(true);
    const draft = composeDraft(form);
    if (isEdit && templateId) {
      patchMut.mutate(
        {
          id: templateId,
          // Read at send time: after a 409 + refetch this carries the fresh
          // server version, so Retry can never loop on a stale If-Match.
          patch: { ...draft, expectedVersion: templateRef.current?.version_no },
        },
        { onSuccess: handleSaveSuccess, onError: handleSaveError },
      );
    } else {
      createMut.mutate(draft, { onSuccess: handleSaveSuccess, onError: handleSaveError });
    }
  }, [createMut, handleSaveError, handleSaveSuccess, isEdit, patchMut, templateId]);

  const handleCancel = useCallback(() => {
    if (isDirty) {
      dirtyModal.open();
      return;
    }
    goToList();
  }, [dirtyModal, goToList, isDirty]);

  const discardAndLeave = useCallback(() => {
    baselineRef.current = snapshotOf(valuesRef.current);
    dirtyModal.close();
    goToList();
  }, [dirtyModal, goToList]);

  const handleToggleSchedule = useCallback(
    (event: ReactMouseEvent<HTMLButtonElement>) => {
      if (valuesRef.current.scheduleEnabled) {
        if (isEdit && templateRef.current?.schedule) {
          // Removing a live schedule is consequential: confirm before touching state.
          setScheduleOffTrigger(event.currentTarget);
          scheduleOffModal.open();
          return;
        }
        patchForm({ scheduleEnabled: false });
        return;
      }
      // Expansion is local until save — no network call on toggle-on (Doherty).
      patchForm({ scheduleEnabled: true });
    },
    [isEdit, patchForm, scheduleOffModal],
  );

  const confirmScheduleOff = useCallback(() => {
    if (!templateId) return;
    deleteScheduleMut.mutate(
      { id: templateId },
      {
        onSuccess: () => {
          patchForm({ scheduleEnabled: false });
          scheduleOffModal.close();
        },
        // On failure the hook toasts and the toggle stays ON (no optimistic flip).
      },
    );
  }, [deleteScheduleMut, patchForm, scheduleOffModal, templateId]);

  const openRestore = useCallback(
    (version: number, trigger: HTMLElement) => {
      setRestoreTarget(version);
      setRestoreTrigger(trigger);
      restoreModal.open();
    },
    [restoreModal],
  );

  const confirmRestore = useCallback(() => {
    // TemplateVersionRef carries no content snapshot, so "Restore as draft"
    // re-enters the save flow over the current form: the history is never
    // mutated and the next save is a brand-new version.
    restoreModal.close();
    setRestoreTarget(null);
    nameInputRef.current?.scrollIntoView({ block: 'center' });
    nameInputRef.current?.focus();
    requestSave();
  }, [requestSave, restoreModal]);

  const addFilterRow = useCallback(() => {
    setValues((prev) => {
      if (prev.filterRows.length >= MAX_FILTER_ROWS) return prev;
      return {
        ...prev,
        filterRows: [
          ...prev.filterRows,
          { id: nextFilterRowId(), dimension: 'department' as FilterCriterion['dimension'], value: '' },
        ],
      };
    });
    markTouched('filters');
  }, [markTouched]);

  const removeFilterRow = useCallback((id: string) => {
    setValues((prev) => ({ ...prev, filterRows: prev.filterRows.filter((row) => row.id !== id) }));
  }, []);

  const updateFilterRow = useCallback(
    (id: string, partial: Partial<Omit<FilterDefaultRow, 'id'>>) => {
      setValues((prev) => ({
        ...prev,
        filterRows: prev.filterRows.map((row) => (row.id === id ? { ...row, ...partial } : row)),
      }));
      markTouched('filters');
    },
    [markTouched],
  );

  const versions = template?.version_history ?? [];
  const visibleVersions = showAllVersions ? versions : versions.slice(0, HISTORY_VISIBLE_ROWS);
  const nextVersion = (template?.version_no ?? 0) + 1;
  const saveReason = isValid
    ? 'All checks passed. Tip: press Ctrl+S to save.'
    : `Save is unavailable: ${errors[firstInvalidKey as FormErrorKey] ?? 'complete the highlighted fields.'}`;
  const cronDisplay = composeCron(values.frequency, values.hour, values.day);

  const inertProps = saving ? ({ inert: '' } as Record<string, string>) : {};

  return (
    <main className="template-editor">
      <a className="template-editor__skip-link" href="#template-editor-form">
        Skip to template form
      </a>

      <header>
        <nav aria-label="Breadcrumb" className="template-editor__breadcrumb">
          <Button variant="ghost" size="sm" onClick={handleCancel}>
            ← Templates
          </Button>
        </nav>
        <div className="template-editor__header-row">
          <h1 className="template-editor__title">
            {isEdit ? `Edit: ${template?.name ?? 'template'}` : 'New template'}
          </h1>
          {savedVersion !== null && (
            <span className="template-editor__chip template-editor__chip--saved" role="status">
              Saved as v{savedVersion}
            </span>
          )}
          {isDirty && !saving && (
            <span className="template-editor__chip template-editor__chip--dirty" aria-live="polite">
              ● Unsaved changes
            </span>
          )}
        </div>
      </header>

      {isEdit && isLoading && (
        <div className="template-editor__section" aria-busy="true" role="status">
          <p className="template-editor__help">Loading template…</p>
          <div className="template-editor__skeleton-block" />
          <div className="template-editor__skeleton-block" />
          <div className="template-editor__skeleton-block" />
        </div>
      )}

      {isEdit && !isLoading && loadError && (
        <section className="template-editor__notice template-editor__notice--error" role="alert">
          <h2 className="template-editor__notice-title">Could not load this template.</h2>
          <p className="template-editor__notice-body">{(loadError as TemplateError).title}</p>
          {(loadError as TemplateError).correlationId && (
            <p className="template-editor__notice-body">
              Reference: {(loadError as TemplateError).correlationId}
            </p>
          )}
          <div className="template-editor__notice-actions">
            <Button variant="primary" onClick={() => refetch()}>
              Retry
            </Button>
            <Button variant="secondary" onClick={goToList}>
              Back to templates
            </Button>
          </div>
        </section>
      )}

      {(!isEdit || (!isLoading && !loadError)) && (
        <form
          id="template-editor-form"
          onSubmit={(event) => event.preventDefault()}
          aria-busy={saving}
          {...inertProps}
        >
          <div className="template-editor__sections">
            <section className="template-editor__section" aria-labelledby="template-editor-identity-h">
              <h2 id="template-editor-identity-h">1 — Identity</h2>
              <FormRow
                id="template-editor-name"
                label="Template name"
                required
                error={shownError('name')}
                hint="Shown to analysts when they pick a template. Keep it under 120 characters."
              >
                <input
                  ref={nameInputRef}
                  type="text"
                  value={values.name}
                  maxLength={MAX_NAME_LEN}
                  onChange={(event) => {
                    patchForm({ name: event.currentTarget.value });
                    markTouched('name');
                  }}
                  onBlur={() => patchForm({ name: values.name.trim() })}
                />
              </FormRow>
              <span
                className={`template-editor__counter${values.name.length >= MAX_NAME_LEN ? ' template-editor__counter--limit' : ''}`}
                aria-live="polite"
              >
                {values.name.length}/{MAX_NAME_LEN}
              </span>
              <FormRow
                id="template-editor-description"
                label="Description"
                error={shownError('description')}
                hint="What this template standardizes, in one or two sentences."
              >
                <textarea
                  rows={4}
                  value={values.description}
                  maxLength={MAX_DESC_LEN}
                  onChange={(event) => {
                    patchForm({ description: event.currentTarget.value });
                    markTouched('description');
                  }}
                />
              </FormRow>
            </section>

            <section className="template-editor__section" aria-labelledby="template-editor-defaults-h">
              <h2 id="template-editor-defaults-h">2 — Defaults</h2>
              <Select
                id="template-editor-report-type"
                label="Report type"
                required
                options={REPORT_TYPE_OPTIONS}
                value={values.reportType}
                placeholder="Select a report type"
                error={shownError('reportType') ?? null}
                onChange={(raw) => {
                  patchForm({ reportType: singleValue(raw) });
                  markTouched('reportType');
                }}
              />
              <div className="template-editor__grid-row">
                <Select
                  id="template-editor-period-kind"
                  label="Default period"
                  options={PERIOD_KIND_OPTIONS}
                  value={values.periodKind}
                  onChange={(raw) => patchForm({ periodKind: singleValue(raw) as PeriodKind })}
                />
                <FormRow
                  id="template-editor-offset"
                  label="Period offset"
                  hint="Whole periods before/after the current period. Leave blank for “current”."
                  error={shownError('offset')}
                >
                  <input
                    className="template-editor__offset-input"
                    type="number"
                    inputMode="numeric"
                    step={1}
                    min={-OFFSET_BOUNDS}
                    max={OFFSET_BOUNDS}
                    value={values.offsetText}
                    onChange={(event) => {
                      patchForm({ offsetText: event.currentTarget.value });
                      markTouched('offset');
                    }}
                    onBlur={() => markTouched('offset')}
                  />
                </FormRow>
              </div>

              <fieldset className="template-editor__filter-defaults">
                <legend className="template-editor__filter-legend">Filter defaults</legend>
                {values.filterRows.length === 0 && (
                  <p className="template-editor__help">
                    No filters configured. This template will generate unfiltered by default.
                  </p>
                )}
                {values.filterRows.map((row) => (
                  <div className="template-editor__filter-row" key={row.id}>
                    <Select
                      id={`template-editor-filter-dim-${row.id}`}
                      label="Dimension"
                      options={DIMENSION_OPTIONS}
                      value={row.dimension}
                      onChange={(raw) =>
                        updateFilterRow(row.id, {
                          dimension: singleValue(raw) as FilterCriterion['dimension'],
                        })
                      }
                    />
                    <FormRow id={`template-editor-filter-value-${row.id}`} label="Default value">
                      <input
                        type="text"
                        value={row.value}
                        maxLength={MAX_NAME_LEN}
                        onChange={(event) =>
                          updateFilterRow(row.id, { value: event.currentTarget.value })
                        }
                      />
                    </FormRow>
                    <button
                      type="button"
                      className="template-editor__filter-remove"
                      aria-label={`Remove ${DIMENSION_LABELS[row.dimension] ?? 'filter'} default`}
                      onClick={() => removeFilterRow(row.id)}
                    >
                      <svg
                        aria-hidden="true"
                        focusable="false"
                        width="16"
                        height="16"
                        viewBox="0 0 16 16"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                      >
                        <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />
                      </svg>
                    </button>
                  </div>
                ))}
                {values.filterRows.length < MAX_FILTER_ROWS && (
                  <Button variant="secondary" size="sm" onClick={addFilterRow}>
                    Add filter default
                  </Button>
                )}
                {shownError('filters') && (
                  <p className="template-editor__help" role="alert">
                    {shownError('filters')}
                  </p>
                )}
              </fieldset>

              <PrecisionSelect
                idPrefix="template-editor-precision"
                value={values.precision}
                onChange={handlePrecisionChange}
                options={precisionOptions}
              />
            </section>

            <section className="template-editor__section" aria-labelledby="template-editor-schedule-h">
              <h2 id="template-editor-schedule-h">3 — Schedule (optional)</h2>
              <p className="template-editor__help">
                Templates auto-generate on schedule. The next run time is calculated by the server.
              </p>
              <button
                type="button"
                role="switch"
                aria-checked={values.scheduleEnabled}
                className="template-editor__switch"
                onClick={handleToggleSchedule}
              >
                <span className="template-editor__switch-track" aria-hidden="true">
                  <span className="template-editor__switch-thumb" />
                </span>
                Enable recurring schedule
              </button>

              {values.scheduleEnabled && (
                <>
                  <div className="template-editor__grid-row">
                    <Select
                      id="template-editor-frequency"
                      label="Frequency"
                      options={FREQUENCY_OPTIONS}
                      value={values.frequency}
                      onChange={(raw) => patchForm({ frequency: singleValue(raw) as Frequency })}
                    />
                    <Select
                      id="template-editor-time"
                      label="Time of day (UTC)"
                      options={HOUR_OPTIONS}
                      value={String(values.hour)}
                      onChange={(raw) => patchForm({ hour: Number(singleValue(raw)) })}
                    />
                    {values.frequency !== 'daily' && values.frequency !== 'weekly' && (
                      <Select
                        id="template-editor-day"
                        label="Day of period"
                        options={DAY_OPTIONS}
                        value={values.day}
                        onChange={(raw) => patchForm({ day: singleValue(raw) })}
                      />
                    )}
                  </div>
                  <div>
                    <FormRow
                      id="template-editor-cron"
                      label="Cron expression (system-generated)"
                      hint="Generated from the choices above. The server owns schedule evaluation."
                    >
                      <output
                        className="template-editor__cron"
                        aria-label={`Cron expression: ${cronDisplay} — ${friendlySchedule(values)}`}
                      >
                        {cronDisplay}
                      </output>
                    </FormRow>
                    <p className="template-editor__help" role="status">
                      {friendlySchedule(values)}
                    </p>
                  </div>
                  {isEdit && template?.schedule?.next_run_at_utc && (
                    <span className="template-editor__next-run">
                      <svg
                        aria-hidden="true"
                        focusable="false"
                        width="14"
                        height="14"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      >
                        <circle cx="12" cy="12" r="10" />
                        <polyline points="12 6 12 12 16 14" />
                      </svg>
                      Next run (calculated by the server): {formatTimestampUTC(template.schedule.next_run_at_utc)}
                    </span>
                  )}
                </>
              )}
            </section>

            {isEdit && versions.length > 0 && (
              <section
                className="template-editor__section"
                aria-labelledby="template-editor-history-h"
                role="region"
              >
                <h2 id="template-editor-history-h">Version history</h2>
                <p className="template-editor__help">
                  Read-only change record. Restoring a version pre-fills the save flow — history is
                  never edited in place, and saving always creates a new version.
                </p>
                <table className="template-editor__version-table">
                  <caption className="template-editor__visually-hidden">
                    Version history for this template
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Version</th>
                      <th scope="col">Editor</th>
                      <th scope="col">Saved</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleVersions.map((row) => {
                      const isCurrent = row.version_no === template?.version_no;
                      return (
                        <tr key={row.version_no} className={isCurrent ? 'is-current' : undefined}>
                          <th scope="row">
                            v{row.version_no}{' '}
                            {isCurrent && (
                              <span className="template-editor__chip template-editor__chip--saved">
                                current
                              </span>
                            )}
                          </th>
                          <td data-label="Editor">{row.updated_by}</td>
                          <td data-label="Saved">{formatTimestampUTC(row.updated_at_utc)}</td>
                          <td data-label="Actions">
                            {isCurrent ? (
                              '—'
                            ) : (
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={(event) => openRestore(row.version_no, event.currentTarget)}
                              >
                                Restore v{row.version_no} as draft
                              </Button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {!showAllVersions && versions.length > HISTORY_VISIBLE_ROWS && (
                  <Button variant="secondary" size="sm" onClick={() => setShowAllVersions(true)}>
                    Show all {versions.length} versions
                  </Button>
                )}
              </section>
            )}
          </div>

          {conflict && (
            <section
              className="template-editor__notice template-editor__notice--conflict"
              role="alert"
              aria-live="assertive"
            >
              <h2 className="template-editor__notice-title">Newer version detected</h2>
              <p className="template-editor__notice-body">
                Another administrator saved a newer version of this template. Your changes are
                preserved — reload to merge your changes. Nothing was saved by the failed attempt.
              </p>
              <div className="template-editor__notice-actions">
                <Button
                  variant="primary"
                  onClick={() => {
                    setConflict(false);
                    refetch();
                  }}
                >
                  Reload latest version
                </Button>
                <Button variant="secondary" onClick={() => setConflict(false)}>
                  Continue editing
                </Button>
              </div>
            </section>
          )}

          {!conflict && saveFailure && (
            <section className="template-editor__notice template-editor__notice--error" role="alert">
              <h2 className="template-editor__notice-title">{saveFailure.title}</h2>
              <p className="template-editor__notice-body">{saveFailure.detail}</p>
              {saveFailure.hint && <p className="template-editor__notice-body">{saveFailure.hint}</p>}
              <div className="template-editor__notice-actions">
                <Button variant="primary" onClick={requestSave}>
                  Retry save
                </Button>
              </div>
            </section>
          )}

          <footer className="template-editor__footer">
            <p id="template-editor-save-reason" className="template-editor__save-reason" aria-live="polite">
              {saveReason}
            </p>
            <Button variant="secondary" onClick={handleCancel}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={saving}
              aria-disabled={!isValid || undefined}
              aria-describedby="template-editor-save-reason"
              title="Ctrl+S to save"
              style={!isValid && !saving ? { opacity: 0.55, cursor: 'not-allowed' } : undefined}
              onClick={(event) => {
                setSaveTrigger(event.currentTarget);
                requestSave();
              }}
            >
              Save template
            </Button>
          </footer>
        </form>
      )}

      <Modal
        open={saveModal.isOpen}
        title="Confirm save"
        titleId="template-editor-save-title"
        onClose={() => saveModal.close()}
        pending={saving}
        returnFocusTo={saveTrigger ?? saveModal.returnFocusTo}
        footer={
          <>
            <Button variant="secondary" disabled={saving} onClick={() => saveModal.close()}>
              Cancel
            </Button>
            <Button variant="primary" loading={saving} onClick={confirmSave}>
              {isEdit ? 'Save new version' : 'Create template'}
            </Button>
          </>
        }
      >
        <dl className="template-editor__summary">
          <div>
            <dt>Name</dt>
            <dd>{values.name.trim()}</dd>
          </div>
          <div>
            <dt>Report type</dt>
            <dd>{labelOf(REPORT_TYPE_OPTIONS, values.reportType)}</dd>
          </div>
          <div>
            <dt>Default period</dt>
            <dd>{periodSummary(values)}</dd>
          </div>
          <div>
            <dt>Schedule</dt>
            <dd>{values.scheduleEnabled ? friendlySchedule(values) : 'No recurring schedule'}</dd>
          </div>
        </dl>
        <p className="template-editor__audit-notice">
          Saving creates version {nextVersion} and is recorded in the audit log.
        </p>
      </Modal>

      <Modal
        open={dirtyModal.isOpen}
        title="Discard unsaved changes?"
        titleId="template-editor-dirty-title"
        onClose={() => dirtyModal.close()}
        closeOnBackdrop={false}
        returnFocusTo={dirtyModal.returnFocusTo}
        footer={
          <>
            <Button variant="primary" onClick={discardAndLeave}>
              Discard changes
            </Button>
            <Button variant="secondary" onClick={() => dirtyModal.close()}>
              Keep editing
            </Button>
          </>
        }
      >
        <p>
          This form has changes that were not saved. Leaving now discards them. Saved versions are
          never affected.
        </p>
      </Modal>

      <Modal
        open={scheduleOffModal.isOpen}
        title="Remove recurring schedule?"
        titleId="template-editor-schedule-off-title"
        onClose={() => scheduleOffModal.close()}
        closeOnBackdrop={false}
        pending={deleteScheduleMut.isPending}
        returnFocusTo={scheduleOffTrigger ?? scheduleOffModal.returnFocusTo}
        footer={
          <>
            <Button
              variant="secondary"
              disabled={deleteScheduleMut.isPending}
              onClick={() => scheduleOffModal.close()}
            >
              Keep schedule
            </Button>
            <Button variant="danger" loading={deleteScheduleMut.isPending} onClick={confirmScheduleOff}>
              Remove schedule
            </Button>
          </>
        }
      >
        <p>
          Recurring generation for “{template?.name ?? 'this template'}” stops immediately for
          future runs. The template itself and its saved versions are unchanged.
        </p>
      </Modal>

      <Modal
        open={restoreModal.isOpen}
        title={restoreTarget === null ? 'Restore as a new draft' : `Restore v${restoreTarget} as a new draft?`}
        titleId="template-editor-restore-title"
        onClose={() => {
          restoreModal.close();
          setRestoreTarget(null);
        }}
        closeOnBackdrop={false}
        returnFocusTo={restoreTrigger ?? restoreModal.returnFocusTo}
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => {
                restoreModal.close();
                setRestoreTarget(null);
              }}
            >
              Cancel
            </Button>
            <Button variant="primary" onClick={confirmRestore}>
              Restore as draft
            </Button>
          </>
        }
      >
        <p>
          Restoring re-enters the save flow: nothing in the version history changes, and saving
          creates version {nextVersion}. The new version is recorded in the audit log like any other
          save.
        </p>
      </Modal>
    </main>
  );
}

export default TemplateEditorPage;
