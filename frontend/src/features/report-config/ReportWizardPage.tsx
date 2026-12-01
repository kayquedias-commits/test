/**
 * Generator persona's report-composition wizard: type → period → entity →
 * filters → formatting, ending in a single "Generate report" CTA.
 *
 * Presentation orchestrator only. It issues no requests (generation goes
 * through `useGenerateReport`, calendars through `useFiscalCalendarsSource`),
 * computes no financial values, and derives every gate from
 * `wizardSteps`/`validation` so the stepper, the field messages and the
 * submit gate can never disagree. Idempotency-key lifecycle, the 200/202
 * handoff and error-copy classification belong to the hook and the
 * generation slice — this file renders the state machine's states.
 *
 * @security Every API- or storage-sourced string (entity names, filter
 * values, error copy, step labels) reaches the DOM as a JSX text node only;
 * nothing here writes innerHTML, dangerouslySetInnerHTML or markup strings.
 * The `templateId` query parameter is validated as an opaque slug and is
 * never rendered or echoed. Parameters reach sessionStorage exclusively
 * through `reportParametersSlice.persist()`, which allowlists fields —
 * tokens and financial figures never enter it (§6.10).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  ComponentProps,
  CSSProperties,
  KeyboardEvent as ReactKeyboardEvent,
  ReactElement,
} from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';

import { WIZARD_STEPS, firstIncompleteStep, isStepComplete } from './wizardSteps';
import type { WizardStepId } from './wizardSteps';
import { DIMENSION_LABELS, FIELD_LABELS, validateParameters } from './validation';
import type { FieldErrors, ValidationContext } from './validation';
import { ReportTypeSelector } from './ReportTypeSelector';
import type { ReportTypeOption } from './ReportTypeSelector';
import { EntityPicker } from './EntityPicker';
import type { EntitySelection } from './EntityPicker';
import { FiscalPeriodPicker } from '../../components/forms/FiscalPeriodPicker';
import type { PeriodSelection } from '../../components/forms/FiscalPeriodPicker';
import FilterChips from '../../components/forms/FilterChips';
import { PrecisionSelect } from '../../components/forms/PrecisionSelect';
import type { PrecisionPatch } from '../../components/forms/PrecisionSelect';
import { Button } from '../../components/ui/Button';
import { AsyncProgress, ProgressStepper } from '../../components/ui/ProgressStepper';
import type { Step } from '../../components/ui/ProgressStepper';
import { useGenerateReport, useResetGeneration } from '../../api/hooks/useGenerateReport';
import { useFiscalCalendarsSource } from '../../api/hooks/useFiscalCalendarsSource';
import { selectReportParams, useReportParametersStore } from '../../app/store/reportParametersSlice';
import type { ReportParameterDraft } from '../../app/store/reportParametersSlice';
import {
  selectGenerationError,
  selectGenerationEtaSeconds,
  selectGenerationProgress,
  selectGenerationReportId,
  selectGenerationStatus,
  selectQueuedActionCount,
  useGenerationStore,
} from '../../app/store/generationSlice';

/** Payload shape accepted by the generation mutation, read off the hook itself. */
type GeneratePayload = Parameters<ReturnType<typeof useGenerateReport>['mutate']>[0];
type DraftFilter = NonNullable<ReportParameterDraft['filters']>[number];
type FilterDimension = DraftFilter['dimension'];
type PrecisionValue = ComponentProps<typeof PrecisionSelect>['value'];
type PrecisionOptions = NonNullable<ComponentProps<typeof PrecisionSelect>['options']>;

// Local registry mirroring the report-type ids the parameter slice allowlists.
// A registry-fetching hook lives outside this file's import surface; the ids
// must stay in sync with `KNOWN_REPORT_TYPES` in reportParametersSlice.
const REPORT_TYPE_OPTIONS: readonly ReportTypeOption[] = Object.freeze([
  Object.freeze({ value: 'income_statement', label: 'Income statement', category: 'Statements' as const, icon: 'statement' as const }),
  Object.freeze({ value: 'balance_sheet', label: 'Balance sheet', category: 'Balances & Positions' as const, icon: 'balance' as const }),
  Object.freeze({ value: 'cash_flow', label: 'Cash flow statement', category: 'Cash & Liquidity' as const, icon: 'cash' as const }),
  Object.freeze({ value: 'trial_balance', label: 'Trial balance', category: 'Balances & Positions' as const, icon: 'ledger' as const }),
  Object.freeze({ value: 'ad_hoc', label: 'Ad hoc report', category: 'Ad hoc' as const }),
]);

// 'half_even' only: the draft sanitizer in reportParametersSlice rejects
// 'half_up', so offering it here would let a selection silently poison the
// persisted draft into a "corrupt" restore on the next visit.
const PRECISION_OPTIONS: PrecisionOptions = Object.freeze({
  currencyDp: [1, 2],
  rateDp: [0, 1, 2, 3, 4],
  roundingModes: ['half_even'],
  negativeConventions: ['parentheses', 'sign'],
});

// Stand-in context with a stable identity so wizardSteps' WeakMap cache key
// stays constant across renders; rule defaults remain owned by validation.ts.
const EMPTY_CTX: ValidationContext = Object.freeze({});

const OPAQUE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_FILTER_VALUE_LENGTH = 256;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;
const STEP_ALERT_DISMISS_MS = 3000;
const ENTER_ANIMATION_MS = 200;
const ANNOUNCE_BANDS = [25, 50, 75, 100] as const;

// Which FieldErrors keys each step owns; mirrors STEP_FIELDS in
// wizardSteps.ts (kept private there) so the "why is Next blocked" copy and
// the completion gate never disagree.
const STEP_FIELD_KEYS: Record<WizardStepId, readonly (keyof FieldErrors)[]> = Object.freeze({
  report_type: Object.freeze(['report_type'] as const),
  period: Object.freeze(['period_start', 'period_end', 'period_range'] as const),
  entity: Object.freeze(['entity_id'] as const),
  filters: Object.freeze(['filters'] as const),
  formatting: Object.freeze(['precision'] as const),
});

// First focusable control of each step: "press Next while invalid" moves focus
// to the blocking field rather than leaving it on the button.
const STEP_CONTROL_IDS: Record<WizardStepId, string> = Object.freeze({
  report_type: 'wiz-report-type',
  period: 'wiz-period-year',
  entity: 'wiz-entity',
  filters: 'wiz-add-filter',
  formatting: 'wiz-precision-currency-dp',
});

const SR_ONLY: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const PAGE: CSSProperties = {
  boxSizing: 'border-box',
  display: 'block',
  marginInline: 'auto',
  maxWidth: 720,
  padding: 'var(--space-6, 24px)',
};

const BANNER: CSSProperties = {
  alignItems: 'flex-start',
  borderLeft: '4px solid var(--color-info, #2563eb)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'flex',
  gap: 'var(--space-3, 12px)',
  marginBottom: 'var(--space-4, 16px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const DISMISS_BUTTON: CSSProperties = {
  background: 'transparent',
  border: 'none',
  color: 'inherit',
  cursor: 'pointer',
  minHeight: 44,
  minWidth: 44,
};

const PANEL: CSSProperties = {
  background: 'var(--color-surface-raised, #fff)',
  border: '1px solid var(--color-border, #e5e7eb)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-sm)',
  contain: 'layout',
  minHeight: '20rem',
  padding: 'var(--space-6, 24px)',
};

const ERROR_TEXT: CSSProperties = {
  color: 'var(--color-danger, #dc2626)',
  fontSize: 'var(--text-sm, 14px)',
  margin: 'var(--space-2, 8px) 0 0',
};

const HINT_TEXT: CSSProperties = {
  color: 'var(--color-ink-muted, #4b5563)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-1, 4px) 0 var(--space-6, 24px)',
  maxWidth: '65ch',
};

const FIELD_ROW: CSSProperties = {
  alignItems: 'flex-end',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
};

const FIELD_LABEL: CSSProperties = {
  display: 'block',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  marginBottom: 'var(--space-1, 4px)',
};

const INPUT: CSSProperties = {
  background: 'var(--color-surface-raised, #fff)',
  border: '1px solid var(--color-ink-muted, #4b5563)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #111827)',
  fontSize: 'var(--text-base, 16px)',
  minHeight: 44,
  minWidth: 180,
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
};

const SKELETON_LINE: CSSProperties = {
  background: 'var(--color-surface-sunken, #f3f4f6)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'block',
  height: 44,
  marginBottom: 12,
};

function isReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

/** Announcement band for async progress: updates fire per band, not per poll tick. */
function progressBand(percent: number): number {
  for (const band of ANNOUNCE_BANDS) {
    if (percent < band) return band;
  }
  return 100;
}

/**
 * Rebuilds a picker selection from a persisted draft so a restored session
 * shows the period instead of an empty cascade. Matched by UTC date prefix on
 * server-declared boundaries only — no local-time parsing, no invented ranges.
 */
function periodFromDraft(
  params: ReportParameterDraft,
  calendars: ReturnType<typeof useFiscalCalendarsSource>['calendars'],
): PeriodSelection | null {
  const { period_start: start, period_end: end, fiscal_calendar_id: calendarId } = params;
  if (typeof start !== 'string' || typeof end !== 'string') return null;

  const calendar =
    calendars.find((item) => item.id === calendarId) ?? (calendars.length === 1 ? calendars[0] : undefined);
  if (calendar === undefined) return null;

  const boundary = calendar.periods.find(
    (period) => period.start_utc.slice(0, 10) === start && period.end_utc.slice(0, 10) === end,
  );
  if (boundary === undefined) return null;

  return {
    calendarId: calendar.id,
    fiscalYear: boundary.fiscal_year,
    quarter: boundary.quarter ?? undefined,
    periodStart: start,
    periodEnd: end,
    boundaryLabel: boundary.label || `FY${boundary.fiscal_year}`,
  };
}

/**
 * Progressive-disclosure report-generation wizard: five single-decision steps,
 * per-step gating, draft restore, and the submit lifecycle (idle → submitting →
 * async progress | failure | navigate-to-report).
 */
export function ReportWizardPage(): ReactElement {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const params = useReportParametersStore(selectReportParams);
  const setParams = useReportParametersStore((state) => state.setParams);
  const persistDraft = useReportParametersStore((state) => state.persist);
  const discardAll = useResetGeneration();

  const status = useGenerationStore(selectGenerationStatus);
  const progress = useGenerationStore(selectGenerationProgress);
  const etaSeconds = useGenerationStore(selectGenerationEtaSeconds);
  const generationError = useGenerationStore(selectGenerationError);
  const reportId = useGenerationStore(selectGenerationReportId);
  const queuedActionCount = useGenerationStore(selectQueuedActionCount);

  const mutation = useGenerateReport();
  const calendars = useFiscalCalendarsSource();

  const submitting = mutation.isPending || status === 'submitting';
  const asyncActive = status === 'queued' || status === 'running';
  const locked = submitting || asyncActive;

  const [activeStep, setActiveStep] = useState(0);
  const [revealedSteps, setRevealedSteps] = useState<ReadonlySet<number>>(() => new Set<number>());
  const [stepAlert, setStepAlert] = useState<string | null>(null);
  const [draftBanner, setDraftBanner] = useState<'restored' | 'corrupt' | null>(null);
  const [bannerDismissed, setBannerDismissed] = useState(false);
  const [discardedBannerVisible, setDiscardedBannerVisible] = useState(false);
  const [addFilterOpen, setAddFilterOpen] = useState(false);
  const [filterDimension, setFilterDimension] = useState<FilterDimension>('department');
  const [filterValue, setFilterValue] = useState('');
  const [filterValueTo, setFilterValueTo] = useState('');
  const [filterFormError, setFilterFormError] = useState<string | null>(null);
  const [announceText, setAnnounceText] = useState('');
  const [entering, setEntering] = useState(false);

  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const asyncPanelRef = useRef<HTMLDivElement | null>(null);
  const errorPanelRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  // Focus follows user-initiated navigation only; an effect that also fired on
  // mount would steal focus during the analyst's first interactions.
  const userNavigatedRef = useRef(false);
  const announcedBandRef = useRef(-1);
  const discardTriggerRef = useRef<HTMLElement | null>(null);
  const entityNamesRef = useRef<Record<string, string>>({});

  const templateIdRaw = searchParams.get('templateId');
  const seededFromTemplate = templateIdRaw !== null && OPAQUE_ID_RE.test(templateIdRaw);
  const [templateBannerVisible, setTemplateBannerVisible] = useState(seededFromTemplate);

  // Restore runs before the first step content is interactive so the recovery
  // banner reads as context, not as an interruption (Peak-End treatment).
  useEffect(() => {
    const result = useReportParametersStore.getState().restore();
    if (result === 'restored' || result === 'corrupt') setDraftBanner(result);
  }, []);

  useEffect(() => {
    // Static title: parameters and entity names never enter the title or history (§6.10).
    document.title = 'Generate Report';
  }, []);

  // `params` is the same object identity validation.ts caches on, so the
  // stepper, the gate and the field messages share one validation pass.
  const request = params as GeneratePayload;
  const errors = useMemo(() => validateParameters(request, EMPTY_CTX), [params]);
  const blocker = useMemo(() => firstIncompleteStep(request, EMPTY_CTX), [params]);
  const stepComplete = useMemo(
    () => WIZARD_STEPS.map((step) => isStepComplete(step.id, request, EMPTY_CTX)),
    [params],
  );

  const blockerIndex = blocker === null ? -1 : WIZARD_STEPS.findIndex((step) => step.id === blocker);
  const canSubmit = blocker === null && !locked;
  const currentStep = WIZARD_STEPS[activeStep];

  const firstMessageFor = useCallback(
    (stepId: WizardStepId): string | null => {
      for (const key of STEP_FIELD_KEYS[stepId]) {
        const message = errors[key];
        if (message !== undefined) return `${FIELD_LABELS[key]}: ${message}`;
      }
      return null;
    },
    [errors],
  );

  /** Reveals a step's inline errors, names the blocker, and focuses the blocking control. */
  const revealStep = useCallback(
    (stepIndex: number, announceMissing: boolean) => {
      const step = WIZARD_STEPS[stepIndex];
      setRevealedSteps((prev) => (prev.has(stepIndex) ? prev : new Set(prev).add(stepIndex)));
      if (!announceMissing) return;
      setStepAlert(firstMessageFor(step.id) ?? `${step.title} is incomplete.`);
      const control = document.getElementById(STEP_CONTROL_IDS[step.id]);
      (control ?? headingRef.current)?.focus();
    },
    [firstMessageFor],
  );

  /** Freely navigable across completed steps; an incomplete step stops the jump there. */
  const goToStep = useCallback(
    (index: number) => {
      const target = Math.min(Math.max(index, 0), WIZARD_STEPS.length - 1);
      if (target === activeStep) return;
      const low = Math.min(target, activeStep);
      const high = Math.max(target, activeStep);
      for (let i = low; i < high; i += 1) {
        if (!stepComplete[i]) {
          userNavigatedRef.current = true;
          setActiveStep(i);
          if (i === activeStep) revealStep(i, true);
          return;
        }
      }
      userNavigatedRef.current = true;
      setActiveStep(target);
    },
    [activeStep, revealStep, stepComplete],
  );

  const handleNext = useCallback(() => {
    if (stepComplete[activeStep]) {
      userNavigatedRef.current = true;
      setActiveStep((step) => Math.min(step + 1, WIZARD_STEPS.length - 1));
      return;
    }
    revealStep(activeStep, true);
  }, [activeStep, revealStep, stepComplete]);

  const handleBack = useCallback(() => {
    userNavigatedRef.current = true;
    setActiveStep((step) => Math.max(step - 1, 0));
  }, []);

  useEffect(() => {
    if (!userNavigatedRef.current) return;
    userNavigatedRef.current = false;
    if (!isReducedMotion()) setEntering(true);
    const frame = window.requestAnimationFrame(() => {
      headingRef.current?.focus();
      setEntering(false);
    });
    return () => window.cancelAnimationFrame(frame);
  }, [activeStep]);

  useEffect(() => {
    if (stepAlert === null) return;
    const timer = window.setTimeout(() => setStepAlert(null), STEP_ALERT_DISMISS_MS);
    return () => window.clearTimeout(timer);
  }, [stepAlert]);

  const attemptSubmit = useCallback(() => {
    if (blocker !== null) {
      const index = WIZARD_STEPS.findIndex((step) => step.id === blocker);
      userNavigatedRef.current = false;
      setActiveStep(index);
      revealStep(index, false);
      setStepAlert(
        `Cannot generate yet. ${firstMessageFor(blocker) ?? `${WIZARD_STEPS[index].title} is incomplete.`}`,
      );
      return;
    }
    if (locked) return;
    // Re-submitting after a 408/429/5xx re-derives the same submission id from
    // these same parameters, so the hook replays the bound idempotency key and
    // the server deduplicates instead of producing a second artifact.
    mutation.mutate(request);
  }, [blocker, firstMessageFor, locked, mutation, revealStep, request]);

  useEffect(() => {
    if (status === 'succeeded' && reportId !== undefined) {
      navigate(`/reports/${reportId}`, { replace: true });
    }
  }, [status, reportId, navigate]);

  useEffect(() => {
    if (!asyncActive) {
      announcedBandRef.current = -1;
      return;
    }
    const band = progressBand(status === 'queued' ? 0 : progress);
    if (band === announcedBandRef.current) return;
    announcedBandRef.current = band;
    setAnnounceText(
      status === 'queued'
        ? 'Report queued for processing.'
        : `Report generation ${Math.round(progress)} percent complete.`,
    );
    asyncPanelRef.current?.focus();
  }, [asyncActive, status, progress]);

  // 401 copy is suppressed on purpose: the API layer redirects with navigation
  // context, and a failure banner under the redirect would be noise.
  const isAuthError =
    generationError !== undefined &&
    (generationError.code === 'HTTP_401' || generationError.code === 'UNAUTHORIZED');
  const failureVisible = status === 'failed' && generationError !== undefined && !isAuthError;

  useEffect(() => {
    if (failureVisible) errorPanelRef.current?.focus();
  }, [failureVisible]);

  // Bound at page level so Ctrl+Enter works from any field or from the CTA;
  // the invalid path runs the same gate as the button, not a silent no-op.
  const handleKeyDown = (event: ReactKeyboardEvent<HTMLElement>) => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      attemptSubmit();
    }
  };

  useEffect(() => {
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (!event.altKey || (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight')) return;
      const target = event.target;
      // Arrow keys belong to open pickers/comboboxes/editable fields, not to step navigation.
      if (
        target instanceof Element &&
        target.closest('select, [role="combobox"], [role="listbox"], [role="option"], textarea, [contenteditable="true"]')
      ) {
        return;
      }
      event.preventDefault();
      if (event.key === 'ArrowLeft') handleBack();
      else handleNext();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [handleBack, handleNext]);

  const openDiscardDialog = useCallback(() => {
    discardTriggerRef.current = document.activeElement;
    dialogRef.current?.showModal();
    // Initial focus on the safe option, never on the destructive one.
    document.getElementById('wiz-stay-editing')?.focus();
  }, []);

  const closeDiscardDialog = useCallback(() => {
    dialogRef.current?.close();
    discardTriggerRef.current?.focus();
  }, []);

  const handleSaveDraftAndExit = useCallback(() => {
    persistDraft();
    closeDiscardDialog();
    navigate('/reports');
  }, [closeDiscardDialog, navigate, persistDraft]);

  const handleDiscard = useCallback(() => {
    // Client-only reset: issues no request, and rotates the bound key.
    discardAll();
    closeDiscardDialog();
    setActiveStep(0);
    setRevealedSteps(new Set());
    setDiscardedBannerVisible(true);
  }, [closeDiscardDialog, discardAll]);

  const handleReportTypeChange = useCallback(
    (reportTypeId: string) => setParams({ report_type: reportTypeId }),
    [setParams],
  );

  const periodValue = useMemo(() => periodFromDraft(params, calendars.calendars), [params, calendars.calendars]);

  const handlePeriodChange = useCallback(
    (selection: PeriodSelection | null) => {
      setParams({
        period_start: selection?.periodStart ?? '',
        period_end: selection?.periodEnd ?? '',
        fiscal_calendar_id: selection?.calendarId,
      });
    },
    [setParams],
  );

  const entityValue: EntitySelection | null = useMemo(() => {
    const id = params.entity_id;
    if (typeof id !== 'string' || id.length === 0) return null;
    return { entityId: id, displayName: entityNamesRef.current[id] ?? id };
  }, [params.entity_id]);

  const handleEntityChange = useCallback(
    (selection: EntitySelection | null) => {
      if (selection !== null) entityNamesRef.current[selection.entityId] = selection.displayName;
      setParams({ entity_id: selection?.entityId ?? '' });
    },
    [setParams],
  );

  const filters = params.filters ?? [];

  const handleRemoveFilter = useCallback(
    (index: number) => {
      setParams({ filters: filters.filter((_, position) => position !== index) });
    },
    [filters, setParams],
  );

  const handleAddFilter = useCallback(() => {
    const clean = (raw: string) => raw.replace(CONTROL_CHARS, '').trim().slice(0, MAX_FILTER_VALUE_LENGTH);
    const value = clean(filterValue);
    const valueTo = clean(filterValueTo);

    if (value.length === 0 || (filterDimension === 'account_range' && valueTo.length === 0)) {
      setFilterFormError('Enter a value for this filter.');
      return;
    }
    if (filterDimension === 'account_range' && value.localeCompare(valueTo, undefined, { numeric: true }) > 0) {
      setFilterFormError('Account range must start at or below its ending account.');
      return;
    }

    const criterion: DraftFilter =
      filterDimension === 'account_range'
        ? { dimension: filterDimension, op: 'between', values: [value, valueTo] }
        : { dimension: filterDimension, op: 'in', values: [value] };

    // One criterion per dimension: re-adding a dimension edits rather than duplicates it.
    setParams({ filters: [...filters.filter((existing) => existing.dimension !== filterDimension), criterion] });
    setFilterFormError(null);
    setFilterValue('');
    setFilterValueTo('');
    setAddFilterOpen(false);
  }, [filterDimension, filterValue, filterValueTo, filters, setParams]);

  const precisionValue: PrecisionValue = useMemo(() => {
    const precision = params.formatting_options?.precision;
    return {
      currency_dp: precision?.currency_dp ?? 2,
      rate_dp: precision?.rate_dp ?? 4,
      rounding: 'half_even',
      negative_convention: precision?.negative_convention ?? 'parentheses',
    };
  }, [params.formatting_options]);

  const handlePrecisionChange = useCallback(
    (patch: PrecisionPatch) => {
      const previous = params.formatting_options?.precision ?? {};
      const next = { ...previous };
      if (patch.currency_dp !== undefined) next.currency_dp = patch.currency_dp;
      if (patch.rate_dp !== undefined) next.rate_dp = patch.rate_dp;
      if (patch.rounding === 'half_even') next.rounding = 'half_even';
      if (patch.negative_convention !== undefined) next.negative_convention = patch.negative_convention;
      setParams({ formatting_options: { ...(params.formatting_options ?? {}), precision: next } });
    },
    [params.formatting_options, setParams],
  );

  const stepIndex = (stepId: WizardStepId): number =>
    WIZARD_STEPS.findIndex((step) => step.id === stepId);

  /** validation.ts evaluates unconditionally; showing an untouched field's required-error is the caller's call. */
  const visibleErrors = (stepId: WizardStepId): FieldErrors =>
    revealedSteps.has(stepIndex(stepId)) ? errors : {};

  const stepError = ((): string | null => {
    const stepErrors = visibleErrors(currentStep.id);
    for (const key of STEP_FIELD_KEYS[currentStep.id]) {
      const message = stepErrors[key];
      if (message !== undefined) return message;
    }
    return null;
  })();

  const nextBlockReason = stepComplete[activeStep]
    ? null
    : (firstMessageFor(currentStep.id) ?? `Complete ${currentStep.title} to continue.`);
  const submitBlockReason = blocker === null ? null : firstMessageFor(blocker);

  const stepperSteps: Step[] = WIZARD_STEPS.map((step, index) => ({
    id: step.id,
    label: step.title,
    state: index < activeStep ? 'complete' : index === activeStep ? 'current' : 'upcoming',
  }));

  const reachableUpTo = stepComplete.every(Boolean)
    ? WIZARD_STEPS.length - 1
    : Math.min(activeStep, blockerIndex === -1 ? WIZARD_STEPS.length - 1 : blockerIndex);

  const showFilterFormError = filterFormError !== null;
  const periodStepErrors = visibleErrors('period');

  return (
    <main aria-labelledby="wizard-title" onKeyDown={handleKeyDown} style={PAGE}>
      <header style={{ marginBottom: 'var(--space-4, 16px)' }}>
        <h1
          id="wizard-title"
          style={{
            fontSize: 'var(--text-2xl, 24px)',
            fontWeight: 'var(--font-bold, 700)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
          }}
        >
          Generate report
        </h1>
        <p style={{ color: 'var(--color-ink-muted, #4b5563)', fontSize: 'var(--text-sm, 14px)', margin: '4px 0 0' }}>
          Step {activeStep + 1} of {WIZARD_STEPS.length} · {currentStep.title}
        </p>
      </header>

      <nav aria-label="Report generation steps" style={{ marginBottom: 'var(--space-6, 24px)' }}>
        {/* Visual Goal-Gradient bar. Its markup duplicates the jump buttons'
            text, so the purely presentational stepper is hidden from assistive
            tech and the button list below carries the semantics. */}
        <div aria-hidden="true">
          <ProgressStepper steps={stepperSteps} current={activeStep} />
        </div>
        <ol
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 'var(--space-2, 8px)',
            listStyle: 'none',
            margin: 'var(--space-3, 12px) 0 0',
            padding: 0,
          }}
        >
          {WIZARD_STEPS.map((step, index) => {
            const reachable = index <= reachableUpTo;
            return (
              <li key={step.id}>
                <Button
                  aria-current={index === activeStep ? 'step' : undefined}
                  disabled={!reachable}
                  onClick={() => goToStep(index)}
                  size="sm"
                  variant={index === activeStep ? 'secondary' : 'ghost'}
                >
                  {`Step ${index + 1}: ${step.title}`}
                </Button>
                {step.required && !stepComplete[index] && index > reachableUpTo && (
                  <span style={{ ...SR_ONLY }}>{`Locked until ${step.title} is complete`}</span>
                )}
              </li>
            );
          })}
        </ol>
      </nav>

      {draftBanner === 'restored' && !bannerDismissed && (
        <aside role="status" style={{ ...BANNER, background: 'var(--color-info-weak, #eff6ff)' }}>
          <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
            Draft restored from your previous session — your parameters are intact.
          </p>
          <button
            type="button"
            aria-label="Dismiss draft restored message"
            onClick={() => setBannerDismissed(true)}
            style={DISMISS_BUTTON}
          >
            <span aria-hidden="true">&times;</span>
          </button>
        </aside>
      )}

      {draftBanner === 'corrupt' && !bannerDismissed && (
        <aside
          role="status"
          style={{
            ...BANNER,
            background: 'var(--color-warning-weak, #fffbeb)',
            borderLeftColor: 'var(--color-warning, #d97706)',
          }}
        >
          <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
            We couldn&rsquo;t restore your previous draft — it was invalid and has been cleared. Re-enter your
            parameters.
          </p>
          <button
            type="button"
            aria-label="Dismiss draft problem message"
            onClick={() => setBannerDismissed(true)}
            style={DISMISS_BUTTON}
          >
            <span aria-hidden="true">&times;</span>
          </button>
        </aside>
      )}

      {seededFromTemplate && templateBannerVisible && (
        <aside
          role="status"
          style={{
            ...BANNER,
            background: 'var(--color-surface-sunken, #f3f4f6)',
            borderLeftColor: 'var(--color-ink-muted, #4b5563)',
          }}
        >
          <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
            You started this report from a saved template. Review the pre-filled parameters before generating.
          </p>
          <button
            type="button"
            aria-label="Dismiss template message"
            onClick={() => setTemplateBannerVisible(false)}
            style={DISMISS_BUTTON}
          >
            <span aria-hidden="true">&times;</span>
          </button>
        </aside>
      )}

      {discardedBannerVisible && (
        <aside
          role="status"
          style={{
            ...BANNER,
            background: 'var(--color-surface-sunken, #f3f4f6)',
            borderLeftColor: 'var(--color-ink-muted, #4b5563)',
          }}
        >
          <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
            Draft discarded. Start again whenever you&rsquo;re ready.
          </p>
          <button
            type="button"
            aria-label="Dismiss discarded draft message"
            onClick={() => setDiscardedBannerVisible(false)}
            style={DISMISS_BUTTON}
          >
            <span aria-hidden="true">&times;</span>
          </button>
        </aside>
      )}

      <form
        noValidate
        aria-busy={locked || undefined}
        onSubmit={(event) => {
          // Custom validation path only — a native POST would bypass the
          // authenticated request the API layer owns.
          event.preventDefault();
        }}
      >
        <section
          aria-labelledby="wiz-step-heading"
          aria-live="polite"
          style={{
            ...PANEL,
            opacity: entering ? 0 : 1,
            transform: entering ? 'translateY(8px)' : 'translateY(0)',
            transition: `opacity ${ENTER_ANIMATION_MS}ms ease-out, transform ${ENTER_ANIMATION_MS}ms ease-out`,
          }}
        >
          <h2
            id="wiz-step-heading"
            ref={headingRef}
            tabIndex={-1}
            style={{
              fontSize: 'var(--text-lg, 18px)',
              fontWeight: 'var(--font-semibold, 600)',
              lineHeight: 1.3,
              margin: '0 0 var(--space-1, 4px)',
              outlineOffset: 2,
            }}
          >
            {currentStep.title}
          </h2>
          <p style={HINT_TEXT}>{currentStep.helpText}</p>

          {stepAlert !== null && (
            <p role="alert" style={ERROR_TEXT}>
              {stepAlert}
            </p>
          )}

          {currentStep.id === 'report_type' && (
            <ReportTypeSelector
              id="wiz-report-type"
              value={params.report_type ?? null}
              options={[...REPORT_TYPE_OPTIONS]}
              onChange={handleReportTypeChange}
              error={visibleErrors('report_type').report_type ?? null}
              disabled={locked}
            />
          )}

          {currentStep.id === 'period' &&
            (calendars.isLoading ? (
              <div role="status" aria-busy="true" style={{ minHeight: '14rem' }}>
                <span style={SR_ONLY}>Loading fiscal calendars…</span>
                <span aria-hidden="true" style={SKELETON_LINE} />
                <span aria-hidden="true" style={SKELETON_LINE} />
                <span aria-hidden="true" style={{ ...SKELETON_LINE, marginBottom: 0 }} />
              </div>
            ) : (
              <FiscalPeriodPicker
                id="wiz-period"
                calendars={calendars.calendars}
                value={periodValue}
                onChange={handlePeriodChange}
                error={
                  periodStepErrors.period_range ??
                  periodStepErrors.period_end ??
                  periodStepErrors.period_start ??
                  null
                }
                disabled={locked}
              />
            ))}

          {currentStep.id === 'entity' && (
            <>
              <EntityPicker
                id="wiz-entity"
                value={entityValue}
                onChange={handleEntityChange}
                error={visibleErrors('entity').entity_id ?? null}
                disabled={locked}
                required
              />
              <p style={HINT_TEXT}>
                Only entities inside your authorized scope are offered; access is re-checked on the server when the
                report is generated.
              </p>
            </>
          )}

          {currentStep.id === 'filters' && (
            <>
              <h3
                style={{
                  fontSize: 'var(--text-base, 16px)',
                  fontWeight: 'var(--font-medium, 500)',
                  margin: '0 0 var(--space-2, 8px)',
                }}
              >
                Applied filters
              </h3>
              <FilterChips value={[...filters]} onRemove={handleRemoveFilter} label="Applied report filters" />
              {stepError !== null && (
                <p role="alert" style={ERROR_TEXT}>
                  {stepError}
                </p>
              )}

              <div style={{ marginTop: 'var(--space-6, 24px)' }}>
                <Button
                  id="wiz-add-filter"
                  aria-controls="wiz-add-filter-panel"
                  aria-expanded={addFilterOpen}
                  disabled={locked}
                  onClick={() => setAddFilterOpen((open) => !open)}
                >
                  Add filter
                </Button>

                <div id="wiz-add-filter-panel" hidden={!addFilterOpen} style={{ marginTop: 'var(--space-4, 16px)' }}>
                  <div style={FIELD_ROW}>
                    <div>
                      <label style={FIELD_LABEL} htmlFor="wiz-filter-dimension">
                        Filter type
                      </label>
                      <select
                        id="wiz-filter-dimension"
                        style={INPUT}
                        value={filterDimension}
                        disabled={locked}
                        onChange={(event) => setFilterDimension(event.target.value as FilterDimension)}
                      >
                        {(Object.keys(DIMENSION_LABELS) as FilterDimension[]).map((dimension) => (
                          <option key={dimension} value={dimension}>
                            {DIMENSION_LABELS[dimension]}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label style={FIELD_LABEL} htmlFor="wiz-filter-value">
                        {filterDimension === 'account_range' ? 'From account' : 'Value'}
                      </label>
                      <input
                        id="wiz-filter-value"
                        style={INPUT}
                        type="text"
                        maxLength={MAX_FILTER_VALUE_LENGTH}
                        autoComplete="off"
                        disabled={locked}
                        aria-invalid={showFilterFormError || undefined}
                        aria-describedby={showFilterFormError ? 'wiz-filter-error' : undefined}
                        value={filterValue}
                        onChange={(event) => setFilterValue(event.target.value)}
                      />
                    </div>

                    {filterDimension === 'account_range' && (
                      <div>
                        <label style={FIELD_LABEL} htmlFor="wiz-filter-value-to">
                          To account
                        </label>
                        <input
                          id="wiz-filter-value-to"
                          style={INPUT}
                          type="text"
                          maxLength={MAX_FILTER_VALUE_LENGTH}
                          autoComplete="off"
                          disabled={locked}
                          aria-invalid={showFilterFormError || undefined}
                          aria-describedby={showFilterFormError ? 'wiz-filter-error' : undefined}
                          value={filterValueTo}
                          onChange={(event) => setFilterValueTo(event.target.value)}
                        />
                      </div>
                    )}

                    <Button disabled={locked} onClick={handleAddFilter}>
                      Apply filter
                    </Button>
                  </div>

                  {showFilterFormError && (
                    <p id="wiz-filter-error" role="alert" style={ERROR_TEXT}>
                      {filterFormError}
                    </p>
                  )}
                </div>
              </div>
            </>
          )}

          {currentStep.id === 'formatting' && (
            <>
              <PrecisionSelect
                idPrefix="wiz-precision"
                value={precisionValue}
                options={PRECISION_OPTIONS}
                onChange={handlePrecisionChange}
                disabled={locked}
              />
              {stepError !== null && (
                <p role="alert" style={ERROR_TEXT}>
                  {stepError}
                </p>
              )}
            </>
          )}

          <footer
            aria-label="Step navigation"
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: 'var(--space-3, 12px)',
              marginTop: 'var(--space-8, 32px)',
              paddingTop: 'var(--space-4, 16px)',
            }}
          >
            <Button disabled={activeStep === 0 || locked} onClick={handleBack}>
              Back
            </Button>
            {activeStep < WIZARD_STEPS.length - 1 && (
              <Button
                aria-describedby={nextBlockReason !== null ? 'wiz-next-reason' : undefined}
                disabled={!stepComplete[activeStep] || locked}
                onClick={handleNext}
              >
                Next
              </Button>
            )}
            {nextBlockReason !== null && (
              <p id="wiz-next-reason" style={{ ...HINT_TEXT, flex: '1 1 100%', margin: 0 }}>
                {nextBlockReason}
              </p>
            )}
          </footer>
        </section>
      </form>

      <section aria-label="Report actions" style={{ marginTop: 'var(--space-8, 32px)' }}>
        {asyncActive ? (
          <div
            ref={asyncPanelRef}
            tabIndex={-1}
            role="status"
            aria-live="polite"
            style={{ ...PANEL, marginBottom: 'var(--space-4, 16px)', minHeight: 0 }}
          >
            <AsyncProgress
              percent={status === 'queued' ? null : progress}
              etaSeconds={etaSeconds ?? null}
              label="Report generation progress"
              onDismiss={() => {
                // Cancels the client-side wait only; the server job continues.
                useGenerationStore.getState().reset();
              }}
            />
            <p style={HINT_TEXT}>You can leave this page — you&rsquo;ll be notified when the report is ready.</p>
            <p style={SR_ONLY}>{announceText}</p>
          </div>
        ) : (
          <>
            {queuedActionCount > 0 && (
              <aside
                role="status"
                style={{
                  ...BANNER,
                  background: 'var(--color-warning-weak, #fffbeb)',
                  borderLeftColor: 'var(--color-warning, #d97706)',
                }}
              >
                <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
                  System processing peak load. Your request is queued and will process automatically — you can leave
                  this page.
                </p>
              </aside>
            )}

            {failureVisible && (
              <div
                ref={errorPanelRef}
                tabIndex={-1}
                role="alert"
                style={{
                  ...BANNER,
                  background: 'var(--color-danger-weak, #fef2f2)',
                  borderLeftColor: 'var(--color-danger, #dc2626)',
                }}
              >
                <p style={{ flex: 1, fontSize: 'var(--text-sm, 14px)', margin: '0 0 var(--space-3, 12px)' }}>
                  {generationError?.message}
                </p>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3, 12px)' }}>
                  {generationError?.retryable === true && (
                    <Button variant="primary" onClick={attemptSubmit}>
                      Retry
                    </Button>
                  )}
                  {blockerIndex >= 0 && <Button onClick={() => goToStep(blockerIndex)}>Review parameters</Button>}
                </div>
              </div>
            )}

            <p id="wiz-submit-reason" style={{ ...HINT_TEXT, marginBottom: 'var(--space-2, 8px)' }}>
              {submitBlockReason !== null
                ? `Complete ${WIZARD_STEPS[blockerIndex]?.title ?? 'the remaining steps'} to enable generation: ${submitBlockReason}`
                : 'All required steps are complete. Press Ctrl+Enter to generate.'}
            </p>

            <div style={{ alignItems: 'center', display: 'flex', flexWrap: 'wrap', gap: 'var(--space-6, 24px)' }}>
              <Button
                aria-describedby="wiz-submit-reason"
                disabled={!canSubmit}
                loading={submitting}
                onClick={attemptSubmit}
                size="lg"
                variant="primary"
              >
                {submitting ? 'Generating…' : 'Generate report'}
              </Button>
              <Button id="wiz-discard" onClick={openDiscardDialog} variant="ghost">
                Cancel and discard
              </Button>
            </div>
          </>
        )}
      </section>

      {/* Native dialog: showModal() supplies the focus trap, Escape handling,
          inert background and backdrop, so none of it is reimplemented here. */}
      <dialog
        ref={dialogRef}
        aria-labelledby="wiz-discard-title"
        aria-describedby="wiz-discard-desc"
        onCancel={closeDiscardDialog}
        style={{
          border: 'none',
          borderRadius: 'var(--radius-xl, 16px)',
          boxShadow: 'var(--shadow-lg)',
          maxWidth: 480,
          padding: 'var(--space-8, 32px)',
          width: 'min(480px, calc(100vw - var(--space-8, 32px)))',
        }}
      >
        <h2
          id="wiz-discard-title"
          style={{
            fontSize: 'var(--text-lg, 18px)',
            fontWeight: 'var(--font-semibold, 600)',
            margin: '0 0 var(--space-3, 12px)',
          }}
        >
          Discard this report draft?
        </h2>
        <p
          id="wiz-discard-desc"
          style={{
            color: 'var(--color-ink, #111827)',
            fontSize: 'var(--text-sm, 14px)',
            lineHeight: 'var(--leading-normal, 1.5)',
            margin: '0 0 var(--space-8, 32px)',
          }}
        >
          You can save the parameters as a draft and come back, or discard them completely. Discarding cannot be
          undone.
        </p>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 'var(--space-3, 12px)',
            justifyContent: 'flex-end',
          }}
        >
          <Button id="wiz-stay-editing" onClick={closeDiscardDialog}>
            Stay editing
          </Button>
          <Button onClick={handleSaveDraftAndExit}>Save draft and exit</Button>
          <Button onClick={handleDiscard} variant="danger">
            Discard
          </Button>
        </div>
      </dialog>
    </main>
  );
}

export default ReportWizardPage;
