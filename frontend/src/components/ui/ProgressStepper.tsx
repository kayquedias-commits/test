/**
 * Step-progress and async-job progress molecules: a semantic stepper plus a
 * determinate/indeterminate progress bar.
 *
 * Fully controlled and stateless — no timers, no polling, no focus management.
 * Polling cadence belongs to `useJobStatus`; focus trapping belongs to any
 * hosting modal. Every string prop is rendered as a JSX text child; state is
 * conveyed by icon + text, never by colour alone. Styling is owned by the
 * global BEM stylesheet (`ui-stepper` / `ui-async-progress` token set); the
 * only inline style here is the compositor-safe `transform: scaleX()` fill.
 */

import { memo } from 'react';

import type { ApprovalState } from '../../types/report';

export type StepState = 'complete' | 'current' | 'upcoming' | 'failed';

/** One node in a linear sequence. `state` is derived from `current` when omitted. */
export interface Step {
  id: string;
  /** Server- or template-supplied text. Rendered as text only — never as HTML. */
  label: string;
  state?: StepState;
  /** Shown under a failed step and linked with `aria-describedby` (Nielsen #9). */
  errorMessage?: string;
}

/**
 * Literal union on purpose: interpolating a free `string` into the BEM
 * modifier class would allow CSS-class injection and layout-breaking overlays.
 */
export type StepperOrientation = 'horizontal' | 'vertical';

export interface ProgressStepperProps {
  steps: Step[];
  /** Zero-based index of the active step; clamped to the rendered range. */
  current: number;
  orientation?: StepperOrientation;
  className?: string;
}

export interface AsyncProgressProps {
  /** Completion 0–100. `null`/`NaN`/`Infinity` renders the indeterminate bar. */
  percent: number | null;
  etaSeconds?: number | null;
  /** Accessible name for the progressbar; empty string is honoured, not replaced. */
  label?: string;
  /**
   * Cancels the client-side wait only — the report artifact and the server job
   * are server-owned. Fires no request here; the parent owns any network work
   * (and must carry its own bearer token / CSRF protection when it does).
   */
  onDismiss?: () => void;
}

/**
 * Canonical display copy for the approval-cycle stepper. Raw `ApprovalState`
 * enum values and backend error strings must never reach a step label.
 */
export const APPROVAL_STATE_LABELS: Record<ApprovalState, string> = {
  draft: 'Generated',
  pending_review: 'Pending Review',
  approved: 'Approved',
  revision_required: 'Revision Required',
  archived: 'Archived',
};

/** Screen-reader state phrase paired with each step's icon. */
const STATE_SR_TEXT: Record<StepState, string> = {
  complete: 'complete',
  current: 'current',
  upcoming: 'not started',
  failed: 'failed',
};

const ORIENTATIONS: ReadonlySet<string> = new Set<StepperOrientation>(['horizontal', 'vertical']);

function warnDev(message: string): void {
  if (typeof process !== 'undefined' && process.env?.NODE_ENV === 'development') {
    console.warn(message);
  }
}

/** Strips characters that are invalid in an HTML `id` so server ids stay addressable. */
function safeDomId(stepId: string, index: number): string {
  const cleaned = stepId.replace(/[^a-zA-Z0-9_-]/g, '');
  return `ui-stepper-error-${cleaned || index}`;
}

const CheckCircleIcon = () => (
  <svg className="ui-stepper__glyph" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
    <circle cx="10" cy="10" r="9" />
    <path d="M6 10.2 8.6 12.8 14 7.4" />
  </svg>
);

const FilledDotIcon = () => (
  <svg className="ui-stepper__glyph" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
    <circle cx="10" cy="10" r="5" />
  </svg>
);

const HollowDotIcon = () => (
  <svg className="ui-stepper__glyph" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
    <circle cx="10" cy="10" r="5" fill="none" />
  </svg>
);

const FailedIcon = () => (
  <svg className="ui-stepper__glyph" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
    <circle cx="10" cy="10" r="9" />
    <path d="M7 7 13 13 M13 7 7 13" />
  </svg>
);

const DismissIcon = () => (
  <svg className="ui-async-progress__dismiss-glyph" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
    <path d="M4 4 12 12 M12 4 4 12" />
  </svg>
);

/**
 * Formats a remaining-time estimate for display, bucketed to 5 seconds so a
 * poll tick cannot make the number flicker. Handles minutes and hours; a
 * non-finite or null input yields the neutral "calculating…" copy, never "0 s".
 */
export function formatEta(etaSeconds: number | null | undefined): string {
  if (etaSeconds == null || !Number.isFinite(etaSeconds)) {
    return 'calculating…';
  }

  const total = Math.max(0, Math.floor(etaSeconds));
  const bucketed = Math.round(total / 5) * 5;

  if (bucketed < 5) {
    return 'finalizing…';
  }
  if (bucketed < 60) {
    return `about ${bucketed} s remaining`;
  }
  if (bucketed < 3600) {
    return `about ${Math.round(bucketed / 60)} min remaining`;
  }

  const hours = Math.floor(bucketed / 3600);
  const minutes = Math.round((bucketed % 3600) / 60);
  return minutes === 0 ? `about ${hours} h remaining` : `about ${hours} h ${minutes} min remaining`;
}

/** Ordered step sequence with `aria-current="step"` on the active position. */
export function ProgressStepper({
  steps,
  current,
  orientation = 'horizontal',
  className,
}: ProgressStepperProps) {
  const resolvedOrientation: StepperOrientation = ORIENTATIONS.has(orientation) ? orientation : 'horizontal';
  if (resolvedOrientation !== orientation) {
    warnDev(`ProgressStepper: unknown orientation "${orientation}"; using "horizontal".`);
  }

  const rootClass = ['ui-stepper', `ui-stepper--${resolvedOrientation}`, className].filter(Boolean).join(' ');

  if (steps.length === 0) {
    return (
      <ol className={rootClass}>
        <li className="ui-stepper__item ui-stepper__item--empty ui-stepper__sr-text">No steps defined</li>
      </ol>
    );
  }

  if (steps.length > 7) {
    warnDev(`ProgressStepper: ${steps.length} steps exceeds the 7-item grouping budget (Hick's Law).`);
  }

  const lastIndex = steps.length - 1;
  const activeIndex = Math.min(Math.max(Math.trunc(current) || 0, 0), lastIndex);
  if (activeIndex !== current) {
    warnDev(`ProgressStepper: current=${current} is out of range; clamped to ${activeIndex}.`);
  }

  return (
    <ol className={rootClass}>
      {steps.map((step, index) => {
        const state: StepState =
          step.state ?? (index < activeIndex ? 'complete' : index === activeIndex ? 'current' : 'upcoming');
        const errorId = step.errorMessage ? safeDomId(step.id, index) : undefined;

        return (
          <li
            key={step.id || String(index)}
            className={`ui-stepper__item ui-stepper__item--${state}`}
            aria-current={index === activeIndex ? 'step' : undefined}
          >
            {state === 'complete' ? <CheckCircleIcon /> : null}
            {state === 'current' ? <FilledDotIcon /> : null}
            {state === 'upcoming' ? <HollowDotIcon /> : null}
            {state === 'failed' ? <FailedIcon /> : null}

            <span className="ui-stepper__label" aria-describedby={errorId}>
              {step.label}
              {state === 'failed' ? <span className="ui-stepper__state-word"> Failed</span> : null}
            </span>

            <span className="ui-stepper__sr-text">{`step ${index + 1} of ${steps.length}, ${STATE_SR_TEXT[state]}`}</span>

            {errorId ? (
              <p className="ui-stepper__error" id={errorId}>
                {step.errorMessage}
              </p>
            ) : null}
          </li>
        );
      })}
    </ol>
  );
}

/**
 * Async-job progress. The parent (`useJobStatus`) is responsible for handing
 * down monotonic percent values — this component renders what it receives.
 */
export const AsyncProgress = memo(function AsyncProgress({
  percent,
  etaSeconds = null,
  label,
  onDismiss,
}: AsyncProgressProps) {
  const isIndeterminate = percent == null || !Number.isFinite(percent);
  const clampedPercent = isIndeterminate ? null : Math.min(100, Math.max(0, Math.round(percent as number)));
  const isComplete = clampedPercent === 100;

  const percentText = isIndeterminate ? '—' : isComplete ? 'Complete' : `${clampedPercent}%`;
  const progressbarProps =
    clampedPercent == null
      ? { 'aria-valuenow': undefined }
      : { 'aria-valuenow': clampedPercent, 'aria-valuetext': percentText };

  // Indeterminate keeps no inline transform: CSS owns the sliding-stripe
  // geometry, and under prefers-reduced-motion the static stripe must stay
  // visible rather than collapse to scaleX(0).
  const fillStyle = clampedPercent == null ? undefined : { transform: `scaleX(${clampedPercent / 100})` };

  return (
    <div
      className={['ui-async-progress', isIndeterminate ? 'ui-async-progress--indeterminate' : null]
        .filter(Boolean)
        .join(' ')}
      role="status"
    >
      <div className="ui-async-progress__track">
        <div
          className="ui-async-progress__fill"
          role="progressbar"
          aria-label={label ?? 'Report generation progress'}
          aria-valuemin={0}
          aria-valuemax={100}
          {...progressbarProps}
          style={fillStyle}
        />
      </div>

      <p className="ui-async-progress__percent">{percentText}</p>

      {!isIndeterminate && !isComplete ? (
        <p className="ui-async-progress__eta">{etaSeconds != null ? formatEta(etaSeconds) : 'calculating…'}</p>
      ) : null}

      {onDismiss ? (
        <button
          type="button"
          className="ui-async-progress__dismiss"
          onClick={onDismiss}
          aria-label="Cancel waiting for this report"
        >
          <DismissIcon />
        </button>
      ) : null}
    </div>
  );
});
