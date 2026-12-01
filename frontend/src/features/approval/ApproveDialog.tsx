/**
 * Confirmation gate for approving a report — the system's highest-consequence
 * action: approval seals the artifact immutable under the configured 7-year
 * retention policy and makes it distributable.
 *
 * Ownership boundaries: the shared <Modal> owns `showModal()`, the focus trap,
 * Escape, and focus return to the trigger; `useApprove` owns the optimistic
 * badge flip, the server-confirmation rollback, request construction and auth/
 * idempotency headers, and the rollback toast. This file renders the
 * consequence summary, the review-confirmation gate, the inline failure copy,
 * and the Peak-End success beat, then hands the queue return to the parent via
 * `onApproved`.
 *
 * SECURITY (server is authoritative on permission):
 * - Every dynamic string here (entity name, report type, fiscal-period label,
 *   error copy) is untrusted server text and reaches the DOM exclusively as a
 *   JSX text node — never `dangerouslySetInnerHTML`, `innerHTML` or `v-html`
 *   (CWE-79). Failure copy comes from static strings below, falling back to the
 *   hook's `errorCopy`-sourced fields; raw server `title`/`detail`/`message`
 *   bodies are never rendered.
 * - The checkbox and the disabled Approve button are an error-prevention gate,
 *   not a permission control: the server re-validates role, generator identity,
 *   and lifecycle state. The optimistic badge unlocks no action surface.
 * - No financial figures are shown here. Confirming intent does not need a data
 *   preview, and keeping aggregates out of the dialog keeps them out of the
 *   accessibility tree, browser history, and any screenshot of the dialog.
 */

import { useEffect, useRef, useState } from 'react';
import type { ChangeEvent, CSSProperties, ReactElement } from 'react';

import { Button } from '../../components/ui/Button';
import { Modal } from '../../components/ui/Modal';
import { useApprove } from '../../api/hooks/useApproval';
import type { ApprovalErrorCode } from '../../api/hooks/useApproval';
import type { ReportMetadata } from '../../types/report';
import { announce } from '../../utils/a11y';

/**
 * Props for the approval confirmation dialog.
 */
export interface ApproveDialogProps {
  /** Opaque artifact identifier, taken from the parent row — never parsed here. */
  reportId: string;
  open: boolean;
  onClose: () => void;
  /**
   * Server-confirmed metadata backing the consequence summary. `null`/absent
   * means the artifact left the store while the dialog was open (another
   * reviewer acted, or it expired), which renders the unavailable state.
   */
  report?: ReportMetadata | null;
  /** Element to restore focus to on close — the Approve trigger in the parent row. */
  returnFocusTo?: HTMLElement | null;
  /** Queue-return hook, fired once after the server confirms and before closing. */
  onApproved?: () => void;
}

const TITLE = 'Approve this report?';
const CHECKBOX_LABEL = 'I have reviewed this report for the period shown above.';
const CONSEQUENCE_FOOTNOTE =
  'Approving seals this report as immutable under the configured 7-year retention policy.';
const SUBMITTING_COPY = 'Submitting approval…';
const SLOW_COPY =
  'Approval is taking longer than expected. You can keep waiting, or cancel and try again.';
const SUCCESS_COPY = 'Report approved.';
const PEAK_LOAD_COPY = 'The approval service is at peak load.';
const MISSING_TITLE = 'This report is no longer available';
const MISSING_DETAIL =
  'It may have been approved, sent back, or removed by another reviewer while this window was open.';
const MISSING_ACTION = 'Back to review queue';

/** Sentinel for an absent metadata field — never a silent blank (spec §7). */
const EMPTY_SENTINEL = '—';

/** 10 s synchronous SLA plus a client-side buffer before the wait is named. */
const SLOW_NOTICE_MS = 15_000;
/** Holds the checkmark beat, then exits so the queue-return copy is the end state. */
const SUCCESS_HOLD_MS = 300;

/**
 * Headline failure copy per typed approval code, keyed so each state gets
 * specific, solution-oriented wording instead of a generic failure. The SoD
 * entry is the exact string the workflow mandates; anything unmapped falls back
 * to the hook's own `errorCopy` strings rather than inventing a message.
 */
const ERROR_TITLE_BY_CODE: Partial<Record<ApprovalErrorCode, string>> = {
  SOD_VIOLATION: 'You generated this report; a different reviewer must approve it.',
  FORBIDDEN: "You don't have permission to approve this report.",
  ALREADY_ACTED: 'This report is no longer pending review.',
  SESSION_EXPIRED: 'Your session expired.',
  RATE_LIMITED: PEAK_LOAD_COPY,
  NETWORK: 'Could not reach the approval service.',
};

const ERROR_DETAIL_BY_CODE: Partial<Record<ApprovalErrorCode, string>> = {
  SOD_VIOLATION: 'Assign this report to a different reviewer for approval.',
  FORBIDDEN: 'Ask your administrator to review the access you need for this report.',
  ALREADY_ACTED:
    'It may have been approved or sent back by another reviewer. The list has been refreshed to show the current status.',
  SESSION_EXPIRED: 'Sign in again to resume — your report parameters are saved.',
  RATE_LIMITED: 'Wait for the shown time, then submit the approval again.',
  NETWORK: 'Check your connection or try again in a moment.',
};

const SUMMARY_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-md)',
  display: 'grid',
  gap: 'var(--space-2) var(--space-8)',
  gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
  padding: 'var(--space-4)',
};

const FIELD_ROW_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1)',
  minWidth: 0,
};

const FIELD_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
};

const FIELD_VALUE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 'var(--leading-normal)',
  overflowWrap: 'anywhere',
};

// Warning icon + text together: colour is never the sole signal (SC 1.4.1).
const NOTICE_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-warning)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const NOTICE_ICON_WRAP_STYLE: CSSProperties = {
  display: 'inline-flex',
  flexShrink: 0,
};

const ERROR_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2)',
  padding: 'var(--space-3)',
};

const ERROR_HEADLINE_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-danger)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-semibold)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const ERROR_DETAIL_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  overflowWrap: 'anywhere',
};

const STATUS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const SUCCESS_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-success)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-semibold)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

// The label row is the touch target, so the whole line is ≥ 44px tall.
const CHECKBOX_ROW_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  color: 'var(--color-ink)',
  cursor: 'pointer',
  display: 'flex',
  fontSize: 'var(--text-base)',
  gap: 'var(--space-3)',
  lineHeight: 'var(--leading-normal)',
  minHeight: 'var(--touch-target)',
};

const CHECKBOX_STYLE: CSSProperties = {
  accentColor: 'var(--color-primary)',
  blockSize: '24px',
  flexShrink: 0,
  inlineSize: '24px',
  margin: '10px 0 0',
};

const REFERENCE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  overflowWrap: 'anywhere',
};

const SECTION_STACK_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
};

const WARNING_PATHS = ['M12 3.6 21.4 20H2.6z', 'M12 9.6v4.2', 'M12 17.1h.01'];
const CHECK_PATHS = ['M4.5 12.6 9.4 17.5 19.5 6.9'];

/** 16px line icon; decorative (always paired with adjacent text) unless labelled. */
function Icon({ paths, label }: { paths: string[]; label?: string }): ReactElement {
  return (
    <svg
      aria-hidden={label === undefined ? true : undefined}
      aria-label={label}
      focusable="false"
      height="16"
      viewBox="0 0 24 24"
      width="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {paths.map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}

/** Consequence-summary row: de-emphasised label above its value. */
function Field({ label, value }: { label: string; value: string }): ReactElement {
  return (
    <div style={FIELD_ROW_STYLE}>
      <span style={FIELD_LABEL_STYLE}>{label}</span>
      <span style={FIELD_VALUE_STYLE}>{value}</span>
    </div>
  );
}

/** Renders an absent field as the em-dash sentinel instead of an empty gap. */
function displayValue(value: string | number | null | undefined): string {
  const text = typeof value === 'number' ? String(value) : typeof value === 'string' ? value : '';
  return text.trim() === '' ? EMPTY_SENTINEL : text.trim();
}

/**
 * Approve confirmation dialog: shows what is about to be sealed, requires an
 * explicit review acknowledgement before the primary action is available, and
 * reports the server's verdict inline. Kept open on failure so the approver
 * decides whether to retry or exit; closes to the parent's queue return on
 * success.
 */
export function ApproveDialog(props: ApproveDialogProps): ReactElement {
  const { reportId, open, onClose, report = null, returnFocusTo = null, onApproved } = props;

  const approve = useApprove(reportId);

  const [reviewed, setReviewed] = useState(false);
  const [slowNotice, setSlowNotice] = useState(false);
  const [checkmarkVisible, setCheckmarkVisible] = useState(false);
  const [reduceMotion, setReduceMotion] = useState(false);

  const errorRef = useRef<HTMLDivElement>(null);
  const wasOpenRef = useRef(false);
  const approveResetRef = useRef(approve.reset);
  const onCloseRef = useRef(onClose);
  const onApprovedRef = useRef(onApproved);

  // Latest-value refs so the timers below never fire a stale closure — the same
  // convention Modal uses for its own close callback.
  useEffect(() => {
    approveResetRef.current = approve.reset;
    onCloseRef.current = onClose;
    onApprovedRef.current = onApproved;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    let list: MediaQueryList;
    try {
      list = window.matchMedia('(prefers-reduced-motion: reduce)');
    } catch {
      return;
    }
    setReduceMotion(list.matches);
    const onChange = (event: MediaQueryListEvent): void => setReduceMotion(event.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, []);

  // Re-opening must never inherit the previous attempt's gate, notice, or error.
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) {
      return;
    }
    wasOpenRef.current = true;
    setReviewed(false);
    setSlowNotice(false);
    setCheckmarkVisible(false);
    approveResetRef.current();
  }, [open]);

  useEffect(() => {
    if (!open || !approve.isPending) {
      setSlowNotice(false);
      return;
    }
    const timer = setTimeout(() => setSlowNotice(true), SLOW_NOTICE_MS);
    return () => clearTimeout(timer);
  }, [open, approve.isPending]);

  // The negative peak: focus must land on what went wrong, not stay on a button
  // that just refused the action.
  useEffect(() => {
    if (!open || !approve.isError || approve.error === null) {
      return;
    }
    const raf = requestAnimationFrame(() => errorRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, [open, approve.isError, approve.error]);

  useEffect(() => {
    if (!open || !approve.isSuccess) {
      return;
    }
    const raf = requestAnimationFrame(() => setCheckmarkVisible(true));
    const timer = setTimeout(() => {
      onApprovedRef.current?.();
      onCloseRef.current();
    }, SUCCESS_HOLD_MS);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
    };
  }, [open, approve.isSuccess]);

  // The optimistic badge flips in under 400 ms but says nothing on its own;
  // without this a later rollback would silently contradict an unqualified
  // "approved" announcement (WCAG 4.1.3). Terminal states stay with the inline
  // `role="alert"` and the hook's own toast, so they are not announced twice.
  useEffect(() => {
    if (open && approve.isOptimistic) {
      announce('Approval submitted for confirmation');
    }
  }, [open, approve.isOptimistic]);

  const unavailable = report === null || report === undefined;
  const canApprove = reviewed && !approve.isPending && !approve.isSuccess && !unavailable;

  const handleReviewedChange = (event: ChangeEvent<HTMLInputElement>): void => {
    setReviewed(event.target.checked);
  };

  const handleApprove = (): void => {
    // `useApprove`'s exported mutate is already a no-op while pending and while
    // a decision for this report is in flight, so a double-click or an
    // Enter-key race cannot fire a second approval POST.
    if (!canApprove) {
      return;
    }
    approve.mutate();
  };

  const exit = (): void => {
    onCloseRef.current();
  };

  const error = approve.error;
  const errorCode = error?.code;
  const errorTitle =
    (errorCode !== undefined ? ERROR_TITLE_BY_CODE[errorCode] : undefined) ??
    error?.title ??
    ERROR_TITLE_BY_CODE.NETWORK;
  const errorDetail =
    (errorCode !== undefined ? ERROR_DETAIL_BY_CODE[errorCode] : undefined) ??
    error?.detail ??
    ERROR_DETAIL_BY_CODE.NETWORK;

  const footer = unavailable ? (
    <Button variant="secondary" size="md" onClick={exit}>
      {MISSING_ACTION}
    </Button>
  ) : (
    <>
      <Button variant="secondary" size="md" disabled={approve.isPending} onClick={exit}>
        Cancel
      </Button>
      <Button
        variant="primary"
        size="md"
        loading={approve.isPending}
        disabled={!canApprove}
        aria-describedby={reviewed || approve.isSuccess ? undefined : 'approve-gate-hint'}
        onClick={handleApprove}
      >
        {approve.isSuccess ? SUCCESS_COPY : 'Approve'}
      </Button>
    </>
  );

  return (
    <Modal
      open={open}
      title={unavailable ? MISSING_TITLE : TITLE}
      titleId="approve-dialog-title"
      size="md"
      pending={approve.isPending}
      closeOnBackdrop={false}
      returnFocusTo={returnFocusTo}
      onClose={exit}
      footer={footer}
    >
      {unavailable ? (
        <section style={SECTION_STACK_STYLE} aria-label="Report unavailable">
          <p style={ERROR_HEADLINE_STYLE}>
            <span style={NOTICE_ICON_WRAP_STYLE}>
              <Icon paths={WARNING_PATHS} />
            </span>
            {MISSING_DETAIL}
          </p>
        </section>
      ) : (
        <section style={SECTION_STACK_STYLE} aria-label="Consequences of approving">
          <div id="approve-consequence" style={SUMMARY_STYLE}>
            <Field label="Report type" value={displayValue(report.report_type)} />
            <Field label="Entity" value={displayValue(report.entity?.name)} />
            <Field label="Fiscal period" value={displayValue(report.period?.label)} />
            <Field label="Version" value={displayValue(report.version_no)} />
          </div>

          <p style={NOTICE_STYLE}>
            <span style={NOTICE_ICON_WRAP_STYLE}>
              <Icon paths={WARNING_PATHS} />
            </span>
            {CONSEQUENCE_FOOTNOTE}
          </p>

          {approve.isSuccess ? (
            <p aria-live="polite" style={SUCCESS_STYLE}>
              <span
                style={{
                  display: 'inline-flex',
                  flexShrink: 0,
                  opacity: checkmarkVisible ? 1 : 0,
                  transform: checkmarkVisible ? 'scale(1)' : 'scale(0.6)',
                  transition: reduceMotion
                    ? 'none'
                    : 'opacity var(--transition-base), transform var(--transition-base)',
                }}
              >
                <Icon paths={CHECK_PATHS} />
              </span>
              {SUCCESS_COPY}
            </p>
          ) : (
            <label htmlFor="approve-review-confirm" style={CHECKBOX_ROW_STYLE}>
              {/* `data-autofocus` is what `trapFocus` targets on open: the gate is
                  the only actionable element until it is satisfied. */}
              <input
                id="approve-review-confirm"
                type="checkbox"
                checked={reviewed}
                disabled={approve.isPending}
                data-autofocus=""
                style={CHECKBOX_STYLE}
                onChange={handleReviewedChange}
              />
              <span id="approve-gate-hint">{CHECKBOX_LABEL}</span>
            </label>
          )}

          {approve.isPending ? (
            <p role="status" style={STATUS_STYLE}>
              {slowNotice ? SLOW_COPY : SUBMITTING_COPY}
            </p>
          ) : null}

          {approve.isError && error !== null ? (
            <div ref={errorRef} role="alert" tabIndex={-1} style={ERROR_STYLE}>
              <p style={ERROR_HEADLINE_STYLE}>
                <span style={NOTICE_ICON_WRAP_STYLE}>
                  <Icon paths={WARNING_PATHS} />
                </span>
                {errorTitle}
              </p>
              <p style={ERROR_DETAIL_STYLE}>{errorDetail}</p>
              {approve.retryAfterSeconds !== undefined ? (
                <p style={ERROR_DETAIL_STYLE}>
                  {PEAK_LOAD_COPY} Try again in {displayValue(approve.retryAfterSeconds)} seconds.
                </p>
              ) : null}
              {error.correlationId !== undefined ? (
                <p style={REFERENCE_STYLE}>Reference: {error.correlationId}</p>
              ) : null}
            </div>
          ) : null}
        </section>
      )}
    </Modal>
  );
}

export default ApproveDialog;
