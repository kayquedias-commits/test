import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactElement, CSSProperties } from 'react';

import { MAX_FEEDBACK_LENGTH, useReject } from '@/api/hooks/useApproval';
import { FormRow } from '@/components/forms/FormRow';
import { Button } from '@/components/ui/Button';
import { Modal } from '@/components/ui/Modal';
import type { ReportMetadata } from '@/types/report';
import { announce } from '@/utils/a11y';

/** Mirrors the backend minimum for rejection feedback; adjust together with the API DTO. */
const MIN_FEEDBACK_LENGTH = 10;
const COUNTER_VISIBLE_AT = MAX_FEEDBACK_LENGTH - 200;

// Feedback travels verbatim into structured audit-log entries: control
// characters other than tab and newlines are stripped before the wire trip
// (log-injection guard). Legitimate UTF-8 is never altered.
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const PREVIEW_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F9FAFB)',
  borderLeft: '3px solid var(--color-info, #3B82F6)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink-muted, #4B5563)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  marginBottom: 'var(--space-6, 24px)',
  padding: 'var(--space-4, 16px)',
};

const PREVIEW_ROW_HEADER_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #4B5563)',
  fontWeight: 'var(--font-semibold, 600)',
  padding: '2px var(--space-4, 16px) 2px 0',
  textAlign: 'left',
  verticalAlign: 'top',
  whiteSpace: 'nowrap',
};

const PREVIEW_ROW_VALUE_STYLE: CSSProperties = {
  padding: '2px 0',
  verticalAlign: 'top',
};

const FAILURE_BANNER_STYLE: CSSProperties = {
  border: '1px solid var(--color-danger, #DC2626)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-danger, #B91C1C)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  marginTop: 'var(--space-4, 16px)',
  padding: 'var(--space-3, 12px)',
};

export interface RejectDialogProps {
  /** Opaque report identifier; never interpolated into URLs or document titles. */
  reportId: string;
  open: boolean;
  onClose: () => void;
  /** Parent-projected, whitelisted artifact metadata for the re-generation preview. */
  metadata?: ReportMetadata | null;
}

/**
 * Reject-with-feedback dialog (§4.2): previews the re-generation cycle linked
 * to the current version, requires feedback before commit (error prevention),
 * and closes on success so the parent can show the 'Revision Required' badge.
 * Cache invalidation, toasts and the version-chain patch are owned by
 * `useReject`; this component only drives dialog state and focus semantics.
 */
export function RejectDialog({
  reportId,
  open,
  onClose,
  metadata = null,
}: RejectDialogProps): ReactElement {
  // Component-level draft: Modal unmounts its children on close but this
  // component stays mounted, so an accidental Escape/Cancel keeps the typed
  // feedback until the dialog unmounts with the parent view. Never persisted
  // to storage — feedback may reference sensitive report context.
  const [feedback, setFeedback] = useState('');
  const [showValidation, setShowValidation] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const settledCloseRef = useRef(false);
  const reject = useReject(reportId);

  const trimmedLength = feedback.trim().length;
  const isValidFeedback =
    trimmedLength >= MIN_FEEDBACK_LENGTH && trimmedLength <= MAX_FEEDBACK_LENGTH;

  const validationError = useMemo(() => {
    if (!showValidation || trimmedLength >= MIN_FEEDBACK_LENGTH) {
      return undefined;
    }
    if (trimmedLength === 0) {
      return 'Feedback is required — the analyst needs to know what to change before a new version is generated.';
    }
    const remaining = MIN_FEEDBACK_LENGTH - trimmedLength;
    return `Add at least ${remaining} more character${remaining === 1 ? '' : 's'} to meet the ${MIN_FEEDBACK_LENGTH}-character minimum.`;
  }, [showValidation, trimmedLength]);

  const handleDismiss = useCallback(() => {
    if (!reject.isPending) {
      onClose();
    }
  }, [onClose, reject.isPending]);

  const resetRef = useRef(reject.reset);
  useEffect(() => {
    resetRef.current = reject.reset;
  });

  // Clear settled mutation state between opens so a stale failure banner or a
  // stale success flag can never auto-close (or falsely warn) a reopened dialog.
  useEffect(() => {
    if (!open) {
      resetRef.current();
    }
  }, [open]);

  // Failure path: the dialog stays open and focus returns to the textarea so
  // the approver can act on the banner without hunting for the field.
  useEffect(() => {
    if (reject.isError && open) {
      textareaRef.current?.focus();
    }
  }, [reject.isError, open]);

  useEffect(() => {
    if (!reject.isSuccess || settledCloseRef.current) {
      return;
    }
    settledCloseRef.current = true;
    setFeedback('');
    announce(
      metadata
        ? `Rejection submitted. Version ${metadata.version_no + 1} will be generated and linked to version ${metadata.version_no}.`
        : 'Rejection submitted. A new version will be generated on the same lineage.',
    );
    onClose();
  }, [metadata, onClose, reject.isSuccess]);

  const handleRejectSubmit = useCallback(() => {
    setShowValidation(true);
    if (reject.isPending) {
      return;
    }
    if (!isValidFeedback) {
      textareaRef.current?.focus();
      return;
    }
    settledCloseRef.current = false;
    reject.mutate({ feedback: feedback.replace(CONTROL_CHARS, '') });
  }, [feedback, isValidFeedback, reject]);

  const handleTextareaKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLTextAreaElement>) => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        handleRejectSubmit();
      }
    },
    [handleRejectSubmit],
  );

  const nextVersionNo = (metadata?.version_no ?? 0) + 1;
  const showCounter = feedback.length >= COUNTER_VISIBLE_AT;
  const failure = reject.isError ? reject.error : null;

  return (
    <Modal
      open={open}
      title="Reject Report"
      titleId="reject-report-dialog-title"
      onClose={handleDismiss}
      size="md"
      pending={reject.isPending}
      footer={
        <>
          <Button variant="ghost" onClick={handleDismiss} disabled={reject.isPending}>
            Cancel
          </Button>
          <Button
            variant="danger"
            onClick={handleRejectSubmit}
            disabled={reject.isPending || !isValidFeedback}
            loading={reject.isPending}
            aria-describedby={validationError ? 'reject-feedback-error' : 'reject-feedback-hint'}
          >
            {reject.isPending ? 'Submitting…' : 'Reject & Request Revision'}
          </Button>
        </>
      }
    >
      <section aria-labelledby="reject-report-preview-title" style={PREVIEW_STYLE}>
        <h3
          id="reject-report-preview-title"
          style={{
            alignItems: 'center',
            display: 'flex',
            gap: 'var(--space-2, 8px)',
            fontSize: 'var(--text-sm, 14px)',
            fontWeight: 'var(--font-semibold, 600)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
            marginBottom: 'var(--space-2, 8px)',
          }}
        >
          <svg
            aria-hidden="true"
            focusable="false"
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M21 12a9 9 0 1 1-2.64-6.36" />
            <path d="M21 3v6h-6" />
          </svg>
          What happens next
        </h3>

        <p style={{ margin: 0 }}>
          {metadata ? (
            <>
              {'A new version (v'}
              <span style={{ fontVariantNumeric: 'tabular-nums' }}>{nextVersionNo}</span>
              {') will be generated with these parameters and linked to version v'}
              <span style={{ fontVariantNumeric: 'tabular-nums' }}>{metadata.version_no}</span>
              {'. It will move the report back to '}
              <strong>Revision Required</strong>
              {' status while the new version regenerates.'}
            </>
          ) : (
            'A new version will be generated with the same parameters and linked to the current version. The report will move back to Revision Required status while the new version regenerates.'
          )}
        </p>

        {metadata && (
          <table style={{ borderCollapse: 'collapse', marginTop: 'var(--space-3, 12px)', width: '100%' }}>
            <caption style={VISUALLY_HIDDEN}>Report parameters for re-generation</caption>
            <tbody>
              <tr>
                <th scope="row" style={PREVIEW_ROW_HEADER_STYLE}>Report type</th>
                <td style={PREVIEW_ROW_VALUE_STYLE}>{metadata.report_type}</td>
              </tr>
              <tr>
                <th scope="row" style={PREVIEW_ROW_HEADER_STYLE}>Entity</th>
                <td style={PREVIEW_ROW_VALUE_STYLE}>{metadata.entity.name}</td>
              </tr>
              <tr>
                <th scope="row" style={PREVIEW_ROW_HEADER_STYLE}>Period</th>
                <td style={PREVIEW_ROW_VALUE_STYLE}>{metadata.period.label}</td>
              </tr>
              <tr>
                <th scope="row" style={PREVIEW_ROW_HEADER_STYLE}>Fiscal calendar</th>
                <td style={PREVIEW_ROW_VALUE_STYLE}>{metadata.fiscal_calendar.label}</td>
              </tr>
              <tr>
                <th scope="row" style={PREVIEW_ROW_HEADER_STYLE}>Precision</th>
                <td style={PREVIEW_ROW_VALUE_STYLE}>
                  {`${metadata.precision.currency_dp} dp currency · ${metadata.precision.rate_dp} dp rates · half-even rounding`}
                </td>
              </tr>
            </tbody>
          </table>
        )}
      </section>

      <FormRow
        id="reject-feedback"
        label="Rejection feedback"
        required
        hint="Minimum 10 characters. This text is passed to the analyst with the re-generation request."
        error={validationError}
      >
        <textarea
          ref={textareaRef}
          data-autofocus
          aria-required="true"
          maxLength={MAX_FEEDBACK_LENGTH}
          minLength={MIN_FEEDBACK_LENGTH}
          rows={5}
          required
          placeholder="e.g., Reclassify expense accounts 6200-6299 to COGS before resubmitting."
          value={feedback}
          onBlur={() => setShowValidation(true)}
          onChange={(event) => setFeedback(event.target.value)}
          onKeyDown={handleTextareaKeyDown}
          style={{
            border: `1px solid ${validationError ? 'var(--color-danger, #DC2626)' : 'var(--color-border, #D1D5DB)'}`,
            borderRadius: 'var(--radius-md, 8px)',
            boxSizing: 'border-box',
            fontFamily: 'inherit',
            fontSize: 'var(--text-base, 16px)',
            lineHeight: 'var(--leading-normal, 1.5)',
            minHeight: '120px',
            padding: 'var(--space-3, 12px)',
            resize: 'vertical',
            width: '100%',
          }}
        />
      </FormRow>

      {showCounter && (
        <p
          role="status"
          style={{
            color: 'var(--color-ink-muted, #4B5563)',
            fontSize: 'var(--text-sm, 14px)',
            margin: 0,
            marginBottom: 'var(--space-4, 16px)',
            textAlign: 'right',
          }}
        >
          {MAX_FEEDBACK_LENGTH - feedback.length} characters remaining
        </p>
      )}

      {failure && (
        <div role="alert" style={FAILURE_BANNER_STYLE}>
          <strong>{failure.title}</strong>
          <br />
          {failure.detail}
          <br />
          Your feedback has been preserved.
          {reject.sessionExpired && (
            <>
              <br />
              {failure.nextSteps[0]}
            </>
          )}
          {reject.retryAfterSeconds !== undefined && (
            <>
              <br />
              {`Try again in ${reject.retryAfterSeconds} second${reject.retryAfterSeconds === 1 ? '' : 's'}.`}
            </>
          )}
        </div>
      )}
    </Modal>
  );
}
