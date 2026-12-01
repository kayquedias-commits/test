// Sealed audit-trail export confirmation dialog (capability #7 export step).
//
// The dialog owns a decision, not a report: it restates the applied filter
// window, launches the sealed-bundle mutation, tracks it, and renders the
// outcome. It never receives or renders trail entries — only scalar metadata
// (filter labels, a count estimate, opaque ids), so no trail content can leak
// into the DOM. The hook's success path performs the download; this component
// is deliberately incapable of producing a file of its own.
//
// Invariants:
//  - Aborting discards everything: the AbortSignal reaches the transport, the
//    stream is cut before a partial blob exists, and no download is triggered.
//    A half-written bundle presented as sealed would break the chain attestation.
//  - A request is in flight only while the sealed bytes are still wanted; the
//    Confirm CTA is locked until it settles so no parallel bundle is minted.
//  - Every string is static copy or `errorCopy` output, rendered as a JSX text
//    child (never innerHTML / dangerouslySetInnerHTML). Untrusted filter values
//    reach the DOM only as escaped text nodes, never as attributes.
//  - Escape and the close button are freely honoured pre-flight; mid-flight
//    they must ask first, so cancelling an expensive export stays deliberate.
//  - Audience is enforced upstream by the audit page's role guard.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';

import { Button } from '@/components/ui/Button';
import { Modal, type ModalCloseReason } from '@/components/ui/Modal';
import { useExportTrail, type AppliedAuditFilters } from '@/api/hooks/useAuditLogs';

/** Which stage the dialog body/footer currently renders. */
type ExportPhase = 'confirm' | 'in-flight' | 'ask-abort' | 'error' | 'success';

export interface ExportTrailDialogProps {
  /** Controlled open state — the audit page owns it alongside the trigger. */
  open: boolean;
  /** The committed filter set shown in the log; the bundle covers exactly this window. */
  filters: AppliedAuditFilters;
  /** Entry count for the window; `null`/absent means the count probe is unavailable. */
  entryCountEstimate?: number | null;
  /** Trigger element to receive focus on close (from `useModalTrigger`). */
  returnFocusTo?: HTMLElement | null;
  /** Closes the dialog. Called on every close path except a mid-flight abandon. */
  onClose: () => void;
}

const TITLE = 'Export Sealed Audit Trail';
const TITLE_ID = 'export-trail-title';
const CONFIRM_HINT_ID = 'export-trail-confirm-hint';

const FORMAT_NOTE =
  'Format: sealed audit bundle, hash-chain verified and tamper-evident.';
const ESTIMATE_UNAVAILABLE = 'Estimate unavailable';
const ZERO_ENTRIES_HINT =
  'No audit entries match the current filters. Adjust the filters on the audit-log page and retry.';
const NOTICE_CANCELLED = 'Export cancelled — no partial bundle was saved.';
const ASK_ABORT_PROMPT = 'An export is in progress. Cancel without downloading?';
const ASK_ABORT_DETAIL = 'No partial bundle is saved if you cancel.';
const IN_FLIGHT_STATUS = 'Preparing sealed bundle…';
const SUCCESS_HEADLINE = 'Sealed audit bundle downloaded.';
const SUCCESS_RETENTION =
  'Retain this bundle per your organization’s audit-trail retention policy.';

const LABEL_CONFIRM = 'Confirm Export';
const LABEL_CONFIRM_BUSY = 'Exporting…';
const LABEL_CANCEL = 'Cancel';
const LABEL_CANCEL_EXPORT = 'Cancel export';
const LABEL_KEEP_EXPORTING = 'Keep exporting';
const LABEL_ABANDON = 'Cancel export & discard';
const LABEL_CLOSE = 'Close';
const LABEL_RETRY = 'Try again';

/**
 * Assumed mirror of the server-side export ceiling, used only for the
 * pre-flight warning. The authoritative check stays server-side, so an
 * out-of-date value can cost a wasted attempt but never a bad bundle.
 */
const EXPORT_ENTRY_CEILING = 100_000;
const CEILING_WARNING =
  'This range may exceed the export limit. Narrow the date range — for example, split it by quarter — for a faster result.';

/** Gives the completion panel a moment to be read before the dialog dismisses. */
const SUCCESS_CLOSE_MS = 2000;

const SCOPE_LABELS: ReadonlyArray<{ key: string; label: string }> = [
  { key: 'from', label: 'Date range' },
  { key: 'userId', label: 'User' },
  { key: 'action', label: 'Action' },
  { key: 'resourceType', label: 'Resource type' },
  { key: 'resourceId', label: 'Resource' },
];

const SCOPE_KEY_ORDER = ['from', 'to', 'userId', 'action', 'resourceType', 'resourceId'];

const DATE_FORMAT = new Intl.DateTimeFormat('en-US', {
  day: 'numeric',
  month: 'short',
  timeZone: 'UTC',
  year: 'numeric',
});

const COUNT_FORMAT = new Intl.NumberFormat('en-US');

/** ISO date as `Jul 1, 2024`; anything unparseable is shown verbatim. */
function formatDate(value: string): string {
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return DATE_FORMAT.format(parsed);
}

/**
 * Reads a filter value for display. Only scalars qualify — an object arriving
 * from a malformed upstream shape yields null instead of `[object Object]`.
 */
function displayValue(value: unknown): string | null {
  if (typeof value === 'string') {
    return value.length > 0 ? value : null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  return null;
}

/** Filter rows for the scope summary, `from`/`to` folded into one range row. */
function buildScopeRows(filters: AppliedAuditFilters): Array<{ label: string; value: string }> {
  const source = filters as Record<string, unknown>;
  const rows: Array<{ label: string; value: string }> = [];

  const from = displayValue(source.from);
  const to = displayValue(source.to);
  if (from !== null && to !== null) {
    rows.push({ label: 'Date range', value: `${formatDate(from)} – ${formatDate(to)}` });
  } else if (from !== null) {
    rows.push({ label: 'From', value: formatDate(from) });
  } else if (to !== null) {
    rows.push({ label: 'To', value: formatDate(to) });
  }

  for (const key of SCOPE_KEY_ORDER) {
    if (key === 'from' || key === 'to') {
      continue;
    }
    const value = displayValue(source[key]);
    if (value !== null) {
      const entry = SCOPE_LABELS.find((candidate) => candidate.key === key);
      rows.push({ label: entry?.label ?? key, value });
    }
  }
  return rows;
}

/** Grouped count so a six-figure estimate stays scannable. */
function formatCount(count: number): string {
  const rounded = Math.trunc(count);
  return Number.isSafeInteger(rounded)
    ? `~${COUNT_FORMAT.format(rounded)}`
    : String(count);
}

const BODY_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
};

const SCOPE_STYLE: CSSProperties = {
  display: 'grid',
  gap: 'var(--space-2, 8px)',
  margin: 0,
};

const SCOPE_ROW_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  margin: 0,
};

const SCOPE_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  flex: '0 0 auto',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-semibold)',
  letterSpacing: '0.02em',
  minWidth: '6.5rem',
  textTransform: 'uppercase',
};

const SCOPE_VALUE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  minWidth: 0,
  overflowWrap: 'anywhere',
};

const NOTE_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  color: 'var(--color-ink-muted)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  gap: 'var(--space-2, 8px)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '65ch',
};

const ESTIMATE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-semibold)',
  margin: 0,
};

const HINT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '65ch',
};

const NOTICE_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  padding: 'var(--space-3, 12px)',
};

const PROGRESS_TRACK_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-full, 9999px)',
  height: '8px',
  overflow: 'hidden',
  width: '100%',
};

// Indeterminate: the mutation exposes no percentage, so a partial fill stands
// for "working". Only transform/opacity are touched (compositor properties).
const PROGRESS_FILL_STYLE: CSSProperties = {
  background: 'var(--color-primary)',
  borderRadius: 'var(--radius-full, 9999px)',
  height: '100%',
  transform: 'scaleX(0.12)',
  transformOrigin: 'left center',
  width: '100%',
};

const PANEL_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  border: '1px solid var(--color-danger)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink)',
  display: 'flex',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-4, 16px)',
};

const HEADLINE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const DETAIL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '65ch',
  whiteSpace: 'pre-line',
};

const STEPS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '65ch',
  paddingInlineStart: 'var(--space-6, 24px)',
};

const ERROR_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  background: 'var(--color-surface-danger)',
};

const WARNING_BANNER_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  background: 'var(--color-surface-warning)',
  borderColor: 'var(--color-warning)',
};

const SUCCESS_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  background: 'var(--color-surface-success)',
  borderColor: 'var(--color-success)',
};

const ICON_STYLE: CSSProperties = {
  flexShrink: 0,
  marginTop: '2px',
};

function WarningIcon({ tone = 'var(--color-danger)' }: { tone?: string }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      color={tone}
      focusable="false"
      height="16"
      viewBox="0 0 24 24"
      width="16"
    >
      <path
        d="M12 3.5 21 19.5H3L12 3.5Z"
        fill="none"
        stroke="currentColor"
        strokeLinejoin="round"
        strokeWidth="1.8"
      />
      <path d="M12 9.5v4" fill="none" stroke="currentColor" strokeLinecap="round" strokeWidth="1.8" />
      <circle cx="12" cy="16.6" fill="currentColor" r="1.1" />
    </svg>
  );
}

function LockIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      color="var(--color-ink-muted)"
      focusable="false"
      height="16"
      viewBox="0 0 24 24"
      width="16"
    >
      <rect
        fill="none"
        height="8"
        rx="2"
        stroke="currentColor"
        strokeWidth="1.8"
        width="12"
        x="6"
        y="12"
      />
      <path d="M9 12V9a3 3 0 0 1 6 0v3" fill="none" stroke="currentColor" strokeWidth="1.8" />
    </svg>
  );
}

function CheckIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      color="var(--color-success)"
      focusable="false"
      height="18"
      viewBox="0 0 24 24"
      width="18"
    >
      <circle cx="12" cy="12" fill="none" r="9" stroke="currentColor" strokeWidth="1.8" />
      <path
        d="M8 12.5 11 15.5 16.2 9.5"
        fill="none"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="2"
      />
    </svg>
  );
}

/**
 * Confirmation dialog for a cryptographically sealed audit-trail export.
 *
 * Restates the applied filters plus an entry estimate, dispatches
 * `useExportTrail` with a caller-owned `AbortSignal`, and renders progress,
 * cancellation, oversized-window guidance and the retention note. The blob
 * download itself is the hook's, so an aborted run can never yield a file.
 */
export function ExportTrailDialog({
  open,
  filters,
  entryCountEstimate = null,
  returnFocusTo = null,
  onClose,
}: ExportTrailDialogProps): ReactElement {
  const exportTrail = useExportTrail();
  const controllerRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);
  const [askAbort, setAskAbort] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  // Native Escape/close-button already closed the <dialog> before we get to
  // object; bumping the key remounts Modal so its open-effect re-runs
  // showModal() and the in-flight export keeps its screen.
  const [modalKey, setModalKey] = useState(0);

  useEffect(() => {
    mountedRef.current = true;
    // Tearing down mid-flight means the bytes are no longer wanted anywhere.
    return () => {
      mountedRef.current = false;
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (exportTrail.status !== 'pending') {
      controllerRef.current = null;
    }
  }, [exportTrail.status]);

  useEffect(() => {
    if (!open) {
      setAskAbort(false);
      setNotice(null);
    }
  }, [open]);

  const requestExport = useCallback(() => {
    if (controllerRef.current !== null) {
      return;
    }
    const controller = new AbortController();
    controllerRef.current = controller;
    setNotice(null);
    exportTrail.mutate({ filters, signal: controller.signal });
  }, [exportTrail.mutate, filters]);

  const abandonExport = useCallback(() => {
    controllerRef.current?.abort();
    controllerRef.current = null;
    exportTrail.reset();
    setAskAbort(false);
    setNotice(NOTICE_CANCELLED);
  }, [exportTrail.reset]);

  const keepExporting = useCallback(() => {
    setAskAbort(false);
  }, []);

  const handleModalClose = useCallback(
    (_reason: ModalCloseReason) => {
      if (controllerRef.current !== null) {
        setModalKey((current) => current + 1);
        setAskAbort(true);
        return;
      }
      onClose();
    },
    [onClose],
  );

  const inFlight = exportTrail.isPending && controllerRef.current !== null;

  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape' || controllerRef.current === null) {
        return;
      }
      // Cancelling the keydown default stops the native dialog close, so the
      // question is asked before anything is dismissed (capture phase reaches
      // the event before the browser's own handler).
      event.preventDefault();
      event.stopPropagation();
      setAskAbort((current) => !current);
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => document.removeEventListener('keydown', onKeyDown, true);
  }, [open]);

  const retry = useCallback(() => {
    exportTrail.reset();
    requestExport();
  }, [exportTrail.reset, requestExport]);

  useEffect(() => {
    if (!exportTrail.isSuccess) {
      return;
    }
    const timer = window.setTimeout(() => {
      if (mountedRef.current) {
        onClose();
      }
    }, SUCCESS_CLOSE_MS);
    return () => window.clearTimeout(timer);
  }, [exportTrail.isSuccess, onClose]);

  const scopeRows = useMemo(() => buildScopeRows(filters), [filters]);
  const hasEstimate = typeof entryCountEstimate === 'number' && Number.isFinite(entryCountEstimate);
  const zeroEntries = hasEstimate && (entryCountEstimate as number) === 0;
  const overCeiling = hasEstimate && (entryCountEstimate as number) > EXPORT_ENTRY_CEILING;

  const phase: ExportPhase = askAbort
    ? 'ask-abort'
    : inFlight
      ? 'in-flight'
      : exportTrail.isSuccess
        ? 'success'
        : exportTrail.isError && !exportTrail.isCancelled
          ? 'error'
          : 'confirm';

  const errorCopy = exportTrail.errorCopy;

  // Focus lands on the safe action first (Enter must never confirm an expensive
  // export by accident) and follows the element that replaces a disabled CTA.
  useEffect(() => {
    if (!open) {
      return;
    }
    let selector: string | null = null;
    if (phase === 'confirm') {
      selector = '[data-etd-focus="cancel"]';
    } else if (phase === 'in-flight') {
      selector = '[data-etd-focus="cancel-export"]';
    } else if (phase === 'ask-abort') {
      selector = '[data-etd-focus="keep"]';
    }
    if (selector === null) {
      return;
    }
    document.querySelector<HTMLButtonElement>(selector)?.focus();
  }, [open, phase, modalKey]);

  const body = (() => {
    if (phase === 'ask-abort') {
      return (
        <div style={BODY_STYLE}>
          <div aria-labelledby="etd-ask-text" role="alertdialog">
            <p id="etd-ask-text" style={HEADLINE_STYLE}>
              {ASK_ABORT_PROMPT}
            </p>
            <p style={DETAIL_STYLE}>{ASK_ABORT_DETAIL}</p>
          </div>
          <div aria-hidden="true" style={PROGRESS_TRACK_STYLE}>
            <div style={PROGRESS_FILL_STYLE} />
          </div>
        </div>
      );
    }

    if (phase === 'in-flight') {
      return (
        <div style={BODY_STYLE}>
          <div style={SCOPE_STYLE}>
            {scopeRows.map((row) => (
              <div key={row.label} style={SCOPE_ROW_STYLE}>
                <span style={SCOPE_LABEL_STYLE}>{row.label}</span>
                <span style={SCOPE_VALUE_STYLE}>{row.value}</span>
              </div>
            ))}
          </div>
          <div
            aria-label="Sealed bundle export progress"
            role="progressbar"
            style={PROGRESS_TRACK_STYLE}
          >
            <div style={PROGRESS_FILL_STYLE} />
          </div>
          <p id="etd-status" role="status" style={HINT_STYLE}>
            {IN_FLIGHT_STATUS}
          </p>
        </div>
      );
    }

    if (phase === 'success') {
      return (
        <div style={BODY_STYLE}>
          <div role="status" style={SUCCESS_STYLE}>
            <span aria-hidden="true" style={ICON_STYLE}>
              <CheckIcon />
            </span>
            <div>
              <p style={HEADLINE_STYLE}>{SUCCESS_HEADLINE}</p>
              <p style={DETAIL_STYLE}>{SUCCESS_RETENTION}</p>
            </div>
          </div>
        </div>
      );
    }

    if (phase === 'error' && errorCopy !== null) {
      return (
        <div style={BODY_STYLE}>
          <div aria-live="assertive" role="alert" style={ERROR_STYLE}>
            <span aria-hidden="true" style={ICON_STYLE}>
              <WarningIcon />
            </span>
            <div>
              <p style={HEADLINE_STYLE}>{errorCopy.title}</p>
              <p style={DETAIL_STYLE}>{errorCopy.detail}</p>
              <ol style={STEPS_STYLE}>
                {errorCopy.nextSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      );
    }

    return (
      <div style={BODY_STYLE}>
        <dl style={SCOPE_STYLE}>
          {scopeRows.length === 0 ? (
            <div style={SCOPE_ROW_STYLE}>
              <dt style={SCOPE_LABEL_STYLE}>Scope</dt>
              <dd style={SCOPE_VALUE_STYLE}>All audit entries</dd>
            </div>
          ) : null}
          {scopeRows.map((row) => (
            <div key={row.label} style={SCOPE_ROW_STYLE}>
              <dt style={SCOPE_LABEL_STYLE}>{row.label}</dt>
              <dd style={SCOPE_VALUE_STYLE}>{row.value}</dd>
            </div>
          ))}
          <div style={SCOPE_ROW_STYLE}>
            <dt style={SCOPE_LABEL_STYLE}>Entries (est.)</dt>
            <dd style={{ ...SCOPE_VALUE_STYLE, ...ESTIMATE_STYLE }}>
              {hasEstimate ? formatCount(entryCountEstimate as number) : ESTIMATE_UNAVAILABLE}
            </dd>
          </div>
        </dl>
        <p style={NOTE_STYLE}>
          <span aria-hidden="true" style={ICON_STYLE}>
            <LockIcon />
          </span>
          {FORMAT_NOTE}
        </p>
        {overCeiling ? (
          <div style={WARNING_BANNER_STYLE}>
            <span aria-hidden="true" style={ICON_STYLE}>
              <WarningIcon tone="var(--color-warning)" />
            </span>
            <p style={DETAIL_STYLE}>{CEILING_WARNING}</p>
          </div>
        ) : null}
        {zeroEntries ? (
          <p id={CONFIRM_HINT_ID} role="status" style={HINT_STYLE}>
            {ZERO_ENTRIES_HINT}
          </p>
        ) : null}
        {notice !== null ? (
          <p role="status" style={NOTICE_STYLE}>
            {notice}
          </p>
        ) : null}
      </div>
    );
  })();

  const footer = (() => {
    if (phase === 'ask-abort') {
      return (
        <>
          <Button data-etd-focus="keep" onClick={keepExporting} variant="primary">
            {LABEL_KEEP_EXPORTING}
          </Button>
          <Button onClick={abandonExport} variant="danger">
            {LABEL_ABANDON}
          </Button>
        </>
      );
    }

    if (phase === 'in-flight') {
      return (
        <>
          <Button data-etd-focus="cancel-export" onClick={() => setAskAbort(true)} variant="secondary">
            {LABEL_CANCEL_EXPORT}
          </Button>
          <Button aria-disabled={true} loading variant="primary">
            {LABEL_CONFIRM_BUSY}
          </Button>
        </>
      );
    }

    if (phase === 'success') {
      return (
        <Button onClick={onClose} variant="secondary">
          {LABEL_CLOSE}
        </Button>
      );
    }

    if (phase === 'error') {
      return (
        <>
          <Button onClick={onClose} variant="secondary">
            {LABEL_CLOSE}
          </Button>
          {errorCopy?.retryable ? (
            <Button onClick={retry} variant="primary">
              {LABEL_RETRY}
            </Button>
          ) : null}
        </>
      );
    }

    return (
      <>
        <Button data-etd-focus="cancel" onClick={onClose} variant="secondary">
          {LABEL_CANCEL}
        </Button>
        <Button
          aria-describedby={zeroEntries ? CONFIRM_HINT_ID : undefined}
          disabled={zeroEntries}
          onClick={requestExport}
          variant="primary"
        >
          {LABEL_CONFIRM}
        </Button>
      </>
    );
  })();

  return (
    <Modal
      footer={footer}
      key={`export-trail-${modalKey}`}
      onClose={handleModalClose}
      open={open}
      pending={inFlight}
      returnFocusTo={returnFocusTo}
      size="md"
      title={TITLE}
      titleId={TITLE_ID}
    >
      {body}
    </Modal>
  );
}
