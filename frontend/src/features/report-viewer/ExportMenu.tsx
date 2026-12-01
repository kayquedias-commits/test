/**
 * Export trigger bar (desktop/tablet) and dialog (mobile) for PDF, CSV, and Excel.
 *
 * Invariants:
 *  - PDF-service degradation never blocks CSV/XLSX: on `PDF_SERVICE_UNAVAILABLE`,
 *    a 503, or a queued 202, the fallback copy renders (single source:
 *    `errorCopy.PDF_DEGRADED_MESSAGE`) and focus migrates to the CSV control.
 *  - One in-flight request per format (second click is a coalesced no-op); every
 *    in-flight controller is aborted on unmount or dialog close; cancel rejects
 *    before any Blob exists, so no partial file is ever saved.
 *  - Download names derive from the opaque report id only — never financial
 *    values or entity names — and blob URLs are revoked in a `finally` block.
 *  - All rendered copy is static or `errorCopy`-derived and reaches the DOM only
 *    as JSX text children (CWE-79): no `dangerouslySetInnerHTML`, no server
 *    `title`/`detail`/`message` passthrough.
 *  - Retry/backoff belongs to the API client's queue; this component issues
 *    exactly one request per user intent and never re-issues a failed one.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, ReactElement } from 'react';

import { exportReport } from '@/api/reports';
import type { ExportFormat } from '@/api/reports';
import { Button } from '@/components/ui/Button';
import { Modal, useModalTrigger } from '@/components/ui/Modal';
import { toastBus } from '@/components/ui/Toast';
import type { ApprovalState } from '@/types/report';
import { PDF_DEGRADED_MESSAGE, describeError } from '@/utils/errorCopy';

export interface ExportMenuProps {
  /** Opaque report identifier (UUIDv4/ULID); the only value allowed in a filename. */
  reportId: string;
  /** Lifecycle state of the rendered artifact; gates export availability. */
  reportState: ApprovalState;
}

type DownloadResult = Awaited<ReturnType<typeof exportReport>>;
type FormatFlags = Partial<Record<ExportFormat, boolean>>;

const FORMATS: readonly ExportFormat[] = ['pdf', 'csv', 'xlsx'];

const FORMAT_LABELS: Record<ExportFormat, string> = {
  pdf: 'PDF',
  csv: 'CSV',
  xlsx: 'Excel',
};

const FORMAT_ACTION_LABELS: Record<ExportFormat, string> = {
  pdf: 'Export PDF',
  csv: 'Export CSV',
  xlsx: 'Export Excel',
};

const FORMAT_EXTENSIONS: Record<ExportFormat, string> = {
  pdf: 'pdf',
  csv: 'csv',
  xlsx: 'xlsx',
};

// Only published artifacts export; drafts, in-review, and revision-required
// artifacts show the controls disabled with a stated reason (never hidden).
const EXPORTABLE_STATES: readonly ApprovalState[] = ['approved', 'archived'];

// Mirrors the API module's opaque-id guard: an id that cannot be trusted must
// not reach a filename, an aria-label, or a request path from this surface.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const CANCEL_VISIBLE_MS = 2000;
const SUCCESS_TOAST_MS = 4000;
const DEGRADED_TOAST_MS = 8000;
const MAX_FILENAME_LENGTH = 255;

const MOBILE_QUERY = '(max-width: 767px)';
const DIALOG_TITLE_ID = 'export-menu-dialog-title';
const PUBLISHED_HINT_ID = 'export-menu-published-hint';
const PDF_DEGRADED_HINT_ID = 'export-menu-pdf-hint';

const PUBLISHED_HINT = 'Export is available once this report is published.';

function buttonId(format: ExportFormat): string {
  return `export-menu-${format}-button`;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

/**
 * True for the PDF-service outage shapes: the typed code, a 503 from the
 * circuit-open path, or a 202 queue acknowledgement that carried no file.
 */
function isPdfDegraded(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const fields = err as { errorCode?: unknown; status?: unknown };
  return (
    fields.errorCode === 'PDF_SERVICE_UNAVAILABLE' ||
    fields.status === 503 ||
    fields.status === 202
  );
}

/** Strips path separators, traversal, control and shell-hostile bytes; caps length. */
function safeDownloadName(rawName: string | undefined, fallback: string): string {
  if (typeof rawName !== 'string') return fallback;
  const cleaned = rawName
    .replace(/[\u0000-\u001f\u007f\\/:*?"<>|]/g, '')
    .replace(/\.\./g, '')
    .replace(/^\.+/, '')
    .slice(0, MAX_FILENAME_LENGTH);
  return cleaned.length > 0 ? cleaned : fallback;
}

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState<boolean>(() => safeMatches(query));

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let list: MediaQueryList;
    try {
      list = window.matchMedia(query);
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    setMatches(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, [query]);

  return matches;
}

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const BAR_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised, #FFFFFF)',
  boxSizing: 'border-box',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-sm)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
  justifyContent: 'flex-end',
  padding: 'var(--space-4)',
};

const DIALOG_STYLE: CSSProperties = {
  ...BAR_STYLE,
  alignItems: 'stretch',
  flexDirection: 'column',
  justifyContent: 'flex-start',
  boxShadow: 'none',
  padding: 0,
};

const FORMAT_CELL_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'inline-flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
};

const DIALOG_CELL_STYLE: CSSProperties = {
  ...FORMAT_CELL_STYLE,
  flexDirection: 'column',
  alignItems: 'stretch',
};

const PROGRESS_TEXT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
};

const DEGRADED_BANNER_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  background: 'var(--color-surface-warning, #FFFBEB)',
  border: '1px solid var(--color-warning-border, #FCD34D)',
  borderLeft: '3px solid var(--color-warning, #F59E0B)',
  borderRadius: 'var(--radius-sm, 4px)',
  color: 'var(--color-warning-ink, #92400E)',
  display: 'flex',
  flexBasis: '100%',
  gap: 'var(--space-2)',
  maxWidth: '65ch',
  padding: 'var(--space-3) var(--space-4)',
  width: '100%',
};

const HINT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  flexBasis: '100%',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: '65ch',
};

const KEYBOARD_HINT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-xs)',
  letterSpacing: '0.04em',
};

function WarningIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="18"
      height="18"
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ flexShrink: 0 }}
    >
      <path d="M10 3 18 16.5H2Z" />
      <path d="M10 8v4" />
      <path d="M10 14.5h.01" />
    </svg>
  );
}

/**
 * Export surface for a single report artifact. Three labelled controls (PDF
 * primary, CSV/Excel secondary) sit inline on desktop and stack in a
 * `Modal`-owned dialog on mobile; Ctrl+D is a page-scoped shortcut for the PDF
 * branch. Permission filtering happens upstream — this component renders
 * nothing at all for an untrusted identifier and defers capability hiding to
 * its parent.
 */
export function ExportMenu({ reportId, reportState }: ExportMenuProps): ReactElement | null {
  const idValid = typeof reportId === 'string' && OPAQUE_ID_PATTERN.test(reportId);
  const exportAllowed = EXPORTABLE_STATES.includes(reportState);
  const isMobile = useMediaQuery(MOBILE_QUERY);
  const dialog = useModalTrigger();

  const [busy, setBusy] = useState<FormatFlags>({});
  const [cancelVisible, setCancelVisible] = useState<FormatFlags>({});
  const [pdfUnavailable, setPdfUnavailable] = useState(false);
  const [statusText, setStatusText] = useState('');

  const inflightRef = useRef<Partial<Record<ExportFormat, AbortController>>>({});
  const cancelTimersRef = useRef<Partial<Record<ExportFormat, number>>>({});
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      // A late resolve after unmount would create blob URLs on a dead tree.
      Object.values(inflightRef.current).forEach((controller) => controller?.abort());
      Object.values(cancelTimersRef.current).forEach((timerId) => {
        if (timerId !== undefined) window.clearTimeout(timerId);
      });
      inflightRef.current = {};
      cancelTimersRef.current = {};
    };
  }, []);

  const saveToDisk = useCallback(
    (result: DownloadResult, format: ExportFormat): void => {
      const name = safeDownloadName(
        result.filename,
        `report-${reportId}.${FORMAT_EXTENSIONS[format]}`,
      );
      const objectUrl = URL.createObjectURL(result.blob);
      try {
        // Detached anchor: `href` is always a `blob:` URL minted here, never a
        // server-supplied one; `rel` guards against reverse tabnabbing.
        const anchor = document.createElement('a');
        anchor.href = objectUrl;
        anchor.download = name;
        anchor.rel = 'noopener';
        anchor.style.display = 'none';
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
      } finally {
        URL.revokeObjectURL(objectUrl);
      }
    },
    [reportId],
  );

  const startExport = useCallback(
    async (format: ExportFormat): Promise<void> => {
      if (!idValid || !exportAllowed) return;
      // Coalesce a second press of the same format while one is in flight.
      if (inflightRef.current[format]) return;

      const controller = new AbortController();
      inflightRef.current[format] = controller;
      setStatusText(`${FORMAT_LABELS[format]} export started.`);
      setBusy((prev) => ({ ...prev, [format]: true }));
      cancelTimersRef.current[format] = window.setTimeout(() => {
        setCancelVisible((prev) => ({ ...prev, [format]: true }));
      }, CANCEL_VISIBLE_MS);

      try {
        const result = await exportReport(reportId, format, controller.signal);
        saveToDisk(result, format);
        setStatusText(`${FORMAT_LABELS[format]} download started.`);
        toastBus.push({
          tone: 'success',
          title: 'Report exported',
          description: `${FORMAT_LABELS[format]} download started.`,
          durationMs: SUCCESS_TOAST_MS,
        });
      } catch (err) {
        if (isAbortError(err)) {
          // User-initiated cancel: no file, no toast, just the state reset.
          setStatusText(`${FORMAT_LABELS[format]} export cancelled.`);
          return;
        }
        if (format === 'pdf' && isPdfDegraded(err)) {
          setStatusText(PDF_DEGRADED_MESSAGE);
          setPdfUnavailable(true);
          toastBus.push({
            tone: 'warning',
            title: 'PDF export unavailable',
            description: PDF_DEGRADED_MESSAGE,
            durationMs: DEGRADED_TOAST_MS,
          });
          return;
        }
        // Static copy lookup only; server `detail`/`message` never reach the DOM.
        const copy = describeError(err);
        setStatusText(copy.detail);
        toastBus.push({ tone: 'error', title: copy.title, description: copy.detail });
      } finally {
        const timerId = cancelTimersRef.current[format];
        if (timerId !== undefined) window.clearTimeout(timerId);
        delete cancelTimersRef.current[format];
        delete inflightRef.current[format];
        if (mountedRef.current) {
          setBusy((prev) => ({ ...prev, [format]: false }));
          setCancelVisible((prev) => ({ ...prev, [format]: false }));
        }
      }
    },
    [exportAllowed, idValid, reportId, saveToDisk],
  );

  const cancelExport = useCallback((format: ExportFormat): void => {
    inflightRef.current[format]?.abort();
  }, []);

  // The message must land in the live region in the same paint as the focus
  // move, and the target button must exist — hence an effect on the state, not
  // a setTimeout after the failed call.
  useEffect(() => {
    if (!pdfUnavailable || !exportAllowed || !idValid) return;
    const alternative =
      document.getElementById(buttonId('csv')) ?? document.getElementById(buttonId('xlsx'));
    alternative?.focus();
  }, [exportAllowed, idValid, pdfUnavailable]);

  useEffect(() => {
    const handler = (event: globalThis.KeyboardEvent | ReactKeyboardEvent<Element>): void => {
      if (!(event.ctrlKey || event.metaKey)) return;
      if (event.key !== 'd' && event.key !== 'D') return;
      event.preventDefault();
      if (!exportAllowed || pdfUnavailable || inflightRef.current.pdf) return;
      void startExport('pdf');
    };
    document.addEventListener('keydown', handler as EventListener);
    return () => document.removeEventListener('keydown', handler as EventListener);
  }, [exportAllowed, pdfUnavailable, startExport]);

  const abortInFlight = useCallback((): void => {
    Object.values(inflightRef.current).forEach((controller) => controller?.abort());
  }, []);

  const anyBusy = FORMATS.some((format) => busy[format] === true);
  const hintId = !exportAllowed
    ? PUBLISHED_HINT_ID
    : pdfUnavailable
      ? PDF_DEGRADED_HINT_ID
      : undefined;

  const renderFormatCell = (format: ExportFormat, stacked: boolean): ReactElement => {
    const pdfDegraded = format === 'pdf' && pdfUnavailable;
    const cellHintId = !exportAllowed
      ? PUBLISHED_HINT_ID
      : pdfDegraded
        ? PDF_DEGRADED_HINT_ID
        : undefined;
    return (
      <span
        className={stacked ? 'export-menu__cell export-menu__cell--stacked' : 'export-menu__cell'}
        style={stacked ? DIALOG_CELL_STYLE : FORMAT_CELL_STYLE}
      >
        <Button
          id={buttonId(format)}
          aria-describedby={cellHintId}
          block={stacked}
          disabled={!exportAllowed || pdfDegraded}
          loading={busy[format] === true}
          variant={format === 'pdf' && !pdfDegraded ? 'primary' : 'secondary'}
          onClick={() => {
            void startExport(format);
          }}
        >
          {FORMAT_ACTION_LABELS[format]}
        </Button>
        {busy[format] === true && cancelVisible[format] === true ? (
          <Button
            aria-label={`Cancel ${FORMAT_LABELS[format]} export`}
            size="sm"
            variant="ghost"
            onClick={() => cancelExport(format)}
          >
            Cancel
          </Button>
        ) : null}
        {format === 'pdf' && !isMobile && exportAllowed && !pdfDegraded ? (
          <span aria-hidden="true" style={KEYBOARD_HINT_STYLE}>
            Ctrl D
          </span>
        ) : null}
      </span>
    );
  };

  const renderActions = (stacked: boolean): ReactElement => (
    <>
      {FORMATS.map((format) => renderFormatCell(format, stacked))}
      {anyBusy ? (
        <span className="export-menu__progress" role="status" style={PROGRESS_TEXT_STYLE}>
          {statusText}
        </span>
      ) : null}
      {pdfUnavailable ? (
        <p
          className="export-menu__degradation"
          id={PDF_DEGRADED_HINT_ID}
          role="status"
          style={DEGRADED_BANNER_STYLE}
        >
          <WarningIcon />
          <span>{PDF_DEGRADED_MESSAGE}</span>
        </p>
      ) : null}
      {!exportAllowed ? (
        <p className="export-menu__hint" id={PUBLISHED_HINT_ID} style={HINT_STYLE}>
          {PUBLISHED_HINT}
        </p>
      ) : null}
    </>
  );

  if (!idValid) return null;

  if (isMobile) {
    return (
      <section aria-label="Report export" className="export-menu">
        <Button
          block
          variant="primary"
          {...dialog.triggerProps}
        >
          Export
        </Button>
        <div aria-live="polite" role="status" style={VISUALLY_HIDDEN}>
          {statusText}
        </div>
        <Modal
          open={dialog.isOpen}
          pending={anyBusy}
          returnFocusTo={dialog.returnFocusTo}
          size="sm"
          title="Export report"
          titleId={DIALOG_TITLE_ID}
          onClose={() => {
            abortInFlight();
            dialog.close();
          }}
        >
          <div
            aria-label="Report export options"
            aria-busy={anyBusy || undefined}
            aria-describedby={hintId}
            className="export-menu__bar export-menu__bar--dialog"
            role="toolbar"
            style={DIALOG_STYLE}
          >
            {renderActions(true)}
          </div>
        </Modal>
      </section>
    );
  }

  return (
    <section aria-label="Report export" className="export-menu">
      <div
        aria-label="Report export options"
        aria-busy={anyBusy || undefined}
        aria-describedby={hintId}
        className="export-menu__bar"
        role="toolbar"
        style={BAR_STYLE}
      >
        {renderActions(false)}
      </div>
      <div aria-live="polite" role="status" style={VISUALLY_HIDDEN}>
        {statusText}
      </div>
    </section>
  );
}

export default ExportMenu;
