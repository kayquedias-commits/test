import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, CSSProperties, ReactElement } from 'react';
import '@/styles/tokens.css';
import { buildTriageContext, useGenerationLogs } from '@/api/hooks/useHealth';
import { FormRow } from '@/components/forms/FormRow';
import { Button } from '@/components/ui/Button';
import { CursorPaginator } from '@/components/ui/CursorPaginator';
import { EmptyState } from '@/components/ui/EmptyState';
import ErrorBoundary, { copyTriageContext } from '@/components/ui/ErrorBoundary';
import type { GenerationLogRow } from '@/types/api';
import { formatTimestampUTC } from '@/utils/dates';
import { describeError } from '@/utils/errorCopy';

const MAX_FILTER_LENGTH = 128;
const COPIED_RESET_MS = 2000;
const SKELETON_ROW_COUNT = 6;
const VISIBLE_ROW_CAP = 9;

/** Opaque trigger only, never rendered: the hook exposes no server cursor or back-step. */
const ADVANCE_TOKEN_PREFIX = 'gl:next:';

/** Same shape the hook itself accepts for `reportId`; anything else is not a linkable id. */
const REPORT_PATH_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** Server codes are SCREAMING_SNAKE; anything else never reaches the DOM as a code chip. */
const DISPLAYABLE_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

/** Mirrors `PageSize` without importing utils/pagination (outside this module's contract). */
type GlPageSize = 25 | 50 | 100;

type CopyPhase = 'loading' | 'copied' | 'fallback';

interface CopyState {
  key: string;
  phase: CopyPhase;
  /** Populated only when every clipboard path failed, for the manual-copy block. */
  text?: string;
}

const NULL_SENTINEL = '—';

const DURATION_FORMATTER = new Intl.NumberFormat('en-US');

interface OutcomeMeta {
  label: string;
  color: string;
}

// Color supplements the icon + text and never replaces it (SC 1.4.1). Tokens.css
// defines no semantic tint, so the chip keeps a surface fill + tone-colored border.
const OUTCOME_META: Record<GenerationLogRow['outcome'], OutcomeMeta> = {
  succeeded: { label: 'Succeeded', color: 'var(--color-success)' },
  failed: { label: 'Failed', color: 'var(--color-danger)' },
  queued: { label: 'Queued', color: 'var(--color-warning)' },
  cancelled: { label: 'Cancelled', color: 'var(--color-ink-muted)' },
};

const ROOT_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
  maxWidth: 'var(--content-max-width)',
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-2xl)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const SUBTITLE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
};

const INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  minHeight: 'var(--touch-target)',
  padding: '0 var(--space-3)',
  width: '100%',
};

const BANNER_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
};

const BANNER_TEXT_STYLE: CSSProperties = {
  color: 'var(--color-danger)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
  overflowWrap: 'anywhere',
};

// maxHeight holds nine data rows under the sticky header; overflow-x keeps the
// table intact at narrow viewports instead of crushing columns.
const SCROLL_REGION_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  maxHeight: `calc(var(--table-header-height) + ${VISIBLE_ROW_CAP} * var(--table-row-height))`,
  overflowX: 'auto',
  overflowY: 'auto',
};

const TABLE_STYLE: CSSProperties = {
  borderCollapse: 'collapse',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  minWidth: '860px',
  width: '100%',
};

const CAPTION_STYLE: CSSProperties = {
  captionSide: 'top',
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  padding: 'var(--space-3)',
  textAlign: 'left',
};

const HEAD_CELL_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  borderBottom: '1px solid var(--color-border)',
  boxShadow: '0 1px 0 0 var(--color-border)',
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-semibold)',
  height: 'var(--table-header-height)',
  letterSpacing: '0.05em',
  padding: '0 var(--space-3)',
  position: 'sticky',
  textAlign: 'left',
  textTransform: 'uppercase',
  top: 0,
  whiteSpace: 'nowrap',
  zIndex: 110,
};

const CELL_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border)',
  height: 'var(--table-row-height)',
  padding: '0 var(--space-3)',
  textAlign: 'left',
  verticalAlign: 'middle',
};

const ROW_KEY_CELL_STYLE: CSSProperties = {
  ...CELL_STYLE,
  fontFamily: 'var(--font-mono)',
  fontVariantNumeric: 'tabular-nums',
  fontWeight: 'var(--font-normal)',
  whiteSpace: 'nowrap',
};

const MONO_NUMERIC_STYLE: CSSProperties = {
  fontFamily: 'var(--font-mono)',
  fontVariantNumeric: 'tabular-nums',
  whiteSpace: 'nowrap',
};

const REPORT_LINK_STYLE: CSSProperties = {
  color: 'var(--color-primary)',
  display: 'inline-block',
  fontVariantNumeric: 'tabular-nums',
  minHeight: 'var(--touch-target)',
  padding: 'var(--space-2) var(--space-1)',
  textDecoration: 'none',
};

const SENTINEL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
};

const CODE_CHIP_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-xs)',
  padding: '2px var(--space-1)',
};

// Truncation is presentation only; `title` carries the full token for mouse and
// keyboard users, and the row's copy action carries it into the ticket.
const CORRELATION_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  display: 'inline-block',
  fontFamily: 'var(--font-mono)',
  fontVariantNumeric: 'tabular-nums',
  maxWidth: '14ch',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  verticalAlign: 'bottom',
  whiteSpace: 'nowrap',
};

const ACTIONS_CELL_STYLE: CSSProperties = {
  ...CELL_STYLE,
  paddingInlineStart: 'var(--space-4)',
  textAlign: 'right',
};

const ACTIONS_WRAP_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  justifyContent: 'flex-end',
};

const COPIED_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-success)',
  display: 'inline-flex',
  fontSize: 'var(--text-xs)',
  gap: 'var(--space-1)',
  whiteSpace: 'nowrap',
};

const FALLBACK_HINT_STYLE: CSSProperties = {
  color: 'var(--color-warning)',
  fontSize: 'var(--text-xs)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const FALLBACK_SUMMARY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  cursor: 'pointer',
  fontSize: 'var(--text-xs)',
  minHeight: 'var(--touch-target)',
};

const FALLBACK_TEXTAREA_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-xs)',
  minHeight: 'var(--space-20)',
  minWidth: '280px',
  padding: 'var(--space-2)',
  userSelect: 'all',
};

const SKELETON_BASE_STYLE: CSSProperties = {
  background: 'var(--color-skeleton)',
  borderRadius: 'var(--radius-sm)',
  height: '12px',
};

const VISUALLY_HIDDEN_STYLE: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const SKELETON_WIDTHS: readonly string[] = [
  '132px',
  '96px',
  '72px',
  '92px',
  '88px',
  '112px',
  '148px',
];

function OutcomeIcon({ outcome }: { outcome: GenerationLogRow['outcome'] }): ReactElement {
  const shared = {
    'aria-hidden': true as const,
    fill: 'none',
    focusable: 'false' as const,
    height: 12,
    stroke: 'currentColor',
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    strokeWidth: 2,
    viewBox: '0 0 24 24',
    width: 12,
  };

  if (outcome === 'succeeded') {
    return (
      <svg {...shared}>
        <path d="M4 12.5 9.5 18 20 6.5" />
      </svg>
    );
  }
  if (outcome === 'failed') {
    return (
      <svg {...shared}>
        <path d="M6 6 18 18" />
        <path d="M18 6 6 18" />
      </svg>
    );
  }
  if (outcome === 'queued') {
    return (
      <svg {...shared}>
        <circle cx="12" cy="12" r="8" />
        <path d="M12 7.5V12.5L15 14.5" />
      </svg>
    );
  }
  return (
    <svg {...shared}>
      <path d="M5.5 12h13" />
    </svg>
  );
}

function CheckIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={12}
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      viewBox="0 0 24 24"
      width={12}
    >
      <path d="M4 12.5 9.5 18 20 6.5" />
    </svg>
  );
}

/** `1,234 ms`; null, negative or non-finite durations render the sentinel, never 0. */
function formatDuration(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) {
    return NULL_SENTINEL;
  }
  return `${DURATION_FORMATTER.format(Math.round(ms))} ms`;
}

function isSafeReportId(value: string | null | undefined): value is string {
  return typeof value === 'string' && REPORT_PATH_ID_PATTERN.test(value);
}

function isDisplayableErrorCode(value: string | null | undefined): value is string {
  return typeof value === 'string' && DISPLAYABLE_CODE_PATTERN.test(value);
}

/**
 * Local narrowing across the three lookup keys a ticket carries. The endpoint
 * filters on `reportId` only, so correlation id / error code matches are
 * resolved client-side over the pages already fetched.
 */
function rowMatchesQuery(row: GenerationLogRow, query: string): boolean {
  if (query.length === 0) return true;
  const needle = query.toLowerCase();
  return (
    (row.report_id ?? '').toLowerCase().includes(needle) ||
    row.correlation_id.toLowerCase().includes(needle) ||
    (row.error_code ?? '').toLowerCase().includes(needle) ||
    row.event.toLowerCase().includes(needle)
  );
}

/**
 * Read-only generation-log table for IT-support triage: locate a generation
 * record by report id / correlation id / error code, then copy a ticket-ready
 * context block. Log immutability is mirrored by the absence of any mutation
 * affordance.
 */
export default function GenerationLogsPage(): ReactElement {
  const [filterText, setFilterText] = useState('');
  const [pageSize, setPageSize] = useState<GlPageSize>(25);
  const [visibleCount, setVisibleCount] = useState<number>(25);
  const [cursorSeq, setCursorSeq] = useState(0);
  const [copyState, setCopyState] = useState<CopyState | null>(null);
  const [resetSeq, setResetSeq] = useState(0);

  const mountedRef = useRef(true);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const fallbackTextareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const trimmedQuery = filterText.trim();

  // The hook debounces keystrokes and validates `reportId` itself, so no second
  // debounce belongs here — two layers would only widen the response delay.
  const filters = useMemo(
    () => ({
      limit: pageSize,
      reportId: trimmedQuery.length === 0 ? undefined : trimmedQuery,
    }),
    [pageSize, trimmedQuery],
  );

  const {
    error,
    hasMore,
    isFetching,
    isError,
    isInitialLoading,
    items,
    loadMore,
    refetch,
  } = useGenerationLogs(filters);

  const filteredRows = useMemo(
    () => items.filter((row) => rowMatchesQuery(row, trimmedQuery)),
    [items, trimmedQuery],
  );

  const rows = useMemo(
    () => filteredRows.slice(0, visibleCount),
    [filteredRows, visibleCount],
  );

  const forwardToken = `${ADVANCE_TOKEN_PREFIX}${cursorSeq}`;

  useEffect(() => {
    setVisibleCount(pageSize);
    setCursorSeq((seq) => seq + 1);
    setResetSeq((seq) => seq + 1);
  }, [pageSize, trimmedQuery]);

  useEffect(() => {
    clearTimeout(copiedTimerRef.current);
    if (copyState?.phase !== 'copied') return undefined;
    copiedTimerRef.current = setTimeout(() => {
      if (mountedRef.current) setCopyState(null);
    }, COPIED_RESET_MS);
    return () => clearTimeout(copiedTimerRef.current);
  }, [copyState]);

  useEffect(() => {
    if (copyState?.phase !== 'fallback') return undefined;
    // One frame so the disclosure is laid out before the selection is applied.
    const frame = requestAnimationFrame(() => {
      const node = fallbackTextareaRef.current;
      if (!node) return;
      node.focus();
      node.select();
    });
    return () => cancelAnimationFrame(frame);
  }, [copyState]);

  const handleFilterChange = (event: ChangeEvent<HTMLInputElement>): void => {
    setFilterText(event.target.value.slice(0, MAX_FILTER_LENGTH));
  };

  const handleClearFilter = useCallback(() => setFilterText(''), []);

  const handleRetry = useCallback(() => refetch(), [refetch]);

  const handlePageSize = (size: GlPageSize): void => {
    setPageSize(size);
    setVisibleCount(size);
  };

  const handleCursor = (cursor: string | null): void => {
    // Fresh token each turn, so only a Next press can echo the token currently
    // on offer; a Back press always pops a token from an earlier turn.
    const isAdvance = cursor !== null && cursor === forwardToken;
    setCursorSeq((seq) => seq + 1);

    if (isAdvance) {
      setVisibleCount((count) => count + pageSize);
      if (hasMore) loadMore();
      return;
    }
    setVisibleCount((count) => Math.max(pageSize, count - pageSize));
  };

  const handleCopy = (row: GenerationLogRow, rowKey: string): void => {
    // Synchronous flip keeps the <100ms feedback contract on the async path.
    setCopyState({ key: rowKey, phase: 'loading' });
    void (async () => {
      const copied = await copyTriageContext({
        correlationId: row.correlation_id,
        errorCode: row.error_code ?? undefined,
        reportId: row.report_id ?? undefined,
        timestamp: row.timestamp_utc,
      });
      if (!mountedRef.current) return;
      // The clipboard write uses ErrorBoundary's sanitized triage format; the
      // manual block reuses the hook's producer rather than duplicating it.
      setCopyState(
        copied
          ? { key: rowKey, phase: 'copied' }
          : { key: rowKey, phase: 'fallback', text: buildTriageContext(row) },
      );
    })();
  };

  const showEmpty = !isInitialLoading && !isError && filteredRows.length === 0;
  const fallbackId = 'generation-logs-triage-text';

  return (
    <section aria-labelledby="generation-logs-title" className="generation-logs" style={ROOT_STYLE}>
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
        <h1 id="generation-logs-title" className="generation-logs__title" style={TITLE_STYLE}>
          Generation logs
        </h1>
        <p className="generation-logs__subtitle" style={SUBTITLE_STYLE}>
          Read-only record of report-generation events, newest first. Find the failing record, then
          copy its triage context straight into the ticket.
        </p>
      </header>

      <FormRow
        id="generation-logs-filter"
        label="Filter generation log"
        hint="Enter a report ID, correlation ID, or error code. Results refresh shortly after you stop typing."
      >
        <input
          autoComplete="off"
          className="generation-logs__filter"
          maxLength={MAX_FILTER_LENGTH}
          placeholder="Report ID, correlation ID or error code"
          spellCheck={false}
          style={INPUT_STYLE}
          type="search"
          value={filterText}
          onChange={handleFilterChange}
        />
      </FormRow>

      {isError && !isInitialLoading && (
        <div className="generation-logs__error" role="alert" style={BANNER_STYLE}>
          <p style={BANNER_TEXT_STYLE}>{error ?? 'Unable to load the generation log.'}</p>
          <Button onClick={handleRetry} size="sm" variant="secondary">
            Retry
          </Button>
        </div>
      )}

      <div
        aria-busy={isFetching}
        aria-label="Generation log results"
        className="generation-logs__scroll"
        role="region"
        style={SCROLL_REGION_STYLE}
        tabIndex={0}
      >
        <ErrorBoundary
          label="Generation log"
          resetKey={`${trimmedQuery}|${pageSize}|${resetSeq}`}
          scope="generation-logs"
        >
          <table className="generation-logs__table" style={TABLE_STYLE}>
            <caption style={CAPTION_STYLE}>Report generation log — newest first</caption>
            <thead>
              <tr>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Time (UTC)
                </th>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Report
                </th>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Duration
                </th>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Outcome
                </th>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Error code
                </th>
                <th scope="col" style={HEAD_CELL_STYLE}>
                  Correlation ID
                </th>
                <th scope="col" style={{ ...HEAD_CELL_STYLE, textAlign: 'right' }}>
                  Actions
                </th>
              </tr>
            </thead>
            <tbody aria-busy={isFetching} className="generation-logs__body">
              {isInitialLoading &&
                Array.from({ length: SKELETON_ROW_COUNT }, (_, index) => (
                  <tr
                    aria-hidden="true"
                    className="generation-logs__row-skeleton"
                    key={`skeleton-${index}`}
                  >
                    {SKELETON_WIDTHS.map((width) => (
                      <td key={width} style={CELL_STYLE}>
                        <div
                          className="generation-logs__skeleton-cell"
                          style={{ ...SKELETON_BASE_STYLE, width }}
                        />
                      </td>
                    ))}
                  </tr>
                ))}

              {!isInitialLoading &&
                rows.map((row, index) => {
                  const rowKey = `${row.correlation_id}:${index}`;
                  const isCopiedRow = copyState?.key === rowKey && copyState.phase === 'copied';
                  const meta = OUTCOME_META[row.outcome];
                  const linkableId = row.outcome === 'succeeded' && isSafeReportId(row.report_id);

                  return (
                    <tr className="generation-logs__row" key={rowKey}>
                      <th scope="row" style={ROW_KEY_CELL_STYLE}>
                        {formatTimestampUTC(row.timestamp_utc)}
                      </th>
                      <td style={CELL_STYLE}>
                        {linkableId ? (
                          <a
                            className="generation-logs__report-link"
                            href={`/reports/${encodeURIComponent(row.report_id as string)}`}
                            style={REPORT_LINK_STYLE}
                          >
                            {row.report_id}
                          </a>
                        ) : (
                          <span style={SENTINEL_STYLE} title="No report artifact for this event">
                            {NULL_SENTINEL}
                          </span>
                        )}
                      </td>
                      <td style={{ ...CELL_STYLE, ...MONO_NUMERIC_STYLE }}>
                        {formatDuration(row.duration_ms)}
                      </td>
                      <td style={CELL_STYLE}>
                        <span
                          className={`generation-logs__chip generation-logs__chip--${row.outcome}`}
                          style={{
                            alignItems: 'center',
                            border: `1px solid ${meta.color}`,
                            borderRadius: 'var(--radius-full)',
                            color: meta.color,
                            display: 'inline-flex',
                            gap: 'var(--space-1)',
                            padding: '2px var(--space-2)',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          <OutcomeIcon outcome={row.outcome} />
                          {meta.label}
                        </span>
                      </td>
                      <td style={CELL_STYLE}>
                        {isDisplayableErrorCode(row.error_code) ? (
                          <code
                            className="generation-logs__code"
                            style={CODE_CHIP_STYLE}
                            title={describeError({ error_code: row.error_code }).title}
                          >
                            {row.error_code}
                          </code>
                        ) : (
                          <span style={SENTINEL_STYLE}>{NULL_SENTINEL}</span>
                        )}
                      </td>
                      <td style={CELL_STYLE}>
                        <code
                          className="generation-logs__correlation"
                          style={CORRELATION_STYLE}
                          title={row.correlation_id}
                        >
                          {row.correlation_id}
                        </code>
                      </td>
                      <td style={ACTIONS_CELL_STYLE}>
                        <div style={ACTIONS_WRAP_STYLE}>
                          {copyState?.key === rowKey && copyState.phase === 'fallback' && (
                            <details className="generation-logs__fallback" open>
                              <p role="status" style={FALLBACK_HINT_STYLE}>
                                Clipboard unavailable. The text below is ready to copy.
                              </p>
                              <summary style={FALLBACK_SUMMARY_STYLE}>Select the text below</summary>
                              <label htmlFor={fallbackId} style={VISUALLY_HIDDEN_STYLE}>
                                Triage context text — select all and copy
                              </label>
                              <textarea
                                aria-label="Triage context text — select all and copy"
                                className="generation-logs__fallback-text"
                                id={fallbackId}
                                readOnly
                                ref={(node) => {
                                  fallbackTextareaRef.current = node;
                                }}
                                rows={6}
                                style={FALLBACK_TEXTAREA_STYLE}
                                value={copyState.text ?? NULL_SENTINEL}
                              />
                            </details>
                          )}
                          <Button
                            loading={copyState?.key === rowKey && copyState.phase === 'loading'}
                            onClick={() => handleCopy(row, rowKey)}
                            size="sm"
                            title="Copies the report ID, timestamp, error code and correlation ID for this record."
                            variant="ghost"
                          >
                            Copy triage context
                          </Button>
                          {isCopiedRow && (
                            <span
                              aria-live="polite"
                              className="generation-logs__copied"
                              role="status"
                              style={COPIED_STYLE}
                            >
                              <CheckIcon />
                              Copied
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>

          {showEmpty && (
            <EmptyState
              action={{ label: 'Clear filter', onClick: handleClearFilter }}
              className="generation-logs__empty"
              description={
                trimmedQuery.length > 0
                  ? 'Check the identifier for typos, or clear the filter to see the newest events.'
                  : 'Generation records appear here as soon as reports are requested.'
              }
              title={
                trimmedQuery.length > 0
                  ? `No generation records match \u201C${trimmedQuery}\u201D`
                  : 'No generation records found'
              }
            />
          )}
        </ErrorBoundary>
      </div>

      <CursorPaginator
        hasMore={hasMore}
        key={`${trimmedQuery}|${pageSize}|${resetSeq}`}
        label="Generation log pagination"
        loading={isFetching}
        nextCursor={hasMore ? forwardToken : null}
        pageSize={pageSize}
        onCursor={handleCursor}
        onPageSize={handlePageSize}
      />
    </section>
  );
}
