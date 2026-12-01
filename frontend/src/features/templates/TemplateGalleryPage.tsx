/**
 * Template gallery page — the recognition-over-recall entry point to generation.
 *
 * Owns the grid container and every page-level state (loading / error / empty /
 * loaded); `TemplateCard` owns one template's content and its two activation
 * buttons. Activation therefore always happens through a real `<button>` inside
 * the `<li>`: neither the card body nor the `<li>` is clickable, so keyboard
 * operation and stable accessible names come for free.
 *
 * Composition is page → hook only. `useTemplates` returns the raw cursor page;
 * this component accumulates pages for "Show more" and filters the accumulated
 * set client-side. Filtering never sorts, so the deterministic order the backend
 * chose is what the analyst sees.
 *
 * @security Template strings reach the DOM only as JSX text children, so React's
 * escaping is the injection barrier — there is no `dangerouslySetInnerHTML`,
 * `innerHTML`, or DOM attribute assembled from template data (CWE-79). The
 * permission check below is a presentation mirror, never a control: the server
 * re-validates the role on every template write (OWASP A01). Only opaque,
 * regex-checked template ids are interpolated into a route, and sessionStorage
 * holds just the active filter plus a visible-card count — no tokens, ids,
 * response bodies, or financial values. No financial figure is rendered here.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';

import { useTemplates } from '@/api/hooks/useTemplates';
import type { TemplateError } from '@/api/hooks/useTemplates';
import { useHasPermission } from '@/auth/RequireRole';
import { useReportParametersStore } from '@/app/store';
import { Button } from '@/components/ui/Button';
import { EmptyState } from '@/components/ui/EmptyState';
import ErrorBoundary from '@/components/ui/ErrorBoundary';
import { SkeletonBlock } from '@/components/ui/SkeletonScreen';
import { describeError } from '@/utils/errorCopy';
import { TemplateCard } from './TemplateCard';
import type { ReportTemplate } from '@/types/config';

/** Miller's chunk: nine cards per screen, and nine more per "Show more". */
const PAGE_SIZE = 9;

/** Above the Doherty floor while staying far below perceived lag. */
const FILTER_DEBOUNCE_MS = 200;

/** Restored visible-count ceiling: a hand-edited storage key can't inflate the DOM. */
const MAX_VISIBLE_CARDS = 900;

const FILTER_STORAGE_LIMIT = 126;

/** Session-scoped; deliberately distinct from the wizard's `report-parameters` key. */
const VIEW_STATE_KEY = 'template-gallery-view';

/** Opaque UUIDv4/ULID charset — excludes HTML and path metacharacters by construction. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** Route/anchor ids this page owns; single literal so the two uses can't drift. */
const PAGE_HEADING_ID = 'template-gallery-heading';
const RESULTS_HEADING_ID = 'template-gallery-results-heading';

// CLS contract: must equal CARD_MIN_HEIGHT in TemplateCard.tsx so the settled
// grid lands exactly on the skeleton's coordinates.
const SKELETON_CARD_HEIGHT = 260;

// --text-sm (14px) at --leading-normal: the exact line box the results caption
// occupies. Shared by the caption and its skeleton reservation so the settle
// cannot push the grid down.
const CAPTION_LINE_HEIGHT_PX = 21;

/** Structural twin of the hook's page envelope, kept local to this feature. */
interface GalleryPage {
  items: ReportTemplate[];
  next_cursor: string | null;
  has_more: boolean;
}

interface GalleryViewState {
  filter: string;
  visibleCount: number;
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

const PAGE_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
  marginInline: 'auto',
  maxWidth: 'var(--content-max-width)',
  padding: 'clamp(var(--space-6), 4vw, var(--space-12)) clamp(var(--space-4), 4vw, var(--space-8))',
  width: '100%',
};

const BREADCRUMB_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
};

const BREADCRUMB_LIST_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

const BREADCRUMB_SEPARATOR_STYLE: CSSProperties = { color: 'var(--color-border)' };

const BREADCRUMB_LINK_STYLE: CSSProperties = {
  color: 'var(--color-primary)',
  textDecoration: 'underline',
};

const HEADER_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
};

const HEADER_TOP_ROW_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-4)',
  justifyContent: 'space-between',
  width: '100%',
};

const HEADING_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-2xl)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const HELP_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  maxWidth: 'var(--line-length)',
};

const HELP_SUMMARY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  cursor: 'pointer',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
};

const MUTED_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
};

// Reserving a row height keeps the filter's progressive appearance from shifting
// the very grid it controls.
const FILTER_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
  minHeight: 'var(--touch-target)',
};

const FILTER_INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-ink-muted)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  minHeight: 'var(--touch-target)',
  padding: 'var(--space-2) var(--space-3)',
  width: 'min(320px, 100%)',
};

const KBD_STYLE: CSSProperties = {
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-xs)',
  padding: '0 var(--space-1)',
};

const CAPTION_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  height: CAPTION_LINE_HEIGHT_PX,
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  marginBottom: 'var(--space-4)',
};

// Reserves the caption's line box during the loading phase: content inserted
// above a visible element shifts it, and that is exactly what CLS measures.
const CAPTION_RESERVE_STYLE: CSSProperties = {
  height: CAPTION_LINE_HEIGHT_PX,
  marginBottom: 'var(--space-4)',
};

// `min(300px, 100%)` collapses to one column below 600px and yields two on
// tablet / three-to-four on desktop without media queries — a page component
// ships no stylesheet, matching the sibling components' inline-token approach.
const GRID_STYLE: CSSProperties = {
  display: 'grid',
  gap: 'var(--space-6)',
  gridTemplateColumns: 'repeat(auto-fill, minmax(min(300px, 100%), 1fr))',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

const SHOW_MORE_ROW_STYLE: CSSProperties = {
  display: 'flex',
  justifyContent: 'center',
  marginTop: 'var(--space-8)',
};

const ACTIONS_ROW_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
};

const ERROR_PANEL_STYLE: CSSProperties = {
  border: '1px solid var(--color-border)',
  borderLeft: '4px solid var(--color-danger)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  minHeight: '200px',
  padding: 'var(--space-6)',
  width: '100%',
};

const ERROR_HEADING_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const NEXT_STEPS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  listStyle: 'disc',
  margin: 0,
  maxWidth: 'var(--line-length)',
  paddingLeft: 'var(--space-4)',
};

const PARTIAL_BANNER_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
  margin: 0,
  marginBottom: 'var(--space-4)',
  padding: 'var(--space-3) var(--space-4)',
};

const SKELETON_CARD_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  minHeight: SKELETON_CARD_HEIGHT,
  padding: 'var(--space-4)',
  width: '100%',
};

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

function isTemplateError(err: unknown): err is TemplateError {
  if (typeof err !== 'object' || err === null) return false;
  const candidate = err as Partial<TemplateError>;
  return (
    typeof candidate.code === 'string' &&
    typeof candidate.title === 'string' &&
    typeof candidate.detail === 'string' &&
    Array.isArray(candidate.nextSteps) &&
    typeof candidate.retryable === 'boolean'
  );
}

/**
 * Narrows the list query's failure to the panel's shape. The hook resolves
 * failures to a `TemplateOperationError`; anything else falls back to canonical
 * `errorCopy` wording, so no raw `Error.message`, stack, or server `detail` can
 * reach the DOM.
 */
function toGalleryError(err: unknown): TemplateError {
  if (isTemplateError(err)) return err;
  return { ...describeError(err), code: 'UNKNOWN' };
}

/**
 * Reads back this tab's last gallery view. Permissive-but-bounded on purpose:
 * sessionStorage is writable by any same-origin script or extension, so only a
 * length-capped string and a bounded integer survive; anything else falls back
 * to defaults instead of throwing.
 */
function readGalleryViewState(): GalleryViewState {
  const fallback: GalleryViewState = { filter: '', visibleCount: PAGE_SIZE };
  try {
    const raw = window.sessionStorage.getItem(VIEW_STATE_KEY);
    if (typeof raw !== 'string' || raw.length === 0) return fallback;
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return fallback;
    const source = parsed as { filter?: unknown; visibleCount?: unknown };
    const filter =
      typeof source.filter === 'string' && source.filter.length <= FILTER_STORAGE_LIMIT
        ? source.filter
        : '';
    const count = Number(source.visibleCount);
    const visibleCount =
      Number.isFinite(count) && count >= PAGE_SIZE && count <= MAX_VISIBLE_CARDS
        ? Math.floor(count / PAGE_SIZE) * PAGE_SIZE
        : PAGE_SIZE;
    return { filter, visibleCount };
  } catch {
    return fallback;
  }
}

/** Writes only the two non-sensitive view fields — never ids, tokens or payloads. */
function writeGalleryViewState(state: GalleryViewState): void {
  try {
    window.sessionStorage.setItem(VIEW_STATE_KEY, JSON.stringify(state));
  } catch {
    // Private-mode or quota-full storage costs a restored filter, not the page.
  }
}

/** CLS-safe placeholder grid; blocks mirror the card's title/summary/footer/action bands. */
function SkeletonGallery(): ReactElement {
  return (
    <div aria-busy="true" role="status">
      <span style={VISUALLY_HIDDEN}>Loading report templates</span>
      <div aria-hidden="true" style={CAPTION_RESERVE_STYLE} />
      <ul role="list" style={GRID_STYLE}>
        {Array.from({ length: PAGE_SIZE }, (_, index) => (
          <li key={`skeleton-${index}`} style={{ listStyle: 'none' }}>
            <div aria-hidden="true" style={SKELETON_CARD_STYLE}>
              <SkeletonBlock height={24} width="70%" />
              <SkeletonBlock height={14} width="100%" />
              <SkeletonBlock height={96} radius="var(--radius-md)" width="100%" />
              <SkeletonBlock height={14} width="45%" />
              <SkeletonBlock height={44} radius="var(--radius-md)" width="100%" />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Total-failure panel. Every string is static `errorCopy` copy; only the opaque
 * correlation token is echoed. This is the page's sole assertive region — the
 * assertive tone is reserved for "nothing loaded at all".
 */
function ErrorPanel({
  error,
  isRetrying,
  onRetry,
  onSignIn,
}: {
  error: TemplateError;
  isRetrying: boolean;
  onRetry: () => void;
  onSignIn: () => void;
}): ReactElement {
  const sessionExpired = error.code === 'SESSION_EXPIRED';
  return (
    <section aria-live="assertive" role="alert" style={ERROR_PANEL_STYLE}>
      <h3 style={ERROR_HEADING_STYLE}>{error.title}</h3>
      <p style={MUTED_STYLE}>{error.detail}</p>
      <ul style={NEXT_STEPS_STYLE}>
        {error.nextSteps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ul>
      <div style={ACTIONS_ROW_STYLE}>
        {sessionExpired ? (
          <Button onClick={onSignIn} variant="primary">
            Sign in again
          </Button>
        ) : (
          <Button loading={isRetrying} onClick={onRetry} variant="primary">
            {isRetrying ? 'Retrying…' : 'Retry'}
          </Button>
        )}
      </div>
      {error.correlationId ? (
        <p style={MUTED_STYLE}>
          Reference for IT Support:{' '}
          <span style={{ fontFamily: 'var(--font-mono)' }}>{error.correlationId}</span>
        </p>
      ) : null}
    </section>
  );
}

/**
 * Template selection gallery for the Generator, Approver and Admin personas.
 * A Viewer who reaches `/templates` sees the cards but no create/edit
 * affordance, and the "Use" action only seeds local parameters — the server
 * stays authoritative over what that seeding can eventually submit.
 */
export function TemplateGalleryPage(): ReactElement {
  const navigate = useNavigate();
  const location = useLocation();

  // Presentation mirror of `manage_config:template` (Approver + Admin in the
  // client matrix). NOT an authorization control: POST/PATCH /api/v1/templates
  // re-validates role and jurisdiction server-side, so this flag grants nothing
  // (OWASP A01). Hidden rather than disabled — a Generator has no mental model
  // of template authoring, so a disabled CTA would only add a dead decision.
  const canManageTemplates = useHasPermission('manage_config', 'template');

  // Read once on mount: returning from the wizard must not cost the analyst
  // their filter or their place in a long gallery (Nielsen #3).
  const [initialView] = useState<GalleryViewState>(() => readGalleryViewState());
  const [filterInput, setFilterInput] = useState<string>(initialView.filter);
  const [debouncedFilter, setDebouncedFilter] = useState<string>(initialView.filter);
  const [visibleCount, setVisibleCount] = useState<number>(initialView.visibleCount);
  const [pages, setPages] = useState<GalleryPage[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [busyUseId, setBusyUseId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState<string>('');
  const [revealed, setRevealed] = useState<boolean>(() => prefersReducedMotion());

  const useInFlightRef = useRef(false);
  const filterInputRef = useRef<HTMLInputElement | null>(null);
  const lastLoadedCountRef = useRef(0);
  const hasAnnouncedInitialRef = useRef(false);

  const { data, error, isPending, isFetching, isError, isPlaceholderData, refetch } =
    useTemplates({ cursor });

  useEffect(() => {
    if (!data || isPlaceholderData) return;
    // A `keepPreviousData` placeholder must never be folded in on a cursor
    // change; only the freshly resolved envelope counts, and ids are deduped so
    // an idempotent refetch preserves array identity (no render churn).
    setPages((previous) => {
      const seen = new Set(previous.flatMap((page) => page.items.map((template) => template.id)));
      const fresh = data.items.filter((template) => !seen.has(template.id));
      if (fresh.length === 0 && previous.length > 0) return previous;
      return [...previous, { items: fresh, next_cursor: data.next_cursor, has_more: data.has_more }];
    });
  }, [data, isPlaceholderData]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedFilter(filterInput), FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filterInput]);

  useEffect(() => {
    writeGalleryViewState({ filter: debouncedFilter, visibleCount });
  }, [debouncedFilter, visibleCount]);

  const allTemplates = useMemo(() => pages.flatMap((page) => page.items), [pages]);
  const lastPage = pages.length > 0 ? pages[pages.length - 1] : undefined;
  const hasMoreBackend = lastPage?.has_more ?? false;
  const nextCursor = lastPage?.next_cursor ?? null;

  // Substring match on the name only, preserving backend order inside the
  // filtered subset — deliberately no client-side re-sorting. The API's `type`
  // param narrows by report type, not by name, so a name filter can't be pushed
  // down to it without changing the meaning of the field.
  const filteredTemplates = useMemo(() => {
    const needle = debouncedFilter.trim().toLowerCase();
    if (needle.length === 0) return allTemplates;
    return allTemplates.filter((template) => template.name.toLowerCase().includes(needle));
  }, [allTemplates, debouncedFilter]);

  const visibleTemplates = useMemo(
    () => filteredTemplates.slice(0, visibleCount),
    [filteredTemplates, visibleCount],
  );

  const isZeroTemplateState = !isPending && !isError && allTemplates.length === 0;
  const filterAvailable = allTemplates.length > PAGE_SIZE || hasMoreBackend;
  const hasMoreToReveal = filteredTemplates.length > visibleCount || hasMoreBackend;
  const filteredToNothing = !isPending && !isError && allTemplates.length > 0 && filteredTemplates.length === 0;
  const hasCards = visibleTemplates.length > 0;

  useEffect(() => {
    if (allTemplates.length === 0) return;
    if (!hasAnnouncedInitialRef.current) {
      hasAnnouncedInitialRef.current = true;
      lastLoadedCountRef.current = allTemplates.length;
      setAnnouncement(`${allTemplates.length} templates loaded`);
      return;
    }
    const added = allTemplates.length - lastLoadedCountRef.current;
    if (added > 0) {
      lastLoadedCountRef.current = allTemplates.length;
      setAnnouncement(`${added} more templates loaded`);
    }
  }, [allTemplates.length]);

  // Two frames, so the grid paints at opacity 0 once before moving to 1 —
  // otherwise the browser coalesces the pair and the 300 ms settle never plays.
  useEffect(() => {
    if (!hasCards || revealed) return undefined;
    if (typeof requestAnimationFrame !== 'function') {
      setRevealed(true);
      return undefined;
    }
    let second = 0;
    const first = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => setRevealed(true));
    });
    return () => {
      cancelAnimationFrame(first);
      if (second) cancelAnimationFrame(second);
    };
  }, [hasCards, revealed]);

  // `/` focuses the filter: an expert shortcut that costs novices nothing, and
  // is suppressed while typing so it can never swallow a "/" in a template name.
  useEffect(() => {
    if (!filterAvailable) return undefined;
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA' || target?.isContentEditable) {
        return;
      }
      event.preventDefault();
      filterInputRef.current?.focus();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [filterAvailable]);

  const handleUse = useCallback(
    (template: ReportTemplate): void => {
      // One seeding in flight at a time: a second activation would seed twice.
      if (useInFlightRef.current) return;
      if (!OPAQUE_ID_PATTERN.test(template.id)) {
        // Never interpolate an unexpected id into a route (path-injection /
        // open-redirect surface); the opaque pattern rejects it outright.
        setStatusMessage('This template can’t be opened right now. Please contact an administrator.');
        return;
      }

      // Flipped synchronously, before any await point, so the <100 ms feedback
      // contract holds and the pressed state registers before navigation.
      useInFlightRef.current = true;
      setBusyUseId(template.id);
      setStatusMessage(`Preparing a report from “${template.name}”.`);

      const precision = template.formatting.precision;
      const parameters = useReportParametersStore.getState();
      parameters.reset();
      parameters.setParams({
        report_type: template.report_type,
        // `filter_schema` entries are descriptors, not usable values: an entity
        // and any required dimension are collected by the wizard before submit.
        filters: [],
        formatting_options: {
          precision: {
            currency_dp: precision.currency_dp,
            rate_dp: precision.rate_dp,
            rounding: precision.rounding,
            negative_convention: precision.negative_convention,
          },
          ...(template.formatting.column_visibility_defaults
            ? { column_visibility: template.formatting.column_visibility_defaults }
            : {}),
        },
      });
      // Synchronous flush: a session expiry mid-wizard must still restore the preset.
      parameters.persist();

      // The default period stays unresolved here on purpose. Its boundaries are
      // fiscal-calendar-relative and jurisdiction-scoped, so computing concrete
      // dates in the browser could seed an out-of-jurisdiction range; the wizard
      // resolves them from the templateId against the entity's calendar.
      navigate(`/generate?templateId=${encodeURIComponent(template.id)}`);
    },
    [navigate],
  );

  const handleEdit = useCallback(
    (template: ReportTemplate): void => {
      if (!OPAQUE_ID_PATTERN.test(template.id)) {
        setStatusMessage('This template can’t be opened right now. Please contact an administrator.');
        return;
      }
      navigate(`/templates/${encodeURIComponent(template.id)}/edit`);
    },
    [navigate],
  );

  const handleCreate = useCallback((): void => navigate('/templates/new'), [navigate]);

  const handleSignIn = useCallback((): void => {
    // Path only, mirroring RequireRole: query strings must not ride the re-auth
    // round-trip. The view is restored from this pathname afterwards.
    navigate('/login', { state: { returnTo: location.pathname } });
  }, [location.pathname, navigate]);

  const handleRetry = useCallback((): void => {
    // TanStack owns the backoff schedule; the button reflects the attempt via
    // `loading` rather than running a competing client-side retry loop.
    void refetch();
  }, [refetch]);

  const handleShowMore = useCallback((): void => {
    if (filteredTemplates.length > visibleCount) {
      setVisibleCount((current) => current + PAGE_SIZE);
      return;
    }
    // Filtering can exhaust the local slice while the backend still has pages:
    // advance the cursor so the control keeps working instead of dead-ending.
    if (hasMoreBackend && nextCursor && nextCursor !== cursor) setCursor(nextCursor);
  }, [cursor, filteredTemplates.length, hasMoreBackend, nextCursor, visibleCount]);

  const handleClearFilter = useCallback((): void => {
    setFilterInput('');
    setDebouncedFilter('');
    filterInputRef.current?.focus();
  }, []);

  const loadingMore = isFetching && pages.length > 0;
  const remainingCount = Math.max(0, filteredTemplates.length - visibleCount);
  const totalLabel = hasMoreBackend ? `${filteredTemplates.length}+` : `${filteredTemplates.length}`;

  return (
    <main aria-labelledby={PAGE_HEADING_ID} style={PAGE_STYLE}>
      <nav aria-label="Breadcrumb">
        <ol style={BREADCRUMB_LIST_STYLE}>
          <li>
            <Link style={BREADCRUMB_LINK_STYLE} to="/">
              Home
            </Link>
            <span aria-hidden="true" style={BREADCRUMB_SEPARATOR_STYLE}>
              {' / '}
            </span>
          </li>
          <li aria-current="page" style={BREADCRUMB_STYLE}>
            Templates
          </li>
        </ol>
      </nav>

      <header style={HEADER_STYLE}>
        <div style={HEADER_TOP_ROW_STYLE}>
          <div>
            <h1 id={PAGE_HEADING_ID} style={HEADING_STYLE}>
              Report templates
            </h1>
            <details style={HELP_STYLE}>
              <summary style={HELP_SUMMARY_STYLE}>What is a template?</summary>
              <p style={HELP_STYLE}>
                Templates are governed report presets. Choose “Use this template” to open the
                generation form with its report type and formatting already filled in — nothing is
                submitted from this page.
              </p>
            </details>
          </div>
          {canManageTemplates && !isZeroTemplateState && (
            // Outline, not filled: the grid's "Use" buttons carry the accent. A
            // filled CTA here would compete with the page's one primary task.
            <Button onClick={handleCreate} variant="secondary">
              Create template
            </Button>
          )}
        </div>

        {filterAvailable && (
          <div style={FILTER_ROW_STYLE}>
            <label htmlFor="template-gallery-filter" style={VISUALLY_HIDDEN}>
              Filter templates by name
            </label>
            <input
              aria-describedby="template-gallery-filter-hint"
              autoComplete="off"
              id="template-gallery-filter"
              onChange={(event) => setFilterInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Escape') {
                  event.preventDefault();
                  handleClearFilter();
                }
              }}
              placeholder="Filter templates…"
              ref={filterInputRef}
              style={FILTER_INPUT_STYLE}
              type="search"
              value={filterInput}
            />
            {filterInput.length > 0 && (
              <Button iconOnlyLabel="Clear template filter" onClick={handleClearFilter} variant="ghost">
                ×
              </Button>
            )}
            <span id="template-gallery-filter-hint" style={MUTED_STYLE}>
              Press <kbd style={KBD_STYLE}>/</kbd> to jump to this filter.
            </span>
          </div>
        )}
      </header>

      <section aria-labelledby={RESULTS_HEADING_ID} aria-busy={isPending}>
        {/* Keeps h1 -> h3 sequential in every state: card titles and the empty
            panel's title are h3 (both owned by their own components), and this
            1px clip region costs no layout while naming the region too. */}
        <h2 id={RESULTS_HEADING_ID} style={VISUALLY_HIDDEN}>
          Available report templates
        </h2>
        {/* Announces state transitions without ever announcing skeleton markup. */}
        <span role="status" style={VISUALLY_HIDDEN}>
          {announcement}
        </span>
        {statusMessage !== null && (
          <span
            role="status"
            style={{ ...MUTED_STYLE, display: 'block', marginBottom: 'var(--space-3)' }}
          >
            {statusMessage}
          </span>
        )}

        {isPending && pages.length === 0 && <SkeletonGallery />}

        {isError && pages.length === 0 && error !== null && (
          <ErrorPanel
            error={toGalleryError(error)}
            isRetrying={isFetching}
            onRetry={handleRetry}
            onSignIn={handleSignIn}
          />
        )}

        {isZeroTemplateState && (
          <EmptyState
            action={canManageTemplates ? { label: 'Create template', onClick: handleCreate } : undefined}
            description={
              canManageTemplates
                ? 'Define the first governed preset so analysts can start from saved parameters instead of retyping them.'
                : 'Ask an administrator or controller to define a report template. Once one exists it appears here, ready to use.'
            }
            title="No templates yet"
          />
        )}

        {filteredToNothing && (
          <EmptyState
            action={{ label: 'Clear filter', onClick: handleClearFilter }}
            description={
              <>
                No template name contains “{debouncedFilter.trim()}”. Try part of a name, or clear the
                filter to see all {totalLabel} templates.
              </>
            }
            title="No templates match your filter"
          />
        )}

        {(isError || loadingMore) && pages.length > 0 && (
          // Never silently-stale: a partial list is labelled as such, with Retry.
          <p role="status" style={PARTIAL_BANNER_STYLE}>
            Some templates may not have loaded yet — the list below may be incomplete.
            {isError ? (
              <Button loading={isFetching} onClick={handleRetry} size="sm" variant="secondary">
                Retry
              </Button>
            ) : null}
          </p>
        )}

        {hasCards && (
          // `scope` stays a source literal: it is a log key, never server data.
          <ErrorBoundary label="Template gallery" scope="templates">
            <div
              style={
                prefersReducedMotion()
                  ? undefined
                  : { opacity: revealed ? 1 : 0, transition: 'opacity var(--transition-slow)' }
              }
            >
              <p role="status" style={CAPTION_STYLE}>
                Showing {visibleTemplates.length} of {totalLabel} templates
              </p>
              {/* `role="list"` is re-asserted: `list-style: none` otherwise makes
                  Safari/VoiceOver drop the list semantics. */}
              <ul role="list" style={GRID_STYLE}>
                {visibleTemplates.map((template) => (
                  <TemplateCard
                    busy={busyUseId === template.id ? 'use' : null}
                    editable={canManageTemplates}
                    key={template.id}
                    onEdit={handleEdit}
                    onUse={handleUse}
                    template={template}
                  />
                ))}
              </ul>

              {hasMoreToReveal && (
                <div style={SHOW_MORE_ROW_STYLE}>
                  <Button
                    aria-label={
                      remainingCount > 0
                        ? `Show ${remainingCount} more templates`
                        : 'Load the next page of templates'
                    }
                    loading={loadingMore}
                    onClick={handleShowMore}
                    variant="secondary"
                  >
                    Show more templates
                  </Button>
                </div>
              )}
            </div>
          </ErrorBoundary>
        )}
      </section>
    </main>
  );
}

export default TemplateGalleryPage;
