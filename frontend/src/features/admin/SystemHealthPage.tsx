/**
 * Admin route `/admin/health`: per-dependency system-health dashboard plus the
 * async generation-queue depth, so degraded upstream services are spotted before
 * finance users file tickets. All polling, backoff, tab-visibility pause and 401
 * halting belong to `useHealth()`; this page is a pure rendering projection — no
 * health-state computation happens here beyond the display-only comparison of the
 * queue depth against the documented on-call threshold (§8.3).
 *
 * The last successful reading is never presented as current: a failed poll keeps
 * the grid mounted behind an explicit stale banner + stale badge instead of
 * dimming it into illegibility or reverting to a skeleton.
 *
 * @security Every server string (dependency names, `detail`, error messages,
 * timestamps) is untrusted and reaches the DOM solely as a JSX text child or an
 * `aria-label` value — never as markup, a `style`/`href`/`src` value, or a
 * `data-*` attribute. Only the known DTO fields are rendered; extra keys on the
 * health body are ignored by the hook's payload validation and by this page.
 * Health data lives in hook memory only — never localStorage, sessionStorage or
 * IndexedDB. The page issues no state-changing requests (retry re-runs the same
 * scoped GET), so CSRF is not applicable here; any future mutation must carry the
 * Authorization header and stay behind the admin route guard (CWE-79, CWE-200).
 */

import { useMemo } from 'react';
import type { CSSProperties, ReactElement } from 'react';

import { useHealth } from '@/api/hooks/useHealth';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { SkeletonBlock } from '@/components/ui/SkeletonScreen';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import { formatTimestampUTC } from '@/utils/dates';
import type { DependencyStatus } from '@/types/api';

/**
 * Display-only mirror of the §8.3 Prometheus alert (`queue_depth > 100 → page
 * on-call`). The server-side alert is the operational control; this constant
 * only decides when the warning chip appears.
 */
const QUEUE_ALERT_THRESHOLD = 100;
const SKELETON_COUNT = 5;
const CARD_MIN_HEIGHT = 120;
const DETAIL_MAX_LENGTH = 200;

type HealthTone = 'ok' | 'degraded' | 'down';

interface TonePalette {
  text: string;
  background: string;
  accent: string;
}

// Dark text token on a light wash keeps every chip/banner pair ≥ 4.5:1;
// the accent edge is decorative reinforcement, never the sole indicator.
const TONE_PALETTES: Record<HealthTone, TonePalette> = {
  ok: { text: 'var(--status-fresh-text, #047857)', background: 'var(--status-fresh-bg, rgba(16, 185, 129, 0.08))', accent: 'var(--status-fresh-accent, #059669)' },
  degraded: { text: 'var(--status-degraded-text, #92400E)', background: 'var(--status-degraded-bg, rgba(245, 158, 11, 0.08))', accent: 'var(--status-degraded-accent, #D97706)' },
  down: { text: 'var(--status-down-text, #B91C1C)', background: 'var(--status-down-bg, rgba(239, 68, 68, 0.08))', accent: 'var(--status-down-accent, #DC2626)' },
};

const HEALTH_LABELS: Record<HealthTone, string> = {
  ok: 'Operational',
  degraded: 'Degraded',
  down: 'Unavailable',
};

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
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
  marginInline: 'auto',
  maxInlineSize: 'var(--content-max-width, 1280px)',
  inlineSize: '100%',
  boxSizing: 'border-box',
};

const BANNER_ROW_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'stretch',
  gap: 'var(--space-4, 16px)',
};

const BANNER_STYLE: CSSProperties = {
  flex: '1 1 260px',
  display: 'flex',
  alignItems: 'center',
  gap: 'var(--space-3, 12px)',
  margin: 0,
  padding: 'var(--space-4, 16px) var(--space-6, 24px)',
  borderRadius: 'var(--radius-lg, 12px)',
  borderInlineStart: '3px solid transparent',
  fontSize: 'var(--text-2xl, 24px)',
  fontWeight: 'var(--font-bold, 700)',
  lineHeight: 'var(--leading-tight, 1.25)',
  transition: 'background-color var(--transition-base, 200ms ease-out), color var(--transition-base, 200ms ease-out)',
};

const GRID_STYLE: CSSProperties = {
  display: 'grid',
  // min(240px, 100%) collapses to a single column on narrow viewports without a
  // media query, which inline styles cannot express.
  gridTemplateColumns: 'repeat(auto-fill, minmax(min(240px, 100%), 1fr))',
  gap: 'var(--space-4, 16px)',
};

const CARD_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2, 8px)',
  minWidth: 0,
  minHeight: `${CARD_MIN_HEIGHT}px`,
  padding: 'var(--space-4, 16px)',
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-sm)',
  transition: 'box-shadow var(--transition-fast, 150ms ease-out)',
};

const CARD_TITLE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-base, 16px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  overflowWrap: 'anywhere',
};

const META_LINE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-sm, 14px)',
  color: 'var(--color-text-secondary, #374151)',
  overflowWrap: 'anywhere',
};

const DETAIL_LINE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-sm, 14px)',
  color: 'var(--color-text-tertiary, #6B7280)',
  maxWidth: '65ch',
  overflowWrap: 'anywhere',
};

const SECTION_HEADING_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
};

const PILL_BASE_STYLE: CSSProperties = {
  alignSelf: 'flex-start',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 'var(--space-1, 4px)',
  padding: '2px 10px',
  borderRadius: 'var(--radius-full, 9999px)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 1.4,
};

const QUEUE_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  alignItems: 'center',
  gap: 'var(--space-1, 4px)',
  padding: 'var(--space-4, 16px)',
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-md)',
  textAlign: 'center',
};

const QUEUE_NUMERAL_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-4xl, 36px)',
  fontWeight: 'var(--font-bold, 700)',
  lineHeight: 'var(--leading-tight, 1.25)',
  fontVariantNumeric: 'tabular-nums',
  minWidth: '3ch',
};

const WARNING_CHIP_STYLE: CSSProperties = {
  ...PILL_BASE_STYLE,
  alignSelf: 'center',
  padding: '4px 12px',
  border: '1px solid var(--status-degraded-accent, #D97706)',
  background: 'var(--status-degraded-bg, rgba(245, 158, 11, 0.08))',
  color: 'var(--status-degraded-text, #92400E)',
  fontWeight: 'var(--font-semibold, 600)',
};

const ERROR_PANEL_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-6, 24px)',
  border: '1px solid var(--status-down-accent, #DC2626)',
  borderRadius: 'var(--radius-lg, 12px)',
  background: 'var(--status-down-bg, rgba(239, 68, 68, 0.08))',
};

const STALE_BANNER_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  gap: 'var(--space-3, 12px)',
  margin: 0,
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  border: '1px solid var(--status-degraded-accent, #D97706)',
  borderRadius: 'var(--radius-md, 8px)',
  background: 'var(--status-degraded-bg, rgba(245, 158, 11, 0.08))',
  color: 'var(--status-degraded-text, #92400E)',
  fontSize: 'var(--text-sm, 14px)',
};

const FOOTER_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  gap: 'var(--space-3, 12px)',
  margin: 0,
  fontSize: 'var(--text-sm, 14px)',
  color: 'var(--color-text-secondary, #374151)',
  maxWidth: '65ch',
};

interface GlyphProps {
  variant: HealthTone | 'warning';
  size?: number;
}

/** Stroke-only decorative glyph; the adjacent text always carries the meaning. */
function HealthGlyph({ variant, size = 20 }: GlyphProps): ReactElement {
  const shared = {
    'aria-hidden': true as const,
    focusable: 'false' as const,
    fill: 'none',
    height: size,
    stroke: 'currentColor',
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    strokeWidth: 1.5,
    style: { flexShrink: 0 },
    viewBox: '0 0 24 24',
    width: size,
  };
  if (variant === 'ok') {
    return (
      <svg {...shared}>
        <circle cx="12" cy="12" r="9" />
        <path d="M8 12.5l2.5 2.5L16 9" />
      </svg>
    );
  }
  if (variant === 'down') {
    return (
      <svg {...shared}>
        <circle cx="12" cy="12" r="9" />
        <path d="M9 9l6 6M15 9l-6 6" />
      </svg>
    );
  }
  return (
    <svg {...shared}>
      <path d="M12 4L2.8 20h18.4L12 4z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.5h.01" />
    </svg>
  );
}

/**
 * Per-dependency health chip: icon + text + color together (WCAG 1.4.1 — tone
 * never carries the message alone). `Badge` is reserved for freshness/lifecycle
 * labels and cannot express Operational/Degraded/Unavailable.
 */
function HealthPill({ status }: { status: HealthTone }): ReactElement {
  const palette = TONE_PALETTES[status];
  return (
    <span
      style={{
        ...PILL_BASE_STYLE,
        background: palette.background,
        borderInlineStart: `2px solid ${palette.accent}`,
        color: palette.text,
      }}
    >
      <HealthGlyph variant={status} size={14} />
      {HEALTH_LABELS[status]}
    </span>
  );
}

/** Control characters stripped, length capped — defense-in-depth on untrusted diagnostic text. */
function sanitizeDetail(detail: string): string {
  const cleaned = detail.replace(/[\u0000-\u001F\u007F]/g, ' ').trim();
  if (cleaned.length <= DETAIL_MAX_LENGTH) return cleaned;
  return `${cleaned.slice(0, DETAIL_MAX_LENGTH - 1)}\u2026`;
}

interface DependencyCardProps {
  name: string;
  dependency: DependencyStatus;
}

function DependencyCard({ name, dependency }: DependencyCardProps): ReactElement {
  const palette = TONE_PALETTES[dependency.status];
  const detail = dependency.detail === undefined ? '' : sanitizeDetail(dependency.detail);

  return (
    <section
      aria-label={`${name} status`}
      data-state={dependency.status}
      style={{ ...CARD_STYLE, borderInlineStart: `3px solid ${palette.accent}` }}
    >
      <h3 style={CARD_TITLE_STYLE}>{name}</h3>
      <HealthPill status={dependency.status} />
      <p style={META_LINE_STYLE}>
        Latency:{' '}
        {typeof dependency.latency_ms === 'number' ? (
          `${dependency.latency_ms} ms`
        ) : (
          <span aria-label="latency not available">{'\u2014'}</span>
        )}
      </p>
      {detail !== '' && <p style={DETAIL_LINE_STYLE}>{detail}</p>}
    </section>
  );
}

function buildBannerText(status: HealthTone, failingDependencies: string[]): string {
  if (status === 'ok') return 'All systems operational';
  const prefix = status === 'down' ? 'System down:' : 'Degraded:';
  if (failingDependencies.length === 0) return `${prefix} one or more checks are reporting problems`;
  return `${prefix} ${failingDependencies.join(', ')} unavailable`;
}

/**
 * Admin system-health dashboard at `/admin/health`: overall status banner,
 * dependency cards, queue-depth indicator and a freshness footer.
 */
export default function SystemHealthPage(): JSX.Element {
  const {
    health,
    degradedDependencies,
    lastCheckedAt,
    isInitialLoading,
    isPolling,
    isError,
    error,
    retryAfterSeconds,
    isUnavailable,
    pollIntervalMs,
    retry,
  } = useHealth();

  const dependencies = useMemo(() => (health ? Object.entries(health.dependencies) : []), [health]);

  const pollSeconds = Math.max(1, Math.round(pollIntervalMs / 1000));
  const queueDepth = health && typeof health.async_queue_depth === 'number' ? health.async_queue_depth : null;
  const isQueueAlerting = queueDepth !== null && queueDepth >= QUEUE_ALERT_THRESHOLD;

  // Banner text derives only from the payload, so an unchanged poll renders an
  // identical string, React performs no DOM mutation, and the polite live region
  // announces once per state transition — never every tick. The freshness stamp
  // deliberately lives in the footer (aria-live off), not here.
  const bannerText = health === null ? '' : buildBannerText(health.status, degradedDependencies);
  const bannerTone: HealthTone =
    health?.status === 'down' ? 'down' : health?.status === 'degraded' ? 'degraded' : 'ok';
  const bannerPalette = TONE_PALETTES[bannerTone];

  const showSkeleton = isInitialLoading && health === null;
  const showNoDataPanel = health === null && !isInitialLoading;
  const staleReading = health !== null && isError;
  const noDependenciesReported = health !== null && dependencies.length === 0;

  return (
    <main id="system-health-main" style={PAGE_STYLE}>
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2, 8px)' }}>
        <h1
          id="system-health-title"
          style={{
            margin: 0,
            fontSize: 'var(--text-3xl, 30px)',
            fontWeight: 'var(--font-bold, 700)',
            lineHeight: 'var(--leading-tight, 1.25)',
          }}
        >
          System Health
        </h1>
        <p style={{ margin: 0, maxWidth: '65ch', color: 'var(--color-text-secondary, #374151)' }}>
          Live status of backend dependencies and the async generation queue, for help-desk triage. At or above{' '}
          {QUEUE_ALERT_THRESHOLD} pending generation jobs the on-call team is paged.
        </p>
      </header>

      {health !== null && (
        <div style={BANNER_ROW_STYLE}>
          <p
            role="status"
            aria-live="polite"
            style={{
              ...BANNER_STYLE,
              background: bannerPalette.background,
              borderInlineStartColor: bannerPalette.accent,
              color: bannerPalette.text,
            }}
          >
            <HealthGlyph variant={bannerTone} size={24} />
            {bannerText}
          </p>
          <Button variant="secondary" onClick={retry} loading={isPolling} style={{ minWidth: '120px' }}>
            Refresh now
          </Button>
        </div>
      )}

      {showSkeleton && (
        <div
          role="status"
          aria-busy="true"
          style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6, 24px)' }}
        >
          <span className="visually-hidden" style={VISUALLY_HIDDEN}>
            Loading system health{'\u2026'}
          </span>
          <SkeletonBlock width="100%" height={80} radius={12} />
          <div style={GRID_STYLE}>
            {Array.from({ length: SKELETON_COUNT }, (_unused, index) => (
              <SkeletonBlock key={index} width="100%" height={CARD_MIN_HEIGHT} radius={12} />
            ))}
          </div>
        </div>
      )}

      {showNoDataPanel && (
        <section role="alert" aria-labelledby="health-error-title" style={ERROR_PANEL_STYLE}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3, 12px)' }}>
            <HealthGlyph variant="down" size={24} />
            <h2 id="health-error-title" style={{ margin: 0, fontSize: 'var(--text-xl, 20px)' }}>
              {isError ? 'Health service unreachable' : 'Health status unavailable'}
            </h2>
          </div>
          <p style={{ margin: 0, maxWidth: '65ch' }}>
            {isError
              ? error?.message ??
                'The health service did not respond. No health data is shown — nothing here may be assumed current.'
              : 'The health service replied with a response this page could not understand, so no health data is shown.'}
          </p>
          {isError && error?.code === 'UNAUTHENTICATED' && (
            <p style={{ margin: 0 }}>Your session has expired. Sign in again and return here; your place is preserved.</p>
          )}
          {isError && !isUnavailable && retryAfterSeconds !== null && (
            <p style={{ margin: 0, fontSize: 'var(--text-sm, 14px)' }}>Automatic retry in {retryAfterSeconds} s.</p>
          )}
          {isError && isUnavailable && (
            <p style={{ margin: 0, fontSize: 'var(--text-sm, 14px)' }}>
              Automatic polling paused after repeated failures. Use Retry to resume checks.
            </p>
          )}
          <div>
            <Button variant="primary" onClick={retry} loading={isPolling} style={{ minWidth: '120px' }}>
              Retry now
            </Button>
          </div>
        </section>
      )}

      {health !== null && (
        <>
          {staleReading && (
            <p style={STALE_BANNER_STYLE}>
              <HealthGlyph variant="warning" size={18} />
              <span>
                <Badge state="stale" size="sm" />
                {' — showing the last successful reading. '}
                {error?.message ?? 'The latest check failed.'}
              </span>
            </p>
          )}

          {noDependenciesReported ? (
            <section
              aria-labelledby="health-empty-title"
              style={{ ...CARD_STYLE, alignItems: 'center', textAlign: 'center', gap: 'var(--space-3, 12px)' }}
            >
              <HealthGlyph variant="warning" size={24} />
              <h2
                id="health-empty-title"
                style={{ margin: 0, fontSize: 'var(--text-lg, 18px)', fontWeight: 'var(--font-medium, 500)' }}
              >
                No dependencies reported
              </h2>
              <p style={{ margin: 0, maxWidth: '65ch', color: 'var(--color-text-secondary, #374151)' }}>
                The health endpoint replied without any dependency checks. Confirm the readiness probes are
                configured, then use Refresh now to check again.
              </p>
            </section>
          ) : (
            <section
              aria-labelledby="health-deps-title"
              style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
            >
              <h2 id="health-deps-title" style={SECTION_HEADING_STYLE}>
                Dependencies
              </h2>
              <div style={GRID_STYLE}>
                {dependencies.map(([name, dependency]) => (
                  <DependencyCard key={name} name={name} dependency={dependency} />
                ))}
              </div>
            </section>
          )}

          <section aria-labelledby="health-queue-title" style={QUEUE_STYLE}>
            <h2 id="health-queue-title" style={SECTION_HEADING_STYLE}>
              Generation queue
            </h2>
            <p style={QUEUE_NUMERAL_STYLE}>
              {queueDepth !== null ? (
                queueDepth
              ) : (
                <span aria-label="queue depth not reported">{'\u2014'}</span>
              )}
            </p>
            <p style={META_LINE_STYLE}>jobs pending</p>
            <p style={{ ...META_LINE_STYLE, maxWidth: '65ch' }}>
              At or above {QUEUE_ALERT_THRESHOLD} pending jobs the on-call team is paged.
            </p>
            {isQueueAlerting && (
              <span style={WARNING_CHIP_STYLE}>
                <HealthGlyph variant="warning" size={14} />
                Above alert threshold
              </span>
            )}
          </section>

          <footer style={FOOTER_STYLE}>
            <StatusIndicator
              freshness={staleReading ? 'stale' : 'fresh'}
              age={lastCheckedAt}
              degraded={isUnavailable}
            />
            <span>
              {'Checked '}
              <time dateTime={lastCheckedAt ?? undefined}>{formatTimestampUTC(lastCheckedAt ?? '')}</time>
              {` — auto-refreshes every ${pollSeconds} s.`}
            </span>
          </footer>
        </>
      )}
    </main>
  );
}
