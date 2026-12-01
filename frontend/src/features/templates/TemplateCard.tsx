/**
 * Template gallery molecule: one saved report template, at a glance.
 *
 * Rendered as the `<li>` grid child inside the gallery's `<ul role="list">`
 * (the gallery owns the `<ul>`, the `<h2>`, and the loading/empty states). The
 * card answers "what does this generate?" without exposing raw schemas, then
 * offers exactly two intents — Use (seed generation) and Edit (governance).
 * The card body is deliberately NOT clickable: only the two real buttons are
 * interactive, so there are no nested interactive regions and no accidental
 * activation.
 *
 * Security: every `template.*` string reaches the DOM as a JSX text child or
 * through React's `title` prop, so React's entity escaping is the injection
 * barrier — no HTML or DOM attribute string is ever assembled from template
 * data. `editable` is a UI presentation gate ONLY;
 * `PATCH /api/v1/templates/{id}` re-validates the caller's role and
 * jurisdiction server-side, so tampering with client state cannot grant edit
 * rights.
 */

import { memo, useEffect, useState } from 'react';
import type {
  CSSProperties,
  FocusEvent,
  PointerEvent,
  ReactElement,
  ReactNode,
} from 'react';
import { Button } from '@/components/ui/Button';
import type { FormattingConfig, ReportTemplate, ScheduleConfig } from '@/types/config';

export interface TemplateCardProps {
  template: ReportTemplate;
  /** Seeds the generation form with this template's defaults. */
  onUse: (template: ReportTemplate) => void;
  /** Opens the template editor. Receives the same object identity. */
  onEdit: (template: ReportTemplate) => void;
  /**
   * Renders the Edit affordance. Presentation gate only — authorization is
   * enforced server-side on every template mutation.
   */
  editable: boolean;
  /** Which action is in flight for THIS card; disables only that button. */
  busy?: 'use' | 'edit' | null;
}

type BadgeTone = 'scheduled' | 'paused' | 'unscheduled';

type ScheduleSummary = {
  tone: BadgeTone;
  label: string;
  tooltip?: string;
};

const MAX_VISIBLE_FILTERS = 6;

// Card floor height must equal the gallery skeleton block, so the settled
// render lands at the skeleton's coordinates (CLS contribution ~0).
const CARD_MIN_HEIGHT = 260;

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

// Two-line clamp keeps ragged copy from breaking the grid rhythm. The full
// string stays in the DOM, so the accessible name is never truncated.
const CLAMP_TWO_LINES: CSSProperties = {
  WebkitBoxOrient: 'vertical',
  WebkitLineClamp: 2,
  display: '-webkit-box',
  overflow: 'hidden',
};

const CARD_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  minHeight: CARD_MIN_HEIGHT,
  padding: 'var(--space-4)',
  width: '100%',
};

const HEADER_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1)',
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
  ...CLAMP_TWO_LINES,
};

const DESCRIPTION_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  ...CLAMP_TWO_LINES,
};

// The recessed region encloses "what this generates", visually separating it
// from the metadata and action zones below (Gestalt common-region).
const SUMMARY_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-md)',
  display: 'flex',
  flexDirection: 'column',
  flexGrow: 1,
  gap: 'var(--space-2)',
  margin: 0,
  padding: 'var(--space-3)',
};

const SUMMARY_ROW_STYLE: CSSProperties = {
  alignItems: 'baseline',
  display: 'flex',
  gap: 'var(--space-2)',
};

const TERM_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  flexShrink: 0,
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 'var(--leading-normal)',
  minWidth: 'var(--space-16)',
};

const VALUE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
};

// `role="list"` is re-asserted because `list-style: none` makes Safari/VoiceOver
// drop the list semantics otherwise.
const CHIP_LIST_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-1)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

const CHIP_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 1.3,
  maxWidth: '100%',
  overflow: 'hidden',
  padding: '0 var(--space-2)',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

const FOOTER_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  justifyContent: 'space-between',
};

const BADGE_BASE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-full)',
  display: 'inline-flex',
  gap: 'var(--space-1)',
  lineHeight: 1.3,
  padding: 'var(--space-1) var(--space-2)',
  wordBreak: 'break-word',
};

const BADGE_TONE_STYLE: Record<BadgeTone, CSSProperties> = {
  scheduled: { color: 'var(--color-success)' },
  paused: { color: 'var(--color-warning)' },
  unscheduled: { color: 'var(--color-ink-muted)' },
};

const BADGE_LABEL_STYLE: CSSProperties = {
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
};

const VERSION_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 1.3,
};

const ACTIONS_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  paddingTop: 'var(--space-3)',
};

const PRIMARY_BUTTON_STYLE: CSSProperties = {
  flexGrow: 1,
  flexShrink: 0,
  minWidth: 'var(--touch-target)',
};

/** Badge glyph shell — same 14px stroke grammar as the Badge atom. */
function CardBadgeIcon({ children }: { children: ReactNode }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height="14"
      strokeLinecap="round"
      strokeLinejoin="round"
      stroke="currentColor"
      strokeWidth="1.5"
      viewBox="0 0 24 24"
      width="14"
    >
      {children}
    </svg>
  );
}

const CALENDAR_FRAME: ReactElement = (
  <>
    <rect x="3" y="4" width="18" height="18" rx="2" />
    <line x1="16" y1="2" x2="16" y2="6" />
    <line x1="8" y1="2" x2="8" y2="6" />
    <line x1="3" y1="10" x2="21" y2="10" />
  </>
);

const SCHEDULE_ICONS: Record<BadgeTone, ReactElement> = {
  scheduled: (
    <CardBadgeIcon>
      {CALENDAR_FRAME}
      <polyline points="9 16 11 18 15 14" />
    </CardBadgeIcon>
  ),
  paused: (
    <CardBadgeIcon>
      {CALENDAR_FRAME}
      <line x1="10" y1="14" x2="10" y2="18" />
      <line x1="14" y1="14" x2="14" y2="18" />
    </CardBadgeIcon>
  ),
  unscheduled: (
    <CardBadgeIcon>
      {CALENDAR_FRAME}
      <line x1="10" y1="14" x2="14" y2="18" />
      <line x1="14" y1="14" x2="10" y2="18" />
    </CardBadgeIcon>
  ),
};

const WEEKDAY_LABELS: Record<string, string> = {
  '0': 'Mon',
  '1': 'Tue',
  '2': 'Wed',
  '3': 'Thu',
  '4': 'Fri',
  '5': 'Sat',
  '6': 'Sun',
};

const MONTH_STEP_LABELS: Record<string, string> = {
  '3': 'quarterly',
  '4': 'every 4 months',
  '6': 'twice a year',
  '12': 'yearly',
};

function safeMatchesMedia(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

/** Reduced-motion preference; motion stays off unless the OS asks for it. */
function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState<boolean>(() =>
    safeMatchesMedia('(prefers-reduced-motion: reduce)'),
  );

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
    const onChange = (event: MediaQueryListEvent) => setReduced(event.matches);
    setReduced(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, []);

  return reduced;
}

/**
 * Strips everything outside `[A-Za-z0-9_-]` so an admin-authored identifier can
 * never yield a malformed or colliding DOM id, and prefixes the result so it
 * can't start with a digit.
 */
function toSafeDomId(prefix: string, raw: string): string {
  return `${prefix}-${raw.replace(/[^a-zA-Z0-9_-]/g, '-') || 'template'}`;
}

/** snake/camel case enum value → accounting-desk Title Case. */
function humanizeReportType(reportType: string): string {
  return reportType
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .split(' ')
    .map((word) => (word ? word.charAt(0).toUpperCase() + word.slice(1).toLowerCase() : word))
    .join(' ');
}

/** Relative-offset wording for a `default_period.offset` value. */
function offsetPhrase(offset: string, unitSingular: string): string {
  const parsed = Number(offset);
  if (!Number.isInteger(parsed)) {
    // Unreadable offset: echo it rather than invent a rule for it.
    return `custom (${offset})`;
  }
  if (parsed === 0) {
    return `current ${unitSingular}`;
  }
  const magnitude = Math.abs(parsed);
  const unit = `${unitSingular}${magnitude === 1 ? '' : 's'}`;
  return parsed > 0 ? `${magnitude} ${unit} back` : `${magnitude} ${unit} ahead`;
}

/**
 * `default_period` → the phrasing a controller uses ("Fiscal quarter, current
 * quarter"). Absolute periods are resolved by the fiscal calendar at generation
 * time, so no concrete date range is claimed here.
 */
function humanizePeriod(period: ReportTemplate['default_period']): string {
  const { kind, offset } = period;
  const unit =
    kind === 'fiscal_year' ? 'year' : kind === 'fiscal_quarter' ? 'quarter' : 'month';

  if (kind === 'custom') {
    return offset ? `Custom range (${offset})` : 'Custom range (set per generation)';
  }

  const label =
    kind === 'fiscal_year' ? 'Fiscal year' : kind === 'fiscal_quarter' ? 'Fiscal quarter' : 'Fiscal month';

  if (!offset || offset.trim() === '') {
    return `${label}, current ${unit}`;
  }
  return `${label}, ${offsetPhrase(offset, unit)}`;
}

/** PrecisionConfig → one sentence of finance-desk language. */
function summarizeFormatting(formatting: FormattingConfig): string {
  const {
    currency_dp: currencyDp,
    rate_dp: rateDp,
    rounding,
    negative_convention: negativeConvention,
  } = formatting.precision;

  const roundingLabel = rounding === 'half_even' ? "banker's rounding" : String(rounding);
  const negativeLabel =
    negativeConvention === 'parentheses' ? 'negatives in parentheses' : 'negatives signed';

  return `${currencyDp} dp currency · ${rateDp} dp rates · ${roundingLabel} · ${negativeLabel}`;
}

/** Five-field cron → cadence words; unrecognized shapes fall back to "custom cadence". */
function humanizeCadence(cron: string): string {
  const fields = cron.trim().split(/\s+/);
  if (fields.length < 5) {
    return 'custom cadence';
  }
  const [, hour, dayOfMonth, month, dayOfWeek] = fields;

  const weekday = dayOfWeek && dayOfWeek.length === 1 ? WEEKDAY_LABELS[dayOfWeek] : undefined;
  if (dayOfMonth === '*' && dayOfWeek !== '*' && weekday) {
    return `weekly (${weekday})`;
  }

  const monthStep = /^\*\/(\d+)$/.exec(month ?? '')?.[1];
  if (monthStep) {
    return MONTH_STEP_LABELS[monthStep] ?? `every ${monthStep} months`;
  }

  if (month === '*' && dayOfMonth === '1') {
    return 'monthly';
  }
  if (month === '*' && dayOfMonth === '*' && dayOfWeek === '*') {
    return hour === '*' ? 'continuously' : 'daily';
  }
  if (month && month !== '*' && dayOfMonth !== '*') {
    return 'yearly';
  }
  return 'custom cadence';
}

/**
 * ScheduleConfig → badge tone, label, and the raw-cron tooltip. The cron string
 * is never the primary visible text (Nielsen #2); it stays reachable to admins
 * through `title` (expert path without novice noise).
 */
function describeSchedule(schedule: ScheduleConfig | undefined | null): ScheduleSummary {
  if (!schedule) {
    return { tone: 'unscheduled', label: 'Unscheduled' };
  }
  const cadence = humanizeCadence(schedule.cron);
  const tooltip = `Cron ${schedule.cron} · ${schedule.timezone}`;
  return schedule.enabled
    ? { tone: 'scheduled', label: `Scheduled — ${cadence}`, tooltip }
    : { tone: 'paused', label: `Paused — ${cadence}`, tooltip };
}

/**
 * One template card in the gallery grid. Presentational and memoized: a per-card
 * `busy` transition re-renders only the card that owns it, leaving siblings
 * untouched.
 */
export const TemplateCard = memo(function TemplateCard({
  template,
  onUse,
  onEdit,
  editable,
  busy = null,
}: TemplateCardProps): ReactElement {
  const titleId = toSafeDomId('template-title', template.id);
  const useHintId = toSafeDomId('template-use-hint', template.id);

  const schedule = describeSchedule(template.schedule);
  const filters = template.filter_schema;
  const visibleFilters = filters.slice(0, MAX_VISIBLE_FILTERS);
  const hiddenCount = filters.length - visibleFilters.length;
  const allFilterLabels = filters.map((field) => field.label).join(', ');

  const reducedMotion = usePrefersReducedMotion();
  // Elevation is driven by pointer/focus capture: inline styles cannot express
  // pseudo-classes and an injected <style> block would break `style-src 'self'`
  // (same approach as the Button atom). Keyboard focus consequently receives the
  // exact same affordance as hover — no mouse-only cue.
  const [lifted, setLifted] = useState(false);

  const cardStyle: CSSProperties = {
    ...CARD_STYLE,
    boxShadow: lifted ? 'var(--shadow-md)' : 'var(--shadow-sm)',
    transform: lifted && !reducedMotion ? 'translateY(-1px)' : 'none',
    transition: reducedMotion
      ? 'none'
      : 'box-shadow var(--transition-fast), transform var(--transition-fast)',
  };

  return (
    <li style={{ listStyle: 'none' }}>
      <article
        aria-busy={busy ? true : undefined}
        aria-labelledby={titleId}
        onBlurCapture={(event: FocusEvent<HTMLElement>) => {
          if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
            setLifted(false);
          }
        }}
        onFocusCapture={() => setLifted(true)}
        onPointerEnter={(event: PointerEvent<HTMLElement>) => {
          // Mirrors the `@media (hover: hover)` guard: touch must not stick lifted.
          if (event.pointerType !== 'touch') {
            setLifted(true);
          }
        }}
        onPointerLeave={() => setLifted(false)}
        style={cardStyle}
      >
        <header style={HEADER_STYLE}>
          <h3 id={titleId} style={TITLE_STYLE} title={template.name}>
            {template.name}
          </h3>
          <p style={DESCRIPTION_STYLE}>{template.description ?? 'No description provided.'}</p>
        </header>

        <dl style={SUMMARY_STYLE}>
          <div style={SUMMARY_ROW_STYLE}>
            <dt style={TERM_STYLE}>Report type</dt>
            <dd style={VALUE_STYLE}>{humanizeReportType(template.report_type)}</dd>
          </div>

          <div style={SUMMARY_ROW_STYLE}>
            <dt style={TERM_STYLE}>Default period</dt>
            <dd style={VALUE_STYLE}>{humanizePeriod(template.default_period)}</dd>
          </div>

          <div style={SUMMARY_ROW_STYLE}>
            <dt style={TERM_STYLE}>Filters</dt>
            <dd style={{ ...VALUE_STYLE, flexGrow: 1 }}>
              {filters.length === 0 ? (
                <span style={CHIP_STYLE}>None</span>
              ) : (
                <>
                  <ul
                    aria-label={`Default filters, ${filters.length} total`}
                    role="list"
                    style={CHIP_LIST_STYLE}
                  >
                    {visibleFilters.map((field) => (
                      <li
                        key={`${field.dimension}-${field.label}`}
                        style={CHIP_STYLE}
                        title={field.required ? `${field.label} — required` : field.label}
                      >
                        {field.label}
                        {field.required ? ' *' : ''}
                      </li>
                    ))}
                    {hiddenCount > 0 && (
                      <li style={CHIP_STYLE} title={allFilterLabels}>
                        +{hiddenCount} more
                      </li>
                    )}
                  </ul>
                  {/* Overflow chips stay out of the visual clamp but inside the
                      accessibility tree, so AT still hears the whole filter set. */}
                  {hiddenCount > 0 && (
                    <span style={VISUALLY_HIDDEN}>All default filters: {allFilterLabels}</span>
                  )}
                </>
              )}
            </dd>
          </div>

          <div style={SUMMARY_ROW_STYLE}>
            <dt style={TERM_STYLE}>Formatting</dt>
            <dd style={VALUE_STYLE}>{summarizeFormatting(template.formatting)}</dd>
          </div>
        </dl>

        <footer style={FOOTER_STYLE}>
          <span
            style={{ ...BADGE_BASE_STYLE, ...BADGE_TONE_STYLE[schedule.tone] }}
            title={schedule.tooltip}
          >
            {SCHEDULE_ICONS[schedule.tone]}
            <span style={BADGE_LABEL_STYLE}>{schedule.label}</span>
          </span>
          <span style={VERSION_STYLE}>
            <span style={VISUALLY_HIDDEN}>Version </span>
            <span aria-hidden="true">v</span>
            {template.version_no}
          </span>
        </footer>

        <div style={ACTIONS_STYLE}>
          <Button
            aria-describedby={useHintId}
            disabled={busy === 'use'}
            loading={busy === 'use'}
            onClick={() => onUse(template)}
            style={PRIMARY_BUTTON_STYLE}
            variant="primary"
          >
            Use this template
          </Button>
          {editable && (
            <Button
              disabled={busy === 'edit'}
              loading={busy === 'edit'}
              onClick={() => onEdit(template)}
              variant="ghost"
            >
              Edit
            </Button>
          )}
        </div>

        <p id={useHintId} style={VISUALLY_HIDDEN}>
          Opens the generation form with this template&apos;s defaults applied. Nothing is
          submitted from this card.
        </p>
      </article>
    </li>
  );
});

export default TemplateCard;
