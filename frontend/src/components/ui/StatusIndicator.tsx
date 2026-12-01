import type { CSSProperties } from 'react';

import { formatRelativeUTC } from '@/utils/dates';

export type DataFreshness = 'fresh' | 'stale' | 'unknown';

export interface StatusIndicatorProps {
  freshness: DataFreshness;
  age?: string | null;
  degraded?: boolean;
  className?: string;
}

const MAX_AGE_LENGTH = 64;
const ISO_TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
const NULL_SENTINEL = '\u2014';

interface IconProps {
  className?: string;
}

function CheckCircleIcon({ className }: IconProps) {
  return (
    <svg
      className={className}
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12.5l2.5 2.5L16 9" />
    </svg>
  );
}

function WarningTriangleIcon({ className }: IconProps) {
  return (
    <svg
      className={className}
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M12 4L2.8 20h18.4L12 4z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.5h.01" />
    </svg>
  );
}

function QuestionCircleIcon({ className }: IconProps) {
  return (
    <svg
      className={className}
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M9.6 9.3a2.5 2.5 0 114.6 1.7c-.9.8-1.7 1.2-2.1 2.2" />
      <path d="M12 17h.01" />
    </svg>
  );
}

function SystemWarnIcon({ className }: IconProps) {
  return (
    <svg
      className={className}
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <rect x="3.5" y="4.5" width="17" height="6.5" rx="1.5" />
      <rect x="3.5" y="13" width="17" height="6.5" rx="1.5" />
      <path d="M7 7.75h.01M7 16.25h.01" />
    </svg>
  );
}

const GROUP_STYLE: CSSProperties = {
  display: 'inline-flex',
  alignItems: 'center',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  maxWidth: '100%',
  minHeight: '28px',
};

const BASE_INDICATOR_STYLE: CSSProperties = {
  display: 'inline-flex',
  alignItems: 'center',
  gap: 'var(--space-1, 4px)',
  padding: 'var(--space-1, 4px) var(--space-2, 8px)',
  borderRadius: 'var(--radius-full, 9999px)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 500,
  lineHeight: 1.25,
  borderLeft: '2px solid transparent',
  maxWidth: '100%',
};

const TONE_STYLES: Record<DataFreshness | 'degraded', CSSProperties> = {
  fresh: {
    ...BASE_INDICATOR_STYLE,
    background: 'var(--status-fresh-bg, rgba(16, 185, 129, 0.08))',
    color: 'var(--status-fresh-text, #047857)',
    borderLeftColor: 'var(--status-fresh-accent, #059669)',
  },
  stale: {
    ...BASE_INDICATOR_STYLE,
    background: 'var(--status-stale-bg, rgba(245, 158, 11, 0.08))',
    color: 'var(--status-stale-text, #92400E)',
    borderLeftColor: 'var(--status-stale-accent, #D97706)',
  },
  unknown: {
    ...BASE_INDICATOR_STYLE,
    background: 'var(--status-unknown-bg, rgba(107, 114, 128, 0.08))',
    color: 'var(--status-unknown-text, #374151)',
    borderLeftColor: 'var(--status-unknown-accent, #6B7280)',
  },
  degraded: {
    ...BASE_INDICATOR_STYLE,
    background: 'var(--status-degraded-bg, rgba(245, 158, 11, 0.08))',
    color: 'var(--status-degraded-text, #92400E)',
    borderLeftColor: 'var(--status-degraded-accent, #D97706)',
  },
};

const LABEL_STYLE: CSSProperties = {
  whiteSpace: 'nowrap',
};

const DETAIL_STYLE: CSSProperties = {
  fontSize: 'var(--text-xs, 12px)',
  maxWidth: '32ch',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

const FRESHNESS_LABELS: Record<DataFreshness, string> = {
  fresh: 'Data current',
  stale: 'Stale data',
  unknown: 'Freshness unknown',
};

const DEGRADED_LABEL = 'System degraded \u2014 retry available';

function toDisplayAge(age: string): string {
  if (!ISO_TIMESTAMP_PATTERN.test(age)) {
    return age;
  }
  const relative = formatRelativeUTC(age);
  // Sentinel means the ISO shape was recognised but unparseable; render the
  // original text rather than an em-dash that reads as a missing value.
  return relative === NULL_SENTINEL ? age : relative;
}

/**
 * Non-interactive data-provenance badge: maps freshness (plus an optional
 * degraded-service flag) to an icon + text + humanized age pair. Informational
 * only - it renders no controls and introduces no tab stops; the remedy
 * ("regenerate") is a call to action owned by the hosting page.
 */
export function StatusIndicator({ freshness, age, degraded, className }: StatusIndicatorProps) {
  const ageProvided = age !== null && age !== undefined;
  const safeAge =
    typeof age === 'string' && age.trim().length > 0 && age.length <= MAX_AGE_LENGTH
      ? age.trim()
      : null;

  // Age supplied but unusable (non-string, empty, oversized) says less about
  // the data than an explicit 'unknown'; never render raw malformed input.
  const effectiveFreshness: DataFreshness =
    ageProvided && safeAge === null ? 'unknown' : freshness;

  const displayAge = safeAge === null ? null : toDisplayAge(safeAge);

  let detailText: string | null = null;
  let titleText: string | null = null;
  if (effectiveFreshness === 'fresh') {
    detailText = displayAge === null ? null : `Updated ${displayAge}`;
  } else if (effectiveFreshness === 'stale') {
    detailText =
      displayAge === null
        ? 'Regenerate to refresh'
        : `Source last refreshed ${displayAge}; regenerate to refresh`;
    titleText = detailText;
  } else {
    titleText = 'No freshness metadata available';
  }

  const groupClassName = `ui-status-indicator-group${className ? ` ${className}` : ''}`;
  const indicatorClassName = `ui-status-indicator ui-status-indicator--${effectiveFreshness}`;

  return (
    <span className={groupClassName} role="status" style={GROUP_STYLE}>
      <span
        className={indicatorClassName}
        style={TONE_STYLES[effectiveFreshness]}
        title={titleText ?? undefined}
      >
        <span className="ui-status-indicator__label" style={LABEL_STYLE}>
          {FRESHNESS_LABELS[effectiveFreshness]}
        </span>
        {detailText !== null && (
          <span className="ui-status-indicator__detail" style={DETAIL_STYLE} title={detailText}>
            {detailText}
          </span>
        )}
        {effectiveFreshness === 'fresh' ? (
          <CheckCircleIcon className="ui-status-indicator__icon" />
        ) : effectiveFreshness === 'stale' ? (
          <WarningTriangleIcon className="ui-status-indicator__icon" />
        ) : (
          <QuestionCircleIcon className="ui-status-indicator__icon" />
        )}
      </span>
      {degraded === true && (
        <span
          className="ui-status-indicator ui-status-indicator--degraded"
          style={TONE_STYLES.degraded}
          title="Upstream service degraded; retry or use cached data"
        >
          <span className="ui-status-indicator__label" style={LABEL_STYLE}>
            {DEGRADED_LABEL}
          </span>
          <SystemWarnIcon className="ui-status-indicator__icon" />
        </span>
      )}
    </span>
  );
}

export default StatusIndicator;
