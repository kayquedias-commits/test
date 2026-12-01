/**
 * Status/freshness badge atom: the single visual grammar for report lifecycle
 * state and data freshness across ReportHistory, ApprovalQueue, AuditTable,
 * SystemHealth, and TemplateCard. Pure presentational — icon + text are always
 * present so color never carries meaning alone (§6.1).
 */

import { memo } from 'react';
import type { ReactNode } from 'react';
import type { ApprovalState } from '@/types/report';

/**
 * Every state a badge can render: the lifecycle union from the API contract
 * plus freshness and queue markers. `'unknown'` is both a legitimate data
 * state and the defensive fallback for values this union hasn't caught up to.
 */
export type BadgeState = ApprovalState | 'stale' | 'fresh' | 'unknown' | 'export_queued';

/** Semantic tone. Mapped from state only — consumers never pass a tone directly. */
type Tone = 'neutral' | 'info' | 'success' | 'warning';

interface BadgeConfig {
  label: string;
  tone: Tone;
  icon: ReactNode;
  /** Optional hover context explaining *why*. Static copy; never report data. */
  description?: string;
}

/** Stroke-only decorative icon shell; the label span carries the accessible name. */
function BadgeIcon({ children }: { children: ReactNode }) {
  return (
    <svg
      className="ui-badge__icon"
      viewBox="0 0 24 24"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

/**
 * State → { label, tone, icon } — the one place icon/label/color are decided.
 * Tone modifier classes must resolve to label-on-background pairs ≥ 4.5:1 at
 * 12px (neutral #f1f5f9/#475569, info #dbeafe/#1e40af, success #dcfce7/#166534,
 * warning #fef3c7/#92400e; dark variants in tokens.css).
 */
const BADGE_CONFIG = {
  draft: {
    label: 'Draft',
    tone: 'neutral',
    icon: (
      <BadgeIcon>
        <path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z" />
      </BadgeIcon>
    ),
  },
  pending_review: {
    label: 'Pending Review',
    tone: 'info',
    icon: (
      <BadgeIcon>
        <circle cx="12" cy="12" r="10" />
        <polyline points="12 6 12 12 16 14" />
      </BadgeIcon>
    ),
  },
  approved: {
    label: 'Approved',
    tone: 'success',
    icon: (
      <BadgeIcon>
        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
        <polyline points="22 4 12 14.01 9 11.01" />
      </BadgeIcon>
    ),
  },
  revision_required: {
    label: 'Revision Required',
    tone: 'warning',
    icon: (
      <BadgeIcon>
        <polyline points="1 4 1 10 7 10" />
        <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
      </BadgeIcon>
    ),
  },
  archived: {
    label: 'Archived',
    tone: 'neutral',
    icon: (
      <BadgeIcon>
        <rect x="2" y="3" width="20" height="5" rx="1" />
        <path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8" />
        <path d="M10 12h4" />
      </BadgeIcon>
    ),
  },
  stale: {
    label: 'Stale data',
    tone: 'warning',
    icon: (
      <BadgeIcon>
        <circle cx="12" cy="12" r="10" />
        <path d="M12 7v4" />
        <path d="M12 15h.01" />
      </BadgeIcon>
    ),
    description: 'Data may be older than the configured freshness threshold',
  },
  fresh: {
    label: 'Fresh',
    tone: 'success',
    icon: (
      <BadgeIcon>
        <polyline points="20 6 9 17 4 12" />
      </BadgeIcon>
    ),
    description: 'Data reflects the latest source snapshot',
  },
  unknown: {
    label: 'Unknown',
    tone: 'neutral',
    icon: (
      <BadgeIcon>
        <circle cx="12" cy="12" r="10" />
        <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
        <path d="M12 17h.01" />
      </BadgeIcon>
    ),
  },
  export_queued: {
    label: 'Export queued',
    tone: 'info',
    icon: (
      <BadgeIcon>
        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
        <polyline points="7 10 12 15 17 10" />
        <line x1="12" y1="15" x2="12" y2="3" />
      </BadgeIcon>
    ),
  },
} satisfies Record<BadgeState, BadgeConfig>;

export interface BadgeProps {
  state: BadgeState;
  /** `sm` for dense table rows (AuditTable), `md` for headers and cards. */
  size?: 'sm' | 'md';
  /** Layout only — spacing/position by the parent. Tone is never overridable. */
  className?: string;
}

/**
 * Non-interactive status chip: `<span>` root, no role, no tabindex, no
 * handlers. Memoized for virtualized tables where hundreds re-render on scroll.
 */
export const Badge = memo(function Badge({ state, size = 'md', className }: BadgeProps) {
  // The backend enum may gain members before this union does; anything
  // unrecognised renders the neutral "Unknown" chip, never a blank cell.
  const config: BadgeConfig =
    (BADGE_CONFIG as Record<string, BadgeConfig | undefined>)[state as string] ??
    BADGE_CONFIG.unknown;
  const safeSize = size === 'sm' ? 'sm' : 'md';
  const classes = ['ui-badge', `ui-badge--${config.tone}`, `ui-badge--${safeSize}`, className]
    .filter(Boolean)
    .join(' ');

  return (
    <span className={classes} title={config.description}>
      {config.icon}
      <span className="ui-badge__label">{config.label}</span>
    </span>
  );
});

export default Badge;
