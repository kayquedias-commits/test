/**
 * Approver review workspace (route `/approval/:reportId`) — workflow §4.2:
 * open → annotate → approve or reject with feedback, in one screen.
 *
 * Composition follows the report viewer deliberately: the same
 * `ReportTable` / `ColumnVisibilityMenu` / `ReportFooter` / lazy `ChartPanel`
 * surfaces, driven by the same `useReport` + `useReportSectionPage` contract,
 * so the Approver reads byte-identical rendering to the Analyst who generated
 * it (consistency heuristic — no parallel table implementation to drift).
 *
 * Layout (§6.2): CSS Grid canvas + right annotation panel; the column
 * templates resolve through `--approval-detail-grid` / `--approval-detail-diff-grid`,
 * so the global `approval-detail*` stylesheet can collapse them to one column
 * at tablet/mobile widths, where the decision bar re-pins to the thumb zone.
 *
 * Lifecycle is shown as a stepper (Goal Gradient) built only from
 * `APPROVAL_STATE_LABELS`; re-generation cycles are compared through a
 * `?compare={versionId}` deep link and a row-key-aligned section diff — rows
 * are matched on `ReportRow.id` and compared as canonical cell strings, so the
 * browser performs no financial arithmetic (Tesler's Law: the diff work belongs
 * to the cursor-paged section queries).
 *
 * @security Permission is a server decision: nothing here reads or asserts a
 * role, and the approve/reject POSTs (with their auth, idempotency and CSRF
 * surface) stay inside `useApproval` — this file only opens a confirmation
 * dialog, so no state change is reachable by a GET or a stray keystroke
 * (CWE-352). Every API-sourced string (entity name, period label, section
 * titles, account labels, cell values, diff payloads) reaches the DOM as a JSX
 * text node; there is no `dangerouslySetInnerHTML`/`innerHTML` path (CWE-79).
 * `reportId` and `?compare` are matched against an opaque-id allowlist before
 * any query, so a tampered parameter cannot probe report existence. Diff
 * styling comes from closed-set class names and static style constants — never
 * a colour or selector derived from server data. No financial figure, entity
 * name, or period label is placed in a URL, `document.title`, `href`, or
 * `data-*` (§6.10); failure copy is hardcoded, never a server `detail` body.
 * The A/R shortcut listener is suppressed while typing and detached on unmount.
 */

import { lazy, Suspense, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';

import { useAnnotations } from '@/api/hooks/useApproval';
import { useReport, useReportSectionPage } from '@/api/hooks/useReportQuery';
import { AsideMetadata } from '@/components/layout/AsideMetadata';
import Breadcrumbs from '@/components/layout/Breadcrumbs';
import ErrorBoundary from '@/components/ui/ErrorBoundary';
import { APPROVAL_STATE_LABELS, ProgressStepper } from '@/components/ui/ProgressStepper';
import type { Step } from '@/components/ui/ProgressStepper';
import type {
  ApprovalState,
  DataSection,
  PrecisionMode,
  PresentationHints,
  ReportColumn,
  ReportMetadata,
  ReportRow,
  TypedCell,
} from '@/types/report';
import { captureActiveElement, returnFocus } from '@/utils/a11y';

import AnnotationThread from './AnnotationThread';
import ApproveDialog from './ApproveDialog';
import RejectDialog from './RejectDialog';
import ColumnVisibilityMenu from '../report-viewer/ColumnVisibilityMenu';
import ReportTable from '../report-viewer/ReportTable';
import type { SortState } from '../report-viewer/ReportTable';
import { ReportFooter } from '../report-viewer/ReportFooter';

/** Chart code-split per §6.6; its failure domain is the sibling boundary below. */
const ChartPanel = lazy(() => import('../report-viewer/charts/ChartPanel'));

/** Same opaque-id shape the api and query layers enforce; an invalid id never fetches. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** Post-approval states: the artifact is sealed, so the decision surface is gone. */
const SEALED_STATES: readonly ApprovalState[] = ['approved', 'archived'];

/** Closed set of wire lifecycle values; anything else is treated as unknown. */
const LIFECYCLE_STATES: readonly ApprovalState[] = [
  'draft',
  'pending_review',
  'approved',
  'revision_required',
  'archived',
];

const ROW_HEIGHT = 44;
const SKELETON_ROWS = 12;
const CHART_MIN_HEIGHT = 360;
/** Miller's Law budget for the lineage strip; older versions stay one step away. */
const MAX_LINEAGE_NODES = 5;
/** Diff rows revealed per press — a button, never spinner-less infinite scroll. */
const DIFF_REVEAL_STEP = 25;

type PageSize = 25 | 50 | 100;
type ViewMode = 'table' | 'chart';
type Decision = 'approve' | 'reject';

/** Hardcoded copy only: a server `detail`/`message` body is never rendered (§6.4 #9). */
const COPY = {
  rateLimited: 'System processing peak load — actions are queued. No input is lost.',
  sessionExpired:
    'Your session expired before this review could be loaded. Sign in again; you return to this same review afterwards.',
  forbidden: "This report isn't in your authorized scope, or it has left the review queue.",
  invalidId: 'This review link is not valid, so nothing was loaded.',
  invalidAside: 'Annotations and metadata appear once a valid report is opened.',
  generic: 'The report could not be loaded.',
  degraded: 'The report service is busy. Try again in a moment.',
  emptySections: 'This artifact contains no data sections to review.',
  compareUnavailable: "That version isn't available in your access scope.",
  compareHint: 'Select the previous version above to see what changed between cycles.',
  noPriorVersion: 'This is the first version on its lineage — nothing to compare yet.',
  comparingCaption: 'Both columns list the same rows, aligned by account key.',
  noDiff: 'No row-level differences were found between these versions.',
  sealedNote: 'Approved and sealed. The annotation thread is a read-only audit record.',
  draftNote: 'Not yet submitted for review. Approval is available once it reaches Pending Review.',
  revisionNote: 'A revised version is being regenerated with the feedback that was sent.',
  staleChip: 'Cached data — may not reflect the newest source snapshot.',
  approvedAnnounce: 'Report approved and sealed.',
  loadingCompare: 'Loading the version to compare…',
  loadMoreRows: 'Load more rows',
  loadingRows: 'Loading rows…',
  showMoreDiff: 'Show more changed rows',
} as const;

/** First-visit shortcut banner; a boolean flag only — no report data in storage. */
const SHORTCUT_DISMISS_KEY = 'approval-detail.shortcuts.dismissed';

const CRUMBS = [
  { label: 'Home', to: '/' },
  { label: 'Approval', to: '/approval' },
  { label: 'Review' },
];

/** Same display defaults the chart host falls back to, so the surfaces can't disagree. */
const FALLBACK_PRECISION: PrecisionMode = Object.freeze({
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
});

/**
 * Diff tags carry a glyph AND a word (SC 1.4.1); the tint is supplementary.
 * Closed records throughout, so no server value can select a class or a colour.
 */
type RowChange = 'added' | 'changed' | 'removed' | 'unchanged';
type DiffKind = Exclude<RowChange, 'unchanged'>;

const DIFF_TAGS: Record<DiffKind, { label: string; path: string }> = {
  added: { label: 'Added', path: 'M12 5v14M5 12h14' },
  changed: { label: 'Changed', path: 'M4 20 20 4M14 4h6v6' },
  removed: { label: 'Removed', path: 'M6 6l12 12M18 6 6 18' },
};

const DIFF_TAG_BASE: CSSProperties = {
  alignItems: 'center',
  border: '1px solid',
  borderRadius: 'var(--radius-full, 9999px)',
  display: 'inline-flex',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  gap: 'var(--space-1, 4px)',
  lineHeight: 1.25,
  padding: '2px var(--space-2, 8px)',
  whiteSpace: 'nowrap',
};

const DIFF_TINT: Record<DiffKind, CSSProperties> = {
  added: {
    background: 'rgba(22, 163, 74, 0.08)',
    borderColor: 'var(--color-success, #16a34a)',
    color: 'var(--color-success-ink, #14532d)',
  },
  changed: {
    background: 'rgba(217, 119, 6, 0.08)',
    borderColor: 'var(--color-warning, #d97706)',
    color: 'var(--color-warning-ink, #7c2d12)',
  },
  removed: {
    background: 'rgba(220, 38, 38, 0.08)',
    borderColor: 'var(--color-danger, #dc2626)',
    color: 'var(--color-danger-ink, #7f1d1d)',
  },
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

const SHELL_STYLE: CSSProperties = {
  columnGap: 'var(--space-6, 24px)',
  display: 'grid',
  gridTemplateColumns: 'var(--approval-detail-grid, minmax(0, 1fr) minmax(300px, 360px))',
  marginInline: 'auto',
  maxWidth: 'var(--content-max-width, 1280px)',
  padding: 'var(--space-8, 32px)',
  rowGap: 'var(--space-6, 24px)',
};

const FULL_WIDTH: CSSProperties = { gridColumn: '1 / -1', minWidth: 0 };

const STACK: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  minWidth: 0,
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-text-default, #111827)',
  fontSize: 'var(--text-2xl, 24px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const VERSION_PILL_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #f3f4f6)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-text-secondary, #374151)',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  padding: 'var(--space-1, 4px) var(--space-3, 12px)',
};

const HEADING_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
};

const SECTION_HEADING_STYLE: CSSProperties = {
  color: 'var(--color-text-default, #111827)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const CAPTION_STYLE: CSSProperties = {
  color: 'var(--color-text-muted, #6b7280)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: 'var(--line-length, 65ch)',
};

const TOOLBAR_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised, #ffffff)',
  border: '1px solid var(--color-border-subtle, #e5e7eb)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-sm)',
  boxSizing: 'border-box',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  justifyContent: 'space-between',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const TOOLBAR_GROUP_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
};

const SEGMENT_STYLE: CSSProperties = {
  border: '1px solid var(--color-border, #d1d5db)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'inline-flex',
  overflow: 'hidden',
};

const SEGMENT_BASE: CSSProperties = {
  background: 'var(--color-surface-sunken, #f3f4f6)',
  border: 'none',
  color: 'var(--color-text-secondary, #4b5563)',
  cursor: 'pointer',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  minHeight: '44px',
  minWidth: '44px',
  padding: '0 var(--space-4, 16px)',
  transition:
    'background-color var(--transition-fast, 150ms ease-out), color var(--transition-fast, 150ms ease-out)',
};

// Active segment = fill + weight, so the mode is never signalled by colour alone.
const SEGMENT_ACTIVE: CSSProperties = {
  ...SEGMENT_BASE,
  background: 'var(--color-primary, #1a56db)',
  color: 'var(--color-text-inverse, #ffffff)',
  fontWeight: 'var(--font-semibold, 600)',
};

const BUTTON_BASE: CSSProperties = {
  alignItems: 'center',
  borderRadius: 'var(--radius-md, 8px)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-2, 8px)',
  justifyContent: 'center',
  minHeight: '44px',
  minWidth: '44px',
  padding: '0 var(--space-4, 16px)',
  transition:
    'background-color var(--transition-fast, 150ms ease-out), color var(--transition-fast, 150ms ease-out), opacity var(--transition-fast, 150ms ease-out)',
};

const SECONDARY_BUTTON_STYLE: CSSProperties = {
  ...BUTTON_BASE,
  background: 'transparent',
  border: '1px solid var(--color-border, #d1d5db)',
  color: 'var(--color-text-default, #111827)',
  fontWeight: 'var(--font-medium, 500)',
};

const GHOST_BUTTON_STYLE: CSSProperties = {
  ...BUTTON_BASE,
  background: 'transparent',
  border: '1px solid transparent',
  color: 'var(--color-text-secondary, #4b5563)',
  fontWeight: 'var(--font-medium, 500)',
};

// Von Restorff: Approve is the one solid-filled control in the decision zone.
// The stronger green keeps inverse text above the 4.5:1 body-text floor.
const APPROVE_BUTTON_STYLE: CSSProperties = {
  ...BUTTON_BASE,
  background: 'var(--color-success-strong, #15803d)',
  border: '1px solid var(--color-success-strong, #15803d)',
  color: 'var(--color-text-inverse, #ffffff)',
  fontWeight: 'var(--font-semibold, 600)',
  minHeight: '48px',
};

const REJECT_BUTTON_STYLE: CSSProperties = {
  ...SECONDARY_BUTTON_STYLE,
  borderColor: 'var(--color-danger, #dc2626)',
  color: 'var(--color-danger-ink, #7f1d1d)',
};

const DISABLED_STYLE: CSSProperties = { cursor: 'not-allowed', opacity: 0.6 };

const PANEL_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #ffffff)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-lg)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  padding: 'var(--space-4, 16px)',
};

const BANNER_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  background: 'var(--color-surface-warning, #fffbeb)',
  border: '1px solid var(--color-warning-border, #fcd34d)',
  borderLeft: '3px solid var(--color-warning, #f59e0b)',
  borderRadius: 'var(--radius-sm, 4px)',
  color: 'var(--color-warning-ink, #92400e)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const NOTE_STYLE: CSSProperties = {
  alignItems: 'center',
  border: '1px dashed var(--color-border, #d1d5db)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-text-muted, #6b7280)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-4, 16px)',
};

const STALE_CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--status-stale-bg, rgba(245, 158, 11, 0.08))',
  borderLeft: '2px solid var(--status-stale-accent, #d97706)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--status-stale-text, #92400e)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-1, 4px) var(--space-3, 12px)',
};

const SKELETON_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #f3f4f6)',
  borderRadius: 'var(--radius-sm, 4px)',
};

const LINEAGE_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  overflowX: 'auto',
  rowGap: 'var(--space-3, 12px)',
};

const CHIP_BASE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface, #ffffff)',
  border: '1px solid var(--color-border, #d1d5db)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-text-default, #111827)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  gap: 'var(--space-2, 8px)',
  minHeight: '44px',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  whiteSpace: 'nowrap',
};

const CHIP_SELECTED_STYLE: CSSProperties = {
  ...CHIP_BASE,
  background: 'var(--color-primary-050, #eff6ff)',
  borderColor: 'var(--color-primary, #1a56db)',
  boxShadow: 'var(--shadow-sm)',
};

const CHIP_STATIC_STYLE: CSSProperties = {
  ...CHIP_BASE,
  background: 'var(--color-surface-sunken, #f3f4f6)',
  cursor: 'default',
};

const DIFF_GRID_STYLE: CSSProperties = {
  columnGap: 'var(--space-4, 16px)',
  display: 'grid',
  gridTemplateColumns: 'var(--approval-detail-diff-grid, minmax(0, 1fr) minmax(0, 1fr))',
  rowGap: 'var(--space-4, 16px)',
};

const DIFF_TABLE_STYLE: CSSProperties = { borderCollapse: 'collapse', width: '100%' };

const DIFF_TH_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #ffffff)',
  borderBottom: '1px solid var(--color-border, #d1d5db)',
  color: 'var(--color-text-secondary, #374151)',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-2, 8px)',
  textAlign: 'start',
  verticalAlign: 'bottom',
};

const DIFF_TD_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border-subtle, #e5e7eb)',
  color: 'var(--color-text-default, #111827)',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  overflowWrap: 'anywhere',
  padding: 'var(--space-2, 8px)',
  textAlign: 'start',
  verticalAlign: 'top',
};

const SELECT_STYLE: CSSProperties = {
  background: 'var(--color-surface, #ffffff)',
  border: '1px solid var(--color-border, #d1d5db)',
  borderRadius: 'var(--radius-sm, 4px)',
  color: 'var(--color-text-default, #111827)',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  minHeight: '44px',
  padding: '0 var(--space-3, 12px)',
};

const STATE_PANEL_STYLE: CSSProperties = {
  border: '1px solid var(--color-border-subtle, #e5e7eb)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-6, 24px)',
};

const LINK_STYLE: CSSProperties = {
  color: 'var(--color-primary, #1a56db)',
  textDecoration: 'underline',
  textUnderlineOffset: '2px',
};

const INFO_PATH = 'M12 8h.01M11 12h1v5h1M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z';
const LOCK_PATH =
  'M7 10V8a5 5 0 0 1 10 0v2M5.5 10h13a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H5.5a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z';
const CHECK_PATH = 'M4.5 12.5 9.5 17.5 19.5 6.5';
const ARROW_PATH = 'M5 12h14M13 6l6 6-6 6';

/** 16px line icon, always paired with adjacent visible text. */
function Icon({ path, size = 16 }: { path: string; size?: number }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={size}
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      viewBox="0 0 24 24"
      width={size}
    >
      <path d={path} />
    </svg>
  );
}

/**
 * Lifecycle steps in accounting-cycle language, never raw enum values. The
 * terminal step is `Approved` or `Revision Required`, so the cycle in progress
 * reads at a glance (Goal Gradient).
 */
function lifecycleStepsFor(state: ApprovalState | undefined): { steps: Step[]; current: number } {
  const generated: Step = { id: 'generated', label: APPROVAL_STATE_LABELS.draft };
  const pending: Step = { id: 'pending', label: APPROVAL_STATE_LABELS.pending_review };
  const approved: Step = { id: 'approved', label: APPROVAL_STATE_LABELS.approved };

  switch (state) {
    case 'approved':
    case 'archived':
      return { steps: [generated, pending, approved], current: 2 };
    case 'revision_required':
      return {
        steps: [generated, pending, { id: 'revision', label: APPROVAL_STATE_LABELS.revision_required }],
        current: 2,
      };
    case 'pending_review':
      return { steps: [generated, pending, approved], current: 1 };
    default:
      return { steps: [generated, pending, approved], current: 0 };
  }
}

function isOpaqueId(value: unknown): value is string {
  return typeof value === 'string' && OPAQUE_ID_PATTERN.test(value);
}

function isApprovalState(value: unknown): value is ApprovalState {
  return typeof value === 'string' && (LIFECYCLE_STATES as readonly string[]).includes(value);
}

/**
 * Structural read of the version-metadata fields this page renders. Server
 * objects are consumed only through this gate, so an unexpected payload yields
 * `null` (and the unavailable state) rather than a half-populated review.
 */
function asMetadata(value: unknown): ReportMetadata | null {
  if (typeof value !== 'object' || value === null) return null;
  const source = value as Record<string, unknown>;
  if (!isApprovalState(source.lifecycle_state)) return null;
  if (typeof source.version_no !== 'number' || !Number.isFinite(source.version_no)) return null;
  return value as ReportMetadata;
}

function asSections(value: unknown): DataSection[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (section): section is DataSection =>
      typeof section === 'object' &&
      section !== null &&
      typeof (section as DataSection).id === 'string' &&
      Array.isArray((section as DataSection).rows),
  );
}

interface ArtifactEnvelope {
  metadata?: unknown;
  report?: unknown;
  data?: unknown;
  report_metadata?: unknown;
  data_sections?: unknown;
  sections?: unknown;
  presentation_hints?: unknown;
  presentationHints?: unknown;
}

/**
 * Resolves a query result into `{ metadata, sections, hints }`, accepting
 * either a shaped envelope or a raw retrieval response. Version-tolerant on
 * purpose: an unrecognized payload resolves to `null` and renders the
 * unavailable state instead of a partially rendered artifact.
 */
function resolveArtifact(result: unknown): {
  metadata: ReportMetadata;
  sections: DataSection[];
  hints: PresentationHints | undefined;
} | null {
  if (typeof result !== 'object' || result === null) return null;
  const envelope = result as ArtifactEnvelope;
  const candidates: ArtifactEnvelope[] = [envelope];
  if (typeof envelope.data === 'object' && envelope.data !== null) {
    candidates.push(envelope.data as ArtifactEnvelope);
  }
  if (typeof envelope.report === 'object' && envelope.report !== null) {
    candidates.push(envelope.report as ArtifactEnvelope);
  }

  for (const candidate of candidates) {
    const metadata = asMetadata(candidate.metadata ?? candidate.report_metadata);
    if (metadata === null) continue;
    return {
      metadata,
      sections: asSections(candidate.sections ?? candidate.data_sections),
      hints: (candidate.presentationHints ?? candidate.presentation_hints) as PresentationHints | undefined,
    };
  }
  return null;
}

/**
 * Derived query-state flags, read defensively so a widened hook surface can
 * only ever under-report: an absent flag renders no banner, and never presents
 * cached data as fresh by inventing a value.
 */
interface QuerySurface {
  data?: unknown;
  isStale?: boolean;
  isFetching?: boolean;
  isFetchingNextPage?: boolean;
  isLoading?: boolean;
  isPending?: boolean;
  isError?: boolean;
  isEmpty?: boolean;
  isDegraded?: boolean;
  isRateLimited?: boolean;
  isAuthExpired?: boolean;
  isForbidden?: boolean;
  retryAfterSeconds?: number;
  nextCursor?: string | null;
  refetch?: () => unknown;
}

function asSurface(result: unknown): QuerySurface {
  return (typeof result === 'object' && result !== null ? result : {}) as QuerySurface;
}

/** Missing cell keeps the em-dash sentinel — never a silent blank, never a zero. */
function cellText(cell: TypedCell | undefined): string {
  if (cell === undefined || cell === null) return '—';
  const value = cell.value;
  if (value === null || value === undefined || value === '') return '—';
  return typeof value === 'string' ? value : String(value);
}

interface DiffEntry {
  key: string;
  change: RowChange;
  current?: ReportRow;
  previous?: ReportRow;
}

/**
 * Aligns two versions of one section on `ReportRow.id` only. A shared key is
 * `changed` when at least one commonly-present column differs as a canonical
 * string; no amount, sign, or rounding is computed here (Tesler's Law).
 */
function alignSections(currentRows: ReportRow[], previousRows: ReportRow[]): DiffEntry[] {
  const previousByKey = new Map<string, ReportRow>();
  for (const row of previousRows) {
    if (isOpaqueId(row?.id)) previousByKey.set(row.id, row);
  }

  const comparedColumns = new Set<string>();
  for (const row of currentRows) {
    for (const columnId of Object.keys(row?.cells ?? {})) comparedColumns.add(columnId);
  }

  const entries: DiffEntry[] = [];
  const seen = new Set<string>();

  for (const row of currentRows) {
    if (!isOpaqueId(row?.id) || seen.has(row.id)) continue;
    seen.add(row.id);
    const peer = previousByKey.get(row.id);
    if (peer === undefined) {
      entries.push({ key: row.id, change: 'added', current: row });
      continue;
    }
    const changed = [...comparedColumns].some(
      (columnId) => cellText(row.cells?.[columnId]) !== cellText(peer.cells?.[columnId]),
    );
    entries.push({ key: row.id, change: changed ? 'changed' : 'unchanged', current: row, previous: peer });
  }

  for (const row of previousRows) {
    if (!isOpaqueId(row?.id) || seen.has(row.id)) continue;
    seen.add(row.id);
    entries.push({ key: row.id, change: 'removed', previous: row });
  }

  return entries;
}

/** Row label as text: account code and label, with the sentinel for absent parts. */
function rowLabel(row: ReportRow | undefined): string {
  if (row === undefined) return '—';
  const parts = [row.account_code, row.label].filter(
    (part): part is string => typeof part === 'string' && part.trim() !== '',
  );
  return parts.length > 0 ? parts.join(' — ') : row.id;
}

function DiffTag({ change }: { change: DiffKind }): ReactElement {
  const tag = DIFF_TAGS[change];
  return (
    <span
      className={`approval-detail__diff-tag approval-detail__diff-tag--${change}`}
      style={{ ...DIFF_TAG_BASE, ...DIFF_TINT[change] }}
    >
      <Icon path={tag.path} size={14} />
      {tag.label}
    </span>
  );
}

const NUMERIC_KINDS: ReadonlySet<string> = new Set(['currency', 'rate', 'integer']);

interface DiffPaneProps {
  caption: string;
  columns: ReportColumn[];
  entries: DiffEntry[];
  side: 'current' | 'previous';
  versionLabel: string;
}

/** One side of the key-aligned comparison; both panes receive the same entry order. */
function DiffPane({ caption, columns, entries, side, versionLabel }: DiffPaneProps): ReactElement {
  return (
    <div className="approval-detail__diff-pane" style={{ minWidth: 0, overflowX: 'auto' }}>
      <table className="approval-detail__diff-table" style={DIFF_TABLE_STYLE}>
        <caption style={{ ...CAPTION_STYLE, paddingBlock: 'var(--space-2, 8px)', textAlign: 'start' }}>
          {caption}
        </caption>
        <thead>
          <tr>
            <th scope="col" style={DIFF_TH_STYLE}>
              {`Change — ${versionLabel}`}
            </th>
            {columns.map((column) => (
              <th
                key={column.id}
                scope="col"
                style={{ ...DIFF_TH_STYLE, textAlign: NUMERIC_KINDS.has(column.kind) ? 'end' : 'start' }}
              >
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => {
            const row = side === 'current' ? entry.current : entry.previous;
            const absent = row === undefined;
            return (
              <tr
                className={`approval-detail__diff-row approval-detail__diff-row--${entry.change}`}
                key={entry.key}
              >
                <th scope="row" style={{ ...DIFF_TD_STYLE, fontWeight: 'var(--font-normal, 400)' }}>
                  {entry.change === 'unchanged' ? (
                    <span className="visually-hidden" style={VISUALLY_HIDDEN}>
                      Unchanged
                    </span>
                  ) : (
                    <DiffTag change={entry.change} />
                  )}
                  <span style={{ display: 'block', fontWeight: 'var(--font-medium, 500)' }}>
                    {rowLabel(row)}
                  </span>
                  {absent ? (
                    <span style={{ ...CAPTION_STYLE, display: 'block' }}>
                      {side === 'current' ? 'Not in this version' : 'No longer present'}
                    </span>
                  ) : null}
                </th>
                {columns.map((column) => (
                  <td
                    key={column.id}
                    style={{ ...DIFF_TD_STYLE, textAlign: NUMERIC_KINDS.has(column.kind) ? 'end' : 'start' }}
                  >
                    {absent ? '—' : cellText(row.cells?.[column.id])}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

interface SkeletonBlockProps {
  height: number;
  label: string;
  rows?: number;
}

/** Reserves the real row rhythm so the settled render cannot shift layout. */
function SkeletonBlock({ height, label, rows = SKELETON_ROWS }: SkeletonBlockProps): ReactElement {
  return (
    <div aria-hidden="true" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2, 8px)' }}>
      {Array.from({ length: rows }, (_, index) => (
        <div
          className="approval-detail__skeleton-row"
          key={index}
          style={{ ...SKELETON_STYLE, height: Math.max(height, ROW_HEIGHT), opacity: 0.55 + index * 0.02 }}
        />
      ))}
      <p className="visually-hidden" style={VISUALLY_HIDDEN}>
        {label}
      </p>
    </div>
  );
}

/** Diff-pane columns, falling back to the current section's set when absent. */
function diffColumnsOf(section: DataSection | undefined, fallback: ReportColumn[] = []): ReportColumn[] {
  if (section !== undefined && Array.isArray(section.columns) && section.columns.length > 0) {
    return section.columns;
  }
  return fallback;
}

/**
 * Review workspace for one report version: lifecycle stepper, the viewer's own
 * consumption surfaces, the annotation thread, the version-comparison diff,
 * and the approve / reject decision gated behind its confirmation dialogs.
 */
export function ApprovalDetailPage(): ReactElement {
  const { reportId } = useParams<{ reportId: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const uid = useId();

  const safeId = typeof reportId === 'string' ? reportId : '';
  const idValid = isOpaqueId(safeId);

  const rawCompare = searchParams.get('compare');
  const compareRequested = typeof rawCompare === 'string' && rawCompare !== '';
  const compareValid = compareRequested && isOpaqueId(rawCompare) && rawCompare !== safeId;
  const compareId = compareValid ? (rawCompare as string) : null;
  const compareRejected = compareRequested && !compareValid;

  const mainRef = useRef<HTMLElement | null>(null);

  const [viewMode, setViewMode] = useState<ViewMode>('table');
  const [pageSize, setPageSize] = useState<PageSize>(25);
  const [cursor, setCursor] = useState<string | null>(null);
  const [diffLimit, setDiffLimit] = useState(DIFF_REVEAL_STEP);
  const [compareSectionIndex, setCompareSectionIndex] = useState(0);
  const [lineage, setLineage] = useState<Array<{ id: string; versionNo: number; stateLabel: string }>>([]);
  const [announcement, setAnnouncement] = useState('');
  const [decision, setDecision] = useState<Decision | null>(null);
  // Held in state, not a ref: it is handed to the dialog as a prop, so a ref
  // read during render could pass a stale (or already detached) trigger.
  const [decisionTrigger, setDecisionTrigger] = useState<HTMLElement | null>(null);
  const [showWalkthrough, setShowWalkthrough] = useState(false);
  const [sort, setSort] = useState<SortState>({ columnKey: '', direction: 'none' });

  const pageSurface = asSurface(useReport(idValid ? safeId : undefined));
  const compareSurface = asSurface(useReport(compareId ?? undefined));
  const annotationsSurface = asSurface(useAnnotations(safeId));

  const resolved = useMemo(() => resolveArtifact(pageSurface.data), [pageSurface.data]);
  const comparedResolved = useMemo(() => resolveArtifact(compareSurface.data), [compareSurface.data]);

  const metadata = resolved?.metadata;
  const sections = resolved?.sections ?? [];
  const hints = resolved?.hints;
  const state = metadata?.lifecycle_state;
  const sealed = state !== undefined && SEALED_STATES.includes(state);
  const canDecide = state === 'pending_review' && !sealed;
  const stateLabel = state !== undefined ? APPROVAL_STATE_LABELS[state] : undefined;

  const activeSectionId = sections[0]?.id;
  const pageQuery = asSurface(useReportSectionPage(idValid ? safeId : undefined, activeSectionId, cursor));

  const annotationTotal = Array.isArray(annotationsSurface.data)
    ? (annotationsSurface.data as unknown[]).length
    : undefined;

  const { steps: lifecycleSteps, current: lifecycleCurrent } = lifecycleStepsFor(state);

  const ownPreviousId = metadata?.previous_version_id;
  const hasPriorVersion = isOpaqueId(ownPreviousId);

  // A new artifact is a new review: paging, diff window and lineage trail reset.
  useEffect(() => {
    setCursor(null);
    setDiffLimit(DIFF_REVEAL_STEP);
    setCompareSectionIndex(0);
    setLineage([]);
  }, [safeId]);

  // First visit explains the shortcuts in context, then stays dismissed.
  useEffect(() => {
    try {
      setShowWalkthrough(window.sessionStorage.getItem(SHORTCUT_DISMISS_KEY) !== 'true');
    } catch {
      // Storage unavailable (private mode): the banner simply stays available.
    }
  }, []);

  const dismissWalkthrough = useCallback((): void => {
    setShowWalkthrough(false);
    try {
      window.sessionStorage.setItem(SHORTCUT_DISMISS_KEY, 'true');
    } catch {
      // Nothing to persist; the banner remains dismissable for this session.
    }
  }, []);

  const setCompare = useCallback(
    (versionId: string | null): void => {
      setDiffLimit(DIFF_REVEAL_STEP);
      setSearchParams((previous) => {
        const next = new URLSearchParams(previous);
        if (versionId === null) next.delete('compare');
        else next.set('compare', versionId);
        return next;
      });
    },
    [setSearchParams],
  );

  // The chain is walked one version at a time; each visited version joins the
  // strip, newest visited last, capped at the Miller's-Law budget.
  useEffect(() => {
    const comparedMetadata = comparedResolved?.metadata;
    if (compareId === null || comparedMetadata === undefined) return;
    const node = {
      id: compareId,
      versionNo: comparedMetadata.version_no,
      stateLabel: APPROVAL_STATE_LABELS[comparedMetadata.lifecycle_state],
    };
    setLineage((previous) => {
      const existing = previous.find((item) => item.id === node.id);
      if (
        existing !== undefined &&
        existing.versionNo === node.versionNo &&
        existing.stateLabel === node.stateLabel
      ) {
        return previous;
      }
      return [...previous.filter((item) => item.id !== node.id), node].slice(-MAX_LINEAGE_NODES);
    });
  }, [compareId, comparedResolved]);

  const openDecision = useCallback((next: Decision): void => {
    // Opening a confirmation dialog is the whole keystroke action: the POST
    // stays behind the dialog's own gate, so a stray key can never decide.
    setDecisionTrigger(captureActiveElement());
    setDecision(next);
  }, []);

  useEffect(() => {
    if (!canDecide) return undefined;

    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.ctrlKey || event.metaKey || event.altKey || event.isComposing) return;
      if (decision !== null) return;
      const target = event.target;
      // Suppressed while typing so annotation or feedback text can never drive
      // a lifecycle transition.
      if (
        target instanceof Element &&
        target.closest('input, textarea, [contenteditable], [role="textbox"], [inert]') !== null
      ) {
        return;
      }
      if (event.key === 'a' || event.key === 'A') {
        event.preventDefault();
        openDecision('approve');
      } else if (event.key === 'r' || event.key === 'R') {
        event.preventDefault();
        openDecision('reject');
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [canDecide, decision, openDecision]);

  // The trigger unmounts while the dialog is open under the sealed transition,
  // so focus falls back to the canvas landmark rather than onto <body>.
  const closeDecision = useCallback((): void => {
    setDecision(null);
    const target = decisionTrigger !== null && decisionTrigger.isConnected ? decisionTrigger : mainRef.current;
    returnFocus(target);
    setDecisionTrigger(null);
  }, [decisionTrigger]);

  const handleApproved = useCallback((): void => {
    setAnnouncement(COPY.approvedAnnounce);
  }, []);

  const handleRetry = useCallback((): void => {
    pageSurface.refetch?.();
  }, [pageSurface]);

  const handlePageSize = useCallback((size: PageSize): void => {
    setPageSize(size);
    setCursor(null);
  }, []);

  const handleSort = useCallback((columnKey: string): void => {
    setSort((previous) => {
      if (previous.columnKey !== columnKey) return { columnKey, direction: 'ascending' };
      if (previous.direction === 'ascending') return { columnKey, direction: 'descending' };
      if (previous.direction === 'descending') return { columnKey: '', direction: 'none' };
      return { columnKey, direction: 'ascending' };
    });
  }, []);

  const nextCursor = pageQuery.nextCursor;
  const handleLoadMore = useCallback((): void => {
    if (typeof nextCursor === 'string' && nextCursor !== '') setCursor(nextCursor);
  }, [nextCursor]);

  const compareSections = comparedResolved?.sections ?? [];
  const clampedCompareIndex = Math.min(
    Math.max(Math.trunc(compareSectionIndex) || 0, 0),
    Math.max(sections.length - 1, 0),
  );
  const currentDiffSection: DataSection | undefined = sections[clampedCompareIndex];
  // A re-generation reuses the same template ⇒ the same section order; panes
  // align positionally at section level and by row key inside each section.
  const previousDiffSection: DataSection | undefined = compareSections[clampedCompareIndex];
  const currentDiffColumns = diffColumnsOf(currentDiffSection);

  const diffEntries = useMemo(() => {
    if (compareId === null || currentDiffSection === undefined || previousDiffSection === undefined) return [];
    return alignSections(currentDiffSection.rows ?? [], previousDiffSection.rows ?? []);
  }, [compareId, currentDiffSection, previousDiffSection]);

  const changedEntries = useMemo(() => diffEntries.filter((entry) => entry.change !== 'unchanged'), [diffEntries]);
  const visibleDiffEntries = changedEntries.slice(0, diffLimit);
  const hasDiffTarget = compareId !== null;
  const compareResolving =
    Boolean(compareSurface.isPending) || Boolean(compareSurface.isLoading) || Boolean(compareSurface.isFetching);
  const diffUnavailable = hasDiffTarget && !compareResolving && comparedResolved === null;

  const comparedMetadata = comparedResolved?.metadata;
  // The next step back only appears once the compared version is known AND its
  // predecessor is neither the version under review nor the one already shown.
  const stepBackId = comparedMetadata?.previous_version_id;
  const canStepBack = isOpaqueId(stepBackId) && stepBackId !== compareId && stepBackId !== safeId;

  const isLoadingFirst = Boolean(pageSurface.isPending) || (Boolean(pageSurface.isLoading) && resolved === null);
  const isBusy = isLoadingFirst || Boolean(pageQuery.isFetching);
  const decisionInFlight = decision !== null;

  const boundaryResetKey = `${safeId}:${state ?? 'unknown'}`;
  const chartDirectives = hints?.chart_directives ?? [];

  const asideLabel =
    annotationTotal === undefined
      ? 'Annotations and approval actions'
      : `Annotations (${annotationTotal}) and approval actions`;

  return (
    <div className="approval-detail" style={SHELL_STYLE}>
      <a
        className="skip-link"
        href="#approval-canvas"
        style={{ ...FULL_WIDTH, color: 'var(--color-primary, #1a56db)', fontWeight: 'var(--font-medium, 500)' }}
      >
        Skip to report data
      </a>

      <div style={FULL_WIDTH}>
        <Breadcrumbs items={CRUMBS} />
      </div>

      <header style={{ ...FULL_WIDTH, ...STACK }}>
        <div style={HEADING_ROW_STYLE}>
          <h1 id="approval-title" style={TITLE_STYLE}>
            Report review
          </h1>
          {metadata !== undefined ? (
            <span className="approval-detail__version-pill" style={VERSION_PILL_STYLE}>
              {`Version ${metadata.version_no}`}
            </span>
          ) : null}
        </div>

        <ProgressStepper current={lifecycleCurrent} steps={lifecycleSteps} />

        <p aria-live="polite" className="approval-detail__status-line" role="status" style={VISUALLY_HIDDEN}>
          {stateLabel === undefined ? '' : `Report lifecycle: ${stateLabel}.`}
          {announcement === '' ? '' : ` ${announcement}`}
        </p>

        {canDecide && showWalkthrough ? (
          <div className="approval-detail__walkthrough" role="note" style={BANNER_STYLE}>
            <Icon path={INFO_PATH} />
            <span>
              Press A to open the approve confirmation, R for reject with feedback. Choose a version in the
              history strip to see what changed between cycles.
            </span>
            <button onClick={dismissWalkthrough} style={GHOST_BUTTON_STYLE} type="button">
              Got it
            </button>
          </div>
        ) : null}
      </header>

      <main
        aria-busy={isBusy || undefined}
        aria-labelledby="approval-title"
        className="approval-detail__canvas"
        id="approval-canvas"
        ref={mainRef}
        style={STACK}
        tabIndex={-1}
      >
        {pageSurface.isRateLimited ? (
          <div className="approval-detail__banner" role="status" style={BANNER_STYLE}>
            <Icon path={INFO_PATH} />
            <span>{COPY.rateLimited}</span>
            {typeof pageSurface.retryAfterSeconds === 'number' ? (
              <span>{`Retrying in about ${pageSurface.retryAfterSeconds}s`}</span>
            ) : null}
          </div>
        ) : null}

        {compareRejected ? (
          <div className="approval-detail__banner" role="status" style={BANNER_STYLE}>
            <Icon path={INFO_PATH} />
            <span>{COPY.compareUnavailable}</span>
            <button onClick={() => setCompare(null)} style={GHOST_BUTTON_STYLE} type="button">
              Clear comparison
            </button>
          </div>
        ) : null}

        {!idValid ? (
          <section aria-label="Invalid review link" style={STATE_PANEL_STYLE}>
            <p style={SECTION_HEADING_STYLE}>This review link is not valid</p>
            <p style={CAPTION_STYLE}>{COPY.invalidId}</p>
            <Link style={LINK_STYLE} to="/approval">
              Back to the review queue
            </Link>
          </section>
        ) : null}

        {idValid && isLoadingFirst ? (
          <div aria-busy="true" role="status">
            <SkeletonBlock height={ROW_HEIGHT} label="Loading the report under review" />
          </div>
        ) : null}

        {idValid && !isLoadingFirst && pageSurface.isAuthExpired ? (
          <section aria-label="Session expired" style={STATE_PANEL_STYLE}>
            <p style={SECTION_HEADING_STYLE}>Session expired</p>
            <p style={CAPTION_STYLE}>{COPY.sessionExpired}</p>
            <div style={TOOLBAR_GROUP_STYLE}>
              <button onClick={handleRetry} style={SECONDARY_BUTTON_STYLE} type="button">
                Try again
              </button>
              <Link style={LINK_STYLE} to="/approval">
                Back to the review queue
              </Link>
            </div>
          </section>
        ) : null}

        {idValid &&
        !isLoadingFirst &&
        !pageSurface.isAuthExpired &&
        resolved === null &&
        Boolean(pageSurface.isError) ? (
          <section aria-label="Report unavailable" style={STATE_PANEL_STYLE}>
            <p style={SECTION_HEADING_STYLE}>Report unavailable</p>
            <p style={CAPTION_STYLE}>
              {pageSurface.isForbidden ? COPY.forbidden : pageSurface.isDegraded ? COPY.degraded : COPY.generic}
            </p>
            <div style={TOOLBAR_GROUP_STYLE}>
              <button onClick={handleRetry} style={SECONDARY_BUTTON_STYLE} type="button">
                Retry
              </button>
              <Link style={LINK_STYLE} to="/approval">
                Back to the review queue
              </Link>
            </div>
          </section>
        ) : null}

        {idValid && !isLoadingFirst && resolved !== null && sections.length === 0 ? (
          <section aria-label="Nothing to review" style={STATE_PANEL_STYLE}>
            <p style={SECTION_HEADING_STYLE}>Nothing to review yet</p>
            <p style={CAPTION_STYLE}>{COPY.emptySections}</p>
            <Link style={LINK_STYLE} to="/approval">
              Return to the review queue
            </Link>
          </section>
        ) : null}

        {idValid && !isLoadingFirst && resolved !== null && sections.length > 0 ? (
          <>
            <div className="approval-detail__toolbar" style={TOOLBAR_STYLE}>
              <div style={TOOLBAR_GROUP_STYLE}>
                <div
                  aria-label="Report presentation mode"
                  className="approval-detail__segment"
                  role="group"
                  style={SEGMENT_STYLE}
                >
                  <button
                    aria-pressed={viewMode === 'table'}
                    className="approval-detail__segment-button"
                    onClick={() => setViewMode('table')}
                    style={viewMode === 'table' ? SEGMENT_ACTIVE : SEGMENT_BASE}
                    type="button"
                  >
                    Table
                  </button>
                  <button
                    aria-pressed={viewMode === 'chart'}
                    className="approval-detail__segment-button"
                    onClick={() => setViewMode('chart')}
                    style={viewMode === 'chart' ? SEGMENT_ACTIVE : SEGMENT_BASE}
                    type="button"
                  >
                    Chart
                  </button>
                </div>
                {activeSectionId !== undefined ? (
                  <ColumnVisibilityMenu isReadOnly={sealed} reportId={safeId} sectionId={activeSectionId} />
                ) : null}
              </div>

              <div style={TOOLBAR_GROUP_STYLE}>
                {pageSurface.isStale ? (
                  <span className="approval-detail__stale" style={STALE_CHIP_STYLE}>
                    <Icon path={INFO_PATH} />
                    {COPY.staleChip}
                  </span>
                ) : null}
                <a href="#report-footer" style={{ ...CHIP_BASE, textDecoration: 'underline' }}>
                  Rounding variance
                </a>
              </div>
            </div>

            {viewMode === 'table' ? (
              <ErrorBoundary
                fallbackRef={{ reportId: safeId }}
                label="Report table"
                resetKey={boundaryResetKey}
                scope="report-table"
              >
                {sections.map((section) => {
                  const headingId = `${uid}-section-${section.id}`;
                  return (
                    <section
                      aria-labelledby={headingId}
                      className="approval-detail__section"
                      key={section.id}
                      style={STACK}
                    >
                      {/* Section name for AT; the table's own <caption> stays visible. */}
                      <h2 className="visually-hidden" id={headingId} style={VISUALLY_HIDDEN}>
                        {section.title || 'Report section'}
                      </h2>
                      <ReportTable
                        columns={section.columns}
                        emptyMessage={COPY.emptySections}
                        isReadOnly={sealed}
                        loading={Boolean(pageQuery.isFetchingNextPage)}
                        onPageSizeChange={handlePageSize}
                        onSort={handleSort}
                        pageSize={pageSize}
                        periodLabel={metadata?.period?.label}
                        precision={metadata?.precision ?? FALLBACK_PRECISION}
                        reportId={safeId}
                        section={section}
                        sort={sort}
                      />
                    </section>
                  );
                })}
              </ErrorBoundary>
            ) : (
              <ErrorBoundary
                fallbackRef={{ reportId: safeId }}
                label="Report chart"
                resetKey={boundaryResetKey}
                scope="chart-panel"
              >
                <div style={{ minHeight: CHART_MIN_HEIGHT }}>
                  <Suspense fallback={<SkeletonBlock height={32} label="Loading the report chart" rows={8} />}>
                    {activeSectionId !== undefined && hints !== undefined ? (
                      <ChartPanel hints={hints} reportId={safeId} sectionId={activeSectionId} />
                    ) : (
                      <p style={CAPTION_STYLE}>
                        {chartDirectives.length === 0
                          ? 'No chart is configured for this report — the table view carries the full figures.'
                          : 'Choose a section to chart.'}
                      </p>
                    )}
                  </Suspense>
                </div>
              </ErrorBoundary>
            )}

            {typeof nextCursor === 'string' && nextCursor !== '' ? (
              <button
                aria-busy={pageQuery.isFetchingNextPage ? true : undefined}
                onClick={handleLoadMore}
                style={{ ...SECONDARY_BUTTON_STYLE, alignSelf: 'flex-start' }}
                type="button"
              >
                {pageQuery.isFetchingNextPage ? COPY.loadingRows : COPY.loadMoreRows}
              </button>
            ) : null}

            <nav aria-label="Version lineage" className="approval-detail__lineage" style={STACK}>
              <h2 style={SECTION_HEADING_STYLE}>Version history</h2>
              <div style={LINEAGE_ROW_STYLE}>
                <span
                  aria-current={hasDiffTarget ? undefined : 'true'}
                  className="approval-detail__lineage-chip approval-detail__lineage-chip--current"
                  style={CHIP_STATIC_STYLE}
                >
                  <Icon path={CHECK_PATH} />
                  {metadata === undefined ? 'Current version' : `Version ${metadata.version_no} (current)`}
                </span>

                {lineage.map((node) => (
                  <button
                    aria-pressed={node.id === compareId}
                    className="approval-detail__lineage-chip"
                    key={node.id}
                    onClick={() => setCompare(node.id)}
                    style={node.id === compareId ? CHIP_SELECTED_STYLE : CHIP_BASE}
                    type="button"
                  >
                    {`Version ${node.versionNo} (${node.stateLabel})`}
                  </button>
                ))}

                {hasPriorVersion && ownPreviousId !== compareId ? (
                  <button
                    className="approval-detail__lineage-chip"
                    onClick={() => setCompare(ownPreviousId)}
                    style={CHIP_BASE}
                    type="button"
                  >
                    <Icon path={ARROW_PATH} />
                    Previous version
                  </button>
                ) : null}

                {canStepBack && stepBackId !== undefined && stepBackId !== null ? (
                  <button
                    className="approval-detail__lineage-more"
                    onClick={() => setCompare(stepBackId)}
                    style={{ ...SECONDARY_BUTTON_STYLE, whiteSpace: 'nowrap' }}
                    type="button"
                  >
                    <Icon path={ARROW_PATH} />
                    Earlier version
                  </button>
                ) : null}
              </div>

              {!hasPriorVersion ? <p style={CAPTION_STYLE}>{COPY.noPriorVersion}</p> : null}
            </nav>

            {hasDiffTarget ? (
              <section aria-label="Version comparison" className="approval-detail__diff" style={STACK}>
                <div style={HEADING_ROW_STYLE}>
                  <h2 style={SECTION_HEADING_STYLE}>Changes between versions</h2>
                  {sections.length > 1 ? (
                    <label style={{ alignItems: 'center', display: 'inline-flex', gap: 'var(--space-2, 8px)' }}>
                      <span style={{ ...CAPTION_STYLE, whiteSpace: 'nowrap' }}>Section</span>
                      <select
                        onChange={(event) => setCompareSectionIndex(Number(event.target.value) || 0)}
                        style={SELECT_STYLE}
                        value={clampedCompareIndex}
                      >
                        {sections.map((section, index) => (
                          <option key={section.id} value={index}>
                            {section.title || `Section ${index + 1}`}
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : null}
                </div>

                {compareResolving ? (
                  <p role="status" style={CAPTION_STYLE}>
                    {COPY.loadingCompare}
                  </p>
                ) : diffUnavailable ? (
                  <p role="status" style={CAPTION_STYLE}>
                    {COPY.compareUnavailable}
                  </p>
                ) : changedEntries.length === 0 ? (
                  <p role="status" style={CAPTION_STYLE}>
                    {COPY.noDiff}
                  </p>
                ) : (
                  <>
                    <p style={CAPTION_STYLE}>
                      {`${changedEntries.length} row${changedEntries.length === 1 ? '' : 's'} differ. ${COPY.comparingCaption}`}
                    </p>
                    <div style={DIFF_GRID_STYLE}>
                      <DiffPane
                        caption={
                          metadata === undefined ? 'Current version' : `Version ${metadata.version_no} — current`
                        }
                        columns={currentDiffColumns}
                        entries={visibleDiffEntries}
                        side="current"
                        versionLabel={metadata === undefined ? 'current' : `v${metadata.version_no}`}
                      />
                      <DiffPane
                        caption={
                          comparedMetadata === undefined
                            ? 'Compared version'
                            : `Version ${comparedMetadata.version_no} — compared`
                        }
                        columns={diffColumnsOf(previousDiffSection, currentDiffColumns)}
                        entries={visibleDiffEntries}
                        side="previous"
                        versionLabel={
                          comparedMetadata === undefined ? 'compared' : `v${comparedMetadata.version_no}`
                        }
                      />
                    </div>
                    {changedEntries.length > visibleDiffEntries.length ? (
                      <button
                        onClick={() => setDiffLimit((limit) => limit + DIFF_REVEAL_STEP)}
                        style={{ ...SECONDARY_BUTTON_STYLE, alignSelf: 'flex-start' }}
                        type="button"
                      >
                        {COPY.showMoreDiff}
                      </button>
                    ) : null}
                  </>
                )}
              </section>
            ) : hasPriorVersion ? (
              <p style={CAPTION_STYLE}>{COPY.compareHint}</p>
            ) : null}
          </>
        ) : null}
      </main>

      <div className="approval-detail__aside-col" style={STACK}>
        <aside aria-label={asideLabel} className="approval-detail__aside" style={PANEL_STYLE}>
          {!idValid ? (
            <p role="status" style={CAPTION_STYLE}>
              {COPY.invalidAside}
            </p>
          ) : (
            <>
              <AnnotationThread reportId={safeId} state={state ?? 'draft'} />

              {sealed ? (
                <div className="approval-detail__sealed" role="note" style={NOTE_STYLE}>
                  <Icon path={LOCK_PATH} />
                  <span style={{ fontSize: 'var(--text-sm)' }}>{COPY.sealedNote}</span>
                  <Link style={LINK_STYLE} to="/approval">
                    Return to review inbox
                  </Link>
                </div>
              ) : null}

              {!sealed && !canDecide ? (
                <p role="status" style={CAPTION_STYLE}>
                  {state === 'revision_required' ? COPY.revisionNote : COPY.draftNote}
                </p>
              ) : null}

              {canDecide ? (
                <div
                  aria-busy={decisionInFlight || undefined}
                  aria-label="Approval decision"
                  className="approval-detail__decision-bar"
                  role="group"
                  style={{ alignItems: 'center', display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3, 12px)' }}
                >
                  <button
                    aria-describedby={`${uid}-shortcut-hint`}
                    aria-keyshortcuts="A"
                    className="approval-detail__approve"
                    disabled={decisionInFlight}
                    onClick={() => openDecision('approve')}
                    style={{ ...APPROVE_BUTTON_STYLE, ...(decisionInFlight ? DISABLED_STYLE : null) }}
                    title="Approve (A)"
                    type="button"
                  >
                    <Icon path={CHECK_PATH} />
                    Approve
                  </button>
                  <button
                    aria-describedby={`${uid}-shortcut-hint`}
                    aria-keyshortcuts="R"
                    className="approval-detail__reject"
                    disabled={decisionInFlight}
                    onClick={() => openDecision('reject')}
                    style={{ ...REJECT_BUTTON_STYLE, ...(decisionInFlight ? DISABLED_STYLE : null) }}
                    title="Reject with feedback (R)"
                    type="button"
                  >
                    <Icon path={DIFF_TAGS.removed.path} />
                    Reject
                  </button>
                  <p className="visually-hidden" id={`${uid}-shortcut-hint`} style={VISUALLY_HIDDEN}>
                    Each action opens a confirmation first. Press A for approve, R for reject with feedback.
                  </p>
                </div>
              ) : null}
            </>
          )}
        </aside>

        <div className="approval-detail__aside-meta">
          {metadata !== undefined ? (
            <AsideMetadata metadata={metadata} />
          ) : idValid ? (
            <SkeletonBlock height={36} label="Loading report metadata" rows={7} />
          ) : null}
        </div>
      </div>

      <footer className="approval-detail__footer" id="report-footer" style={FULL_WIDTH}>
        {idValid ? <ReportFooter reportId={safeId} /> : null}
      </footer>

      <ApproveDialog
        onApproved={handleApproved}
        onClose={closeDecision}
        open={decision === 'approve'}
        report={metadata ?? null}
        reportId={safeId}
        returnFocusTo={decisionTrigger}
      />

      <RejectDialog
        metadata={metadata ?? null}
        onClose={closeDecision}
        open={decision === 'reject'}
        reportId={safeId}
      />
    </div>
  );
}

export default ApprovalDetailPage;
