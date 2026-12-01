/* Skeleton loading placeholders — pure presentational atoms. Dimensions come
   from props so callers reserve exactly the space the loaded content will
   occupy (CLS <= 0.1). No timers, effects, refs, or DOM APIs: the shimmer is
   CSS-only on background-position. */

import '../../styles/tokens.css';

type SkeletonDimension = number | string;

interface SkeletonBlockProps {
  /** number => px; prefer multiples of 4/8 to stay on the --space-* grid. */
  width?: SkeletonDimension;
  height?: SkeletonDimension;
  radius?: SkeletonDimension;
  /** Avatar-style placeholder (border-radius: 50%), e.g. admin user grids. */
  circle?: boolean;
}

interface SkeletonTableProps {
  /** Match the paginated page size (25/50/100), never the total dataset size —
      an oversized skeleton collapsing to a paginated table is a CLS breach. */
  rows?: number;
  cols?: number;
  header?: boolean;
  /** Must equal the real table's computed row height. Default 44px
      (--touch-target) fits compact admin grids; report <td>s with --space-4
      vertical padding render ~56px — pass rowHeight={56} for those. */
  rowHeight?: number;
  /** Name the content type: "Loading audit log", "Loading report history". */
  srLabel?: string;
}

const CSS_LENGTH_RE = /^(\d+(\.\d+)?)(px|%|rem|em|ch|vw)?$/;

/** Converts a dimension prop to a CSS length; structured or malformed values
    (objects, url() payloads, shorthand) fall back instead of reaching style. */
function toCssSize(value: SkeletonDimension | undefined, fallback: string): string {
  if (value === undefined || value === null) return fallback;
  if (typeof value === "number") {
    return Number.isFinite(value) && value >= 0 ? `${value}px` : fallback;
  }
  const match = CSS_LENGTH_RE.exec(value.trim());
  if (!match) return fallback;
  return match[3] ? value.trim() : `${value.trim()}px`;
}

/* Deterministic, byte-stable across renders (testable; no Math.random).
   Index 0 = 38% account-label column, the financial-table convention.
   Percentages may sum past 100% for cols >= 4; the row clips overflow and
   flex-shrink keeps the ratios — real tables constrain columns similarly. */
const COL_WIDTH_PATTERN = ["38%", "24%", "18%"] as const;

function getColWidth(index: number): string {
  return COL_WIDTH_PATTERN[index % COL_WIDTH_PATTERN.length];
}

/* Co-located so the atom is drop-in; identical tags from multiple instances
   are harmless. Requires style-src to permit inline <style> and inline style
   attributes (nonce/hash or 'unsafe-inline') in the deployed CSP. Shimmer
   animates background-position only — never width/height/top/left/margin/
   padding. Low-salience neutrals only: no accent color, borders, or shadows.
   Move to global.css if the app centralizes component styles. */
const SKELETON_CSS = `
@keyframes ui-skeleton-shimmer {
  0% { background-position: -200px 0; }
  100% { background-position: calc(200px + 100%) 0; }
}

.ui-skeleton {
  display: inline-block;
  background-image: linear-gradient(90deg,
    var(--color-skeleton) 0%,
    var(--color-surface-hover) 50%,
    var(--color-skeleton) 100%);
  background-size: 200px 100%;
  background-repeat: no-repeat;
  border-radius: var(--radius-sm);
  pointer-events: none;
  animation: ui-skeleton-shimmer 1500ms ease-in-out infinite;
}

.ui-skeleton-table {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  width: 100%;
  max-width: var(--content-max-width);
  pointer-events: none;
}

.ui-skeleton-row {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  overflow: hidden;
}

/* Reduced motion: static blocks, skeleton still present, never a spinner. */
@media (prefers-reduced-motion: reduce) {
  .ui-skeleton {
    animation: none;
    background-image: none;
    background-color: var(--color-skeleton);
  }
}

/* Clip technique, not display:none — assistive tech must still read it. */
.visually-hidden {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  clip-path: inset(50%);
  white-space: nowrap;
  border: 0;
}
`;

/** Emits the shared skeleton stylesheet once per subtree (see SKELETON_CSS). */
function SkeletonStyleTag() {
  return <style>{SKELETON_CSS}</style>;
}

/**
 * Single shimmer placeholder block. `width`/`height` accept number (px) or
 * string; numbers should be multiples of 4/8 to stay on the token grid.
 * Decorative: aria-hidden, non-focusable, non-interactive.
 */
export function SkeletonBlock({ width, height, radius, circle = false }: SkeletonBlockProps) {
  return (
    <>
      <SkeletonStyleTag />
      <span
        aria-hidden="true"
        className="ui-skeleton"
        style={{
          width: toCssSize(width, "100%"),
          height: toCssSize(height, "16px"),
          borderRadius: circle ? "50%" : toCssSize(radius, "var(--radius-sm)"),
        }}
      />
    </>
  );
}

/**
 * Placeholder for a loading data table (report viewer, history, approval
 * queue, audit log, admin grids). `rows` must match the paginated page size,
 * not the total row count, and `rowHeight` must match the real table's
 * computed row height — the dimensions are the CLS contract.
 *
 * On data arrival, unmount this and fade the real table in (opacity 0 -> 1,
 * var(--transition-base)); the caller owns post-load focus management.
 */
export function SkeletonTable({
  rows = 5,
  cols = 4,
  header = true,
  rowHeight = 44,
  srLabel = "Loading table",
}: SkeletonTableProps) {
  const headerHeight = Math.round(rowHeight * 0.75);
  const colIndexes = Array.from({ length: Math.max(0, cols) }, (_, c) => c);

  return (
    <>
      <SkeletonStyleTag />
      {/* role="status" + explicit aria-live (Safari/VoiceOver); never
          role="table"/"row"/"cell" — skeletons must not fake table semantics. */}
      <div className="ui-skeleton-table" role="status" aria-busy="true" aria-live="polite">
        <span className="visually-hidden">{srLabel}</span>
        {header && (
          <div className="ui-skeleton-row" aria-hidden="true">
            {colIndexes.map((c) => (
              <SkeletonBlock key={`h-${c}`} width={getColWidth(c)} height={headerHeight} />
            ))}
          </div>
        )}
        {Array.from({ length: Math.max(0, rows) }, (_, r) => (
          <div className="ui-skeleton-row" aria-hidden="true" key={`r-${r}`}>
            {colIndexes.map((c) => (
              <SkeletonBlock key={`c-${c}`} width={getColWidth(c)} height={rowHeight} />
            ))}
          </div>
        ))}
      </div>
    </>
  );
}