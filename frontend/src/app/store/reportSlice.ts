/**
 * Normalized report cache (Zustand, Module G).
 *
 * Entity maps keyed by backend ids — `reportsById`, `sectionsById`,
 * `rowsById` — with id-ordered lists in `sectionOrderById` and
 * `rowIdsBySectionPage`, so cursor pages merge in O(rows-in-page) and memory
 * stays O(unique rows). Fed exclusively by the query layer
 * (`useReportQuery.ts`): this slice performs no HTTP and no TanStack Query
 * coupling, and is only ever updated on successful responses. Failure paths
 * are signaled via `markLoading` / `markError`.
 *
 * Invariants enforced here:
 * - No financial computation. `TypedCell.value` stays an opaque decimal
 *   string end-to-end; the store never coerces, parses, or concatenates it.
 * - No client-side re-sorting. Row id order = server order = DOM order =
 *   screen-reader traversal order. Pages append; only a first-page or an
 *   explicit `replace` rebuilds an id list.
 * - Referential stability. Untouched rows keep object identity across merges
 *   (shallow-spread of the touched map only) and `select` memoizes its
 *   composed view, so virtualized tables re-render only newly arrived rows.
 * - Version integrity. A changed `version_no` on `upsertReport` fully clears
 *   the prior version's sections, rows, and persisted column visibility —
 *   a rejected→re-generated artifact must never interleave rows from two
 *   versions client-side, mirroring the server determinism guarantee.
 * - Column-visibility refinement (workflow step 4) survives navigation and
 *   reload within the session via sessionStorage (`colvis:{reportId}`),
 *   booleans only, keyed by the opaque server-assigned report id.
 */

import { create } from 'zustand';
import type {
  DataSection,
  PresentationHints,
  ReportMetadata,
  ReportResponse,
  ReportRow,
} from '@/types/report';

export type ReportLoadStatus = 'idle' | 'loading' | 'ready' | 'error' | 'not-found';

/** Denormalized header fields the viewer, approval page, and stepper read together. */
export interface ReportSummary {
  report_id: string;
  version_no: number;
  lifecycle_state: ReportMetadata['lifecycle_state'];
  report_type: string;
  entity_name: string;
  period_label: string;
  generated_at_utc: string;
}

export type CachedReport = ReportSummary & {
  metadata: ReportMetadata;
  presentationHints: PresentationHints;
};

/** Section with its cached rows hydrated by id (rows never copied). */
export interface HydratedSection extends Omit<DataSection, 'rows'> {
  rows: ReportRow[];
}

export interface ReportView {
  report: CachedReport;
  sections: HydratedSection[];
  metadata: ReportMetadata;
  status: ReportLoadStatus;
}

interface SectionPageEntry {
  /** Frozen array: mutation-in-place would suppress the virtualizer's re-render. */
  ids: ReadonlyArray<string>;
  nextCursor: string | null;
  hasMore: boolean;
}

export interface UpsertPageOptions {
  /** Page-size change or manual refetch: replaces the id list instead of appending. */
  replace?: boolean;
  hasMore?: boolean;
}

export interface ReportSliceState {
  reportsById: Record<string, CachedReport>;
  /** Stored with `rows: []`; row content lives only in `rowsById` (single source). */
  sectionsById: Record<string, DataSection>;
  sectionOrderById: Record<string, string[]>;
  /** Keyed `sectionId:rowId` — `row.id` is only guaranteed unique within a section. */
  rowsById: Record<string, ReportRow>;
  rowIdsBySectionPage: Record<string, SectionPageEntry>;
  columnVisibility: Record<string, Record<string, boolean>>;
  reportStatusById: Record<string, ReportLoadStatus>;
  upsertReport(r: ReportResponse): void;
  upsertPage(
    sectionId: string,
    rows: ReportRow[],
    cursor: string | null,
    opts?: UpsertPageOptions,
  ): void;
  setColumnVisibility(reportId: string, cols: Record<string, boolean>): void;
  markLoading(reportId: string): void;
  markError(reportId: string): void;
  select(reportId: string): ReportView | null;
}

/** Namespaced row key — prevents silent cross-section/cross-report id collisions. */
const rowKey = (sectionId: string, id: string) => `${sectionId}:${id}`;

const colvisKey = (reportId: string) => `colvis:${reportId}`;

/** Key built exclusively from the opaque server id; never from entity/period text. */
function readPersistedColumnVisibility(reportId: string): Record<string, boolean> | null {
  try {
    const raw = sessionStorage.getItem(colvisKey(reportId));
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const out: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(parsed)) {
      // Persisted payload must be booleans-only; anything else means a corrupt
      // entry — discard it rather than trust it.
      if (typeof v === 'boolean') out[k] = v;
    }
    return out;
  } catch {
    // Private browsing / disabled storage / malformed JSON must never throw.
    return null;
  }
}

function writePersistedColumnVisibility(reportId: string, map: Record<string, boolean>): void {
  try {
    sessionStorage.setItem(colvisKey(reportId), JSON.stringify(map));
  } catch {
    // Quota / disabled storage: the in-memory map remains authoritative.
  }
}

// Per-reportId 150 ms debounce so a rapid toggle sequence produces one write.
const colvisWriteTimers: Record<string, ReturnType<typeof setTimeout>> = {};

// Reports whose visibility was restored from session storage or user-set in
// this browser session; backend defaults must not clobber those.
const userRefinedReports = new Set<string>();

function buildSummary(metadata: ReportMetadata): ReportSummary {
  return {
    report_id: metadata.report_id,
    version_no: metadata.version_no,
    lifecycle_state: metadata.lifecycle_state,
    report_type: metadata.report_type,
    entity_name: metadata.entity.name,
    period_label: metadata.period.label,
    generated_at_utc: metadata.generated_at_utc,
  };
}

function columnIdsOf(sections: DataSection[]): string[] {
  const ids: string[] = [];
  for (const section of sections) {
    for (const column of section.columns) ids.push(column.id);
  }
  return ids;
}

/**
 * Three-way resolve: in-memory map (if user-refined) wins, then sessionStorage,
 * then backend defaults (`default_visible` ∪ `presentation_hints.default_columns`).
 * Keys absent from the incoming column set are dropped (re-generated versions
 * may remove columns); restored maps gain new columns as visible.
 */
function resolveColumnVisibility(
  reportId: string,
  existing: Record<string, boolean> | undefined,
  sections: DataSection[],
  hints: PresentationHints,
): Record<string, boolean> {
  const columnIds = columnIdsOf(sections);
  const defaults = new Set(hints.default_columns);

  const source =
    existing && userRefinedReports.has(reportId)
      ? existing
      : readPersistedColumnVisibility(reportId);

  const next: Record<string, boolean> = {};
  const dropped: string[] = [];
  if (source) {
    userRefinedReports.add(reportId);
    for (const id of columnIds) {
      const v = source[id];
      next[id] = typeof v === 'boolean' ? v : true;
    }
    for (const id of Object.keys(source)) {
      if (!columnIds.includes(id)) dropped.push(id);
    }
    if (dropped.length > 0) {
      // Triage signal only — never user-facing.
      console.debug('colvis: dropped orphan columns', reportId, dropped);
    }
    return next;
  }

  for (const section of sections) {
    for (const column of section.columns) {
      next[column.id] = column.default_visible || defaults.has(column.id);
    }
  }
  return next;
}

const EMPTY_IDS: ReadonlyArray<string> = Object.freeze([]);
const EMPTY_VISIBILITY: Record<string, boolean> = Object.freeze({});

interface ViewCacheEntry {
  deps: unknown[];
  view: ReportView;
}

const viewCache = new Map<string, ViewCacheEntry>();

function depsEqual(a: unknown[], b: unknown[]): boolean {
  return a.length === b.length && a.every((d, i) => d === b[i]);
}

/**
 * Pure composed-view builder over a state snapshot. Memoized per reportId by
 * identity of its inputs (cached report, section order, page entries,
 * visibility map): when none change, the same `ReportView` object — and the
 * same row references inside it — comes back, which is what keeps the
 * virtualized table from remounting rows on unrelated store updates.
 */
function buildReportView(state: ReportSliceState, reportId: string): ReportView | null {
  const report = state.reportsById[reportId];
  if (!report) return null;

  const order = state.sectionOrderById[reportId] ?? [];
  const deps: unknown[] = [report, order, state.columnVisibility[reportId]];
  for (const sectionId of order) deps.push(state.rowIdsBySectionPage[sectionId]);

  const cached = viewCache.get(reportId);
  if (cached && depsEqual(cached.deps, deps)) return cached.view;

  const sections: HydratedSection[] = order.map((sectionId) => {
    const section = state.sectionsById[sectionId];
    const ids = state.rowIdsBySectionPage[sectionId]?.ids ?? EMPTY_IDS;
    if (!section) return null;
    return { ...section, rows: ids.map((key) => state.rowsById[key]).filter(Boolean) };
  }).filter((s): s is HydratedSection => s !== null);

  const view: ReportView = {
    report,
    sections,
    metadata: report.metadata,
    status: state.reportStatusById[reportId] ?? 'idle',
  };
  viewCache.set(reportId, { deps, view });
  return view;
}

export const useReportStore = create<ReportSliceState>()((set, get) => ({
  reportsById: {},
  sectionsById: {},
  sectionOrderById: {},
  rowsById: {},
  rowIdsBySectionPage: {},
  columnVisibility: {},
  reportStatusById: {},

  upsertReport(r) {
    const { report_metadata: metadata, data_sections: sections, presentation_hints: hints } = r;
    const reportId = metadata.report_id;

    set((state) => {
      const cached = state.reportsById[reportId];
      const versionChanged = cached !== undefined && cached.version_no !== metadata.version_no;

      let rowsById = state.rowsById;
      let sectionsById = state.sectionsById;
      let rowIdsBySectionPage = state.rowIdsBySectionPage;

      if (versionChanged) {
        // Strict server-version-id equality triggers a full clear — a partial
        // merge across versions is prohibited (no mixed-version tables).
        const oldSectionIds = state.sectionOrderById[reportId] ?? [];
        const nextRows = { ...rowsById };
        for (const sectionId of oldSectionIds) {
          for (const key of rowIdsBySectionPage[sectionId]?.ids ?? EMPTY_IDS) delete nextRows[key];
        }
        rowsById = nextRows;

        const nextSections = { ...sectionsById };
        const nextPageIds = { ...rowIdsBySectionPage };
        for (const sectionId of oldSectionIds) {
          delete nextSections[sectionId];
          delete nextPageIds[sectionId];
        }
        sectionsById = nextSections;
        rowIdsBySectionPage = nextPageIds;

        if (colvisWriteTimers[reportId] !== undefined) {
          clearTimeout(colvisWriteTimers[reportId]);
          delete colvisWriteTimers[reportId];
        }
        userRefinedReports.delete(reportId);
        try {
          sessionStorage.removeItem(colvisKey(reportId));
        } catch {
          // Storage unavailable: in-memory reset below still applies.
        }
      }

      const nextColvis = { ...state.columnVisibility };
      nextColvis[reportId] = resolveColumnVisibility(
        reportId,
        state.columnVisibility[reportId],
        sections,
        hints,
      );

      const nextSectionsById = { ...sectionsById };
      for (const section of sections) {
        // Rows are stripped here; `rowsById` is their only home.
        nextSectionsById[section.id] = { ...section, rows: [] };
      }

      const nextReportStatus = { ...state.reportStatusById, [reportId]: 'ready' as const };

      return {
        reportsById: {
          ...state.reportsById,
          [reportId]: { ...buildSummary(metadata), metadata, presentationHints: hints },
        },
        sectionsById: nextSectionsById,
        sectionOrderById: {
          ...state.sectionOrderById,
          [reportId]: sections.map((s) => s.id),
        },
        rowsById,
        rowIdsBySectionPage,
        columnVisibility: nextColvis,
        reportStatusById: nextReportStatus,
      };
    });
  },

  upsertPage(sectionId, rows, cursor, opts) {
    if (import.meta.env?.DEV) {
      for (const row of rows) {
        for (const cell of Object.values(row.cells)) {
          console.assert(
            cell.value === null || typeof cell.value === 'string',
            'TypedCell.value must remain a backend decimal string — no client coercion',
          );
        }
      }
    }

    set((state) => {
      const prior = state.rowIdsBySectionPage[sectionId];
      const replace = opts?.replace === true || cursor === null;
      const known = replace ? null : new Set(prior?.ids ?? EMPTY_IDS);

      const newRows: Record<string, ReportRow> = {};
      const appended: string[] = [];
      for (const row of rows) {
        const key = rowKey(sectionId, row.id);
        if (known && known.has(key)) continue;
        newRows[key] = row;
        appended.push(key);
      }

      return {
        // Shallow spread of the touched map only: untouched rows keep identity.
        rowsById: { ...state.rowsById, ...newRows },
        rowIdsBySectionPage: {
          ...state.rowIdsBySectionPage,
          [sectionId]: {
            ids: replace ? appended : [...(prior?.ids ?? EMPTY_IDS), ...appended],
            nextCursor: cursor,
            hasMore: opts?.hasMore ?? false,
          },
        },
      };
    });
  },

  setColumnVisibility(reportId, cols) {
    set((state) => {
      const current = state.columnVisibility[reportId] ?? {};
      const next: Record<string, boolean> = { ...current };
      for (const [id, visible] of Object.entries(cols)) {
        // Strict booleans: no tri-state undefined may reach consumers' hidden checks.
        next[id] = Boolean(visible);
      }
      userRefinedReports.add(reportId);

      if (colvisWriteTimers[reportId] !== undefined) clearTimeout(colvisWriteTimers[reportId]);
      colvisWriteTimers[reportId] = setTimeout(() => {
        delete colvisWriteTimers[reportId];
        writePersistedColumnVisibility(reportId, next);
      }, 150);

      return {
        columnVisibility: { ...state.columnVisibility, [reportId]: next },
      };
    });
  },

  markLoading(reportId) {
    set((state) => ({
      reportStatusById: { ...state.reportStatusById, [reportId]: 'loading' },
    }));
  },

  markError(reportId) {
    set((state) => ({
      reportStatusById: { ...state.reportStatusById, [reportId]: 'error' },
    }));
  },

  select(reportId) {
    return buildReportView(get(), reportId);
  },
}));

/** Atomic subscription selectors — frozen fallbacks keep absent-state reads stable. */
export const selectReportSummary = (reportId: string) => (s: ReportSliceState) =>
  s.reportsById[reportId] ?? null;

export const selectSectionPage = (sectionId: string) => (s: ReportSliceState) =>
  s.rowIdsBySectionPage[sectionId] ?? null;

export const selectSectionRows = (sectionId: string) => (s: ReportSliceState) =>
  s.rowIdsBySectionPage[sectionId]?.ids ?? EMPTY_IDS;

export const selectColumnVisibility = (reportId: string) => (s: ReportSliceState) =>
  s.columnVisibility[reportId] ?? EMPTY_VISIBILITY;
