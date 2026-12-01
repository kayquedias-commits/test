/**
 * Canonical client-state surface (Zustand, §6.6 normalized state).
 *
 * Components and hooks import stores and selectors exclusively from
 * `@/app/store` — never deep-slice paths — so the normalized-state topology
 * (session, parameters, generation, report cache, notifications, admin config)
 * stays refactorable without rippling imports across feature modules, and
 * every subscriber reads derived values through the same function reference
 * (single source of visual truth; Nielsen #4).
 *
 * Dependency direction is one-way: components -> `@/app/store` -> slices ->
 * zustand. Slices must never import this barrel (circular-init guard), and no
 * module here may import from `components/`, `features/`, `routes/`, or hooks.
 *
 * @security No token or CSRF value transits this module: raw credentials live
 * solely in `src/auth/tokenStore.ts`, which is never imported here, and the
 * re-exported session state carries decoded claims only. Selector return
 * types are primitives, enum unions, strings, or domain interfaces — never
 * HTML-shaped or React-node-shaped values (CWE-79 consumer boundary).
 */
import type { CachedReport, ReportSliceState } from './reportSlice';

export { useSessionStore } from './sessionSlice';
export { useReportParametersStore } from './reportParametersSlice';
export { useGenerationStore } from './generationSlice';
export { useReportStore } from './reportSlice';
export { useNotificationsStore } from './notificationsSlice';
export { useAdminConfigStore } from './adminConfigSlice';

export { selectPrincipal } from './sessionSlice';
export { selectReportParams } from './reportParametersSlice';
export {
  selectGenerationStatus,
  selectGenerationJobId,
  selectGenerationReportId,
  selectGenerationProgress,
  selectGenerationEtaSeconds,
  selectGenerationError,
  selectQueuedActionCount,
} from './generationSlice';
// `selectIdempotencyKey` stays off this surface on purpose: it is the api
// layer's read-only retry handle and must not reach general UI consumers.
export {
  selectReportSummary,
  selectSectionPage,
  selectSectionRows,
  selectColumnVisibility,
} from './reportSlice';
// Canonical unread-count selector: re-exported by reference so every badge
// subscriber shares one function identity (primitive return -> Object.is
// bailout keeps the badge paint stable, INP budget).
export { selectUnreadCount, selectPendingToasts, drainPendingToasts } from './notificationsSlice';
export {
  selectPrecision,
  selectRoleMatrix,
  selectFiscalCalendars,
  selectIsConfigStale,
} from './adminConfigSlice';

// Security boundary: claims only — no token/CSRF fields exist on this shape,
// and none may be added (raw token stays in `auth/tokenStore.ts`).
export type { SessionState } from './sessionSlice';
export type {
  ReportParametersState,
  ReportParameterDraft,
  RestoreResult,
} from './reportParametersSlice';
export type {
  GenerationState,
  GenerationStatus,
  GenerationError,
} from './generationSlice';
export type {
  ReportSliceState as ReportState,
  ReportLoadStatus,
  ReportSummary,
  CachedReport,
  ReportView,
  HydratedSection,
} from './reportSlice';
export type { AdminConfigState, AppConfigurationView } from './adminConfigSlice';

/**
 * Single derivation of a report's approval lifecycle for every stepper/badge
 * instance (list, detail, sidebar). Returns a primitive union; `undefined`
 * means "not cached yet" — consumers render a skeleton or `aria-busy`, never
 * raw text. Deterministic per snapshot: no clock reads, no side effects.
 */
export const selectLifecycleOf =
  (id: string) =>
  (state: ReportSliceState): CachedReport['lifecycle_state'] | undefined =>
    state.reportsById[id]?.lifecycle_state;

interface ResettableStore {
  getState(): { clear?: () => void; reset?: () => void };
}

/** Registry powering the test reset; each slice owns its own initial state. */
export const ALL_SLICES: Record<string, ResettableStore> = {
  session: useSessionStore,
  reportParameters: useReportParametersStore,
  generation: useGenerationStore,
  report: useReportStore,
  notifications: useNotificationsStore,
  adminConfig: useAdminConfigStore,
};

// The report slice exports neither a clear/reset action nor its initial
// state; this is its documented empty-cache shape (data fields only —
// merge-setState keeps the action references intact).
const INITIAL_REPORT_CACHE: Partial<ReportSliceState> = Object.freeze({
  reportsById: {},
  sectionsById: {},
  sectionOrderById: {},
  rowsById: {},
  rowIdsBySectionPage: {},
  columnVisibility: {},
  reportStatusById: {},
});

/**
 * Synchronous full-state reset for `renderWithProviders` between test cases:
 * clears every slice (all claims and cached financial data) so no state leaks
 * across tests. No-op in production.
 */
export function resetAllStoresForTests(): void {
  if (import.meta.env.PROD) return;
  for (const store of Object.values(ALL_SLICES)) {
    const state = store.getState();
    if (typeof state.clear === 'function') {
      state.clear();
    } else if (typeof state.reset === 'function') {
      state.reset();
    }
  }
  // Generation's own reset() intentionally retains queuedActionCount (shared
  // request-queue depth); status/jobId/reportId return to 'idle'/undefined.
  useReportStore.setState(INITIAL_REPORT_CACHE);
}
