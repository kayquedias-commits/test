/**
 * Read-through cache for admin-scoped configuration: precision rules, retention
 * /jurisdiction settings, the role-permission matrix and fiscal calendars.
 *
 * Pure state module: no I/O, no timers, no DOM. It is populated by the
 * hooks/service layer (`api/hooks/useConfiguration.ts`), which owns fetching,
 * the retry/backoff policy and every error surface — this slice must never
 * trigger a request or drive a retry loop on its own.
 *
 * Deliberately absent: no `isFetching` / `error` field (the hook owns those),
 * no "patch" setters (configuration is versioned as a unit server-side, so a
 * partial client merge would fabricate a combination that never existed), no
 * `can()`-style authorization helper (the cached matrix gates UI rendering
 * only; the backend stays authoritative), and no persistence middleware — the
 * store is memory-only for the SPA session.
 *
 * Downstream contract: consumers render cached values immediately (defaults are
 * always renderable) and pair them with a freshness hint from
 * `selectIsConfigStale()`. Because `invalidate()` preserves data while clearing
 * `fetchedAt`, an invalidated surface must show its existing values plus a
 * "refreshing…" state — never a blank or an empty-state flash. All string
 * fields here (jurisdiction labels, calendar names, matrix actions) are
 * admin-authored: render them with framework-native escaping, never
 * `dangerouslySetInnerHTML` / `innerHTML`.
 */

import { create } from 'zustand';

import type { FiscalCalendar, PermissionMatrixEntry, PrecisionConfig } from '@/types/config';

/**
 * Spec default (2 dp currency, 4 dp rates, banker's rounding, parenthetical
 * negatives), so numeric cells and the precision picker are correctly
 * formatted on first paint — before, or entirely without, a config fetch.
 * Frozen: a consumer destructuring the store must not be able to mutate the
 * shared default into an inconsistent state.
 */
const DEFAULT_PRECISION: PrecisionConfig = Object.freeze({
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
});

/** Matches the spec's 7-year default retention for final approved reports. */
const DEFAULT_RETENTION_YEARS = 7;

// Empty-but-present collections, so permission-gated consumers render a "no
// actions available" state instead of throwing on a null deref.
const EMPTY_ROLE_MATRIX: PermissionMatrixEntry[] = Object.freeze([]) as PermissionMatrixEntry[];
const EMPTY_FISCAL_CALENDARS: FiscalCalendar[] = Object.freeze([]) as FiscalCalendar[];

/**
 * Governance-critical config goes stale faster than report data: two minutes
 * for the report wizard's precision picker, ten for the admin config panel.
 */
export const DEFAULT_STALENESS_MINUTES = 5;

/**
 * View-model of the `/configuration` document, projected onto the fields this
 * cache holds (`retention_years` -> `retentionYears`, `version_no` ->
 * `configVersion`). Treat it as an opaque versioned document: it is adopted
 * wholesale, never merged field-by-field.
 */
export interface AppConfigurationView {
  precision: PrecisionConfig;
  retentionYears: number;
  /** Org jurisdiction label for display; `null` until first successful fetch. */
  jurisdiction: string | null;
  /** Server version stamp of the config document; `null` until first fetch. */
  configVersion: number | null;
}

export interface AdminConfigState {
  precision: PrecisionConfig;
  retentionYears: number;
  jurisdiction: string | null;
  /**
   * Role -> action -> resource grants, for UI gating and SoD-warning rendering
   * only. Never an authorization decision point: every privileged request is
   * still enforced server-side against the JWT's own claims.
   */
  roleMatrix: PermissionMatrixEntry[];
  /** Cached calendar definitions, including their `PeriodBoundary` tables. */
  fiscalCalendars: FiscalCalendar[];
  configVersion: number | null;
  /** UTC ISO with `Z` suffix; `null` means never fetched, or invalidated. */
  fetchedAt: string | null;
  setConfig: (config: AppConfigurationView) => void;
  setMatrix: (matrix: PermissionMatrixEntry[]) => void;
  setFiscalCalendars: (calendars: FiscalCalendar[]) => void;
  invalidate: () => void;
  clear: () => void;
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

const isValidPrecision = (value: unknown): value is PrecisionConfig =>
  isPlainObject(value) &&
  typeof value.currency_dp === 'number' &&
  typeof value.rate_dp === 'number';

const asArray = <T,>(value: T[] | undefined | null): T[] => (Array.isArray(value) ? [...value] : []);

const initialConfig = (): Pick<
  AdminConfigState,
  'precision' | 'retentionYears' | 'jurisdiction' | 'roleMatrix' | 'fiscalCalendars' | 'configVersion' | 'fetchedAt'
> => ({
  precision: DEFAULT_PRECISION,
  retentionYears: DEFAULT_RETENTION_YEARS,
  jurisdiction: null,
  roleMatrix: EMPTY_ROLE_MATRIX,
  fiscalCalendars: EMPTY_FISCAL_CALENDARS,
  configVersion: null,
  fetchedAt: null,
});

export const useAdminConfigStore = create<AdminConfigState>()((set, get) => ({
  ...initialConfig(),

  /**
   * Adopts a server configuration document atomically and stamps it with its
   * version + fetch time, so one fetch paints precision, retention and
   * jurisdiction in a single render (never a mixed old/new snapshot).
   *
   * Version guard: a response carrying a lower version than what is already
   * loaded is a superseded request arriving out of order — reject the write
   * silently and leave the newer config intact. The hook layer is responsible
   * for surfacing "a newer configuration is already loaded" and re-fetching.
   */
  setConfig: (config: AppConfigurationView) => {
    if (!isPlainObject(config)) return;

    const { configVersion: currentVersion } = get();
    const incomingVersion = typeof config.configVersion === 'number' ? config.configVersion : null;
    if (
      currentVersion !== null &&
      incomingVersion !== null &&
      incomingVersion < currentVersion
    ) {
      return;
    }

    set({
      precision: isValidPrecision(config.precision) ? config.precision : DEFAULT_PRECISION,
      retentionYears:
        typeof config.retentionYears === 'number' && config.retentionYears > 0
          ? config.retentionYears
          : DEFAULT_RETENTION_YEARS,
      jurisdiction: typeof config.jurisdiction === 'string' ? config.jurisdiction : null,
      configVersion: incomingVersion,
      fetchedAt: new Date().toISOString(),
    });
  },

  /** Replaces the matrix wholesale — never appends, so nothing can layer extra grants onto a cached matrix. */
  setMatrix: (matrix: PermissionMatrixEntry[]) => set({ roleMatrix: asArray(matrix) }),

  /** Replaces the calendar list wholesale, same rationale as `setMatrix`. */
  setFiscalCalendars: (calendars: FiscalCalendar[]) =>
    set({ fiscalCalendars: asArray(calendars) }),

  /**
   * Marks the cache stale after an admin save (client-tier mirror of the
   * backend's Redis eviction on config-save) and lets the next read trigger a
   * refetch.
   *
   * Cached values and `configVersion` are intentionally preserved: the UI keeps
   * rendering the last-known document with a "v12 — refreshing…" hint instead
   * of flashing an empty state, and the version identity stays meaningful while
   * the data is stale.
   */
  invalidate: () => set({ fetchedAt: null }),

  /**
   * Wipes the whole cache back to spec defaults. MUST be called on every logout
   * and role-change path, or the next user of a shared workstation inherits the
   * previous user's permission matrix and jurisdiction.
   *
   * Distinct from `invalidate()`, which deliberately keeps data: this resets
   * every field, including `configVersion`, so no component can read a "fresh"
   * version stamp against cleared values. Guarded for idempotency so a rapid
   * logout -> navigate -> login sequence does not notify subscribers on an
   * already-clean store.
   */
  clear: () => {
    const state = get();
    const alreadyClean =
      state.precision === DEFAULT_PRECISION &&
      state.retentionYears === DEFAULT_RETENTION_YEARS &&
      state.jurisdiction === null &&
      state.roleMatrix.length === 0 &&
      state.fiscalCalendars.length === 0 &&
      state.configVersion === null &&
      state.fetchedAt === null;
    if (alreadyClean) return;

    set(initialConfig());
  },
}));

/** Consumed by `PrecisionSelect` and as `NumericCell` formatting defaults. Returns the stored reference. */
export const selectPrecision = (state: AdminConfigState): PrecisionConfig => state.precision;

/** Full matrix reference — stable across unrelated writes, so dense admin grids don't re-render per keystroke. */
export const selectRoleMatrix = (state: AdminConfigState): PermissionMatrixEntry[] =>
  state.roleMatrix;

/** Fallback calendar source for the fiscal-period picker after invalidation, while a refetch is in flight. */
export const selectFiscalCalendars = (state: AdminConfigState): FiscalCalendar[] =>
  state.fiscalCalendars;

export interface ConfigFreshness {
  stale: boolean;
  /** `null` when the config was never fetched or is invalidated (age unknowable). */
  ageSeconds: number | null;
}

/**
 * Freshness signal for the staleness indicator — never a retry trigger.
 *
 * Curried so each surface picks its own sensitivity. `fetchedAt === null`
 * reports stale with an unknown age: that single state covers "never fetched",
 * "default values in use" and "invalidated pending refetch", all of which need
 * the same visible (icon + text, colour alone is not enough) hint.
 */
export const selectIsConfigStale =
  (thresholdMinutes: number = DEFAULT_STALENESS_MINUTES) =>
  (state: AdminConfigState): ConfigFreshness => {
    if (state.fetchedAt === null) return { stale: true, ageSeconds: null };

    const fetched = new Date(state.fetchedAt).getTime();
    if (!Number.isFinite(fetched)) return { stale: true, ageSeconds: null };

    const threshold = Math.max(0, thresholdMinutes) * 60;
    return {
      stale: (Date.now() - fetched) / 1000 > threshold,
      ageSeconds: Math.max(0, (Date.now() - fetched) / 1000),
    };
  };
