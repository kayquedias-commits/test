/**
 * Post-auth navigation-context capture and replay.
 *
 * On token expiry the backend answers 401 with an `X-Redirect-Context`
 * envelope; the frontend counterpart lives here. Before the client hands the
 * analyst to the login screen, `saveRedirectContext` records where they were
 * and what they had half-entered; after re-authentication
 * `<RedirectContextReplay />` consumes that record exactly once, seeds the
 * parameter store, and returns them to the same view — so an involuntary 401
 * in the middle of a close cycle never discards minutes of data entry.
 *
 * Lifecycle: save (on 401 / before an explicit login redirect) → consume on
 * the `isAuthenticated` false→true edge → single-use clear. Saving twice
 * overwrites with the fresher context; consuming is what makes it expire.
 *
 * @security The sessionStorage payload is route coordinates plus the user's
 * own input draft — never tokens, response bodies, or rendered financial
 * values. Everything read back is untrusted (any same-origin script,
 * extension, or devtools session can write it), so `consumeRedirectContext`
 * re-validates the path against an in-app allowlist before it reaches
 * `useNavigate` (CWE-601) and structurally gates the draft before it reaches
 * the store (CWE-1321/CWE-79) — a failing check discards the whole context,
 * never a partial one. Single-use consumption and a 30-minute TTL bound the
 * replay window; privileged routes are replayed only to a principal whose
 * roles grant them (CWE-639). Console output carries key names and error
 * classes only, never payload content.
 */

import { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';

import { useReportParametersStore, type ReportParameterDraft } from '@/app/store/reportParametersSlice';
import { useAuth } from '@/auth/AuthProvider';
import { clearDraft, loadDraftResult, saveDraft } from '@/utils/formPersistence';

/** Documented consumer key in formPersistence.ts (which adds the app prefix). */
const CONTEXT_KEY = 'redirect-context';

// Comfortably longer than a 15-minute access token plus one login round-trip;
// beyond it the interrupted task is almost certainly abandoned.
const STALE_AFTER_MS = 30 * 60 * 1000;

// Rejects far-future `savedAt` values planted to dodge the staleness check.
const MAX_CLOCK_SKEW_MS = 60 * 1000;

const MAX_CONTEXT_CHARS = 32_000;
const MAX_SEARCH_CHARS = 2048;
const MAX_STRING_LENGTH = 256;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KNOWN_DRAFT_FIELDS: readonly string[] = [
  'report_type',
  'period_start',
  'period_end',
  'entity_id',
  'fiscal_calendar_id',
  'filters',
  'formatting_options',
];

const KNOWN_REPORT_TYPES = new Set([
  'income_statement',
  'balance_sheet',
  'cash_flow',
  'trial_balance',
  'ad_hoc',
]);

const FILTER_DIMENSIONS = new Set(['department', 'cost_center', 'account_range']);
const FILTER_OPS = new Set(['in', 'between', 'eq']);
const MAX_FILTERS = 50;
const MAX_FILTER_VALUES = 100;
const MAX_VISIBLE_COLUMNS = 64;
const MAX_DP = 8;

const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

// Anything scheme-shaped must never reach a location, even after decoding.
const FORBIDDEN_SCHEMES = ['javascript:', 'data:', 'blob:', 'vbscript:'];

// Markup and C0 control characters only. Spaces and hyphens are routine in
// department and cost-center names ("Cost Center 1", "R&D" aside) and must
// not be rejected. Framework escaping at render time stays the primary
// defense; this is only the entry gate.
const FORBIDDEN_STRING_CHARS = /[<>"'`&\u0000-\u001f]/;

const PRIVILEGED_PREFIXES: readonly string[] = ['/admin', '/role-assignment', '/api-keys'];

const PRIVILEGED_ROLE = 'admin';

export interface SavedRedirectContext {
  path: string;
  search: string;
  params: ReportParameterDraft | null;
  savedAt: number;
}

export interface ConsumedRedirectContext {
  path: string;
  params: ReportParameterDraft | null;
}

function containsForbiddenScheme(value: string): boolean {
  const lower = value.toLowerCase();
  if (FORBIDDEN_SCHEMES.some((scheme) => lower.includes(scheme))) return true;
  try {
    // %6a%61… style evasion; a malformed escape is itself grounds for
    // rejection rather than a reason to trust the string.
    const decoded = decodeURIComponent(lower);
    return FORBIDDEN_SCHEMES.some((scheme) => decoded.includes(scheme));
  } catch {
    return true;
  }
}

/**
 * True only for a same-origin absolute in-app path. Allowlist by
 * construction: single leading slash, no host, no scheme, no query or
 * fragment, and a `URL` origin assertion as the backstop for the bypass
 * shapes that string tests alone keep missing.
 */
export function isValidInAppPath(raw: unknown): boolean {
  if (typeof raw !== 'string' || raw.length === 0 || raw.trim() !== raw) return false;
  if (raw[0] !== '/' || raw.startsWith('//')) return false;
  if (raw.includes('\\') || raw.includes('?') || raw.includes('#')) return false;
  if (containsForbiddenScheme(raw)) return false;
  if (typeof window === 'undefined') return false;
  try {
    const parsed = new URL(raw, window.location.origin);
    return parsed.origin === window.location.origin;
  } catch {
    return false;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasForbiddenKey(value: unknown, depth: number): boolean {
  if (depth > 3) return false;
  if (Array.isArray(value)) return value.some((item) => hasForbiddenKey(item, depth + 1));
  if (!isPlainObject(value)) return false;
  return Object.keys(value).some((key) => FORBIDDEN_KEYS.has(key) || hasForbiddenKey(value[key], depth + 1));
}

function isSafeString(value: unknown, maxLength: number): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maxLength &&
    !FORBIDDEN_STRING_CHARS.test(value)
  );
}

function isSafeStringArray(value: unknown, maxItems: number): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= maxItems &&
    value.every((item) => isSafeString(item, MAX_STRING_LENGTH))
  );
}

function isSafeFilters(value: unknown): boolean {
  if (!Array.isArray(value) || value.length > MAX_FILTERS) return false;
  return value.every((raw) => {
    if (!isPlainObject(raw)) return false;
    const keys = Object.keys(raw);
    if (keys.length !== 3 || !keys.every((k) => k === 'dimension' || k === 'op' || k === 'values')) return false;
    if (typeof raw.dimension !== 'string' || !FILTER_DIMENSIONS.has(raw.dimension)) return false;
    if (typeof raw.op !== 'string' || !FILTER_OPS.has(raw.op)) return false;
    return isSafeStringArray(raw.values, MAX_FILTER_VALUES);
  });
}

function isFormattingOptionsSafe(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (key !== 'precision' && key !== 'column_visibility') return false;
  }
  const { precision, column_visibility: columnVisibility } = value;
  if (columnVisibility !== undefined && !isSafeStringArray(columnVisibility, MAX_VISIBLE_COLUMNS)) return false;
  if (precision === undefined) return true;
  if (!isPlainObject(precision)) return false;
  for (const [key, field] of Object.entries(precision)) {
    if (!['currency_dp', 'rate_dp', 'rounding', 'negative_convention'].includes(key)) return false;
    if (typeof field === 'string' && !isSafeString(field, MAX_STRING_LENGTH)) return false;
    if (typeof field === 'number' && (!Number.isInteger(field) || field < 0 || field > MAX_DP)) return false;
  }
  return true;
}

/**
 * Structural gate for a draft read back from storage. Deliberately narrower
 * than the store's own `restore()` sanitiser: it rejects whole payloads that
 * are malformed, oversized, or carry markup, and leaves per-field semantics
 * to the key allowlist inside `setParams`.
 */
function isSafeDraft(value: unknown): value is ReportParameterDraft {
  if (!isPlainObject(value) || hasForbiddenKey(value, 0)) return false;
  for (const key of Object.keys(value)) {
    if (!KNOWN_DRAFT_FIELDS.includes(key)) return false;
  }
  const { report_type: reportType, period_start: periodStart, period_end: periodEnd } = value;
  const { entity_id: entityId, fiscal_calendar_id: fiscalCalendarId } = value;
  if (reportType !== undefined && !(isSafeString(reportType, 64) && KNOWN_REPORT_TYPES.has(reportType))) {
    return false;
  }
  if (periodStart !== undefined && !(isSafeString(periodStart, 10) && ISO_DATE_PATTERN.test(periodStart))) {
    return false;
  }
  if (periodEnd !== undefined && !(isSafeString(periodEnd, 10) && ISO_DATE_PATTERN.test(periodEnd))) {
    return false;
  }
  if (entityId !== undefined && !(isSafeString(entityId, 64) && OPAQUE_ID_PATTERN.test(entityId))) return false;
  if (
    fiscalCalendarId !== undefined &&
    !(isSafeString(fiscalCalendarId, 64) && OPAQUE_ID_PATTERN.test(fiscalCalendarId))
  ) {
    return false;
  }
  if (value.filters !== undefined && !isSafeFilters(value.filters)) return false;
  if (value.formatting_options !== undefined && !isFormattingOptionsSafe(value.formatting_options)) return false;
  return true;
}

function isPrivilegedPath(path: string): boolean {
  return PRIVILEGED_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}

function isUsableSearch(value: unknown): boolean {
  return typeof value === 'string' && value.length <= MAX_SEARCH_CHARS && !containsForbiddenScheme(value);
}

/**
 * Records the current route and in-progress draft so a re-authentication can
 * resume them. Returns true only when the context was actually persisted —
 * false means "nothing was saved", and callers (SessionExpiredPage) must
 * withhold any "your parameters were saved" promise in that case.
 */
export function saveRedirectContext(
  loc: { pathname: string; search: string },
  params?: ReportParameterDraft | null,
): boolean {
  try {
    if (!isValidInAppPath(loc.pathname)) {
      console.warn('RedirectContextReplay: redirect context not saved — path rejected.');
      return false;
    }

    const payload: SavedRedirectContext = {
      path: loc.pathname,
      search: isUsableSearch(loc.search) ? loc.search : '',
      params: params ?? null,
      savedAt: Date.now(),
    };

    if (JSON.stringify(payload).length > MAX_CONTEXT_CHARS) {
      console.warn('RedirectContextReplay: redirect context exceeds size budget — not saved.');
      return false;
    }

    return saveDraft(CONTEXT_KEY, payload);
  } catch {
    console.warn('RedirectContextReplay: unable to record redirect context.');
    return false;
  }
}

/**
 * Reads, validates and clears the stored context (single use, mirroring the
 * backend's replay-once idempotency). Pass the authenticated principal's
 * roles so privileged routes replay only for someone allowed there; omitting
 * them fails closed for those routes. Returns null when nothing restorable
 * is present.
 */
export function consumeRedirectContext(roles?: readonly string[]): ConsumedRedirectContext | null {
  try {
    const result = loadDraftResult<SavedRedirectContext>(CONTEXT_KEY);
    if (result.status !== 'ok') {
      // Purge unreadable entries so a poisoned key cannot be re-read on every
      // later mount; 'missing'/'unavailable' have nothing to clear.
      if (result.status === 'corrupt' || result.status === 'version_mismatch') {
        clearDraft(CONTEXT_KEY);
      }
      return null;
    }

    const context = result.value;
    if (!isPlainObject(context)) {
      clearDraft(CONTEXT_KEY);
      return null;
    }

    const { savedAt, path, search } = context;
    const now = Date.now();
    if (typeof savedAt !== 'number' || now - savedAt > STALE_AFTER_MS || savedAt - now > MAX_CLOCK_SKEW_MS) {
      clearDraft(CONTEXT_KEY);
      return null;
    }

    // Only the path is replayed. A query string is the most forgeable part of
    // a stored location, so an unusable one voids the whole context instead
    // of riding along to the destination page.
    if (!isValidInAppPath(path) || !isUsableSearch(search)) {
      clearDraft(CONTEXT_KEY);
      return null;
    }

    if (isPrivilegedPath(path) && !roles?.includes(PRIVILEGED_ROLE)) {
      clearDraft(CONTEXT_KEY);
      return null;
    }

    let params: ReportParameterDraft | null = null;
    if (context.params !== null && context.params !== undefined) {
      if (!isSafeDraft(context.params)) {
        clearDraft(CONTEXT_KEY);
        return null;
      }
      params = context.params;
    }

    clearDraft(CONTEXT_KEY);
    return { path, params };
  } catch {
    clearDraft(CONTEXT_KEY);
    console.warn('RedirectContextReplay: redirect context discarded.');
    return null;
  }
}

/**
 * Invisible bridge between re-authentication and the view the user lost.
 * Mounted once inside the authenticated tree: on the `isAuthenticated`
 * false→true edge it replays a stored context, hydrating the parameter store
 * before navigating so the wizard never paints an empty form first. Renders
 * null in every state — no DOM, no focus order, no layout contribution.
 */
export function RedirectContextReplay(): null {
  const navigate = useNavigate();
  const { isAuthenticated, user } = useAuth();
  const roles = user?.roles;

  // 'undefined' is load-bearing: a fresh session must not mistake its first
  // authenticated render for a recovery.
  const previousAuthRef = useRef<boolean | undefined>(undefined);
  const replayedRef = useRef(false);

  useEffect(() => {
    const previous = previousAuthRef.current;
    previousAuthRef.current = isAuthenticated;

    // Set before any side effect and never reset on unmount: StrictMode's
    // double-invoked effect must not replay a context already navigated to.
    if (replayedRef.current) return;
    if (previous !== false || isAuthenticated !== true) return;
    replayedRef.current = true;

    const context = consumeRedirectContext(roles);
    if (!context) return;

    if (context.params) {
      useReportParametersStore.getState().setParams(context.params);
    }
    navigate(context.path, { replace: true });
  }, [isAuthenticated, roles, navigate]);

  return null;
}

export default RedirectContextReplay;
