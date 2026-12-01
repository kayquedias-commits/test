import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';

import {
  useConfiguration,
  useSaveConfiguration,
} from '../../api/hooks/useConfiguration';
import { selectRoleMatrix, useAdminConfigStore } from '../../app/store/adminConfigSlice';
import { FormRow } from '../../components/forms/FormRow';
import { NumberField } from '../../components/forms/NumberField';
import { PrecisionSelect } from '../../components/forms/PrecisionSelect';
import type {
  NegativeConvention,
  PrecisionPatch,
  PrecisionOptionSet,
  PrecisionSelectProps,
  RoundingMode,
} from '../../components/forms/PrecisionSelect';
import { Button } from '../../components/ui/Button';
import { Modal, useModalTrigger } from '../../components/ui/Modal';
import { SkeletonBlock, SkeletonTable } from '../../components/ui/SkeletonScreen';
import { toastBus } from '../../components/ui/Toast';
import { formatTimestampUTC } from '../../utils/dates';

interface ConfigErrorView {
  title?: string;
  message?: string;
  retryable?: boolean;
  correlationId?: string | null;
}

// The server version-row DTO field names have drifted across revisions
// (version_no/changed_at_utc vs. the normalized camelCase projection), so the
// row readers below accept either spelling instead of assuming one.
interface ConfigurationVersionRow {
  version?: number;
  version_no?: number;
  updated_at?: string;
  changed_at_utc?: string;
  updated_by?: string;
  changed_by?: string;
  superseded_by?: number | null;
}

interface ConfigurationQueryView {
  precision?: {
    currency_dp?: number;
    rate_dp?: number;
    rounding?: string;
    negative_convention?: string;
  };
  jurisdiction?: string | null;
  jurisdictionLabel?: string | null;
  retentionYears?: number;
  version?: number | null;
  versionHistory?: ConfigurationVersionRow[];
  version_history?: ConfigurationVersionRow[];
  versions?: ConfigurationVersionRow[];
  isLoading?: boolean;
  isPending?: boolean;
  isError?: boolean;
  error?: ConfigErrorView | null;
  refetch?: () => void;
}

interface SaveConfigurationView {
  mutateAsync: (variables: Record<string, unknown>) => Promise<unknown>;
  isPending?: boolean;
}

interface SaveErrorBanner {
  title: string;
  message: string;
}

interface ConfigDraft {
  currencyDp: number;
  rateDp: number;
  rounding: RoundingMode;
  negativeConvention: NegativeConvention;
  reportRetentionYears: string | null;
  auditRetentionYears: string | null;
  jurisdictionCode: string;
  locale: string;
}

interface FieldErrors {
  precision: string | null;
  reportRetention: string | null;
  auditRetention: string | null;
  jurisdictionCode: string | null;
  locale: string | null;
}

const ROUNDING_LABELS: Record<string, string> = {
  half_even: "Banker's rounding (round half to even)",
  half_up: 'Round half up',
};

const NEGATIVE_LABELS: Record<string, string> = {
  parentheses: 'Negatives in parentheses — ($1,234.56)',
  sign: 'Negatives with minus sign — -$1,234.56',
};

const ROLE_ORDER = ['Viewer', 'Generator', 'Approver', 'Admin'];

const JURISDICTION_PATTERN = /^[A-Za-z0-9_-]{1,10}$/;
const LOCALE_PATTERN = /^[A-Za-z0-9-]{2,35}$/;

const MIN_RETENTION_YEARS = 1;
const MAX_RETENTION_YEARS = 50;
const HISTORY_INITIAL_ROWS = 10;

const PAGE_STYLE: CSSProperties = {
  margin: '0 auto',
  maxWidth: 960,
  padding: 'var(--space-6, 24px) var(--space-4, 16px)',
};

const CARD_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #E2E8F0)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05))',
  margin: 0,
  padding: 'var(--space-6, 24px)',
  minWidth: 0,
};

const LEGEND_STYLE: CSSProperties = {
  color: 'var(--color-ink, #111827)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: '0 var(--space-2, 8px)',
};

const SECTION_STACK_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
};

const FIELD_GRID_STYLE: CSSProperties = {
  display: 'grid',
  gap: 'var(--space-4, 16px)',
  gridTemplateColumns: '1fr',
};

const TABLE_STYLE: CSSProperties = {
  borderCollapse: 'collapse',
  fontSize: 'var(--text-sm, 14px)',
  width: '100%',
};

const TH_STYLE: CSSProperties = {
  borderBottom: '2px solid var(--color-border, #CBD5E1)',
  color: 'var(--color-ink-muted, #475569)',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  letterSpacing: '0.04em',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  textAlign: 'left',
  textTransform: 'uppercase',
};

const TD_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border, #E2E8F0)',
  color: 'var(--color-ink, #0F172A)',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const CELL_CENTER_STYLE: CSSProperties = {
  ...TD_STYLE,
  textAlign: 'center',
};

const SCROLL_WRAPPER_STYLE: CSSProperties = {
  overflowX: 'auto',
};

const GLYPH_GRANTED_STYLE: CSSProperties = {
  color: 'var(--color-success, #16A34A)',
  fontSize: 'var(--text-base, 16px)',
  fontWeight: 'var(--font-bold, 700)',
};

const GLYPH_DENIED_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-base, 16px)',
};

const VISUALLY_HIDDEN_STYLE: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: 1,
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: 1,
};

const NOTE_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F0F9FF)',
  border: '1px solid var(--color-border, #BAE6FD)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink, #0369A1)',
  fontSize: 'var(--text-sm, 14px)',
  margin: 'var(--space-4, 16px) 0 0',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const ERROR_PANEL_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FEF2F2)',
  border: '1px solid var(--color-danger, #FECACA)',
  borderRadius: 'var(--radius-lg, 12px)',
  color: 'var(--color-danger, #991B1B)',
  padding: 'var(--space-6, 24px)',
  textAlign: 'center',
};

const INLINE_ERROR_STYLE: CSSProperties = {
  color: 'var(--color-danger, #B91C1C)',
  display: 'flex',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-2, 8px)',
  margin: 'var(--space-3, 12px) 0 0',
};

const FOOTER_BAR_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-4, 16px)',
  justifyContent: 'flex-end',
  marginTop: 'var(--space-8, 32px)',
};

const TEXT_INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1.5px solid var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #111827)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base, 16px)',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  width: '100%',
};

const NAV_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  marginBottom: 'var(--space-6, 24px)',
};

const NAV_LINK_STYLE: CSSProperties = {
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-ink, #111827)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  textDecoration: 'none',
};

const DIFF_LIST_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-2, 8px)',
  listStyle: 'none',
  margin: 'var(--space-4, 16px) 0 0',
  padding: 0,
};

function roundLabel(mode: string): string {
  return ROUNDING_LABELS[mode] ?? mode;
}

function negativeLabel(convention: string): string {
  return NEGATIVE_LABELS[convention] ?? convention;
}

function dpLabel(dp: number): string {
  return dp === 1 ? '1 decimal place' : `${dp} decimal places`;
}

function parseRetentionYears(value: string | null): number | null {
  if (value === null || value.trim() === '') return null;
  const parsed = Number(value);
  if (!Number.isInteger(parsed)) return null;
  return parsed;
}

function rowNumber(row: ConfigurationVersionRow): number | null {
  const raw = row.version_no ?? row.version;
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : null;
}

function rowTimestamp(row: ConfigurationVersionRow): string {
  const raw = row.changed_at_utc ?? row.updated_at;
  return typeof raw === 'string' ? raw : '';
}

function rowActor(row: ConfigurationVersionRow): string {
  const raw = row.changed_by ?? row.updated_by;
  return typeof raw === 'string' && raw.trim() !== '' ? raw : 'Unknown';
}

function isRoundingMode(candidate: unknown): candidate is RoundingMode {
  return candidate === 'half_even' || candidate === 'half_up';
}

function isNegativeConvention(candidate: unknown): candidate is NegativeConvention {
  return candidate === 'parentheses' || candidate === 'sign';
}

function seedDraft(query: ConfigurationQueryView): ConfigDraft {
  const precision = query.precision ?? {};
  const retentionYears =
    typeof query.retentionYears === 'number' && Number.isFinite(query.retentionYears)
      ? String(Math.trunc(query.retentionYears))
      : '7';
  return {
    currencyDp: typeof precision.currency_dp === 'number' ? precision.currency_dp : 2,
    rateDp: typeof precision.rate_dp === 'number' ? precision.rate_dp : 4,
    rounding: isRoundingMode(precision.rounding) ? precision.rounding : 'half_even',
    negativeConvention: isNegativeConvention(precision.negative_convention)
      ? precision.negative_convention
      : 'parentheses',
    reportRetentionYears: retentionYears,
    // No separate audit-retention slot exists in the server document yet; seed
    // it equal to the report retention, the smallest value that passes the
    // audit >= reports rule.
    auditRetentionYears: retentionYears,
    jurisdictionCode: typeof query.jurisdiction === 'string' ? query.jurisdiction : '',
    locale: '',
  };
}

function validateDraft(draft: ConfigDraft): FieldErrors {
  const errors: FieldErrors = {
    precision: null,
    reportRetention: null,
    auditRetention: null,
    jurisdictionCode: null,
    locale: null,
  };

  if (!Number.isInteger(draft.currencyDp) || draft.currencyDp !== 2) {
    errors.precision =
      'Decimal places for currency must be 2. Set currency precision to 2 or leave it unchanged.';
  } else if (!Number.isInteger(draft.rateDp) || draft.rateDp < 0 || draft.rateDp > 4) {
    errors.precision = 'Rate/ratio precision must be a whole number of decimal places up to 4.';
  }

  const reports = parseRetentionYears(draft.reportRetentionYears);
  const audit = parseRetentionYears(draft.auditRetentionYears);

  if (reports === null || reports < MIN_RETENTION_YEARS || reports > MAX_RETENTION_YEARS) {
    errors.reportRetention = `Approved-report retention must be a whole number of years between ${MIN_RETENTION_YEARS} and ${MAX_RETENTION_YEARS}.`;
  }
  if (audit === null || audit < MIN_RETENTION_YEARS || audit > MAX_RETENTION_YEARS) {
    errors.auditRetention = `Audit-log retention must be a whole number of years between ${MIN_RETENTION_YEARS} and ${MAX_RETENTION_YEARS}.`;
  }
  if (
    errors.reportRetention === null &&
    errors.auditRetention === null &&
    reports !== null &&
    audit !== null &&
    audit < reports
  ) {
    errors.auditRetention = `Audit-log retention (${audit} years) must be at least the approved-report retention (${reports} years). Increase audit-log retention to at least ${reports}.`;
  }

  if (!JURISDICTION_PATTERN.test(draft.jurisdictionCode)) {
    errors.jurisdictionCode =
      'Jurisdiction code must be 1–10 letters, digits, hyphens or underscores, e.g. US or GB-01.';
  }

  if (draft.locale.trim() !== '' && !LOCALE_PATTERN.test(draft.locale.trim())) {
    errors.locale =
      'Locale must be a BCP 47 tag of 2–35 letters, digits or hyphens, e.g. en-US.';
  }

  return errors;
}

interface DiffEntry {
  label: string;
  from: string;
  to: string;
}

function buildDiff(baseline: ConfigDraft, draft: ConfigDraft): DiffEntry[] {
  const entries: DiffEntry[] = [];
  if (baseline.currencyDp !== draft.currencyDp) {
    entries.push({
      label: 'Currency precision',
      from: dpLabel(baseline.currencyDp),
      to: dpLabel(draft.currencyDp),
    });
  }
  if (baseline.rateDp !== draft.rateDp) {
    entries.push({
      label: 'Rate/ratio precision',
      from: dpLabel(baseline.rateDp),
      to: dpLabel(draft.rateDp),
    });
  }
  if (baseline.rounding !== draft.rounding) {
    entries.push({
      label: 'Rounding mode',
      from: roundLabel(baseline.rounding),
      to: roundLabel(draft.rounding),
    });
  }
  if (baseline.negativeConvention !== draft.negativeConvention) {
    entries.push({
      label: 'Negatives convention',
      from: negativeLabel(baseline.negativeConvention),
      to: negativeLabel(draft.negativeConvention),
    });
  }
  if (baseline.reportRetentionYears !== draft.reportRetentionYears) {
    entries.push({
      label: 'Approved-report retention',
      from: `${baseline.reportRetentionYears ?? '—'} years`,
      to: `${draft.reportRetentionYears ?? '—'} years`,
    });
  }
  if (baseline.auditRetentionYears !== draft.auditRetentionYears) {
    entries.push({
      label: 'Audit-log retention',
      from: `${baseline.auditRetentionYears ?? '—'} years`,
      to: `${draft.auditRetentionYears ?? '—'} years`,
    });
  }
  if (baseline.jurisdictionCode !== draft.jurisdictionCode) {
    entries.push({
      label: 'Jurisdiction code',
      from: baseline.jurisdictionCode || '—',
      to: draft.jurisdictionCode,
    });
  }
  if (baseline.locale !== draft.locale) {
    entries.push({
      label: 'Console display locale',
      from: baseline.locale || '—',
      to: draft.locale || '—',
    });
  }
  return entries;
}

/**
 * Admin editor for the versioned configuration document (precision, retention,
 * jurisdiction), the read-only role–permission matrix, and the supersession
 * history that proves change control. Saves go through a confirmation dialog
 * carrying a field diff; the server writes the audit record and derives the
 * actor from the session token.
 */
export default function ConfigurationPage(): ReactElement {
  const rawQuery = useConfiguration() as unknown as ConfigurationQueryView;
  const save = useSaveConfiguration() as unknown as SaveConfigurationView;
  const roleMatrix = useAdminConfigStore(selectRoleMatrix);
  const confirm = useModalTrigger();

  const [draft, setDraft] = useState<ConfigDraft>(() => seedDraft(rawQuery));
  const [baselineJson, setBaselineJson] = useState<string>(() => JSON.stringify(seedDraft(rawQuery)));
  const [baselineDraft, setBaselineDraft] = useState<ConfigDraft>(() => seedDraft(rawQuery));
  const [saveError, setSaveError] = useState<SaveErrorBanner | null>(null);
  const [historyRows, setHistoryRows] = useState<number>(HISTORY_INITIAL_ROWS);

  const serverVersion = rawQuery.version ?? null;
  const queryRef = useRef(rawQuery);
  queryRef.current = rawQuery;

  // Re-seed only when the document version changes: keying on object identity
  // would overwrite an in-flight edit every time the query refetches.
  useEffect(() => {
    const seeded = seedDraft(queryRef.current);
    setDraft(seeded);
    setBaselineDraft(seeded);
    setBaselineJson(JSON.stringify(seeded));
    setSaveError(null);
  }, [serverVersion]);

  const isDirty = useMemo(() => JSON.stringify(draft) !== baselineJson, [draft, baselineJson]);
  const errors = useMemo(() => validateDraft(draft), [draft]);
  const isValid = useMemo(
    () => Object.values(errors).every((message) => message === null),
    [errors],
  );

  const isLoading = rawQuery.isLoading ?? rawQuery.isPending ?? false;
  const isPending = save.isPending === true;

  // The shared DTO pins rounding to 'half_even'; the jurisdictional 'half_up'
  // alternative travels as data (same local-widening cast PrecisionSelect uses).
  const precisionValue = useMemo(
    () =>
      ({
        currency_dp: draft.currencyDp,
        rate_dp: draft.rateDp,
        rounding: draft.rounding,
        negative_convention: draft.negativeConvention,
      }) as PrecisionSelectProps['value'],
    [draft.currencyDp, draft.rateDp, draft.rounding, draft.negativeConvention],
  );

  // Currency list intentionally offers 3/4 so the mirror-rule error path
  // (currency dp must be 2) is reachable from the UI, as wider jurisdictional
  // sets may allow those values elsewhere.
  const precisionOptions = useMemo<PrecisionOptionSet>(
    () => ({
      currencyDp: [2, 3, 4],
      rateDp: [0, 1, 2, 3, 4],
      roundingModes: ['half_even', 'half_up'],
      negativeConventions: ['parentheses', 'sign'],
    }),
    [],
  );

  const handlePrecisionChange = useCallback((patch: PrecisionPatch) => {
    setDraft((current) => ({
      currencyDp: patch.currency_dp ?? current.currencyDp,
      rateDp: patch.rate_dp ?? current.rateDp,
      rounding: patch.rounding ?? current.rounding,
      negativeConvention: patch.negative_convention ?? current.negativeConvention,
      reportRetentionYears: current.reportRetentionYears,
      auditRetentionYears: current.auditRetentionYears,
      jurisdictionCode: current.jurisdictionCode,
      locale: current.locale,
    }));
  }, []);

  const handleDiscard = useCallback(() => {
    setDraft(baselineDraft);
    setSaveError(null);
  }, [baselineDraft]);

  const canSave = isDirty && isValid && !isLoading && !isPending;
  const canSaveRef = useRef(canSave);
  canSaveRef.current = canSave;
  const confirmOpenRef = useRef(confirm.open);
  confirmOpenRef.current = confirm.open;

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
        event.preventDefault();
        // Ctrl+S reaches the confirmation gate, never a direct write.
        if (canSaveRef.current) confirmOpenRef.current();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!isDirty) return undefined;
    const guard = (event: BeforeUnloadEvent): void => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', guard);
    return () => window.removeEventListener('beforeunload', guard);
  }, [isDirty]);

  const diff = useMemo(() => buildDiff(baselineDraft, draft), [baselineDraft, draft]);

  const handleConfirmSave = useCallback(async () => {
    setSaveError(null);
    const reports = parseRetentionYears(draft.reportRetentionYears);
    const precisionPatch = {
      currency_dp: draft.currencyDp,
      rate_dp: draft.rateDp,
      rounding: draft.rounding,
      negative_convention: draft.negativeConvention,
    } as PrecisionSelectProps['value'];
    const variables: Record<string, unknown> = {
      precision: precisionPatch,
      retention_years: reports ?? undefined,
      jurisdiction: draft.jurisdictionCode,
      expectedVersion: serverVersion ?? undefined,
    };

    try {
      const result = (await save.mutateAsync(variables)) as { version_no?: number } | null;
      const nextVersion =
        typeof result?.version_no === 'number'
          ? result.version_no
          : typeof serverVersion === 'number'
            ? serverVersion + 1
            : null;

      useAdminConfigStore.getState().setConfig({
        precision: precisionPatch,
        retentionYears: reports ?? 7,
        jurisdiction: draft.jurisdictionCode,
        configVersion: nextVersion,
      });

      confirm.close();
      toastBus.push({
        tone: 'success',
        title: 'Configuration saved',
        description: `Version ${nextVersion ?? '?'} is recorded in the audit log and applies to reports generated after this change.`,
      });
    } catch (err) {
      const mapped = err as ConfigErrorView | null;
      const title =
        typeof mapped?.title === 'string' && mapped.title.trim() !== ''
          ? mapped.title
          : 'Save failed';
      const message =
        typeof mapped?.message === 'string' && mapped.message.trim() !== ''
          ? mapped.message
          : 'The configuration could not be saved. Your edits are preserved — try again.';
      setSaveError({ title, message });
      toastBus.push({ tone: 'error', title, description: message });
    }
  }, [confirm, draft, save, serverVersion]);

  const history = useMemo(() => {
    const rows = rawQuery.versionHistory ?? rawQuery.version_history ?? rawQuery.versions ?? [];
    return Array.isArray(rows) ? rows : [];
  }, [rawQuery]);

  const matrix = useMemo(() => {
    const entries = Array.isArray(roleMatrix) ? roleMatrix : [];
    const roles = Array.from(new Set(entries.map((entry) => String(entry.role))));
    roles.sort((a, b) => {
      const ia = ROLE_ORDER.indexOf(a);
      const ib = ROLE_ORDER.indexOf(b);
      return (ia === -1 ? ROLE_ORDER.length : ia) - (ib === -1 ? ROLE_ORDER.length : ib) || a.localeCompare(b);
    });
    const actions = Array.from(new Set(entries.map((entry) => String(entry.action))));
    return { roles, actions, entries };
  }, [roleMatrix]);

  const grantedFor = useCallback(
    (role: string, action: string): boolean =>
      matrix.entries.some(
        (entry) => String(entry.role) === role && String(entry.action) === action && entry.allowed === true,
      ),
    [matrix],
  );

  const saveHintId = 'config-save-hint';
  const saveHint = !isValid
    ? 'Fix the highlighted errors to enable saving.'
    : !isDirty
      ? 'Make a change to enable saving.'
      : 'Saves as a new configuration version after a confirmation step. You can also press Ctrl+S.';

  const showSkeleton = isLoading && rawQuery.precision === undefined;
  const showLoadError = rawQuery.isError === true && rawQuery.precision === undefined;

  return (
    <main aria-labelledby="config-page-title" style={PAGE_STYLE}>
      <header>
        <div
          style={{
            alignItems: 'baseline',
            display: 'flex',
            flexWrap: 'wrap',
            gap: 'var(--space-3, 12px)',
          }}
        >
          <h1
            id="config-page-title"
            style={{
              color: 'var(--color-ink, #111827)',
              fontSize: 'var(--text-2xl, 24px)',
              fontWeight: 'var(--font-bold, 700)',
              lineHeight: 'var(--leading-tight, 1.25)',
              margin: 0,
            }}
          >
            System Configuration
          </h1>
          {typeof serverVersion === 'number' && (
            <span
              style={{
                borderRadius: 'var(--radius-full, 9999px)',
                border: '1px solid var(--color-border, #E2E8F0)',
                color: 'var(--color-ink-muted, #475569)',
                fontVariantNumeric: 'tabular-nums',
                fontSize: 'var(--text-sm, 14px)',
                padding: 'var(--space-1, 4px) var(--space-3, 12px)',
              }}
            >
              Current version: v{serverVersion}
            </span>
          )}
          {isDirty && !showSkeleton && (
            <span role="status" style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)' }}>
              ● Unsaved changes
            </span>
          )}
        </div>
        <p style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)', marginTop: 'var(--space-2, 8px)' }}>
          Precision, retention and jurisdiction defaults apply to reports generated after each saved
          version. Every change is recorded in the audit log.
        </p>
      </header>

      <nav aria-label="Configuration sections" style={NAV_STYLE}>
        {[
          { href: '#config-precision-section', label: 'Precision' },
          { href: '#config-retention-section', label: 'Retention' },
          { href: '#config-jurisdiction-section', label: 'Jurisdiction' },
          { href: '#config-matrix-section', label: 'Roles' },
          { href: '#config-history-section', label: 'History' },
        ].map((link) => (
          <a
            key={link.href}
            href={link.href}
            style={{ ...NAV_LINK_STYLE, border: '1px solid var(--color-border, #E2E8F0)' }}
          >
            {link.label}
          </a>
        ))}
      </nav>

      {showSkeleton && (
        <div
          role="status"
          aria-label="Loading configuration"
          aria-busy="true"
          style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6, 24px)' }}
        >
          <span style={VISUALLY_HIDDEN_STYLE}>Loading configuration</span>
          {[192, 128, 96].map((height, index) => (
            <span key={`config-skeleton-card-${index}`} style={CARD_STYLE}>
              <SkeletonBlock width="100%" height={height} radius="var(--radius-md, 8px)" />
            </span>
          ))}
          <SkeletonTable rows={4} cols={4} rowHeight={44} srLabel="Loading configuration version history" />
        </div>
      )}

      {showLoadError && (
        <section role="alert" aria-labelledby="config-load-error-title" style={ERROR_PANEL_STYLE}>
          <h2 id="config-load-error-title" style={{ fontSize: 'var(--text-lg, 18px)', margin: '0 0 var(--space-2, 8px)' }}>
            {rawQuery.error?.title ?? 'Configuration could not be loaded'}
          </h2>
          <p style={{ fontSize: 'var(--text-base, 16px)', margin: '0 0 var(--space-4, 16px)' }}>
            {rawQuery.error?.message ?? 'The configuration service did not respond. Nothing has been edited yet — try again.'}
          </p>
          {typeof rawQuery.error?.correlationId === 'string' && (
            <p style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-xs, 12px)' }}>
              Reference: {rawQuery.error.correlationId}
            </p>
          )}
          <Button variant="secondary" onClick={() => rawQuery.refetch?.()}>
            Retry loading configuration
          </Button>
        </section>
      )}

      {!showSkeleton && !showLoadError && (
        <form
          aria-busy={isPending ? true : undefined}
          onSubmit={(event) => {
            event.preventDefault();
            if (canSave) confirm.open();
          }}
          style={SECTION_STACK_STYLE}
        >
          <section id="config-precision-section" aria-labelledby="config-precision-heading">
            <fieldset style={CARD_STYLE}>
              <legend id="config-precision-heading" style={LEGEND_STYLE}>
                Precision &amp; rounding
              </legend>
              <PrecisionSelect
                idPrefix="config-precision"
                options={precisionOptions}
                value={precisionValue}
                onChange={handlePrecisionChange}
                disabled={isPending}
              />
              {errors.precision !== null && (
                <p id="config-precision-error" role="alert" style={INLINE_ERROR_STYLE}>
                  <span aria-hidden="true">⚠</span>
                  {errors.precision}
                </p>
              )}
            </fieldset>
          </section>

          <section id="config-retention-section" aria-labelledby="config-retention-heading">
            <fieldset style={CARD_STYLE}>
              <legend id="config-retention-heading" style={LEGEND_STYLE}>
                Retention
              </legend>
              <div style={FIELD_GRID_STYLE}>
                <NumberField
                  allowEmpty={false}
                  disabled={isPending}
                  error={errors.reportRetention}
                  hint="Years a final approved report must remain retrievable. Default 7 years."
                  id="config-retention-reports"
                  label="Approved-report retention"
                  max={MAX_RETENTION_YEARS}
                  min={MIN_RETENTION_YEARS}
                  negativeMode="deny"
                  precision={0}
                  suffix="years"
                  value={draft.reportRetentionYears}
                  onChange={(value) => setDraft((current) => ({ ...current, reportRetentionYears: value }))}
                />
                <NumberField
                  allowEmpty={false}
                  disabled={isPending}
                  error={errors.auditRetention}
                  hint="Audit-log retention may equal the approved-report retention but can never be shorter."
                  id="config-retention-audit"
                  label="Audit-log retention"
                  max={MAX_RETENTION_YEARS}
                  min={MIN_RETENTION_YEARS}
                  negativeMode="deny"
                  precision={0}
                  suffix="years"
                  value={draft.auditRetentionYears}
                  onChange={(value) => setDraft((current) => ({ ...current, auditRetentionYears: value }))}
                />
              </div>
            </fieldset>
          </section>

          <section id="config-jurisdiction-section" aria-labelledby="config-jurisdiction-heading">
            <fieldset style={CARD_STYLE}>
              <legend id="config-jurisdiction-heading" style={LEGEND_STYLE}>
                Jurisdiction defaults
              </legend>
              <div style={FIELD_GRID_STYLE}>
                <FormRow
                  id="config-jurisdiction-code"
                  label="Jurisdiction code"
                  hint="Determines fiscal-calendar resolution and default decimal conventions. Changing it affects period boundaries for new reports."
                  error={errors.jurisdictionCode}
                  required
                >
                  <input
                    style={TEXT_INPUT_STYLE}
                    type="text"
                    maxLength={10}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={isPending}
                    placeholder="e.g., US"
                    value={draft.jurisdictionCode}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, jurisdictionCode: event.target.value }))
                    }
                  />
                </FormRow>
                <FormRow
                  id="config-locale"
                  label="Console display locale"
                  hint="Display-only preference for dates and numbers in this console; report periods stay in UTC. Example: en-US"
                  error={errors.locale}
                >
                  <input
                    style={TEXT_INPUT_STYLE}
                    type="text"
                    maxLength={35}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={isPending}
                    placeholder="e.g., en-US"
                    value={draft.locale}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, locale: event.target.value }))
                    }
                  />
                </FormRow>
              </div>
            </fieldset>
          </section>

          <section id="config-matrix-section" aria-labelledby="config-matrix-heading">
            <fieldset style={CARD_STYLE} disabled aria-describedby="config-matrix-note">
              <legend id="config-matrix-heading" style={LEGEND_STYLE}>
                Role–permission matrix (read-only)
              </legend>
              <div style={SCROLL_WRAPPER_STYLE}>
                <table style={TABLE_STYLE}>
                  <caption style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)', paddingBottom: 'var(--space-3, 12px)', textAlign: 'left' }}>
                    Role permissions across report actions. This view is display-only; to modify a
                    grant, visit Role Management.
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col" style={TH_STYLE}>
                        Role
                      </th>
                      {matrix.actions.map((action) => (
                        <th key={action} scope="col" style={{ ...TH_STYLE, textAlign: 'center' }}>
                          {action}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrix.roles.map((role) => (
                      <tr key={role}>
                        <th
                          scope="row"
                          style={{ ...TD_STYLE, fontWeight: 'var(--font-medium, 500)', textAlign: 'left', whiteSpace: 'nowrap' }}
                        >
                          {role}
                        </th>
                        {matrix.actions.map((action) => {
                          const granted = grantedFor(role, action);
                          return (
                            <td
                              key={`${role}-${action}`}
                              aria-label={granted ? 'Granted' : 'Not granted'}
                              style={CELL_CENTER_STYLE}
                            >
                              <span aria-hidden="true" style={granted ? GLYPH_GRANTED_STYLE : GLYPH_DENIED_STYLE}>
                                {granted ? '✓' : '—'}
                              </span>
                              <span style={VISUALLY_HIDDEN_STYLE}>{granted ? 'Granted' : 'Not granted'}</span>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </fieldset>
            <p id="config-matrix-note" style={NOTE_STYLE}>
              {'Read-only view — editing grants here could drift from the enforced policy. To change role permissions, visit '}
              <a href="/admin/roles" style={{ color: 'var(--color-primary, #2563EB)' }}>
                Role Management
              </a>
              .
            </p>
          </section>

          <section id="config-history-section" aria-labelledby="config-history-heading">
            <fieldset style={CARD_STYLE}>
              <legend id="config-history-heading" style={LEGEND_STYLE}>
                Version history
              </legend>
              {history.length === 0 ? (
                <p style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)', margin: 0 }}>
                  No prior versions recorded. This is the initial configuration.
                </p>
              ) : (
                <>
                  <div style={SCROLL_WRAPPER_STYLE}>
                    <table style={TABLE_STYLE}>
                      <caption style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)', paddingBottom: 'var(--space-3, 12px)', textAlign: 'left' }}>
                        Saved configuration versions, newest first. Past versions cannot be edited here.
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col" style={TH_STYLE}>Version</th>
                          <th scope="col" style={TH_STYLE}>Effective date (UTC)</th>
                          <th scope="col" style={TH_STYLE}>Updated by</th>
                          <th scope="col" style={TH_STYLE}>Superseded by</th>
                        </tr>
                      </thead>
                      <tbody>
                        {history.slice(0, historyRows).map((row, index) => {
                          const number = rowNumber(row);
                          const isCurrent = number !== null && number === serverVersion;
                          const supersededBy =
                            typeof row.superseded_by === 'number' && Number.isFinite(row.superseded_by)
                              ? row.superseded_by
                              : null;
                          return (
                            <tr
                              key={`config-version-${number ?? index}`}
                              style={isCurrent ? { borderLeft: '3px solid var(--color-primary, #2563EB)' } : undefined}
                            >
                              <td style={{ ...TD_STYLE, fontFamily: 'var(--font-mono, ui-monospace, monospace)', fontWeight: 'var(--font-medium, 500)' }}>
                                {number !== null ? `v${number}` : '—'}
                                {isCurrent && (
                                  <span
                                    style={{
                                      color: 'var(--color-ink-muted, #475569)',
                                      fontSize: 'var(--text-xs, 12px)',
                                      marginLeft: 'var(--space-2, 8px)',
                                    }}
                                  >
                                    Current
                                  </span>
                                )}
                              </td>
                              <td style={{ ...TD_STYLE, fontVariantNumeric: 'tabular-nums' }}>
                                {formatTimestampUTC(rowTimestamp(row))}
                              </td>
                              <td style={TD_STYLE}>{rowActor(row)}</td>
                              <td style={TD_STYLE}>
                                {supersededBy !== null ? (
                                  <a
                                    href={`/admin/configuration?version=${supersededBy}`}
                                    style={{ color: 'var(--color-primary, #2563EB)' }}
                                  >
                                    v{supersededBy}
                                  </a>
                                ) : (
                                  '—'
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  {history.length > historyRows && (
                    <Button variant="secondary" size="sm" style={{ marginTop: 'var(--space-4, 16px)' }} onClick={() => setHistoryRows((n) => n + HISTORY_INITIAL_ROWS)}>
                      View older versions
                    </Button>
                  )}
                </>
              )}
            </fieldset>
          </section>

          {saveError !== null && (
            <section role="alert" aria-labelledby="config-save-error-title" style={ERROR_PANEL_STYLE}>
              <h2 id="config-save-error-title" style={{ fontSize: 'var(--text-lg, 18px)', margin: '0 0 var(--space-2, 8px)' }}>
                {saveError.title}
              </h2>
              <p style={{ fontSize: 'var(--text-base, 16px)', margin: '0 0 var(--space-4, 16px)' }}>
                {saveError.message} Your edits are preserved.
              </p>
              <Button variant="secondary" onClick={() => confirm.open()}>
                Retry save
              </Button>
            </section>
          )}

          <div style={FOOTER_BAR_STYLE}>
            <span id={saveHintId} role="status" style={{ color: 'var(--color-ink-muted, #475569)', fontSize: 'var(--text-sm, 14px)', marginRight: 'auto' }}>
              {saveHint}
            </span>
            {isDirty && (
              <Button variant="ghost" onClick={handleDiscard} disabled={isPending}>
                Discard changes
              </Button>
            )}
            <Button
              variant="primary"
              aria-describedby={saveHintId}
              disabled={!canSave}
              loading={isPending}
              onClick={() => confirm.open()}
            >
              {isPending ? 'Saving…' : 'Save configuration'}
            </Button>
          </div>
        </form>
      )}

      <Modal
        open={confirm.isOpen}
        title="Confirm configuration changes"
        titleId="config-confirm-title"
        onClose={() => confirm.close()}
        pending={isPending}
        returnFocusTo={confirm.returnFocusTo}
        footer={
          <>
            <Button variant="secondary" onClick={() => confirm.close()} disabled={isPending}>
              Cancel
            </Button>
            <Button variant="primary" onClick={handleConfirmSave} loading={isPending}>
              Confirm &amp; save
            </Button>
          </>
        }
      >
        <p
          style={{
            margin: 0,
            fontSize: 'var(--text-sm, 14px)',
            color: 'var(--color-ink-muted, #475569)',
          }}
        >
          Saves as a new configuration version, is recorded in the audit log, and applies to reports
          generated after this change.
        </p>
        {diff.length === 0 ? (
          <p style={{ fontSize: 'var(--text-sm, 14px)', margin: 'var(--space-4, 16px) 0 0' }}>
            No material changes detected.
          </p>
        ) : (
          <ul style={DIFF_LIST_STYLE}>
            {diff.map((entry) => (
              <li key={entry.label}>
                <span style={{ fontWeight: 'var(--font-medium, 500)' }}>{entry.label}: </span>
                <span style={{ color: 'var(--color-ink-muted, #6B7280)' }}>{entry.from}</span>
                {' → '}
                <span style={{ color: 'var(--color-primary, #2563EB)' }}>{entry.to}</span>
              </li>
            ))}
          </ul>
        )}
      </Modal>
    </main>
  );
}
