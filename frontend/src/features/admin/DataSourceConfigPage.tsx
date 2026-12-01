/**
 * Admin route `/admin/data-sources`: upstream connector metadata editor.
 *
 * The application consumes data through a connector contract; upstream systems are
 * out of scope, so this page edits connection *metadata* only and never handles
 * secret material — the only credential surface here is an opaque secrets-manager
 * reference (`credential_reference`). Saving any field on a card runs through the
 * hook's MFA step-up gate, and the server independently re-validates scope and the
 * step-up `acr` claim on every write: the client-side notice is an affordance,
 * never an authorization decision.
 *
 * Each card owns its own `useUpdateDataSource()` instance so a 502 on one source
 * locks only that card (bulkhead mirrored in the UI); sibling cards stay operable
 * and carry no `aria-busy`.
 *
 * @security Every server string (`name`, `baseUrl`, `schemaContractId`,
 * `credentialReference`, health/freshness labels) is untrusted and reaches the DOM
 * solely as a JSX text child or `aria-label` value — never as markup, a class name,
 * a `style`/`href`/`src` value, or a request target. The endpoint URL is never
 * fetched or linked from the browser: connection testing is backend-only, so an
 * admin-entered URL cannot become an SSRF-by-proxy or link-injection sink. Drafts
 * live in component state only — deliberately outside `formPersistence`,
 * `sessionStorage` and `localStorage`, so a stored XSS payload cannot enumerate
 * credential reference paths (CWE-522). The paste heuristic sets a boolean and a
 * static sentence; the pasted string is never echoed. Error panels render only
 * `ConfigError`'s developer-authored `title`/`message`/`nextSteps` plus an opaque
 * correlation id — never a wire body (CWE-79, CWE-200).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CSSProperties,
  ChangeEvent,
  KeyboardEvent as ReactKeyboardEvent,
  ReactElement,
} from 'react';

import { ConfigError, useDataSources, useUpdateDataSource } from '@/api/hooks/useConfiguration';
import type { DataSourceHealth, DataSourceView, DataSourcesResult } from '@/api/hooks/useConfiguration';
import { FormRow } from '@/components/forms/FormRow';
import { Button } from '@/components/ui/Button';
import { Modal, useModalTrigger } from '@/components/ui/Modal';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import { toastBus } from '@/components/ui/Toast';
import { Tooltip } from '@/components/ui/Tooltip';

const TIMEOUT_MIN_MS = 100;
const TIMEOUT_MAX_MS = 30000;
const FAILURE_MIN = 1;
const FAILURE_MAX = 20;
// Assumed accepted range for the circuit re-check delay: the connector DTO carries
// `open_seconds` but publishes no bound, so this mirrors the breaker defaults.
const OPEN_SECONDS_MIN = 5;
const OPEN_SECONDS_MAX = 3600;
const CONTRACT_ID_MAX_LENGTH = 128;
const REFERENCE_MAX_LENGTH = 256;
// Relative ages recompute on a 30s tick: a per-second tick would re-render every
// card continuously and cost INP headroom for no readable change.
const AGE_TICK_MS = 30_000;
const SKELETON_COUNT = 3;
// Hick's Law: the list scrolls rather than presenting more than this many cards at once.
const VISIBLE_BEFORE_SCROLL = 7;
const CREDENTIAL_EXAMPLE = 'vault:kv/gl-readonly';
const SKELETON_MIN_HEIGHT = '228px';

const KIND_LABELS: Record<DataSourceView['kind'], string> = {
  erp: 'ERP',
  gl_database: 'General-ledger database',
  banking_api: 'Banking API',
  payroll: 'Payroll service',
  other: 'Other',
};

const CREDENTIAL_HELP =
  'This is a reference path, not the secret itself. Accepted formats: vault:kv/<path> or aws:secret/<name>. The application resolves it server-side.';

/** Structural twin of the API seam's write contract, so no type crosses outside it. */
interface DataSourcePatch {
  base_url?: string;
  schema_contract_id?: string;
  timeout_ms?: number;
  breaker_thresholds?: { consecutive_failures: number; open_seconds: number };
  credential_reference?: string;
}

/** Numeric fields stay strings mid-edit so a half-typed value is not silently clobbered. */
interface DataSourceDraft {
  baseUrl: string;
  schemaContractId: string;
  timeoutMs: string;
  consecutiveFailures: string;
  openSeconds: string;
  /** Null means "unchanged": the current reference stays in force and is not re-sent. */
  credentialReference: string | null;
}

type DraftFieldKey = keyof Omit<DataSourceDraft, 'credentialReference'>;

interface DiffEntry {
  label: string;
  previous: string;
  next: string;
}

const FIELDS: DraftFieldKey[] = ['baseUrl', 'schemaContractId', 'timeoutMs', 'consecutiveFailures', 'openSeconds'];

function emptyDraft(view: DataSourceView): DataSourceDraft {
  return {
    baseUrl: view.baseUrl,
    schemaContractId: view.schemaContractId,
    timeoutMs: Number.isFinite(view.timeoutMs) ? String(view.timeoutMs) : '',
    // The connector view publishes neither breaker sub-field, so both start blank
    // rather than being seeded with a fabricated value a save would then persist.
    consecutiveFailures: '',
    openSeconds: '',
    credentialReference: null,
  };
}

/**
 * RFC 3986 scheme check rather than a regex: `new URL()` parses `javascript:alert(1)//`
 * and friends correctly, so no bypass slips through a hand-rolled pattern. `http:`,
 * `ftp:`, `data:` and `about:` all fail closed against the TLS requirement. A UX gate
 * only — the API layer validates the scheme again on save.
 */
function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value.trim()).protocol === 'https:';
  } catch {
    return false;
  }
}

function parseBoundedInt(value: string, min: number, max: number): number | null {
  const trimmed = value.trim();
  if (trimmed === '') return null;
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

function formatBound(value: number): string {
  return value.toLocaleString();
}

function validateField(draft: DataSourceDraft, field: DraftFieldKey): string | null {
  switch (field) {
    case 'baseUrl': {
      const trimmed = draft.baseUrl.trim();
      if (trimmed === '') return 'Endpoint URL is required.';
      if (!isHttpsUrl(trimmed)) {
        return 'Endpoint must use https:// — connections require encrypted transport. http:// endpoints are not accepted.';
      }
      return null;
    }
    case 'schemaContractId': {
      const trimmed = draft.schemaContractId.trim();
      if (trimmed === '') {
        return 'Schema contract ID is required — it identifies the connector contract this source feeds.';
      }
      if (trimmed.length > CONTRACT_ID_MAX_LENGTH) {
        return `Schema contract ID must be ${CONTRACT_ID_MAX_LENGTH} characters or fewer.`;
      }
      return null;
    }
    case 'timeoutMs': {
      const trimmed = draft.timeoutMs.trim();
      if (trimmed === '') return 'Request timeout is required.';
      if (parseBoundedInt(trimmed, TIMEOUT_MIN_MS, TIMEOUT_MAX_MS) === null) {
        return `Timeout must be a whole number of milliseconds between ${formatBound(TIMEOUT_MIN_MS)} and ${formatBound(TIMEOUT_MAX_MS)}.`;
      }
      return null;
    }
    case 'consecutiveFailures':
    case 'openSeconds': {
      // The two breaker sub-fields are one unit on the wire: `breaker_thresholds`
      // carries both, so a partial pair would reset the other to its server default.
      const own = field === 'consecutiveFailures' ? draft.consecutiveFailures : draft.openSeconds;
      const other = field === 'consecutiveFailures' ? draft.openSeconds : draft.consecutiveFailures;
      if (own.trim() === '') {
        return other.trim() === ''
          ? null
          : 'Set both breaker values together, or clear both to leave the current settings in force.';
      }
      const bounds: [number, number] =
        field === 'consecutiveFailures' ? [FAILURE_MIN, FAILURE_MAX] : [OPEN_SECONDS_MIN, OPEN_SECONDS_MAX];
      if (parseBoundedInt(own, bounds[0], bounds[1]) === null) {
        return `Must be a whole number between ${formatBound(bounds[0])} and ${formatBound(bounds[1])}.`;
      }
      return null;
    }
    default:
      return null;
  }
}

function validateDraft(draft: DataSourceDraft): Partial<Record<DraftFieldKey, string>> {
  const errors: Partial<Record<DraftFieldKey, string>> = {};
  for (const field of FIELDS) {
    const message = validateField(draft, field);
    if (message !== null) errors[field] = message;
  }
  return errors;
}

/** Diff-only patch: a field is sent only when it is valid and actually differs. */
function buildPatch(view: DataSourceView, draft: DataSourceDraft): DataSourcePatch {
  const patch: DataSourcePatch = {};

  const baseUrl = draft.baseUrl.trim();
  if (baseUrl !== view.baseUrl && isHttpsUrl(baseUrl)) patch.base_url = baseUrl;

  const contractId = draft.schemaContractId.trim();
  if (contractId !== view.schemaContractId && contractId !== '' && contractId.length <= CONTRACT_ID_MAX_LENGTH) {
    patch.schema_contract_id = contractId;
  }

  const timeoutMs = parseBoundedInt(draft.timeoutMs, TIMEOUT_MIN_MS, TIMEOUT_MAX_MS);
  if (timeoutMs !== null && timeoutMs !== view.timeoutMs) patch.timeout_ms = timeoutMs;

  const failures = parseBoundedInt(draft.consecutiveFailures, FAILURE_MIN, FAILURE_MAX);
  const openSeconds = parseBoundedInt(draft.openSeconds, OPEN_SECONDS_MIN, OPEN_SECONDS_MAX);
  if (failures !== null && openSeconds !== null) {
    patch.breaker_thresholds = { consecutive_failures: failures, open_seconds: openSeconds };
  }

  if (draft.credentialReference !== null) {
    const reference = draft.credentialReference.trim();
    if (reference !== '' && reference !== view.credentialReference) patch.credential_reference = reference;
  }

  return patch;
}

/**
 * Before→after pairs for the confirmation modal, derived from the same patch the
 * mutation sends so the admin reviews exactly what will be written.
 */
function buildDiff(view: DataSourceView, patch: DataSourcePatch): DiffEntry[] {
  const entries: DiffEntry[] = [];
  const push = (label: string, previous: string, next: string): void => {
    entries.push({ label, previous, next });
  };

  if (patch.base_url !== undefined) push('Endpoint URL', view.baseUrl, patch.base_url);
  if (patch.schema_contract_id !== undefined) {
    push('Schema contract ID', view.schemaContractId, patch.schema_contract_id);
  }
  if (patch.timeout_ms !== undefined) {
    push('Request timeout', `${formatBound(view.timeoutMs)} ms`, `${formatBound(patch.timeout_ms)} ms`);
  }
  if (patch.breaker_thresholds !== undefined) {
    push(
      'Failures before circuit opens',
      'Not published by this source — saved with this change',
      String(patch.breaker_thresholds.consecutive_failures),
    );
    push(
      'Seconds before circuit re-checks',
      'Not published by this source — saved with this change',
      String(patch.breaker_thresholds.open_seconds),
    );
  }
  if (patch.credential_reference !== undefined) {
    push('Credential reference', view.credentialReference, patch.credential_reference);
  }

  return entries;
}

/**
 * Advisory only, never a submission gate: legitimate reference paths can be long, so
 * a match warns and still allows the save. Returns a boolean so the caller renders a
 * static sentence without echoing the pasted value (CWE-200).
 */
function looksLikeSecret(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') return false;
  if (trimmed.includes('-----BEGIN')) return true;
  if (trimmed.length > 128) return true;
  return /^[A-Za-z0-9+/=]{40,}$/.test(trimmed);
}

/**
 * The list query's loading/error/retry flags arrive on a base type owned by the hooks
 * module, so they are read through an optional-membership probe rather than hard-coded
 * names: a base-type change then degrades to "not loading, no retry affordance"
 * instead of a crash or a silently undefined boolean.
 */
interface QueryMeta {
  isLoading: boolean;
  isError: boolean;
  error: ConfigError | null;
  isStale: boolean;
  canRetry: boolean;
  retry: () => void;
}

function readQueryMeta(result: DataSourcesResult): QueryMeta {
  const probe = result as unknown as Record<string, unknown>;
  const flag = (key: string): boolean => probe[key] === true;
  const refetch = probe.refetch;
  const rawError = probe.error;

  return {
    isLoading: flag('isPending') || flag('isLoading'),
    isError: flag('isError'),
    error: rawError instanceof ConfigError ? rawError : null,
    isStale: flag('isStale'),
    canRetry: typeof refetch === 'function',
    retry: () => {
      if (typeof refetch === 'function') (refetch as () => unknown)();
    },
  };
}

/**
 * Recomputes relative freshness ages on a slow tick. The value itself is not read for
 * layout — it exists to re-render the header, whose reserved height absorbs the change
 * so a lengthening age string cannot shift the card body.
 */
function useAgeTick(): number {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setTick((current) => current + 1), AGE_TICK_MS);
    return () => window.clearInterval(timer);
  }, []);
  return tick;
}

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const PAGE_STYLE: CSSProperties = {
  maxWidth: '960px',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
};

const CARD_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
  maxWidth: '760px',
  padding: 'var(--space-6, 24px)',
  borderRadius: 'var(--radius-lg, 12px)',
  border: '1px solid var(--color-border-subtle, #E5E7EB)',
  boxShadow: 'var(--shadow-sm)',
  background: 'var(--color-surface-primary, #FFFFFF)',
};

const CARD_HEADER_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  justifyContent: 'space-between',
  gap: 'var(--space-4, 16px)',
};

const CARD_TITLE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-xl, 20px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
};

const FIELD_STACK_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
};

const CLUSTER_STYLE: CSSProperties = {
  border: 'none',
  margin: 0,
  padding: 0,
  minWidth: 0,
};

const CLUSTER_LEGEND_STYLE: CSSProperties = {
  ...CLUSTER_STYLE,
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-semibold, 600)',
  letterSpacing: '0.02em',
  textTransform: 'uppercase',
  color: 'var(--color-text-tertiary, #6B7280)',
};

const FOOTER_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  justifyContent: 'flex-end',
  gap: 'var(--space-3, 12px)',
};

const INPUT_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  width: '100%',
  minHeight: '44px',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  borderRadius: 'var(--radius-md, 8px)',
  border: '1px solid var(--color-border, #D1D5DB)',
  background: 'var(--color-surface-primary, #FFFFFF)',
  color: 'var(--color-text-primary, #111827)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base, 16px)',
  lineHeight: 'var(--leading-normal, 1.5)',
};

const MONO_STACK = "ui-monospace, 'SF Mono', 'Fira Code', monospace";

const READONLY_INPUT_STYLE: CSSProperties = {
  ...INPUT_STYLE,
  fontFamily: MONO_STACK,
  fontSize: 'var(--text-sm, 14px)',
  letterSpacing: '0.02em',
  background: 'var(--color-surface-sunken, #F9FAFB)',
  color: 'var(--color-text-secondary, #374151)',
};

const PANEL_STYLE: CSSProperties = {
  display: 'flex',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-4, 16px)',
  borderRadius: 'var(--radius-md, 8px)',
  border: '1px solid var(--color-border-subtle, #E5E7EB)',
  background: 'var(--color-surface-sunken, #F9FAFB)',
};

const ERROR_PANEL_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  borderColor: 'var(--color-danger, #DC2626)',
  background: 'var(--status-error-bg, rgba(220, 38, 38, 0.06))',
};

const NOTICE_PANEL_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  borderColor: 'var(--status-stale-accent, #D97706)',
  background: 'var(--status-stale-bg, rgba(245, 158, 11, 0.08))',
  color: 'var(--status-stale-text, #92400E)',
};

const LIST_STYLE: CSSProperties = {
  listStyle: 'none',
  margin: 0,
  padding: 0,
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
};

const LIST_SCROLL_STYLE: CSSProperties = {
  ...LIST_STYLE,
  maxHeight: 'calc(100vh - 160px)',
  overflowY: 'auto',
  scrollbarGutter: 'stable',
  paddingRight: 'var(--space-2, 8px)',
};

function WarningGlyph({ size = 20 }: { size?: number }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ flexShrink: 0 }}
    >
      <path d="M12 4 2.8 20h18.4L12 4z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.5h.01" />
    </svg>
  );
}

function ErrorGlyph({ size = 20 }: { size?: number }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ flexShrink: 0 }}
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M9 9l6 6M15 9l-6 6" />
    </svg>
  );
}

function PlugGlyph(): ReactElement {
  // Explicit dimensions keep the empty state CLS-neutral.
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="200"
      height="120"
      viewBox="0 0 200 120"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ color: 'var(--color-border, #D1D5DB)' }}
    >
      <rect x="24" y="34" width="72" height="52" rx="6" />
      <path d="M46 52v16M70 52v16" />
      <path d="M96 60h36" />
      <rect x="132" y="34" width="44" height="52" rx="6" />
    </svg>
  );
}

function SkeletonCard(): ReactElement {
  return (
    <li role="listitem" aria-hidden="true" style={{ ...CARD_STYLE, minHeight: SKELETON_MIN_HEIGHT }}>
      <div
        style={{
          height: '20px',
          width: '42%',
          borderRadius: 'var(--radius-sm, 4px)',
          background: 'var(--color-surface-sunken, #E5E7EB)',
        }}
      />
      <div style={FIELD_STACK_STYLE}>
        {[0, 1, 2, 3].map((row) => (
          <div
            key={row}
            style={{
              height: '16px',
              width: `${68 - row * 9}%`,
              borderRadius: 'var(--radius-sm, 4px)',
              background: 'var(--color-surface-sunken, #E5E7EB)',
            }}
          />
        ))}
      </div>
    </li>
  );
}

interface HealthChipProps {
  health: DataSourceHealth;
  healthLabel: string;
}

/**
 * Connection-health chip. The hook's closed-set label plus a filled/outline shape carry
 * the state, so the reading survives without color and under forced-colors.
 */
function HealthChip({ health, healthLabel }: HealthChipProps): ReactElement {
  const filled = health === 'ok';
  const tone: CSSProperties = filled
    ? {
        background: 'var(--status-fresh-bg, rgba(16, 185, 129, 0.08))',
        color: 'var(--status-fresh-text, #047857)',
        border: '1px solid transparent',
      }
    : {
        background: 'transparent',
        color:
          health === 'down'
            ? 'var(--color-danger, #B91C1C)'
            : health === 'degraded'
              ? 'var(--status-degraded-text, #92400E)'
              : 'var(--status-unknown-text, #374151)',
        border: '1px solid currentColor',
      };

  return (
    <span
      aria-label={`Connection health: ${healthLabel}`}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 'var(--space-1, 4px)',
        padding: 'var(--space-1, 4px) var(--space-2, 8px)',
        borderRadius: 'var(--radius-full, 9999px)',
        fontSize: 'var(--text-xs, 12px)',
        fontWeight: 'var(--font-medium, 500)',
        lineHeight: 1.25,
        ...tone,
      }}
    >
      <svg
        aria-hidden="true"
        focusable="false"
        width="10"
        height="10"
        viewBox="0 0 10 10"
        fill={filled ? 'currentColor' : 'none'}
        stroke="currentColor"
        strokeWidth={filled ? 0 : 1.75}
      >
        <circle cx="5" cy="5" r="3.5" />
      </svg>
      {healthLabel}
    </span>
  );
}

interface DiffConfirmModalProps {
  open: boolean;
  sourceName: string;
  titleId: string;
  entries: DiffEntry[];
  pending: boolean;
  awaitingMfa: boolean;
  returnFocusTo: HTMLElement | null;
  onConfirm: () => void;
  onCancel: () => void;
}

/** Write confirmation: shows only the changed fields as text-only before→after pairs. */
function DiffConfirmModal({
  open,
  sourceName,
  titleId,
  entries,
  pending,
  awaitingMfa,
  returnFocusTo,
  onConfirm,
  onCancel,
}: DiffConfirmModalProps): ReactElement {
  return (
    <Modal
      open={open}
      title={`Save changes to ${sourceName}`}
      titleId={titleId}
      size="md"
      pending={pending}
      closeOnBackdrop={false}
      returnFocusTo={returnFocusTo}
      onClose={onCancel}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel} disabled={pending}>
            Cancel
          </Button>
          <Button variant="primary" onClick={onConfirm} loading={pending} disabled={awaitingMfa}>
            Confirm &amp; save
          </Button>
        </>
      }
    >
      <p style={{ margin: '0 0 var(--space-4, 16px)' }}>
        You have {entries.length} change{entries.length === 1 ? '' : 's'} to save. Saving requires security
        verification.
      </p>
      <dl style={{ margin: 0, display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}>
        {entries.map((entry) => (
          <div
            key={entry.label}
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 'var(--space-1, 4px)',
              paddingBottom: 'var(--space-3, 12px)',
              borderBottom: '1px solid var(--color-border-subtle, #E5E7EB)',
            }}
          >
            <dt
              style={{
                fontSize: 'var(--text-sm, 14px)',
                fontWeight: 'var(--font-medium, 500)',
                color: 'var(--color-text-tertiary, #6B7280)',
              }}
            >
              {entry.label}
            </dt>
            <dd style={{ margin: 0, display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
              <span>
                <span style={{ fontSize: 'var(--text-xs, 12px)', color: 'var(--color-text-tertiary, #6B7280)' }}>
                  Current:{' '}
                </span>
                <code data-testid="diff-old" style={{ fontFamily: MONO_STACK, fontSize: 'var(--text-sm, 14px)' }}>
                  {entry.previous}
                </code>
              </span>
              <span>
                <span style={{ fontSize: 'var(--text-xs, 12px)', color: 'var(--color-text-tertiary, #6B7280)' }}>
                  New:{' '}
                </span>
                <code data-testid="diff-new" style={{ fontFamily: MONO_STACK, fontSize: 'var(--text-sm, 14px)' }}>
                  {entry.next}
                </code>
              </span>
            </dd>
          </div>
        ))}
      </dl>
      {awaitingMfa && (
        <p role="status" aria-busy="true" style={{ margin: 'var(--space-4, 16px) 0 0' }}>
          Security verification in progress — complete the check in your identity provider.
        </p>
      )}
    </Modal>
  );
}

interface CredentialModalProps {
  open: boolean;
  sourceName: string;
  titleId: string;
  inputId: string;
  currentReference: string;
  returnFocusTo: HTMLElement | null;
  onApply: (reference: string) => void;
  onCancel: () => void;
}

/**
 * Credential-reference editor. Confirms into the card's in-memory draft only — no
 * request is issued here; the write happens on Save, behind the step-up gate.
 */
function CredentialReferenceModal({
  open,
  sourceName,
  titleId,
  inputId,
  currentReference,
  returnFocusTo,
  onApply,
  onCancel,
}: CredentialModalProps): ReactElement {
  const [pending, setPending] = useState('');
  const [secretWarning, setSecretWarning] = useState(false);
  const [touched, setTouched] = useState(false);

  // Every open starts from an empty field: a staged-but-unsaved reference must not
  // look like it is already in force the next time the dialog is opened.
  useEffect(() => {
    if (!open) {
      setPending('');
      setSecretWarning(false);
      setTouched(false);
    }
  }, [open]);

  const isBlank = pending.trim() === '';

  const apply = (): void => {
    setTouched(true);
    if (isBlank) return;
    onApply(pending.trim());
  };

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>): void => {
    if (event.key === 'Enter') {
      event.preventDefault();
      apply();
    }
  };

  return (
    <Modal
      open={open}
      title={`Change credential reference for ${sourceName}`}
      titleId={titleId}
      size="md"
      returnFocusTo={returnFocusTo}
      onClose={onCancel}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="primary" onClick={apply} disabled={isBlank}>
            Update reference
          </Button>
        </>
      }
    >
      <p role="alert" style={{ ...NOTICE_PANEL_STYLE, margin: '0 0 var(--space-4, 16px)' }}>
        <WarningGlyph />
        <span>
          <strong>Never paste secret material here</strong> — enter a secrets-manager reference such as{' '}
          <code style={{ fontFamily: MONO_STACK }}>{CREDENTIAL_EXAMPLE}</code>.
        </span>
      </p>
      <p style={{ margin: '0 0 var(--space-4, 16px)' }}>
        References are resolved server-side; this application never stores or displays secret material. Changing the
        reference here only stages it — it takes effect when you save this data source.
      </p>
      <FormRow
        id={inputId}
        label="New credential reference"
        hint={`For example: ${CREDENTIAL_EXAMPLE}`}
        error={touched && isBlank ? 'A credential reference is required — the field cannot be blank.' : null}
        required
      >
        <input
          type="text"
          style={INPUT_STYLE}
          autoComplete="off"
          spellCheck={false}
          maxLength={REFERENCE_MAX_LENGTH}
          value={pending}
          onChange={(event: ChangeEvent<HTMLInputElement>) => {
            setPending(event.target.value);
            setSecretWarning(false);
          }}
          onKeyDown={handleKeyDown}
          onPaste={(event) => {
            const pasted = event.clipboardData.getData('text');
            // Flag only. The pasted string is never written into the warning copy.
            setSecretWarning(looksLikeSecret(pasted));
          }}
        />
      </FormRow>
      {secretWarning && (
        <div role="status" style={{ ...NOTICE_PANEL_STYLE, marginTop: 'var(--space-3, 12px)' }}>
          <WarningGlyph size={16} />
          <span>
            This doesn&apos;t look like a secrets-manager reference. Expected format: vault:kv/&lt;path&gt; or
            aws:secret/&lt;name&gt;. This is a reminder only — saving is not blocked.
          </span>
          <button
            type="button"
            aria-label="Dismiss reference-format reminder"
            onClick={() => setSecretWarning(false)}
            style={{
              marginLeft: 'auto',
              alignSelf: 'flex-start',
              inlineSize: '44px',
              blockSize: '44px',
              border: 'none',
              background: 'transparent',
              color: 'inherit',
              cursor: 'pointer',
            }}
          >
            <svg
              aria-hidden="true"
              focusable="false"
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
            >
              <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />
            </svg>
          </button>
        </div>
      )}
      <p style={{ margin: 'var(--space-4, 16px) 0 0', fontSize: 'var(--text-sm, 14px)' }}>
        Currently in force:{' '}
        <code style={{ fontFamily: MONO_STACK, wordBreak: 'break-all' }}>{currentReference}</code>
      </p>
    </Modal>
  );
}

interface DataSourceCardProps {
  view: DataSourceView;
  draft: DataSourceDraft;
  onDraftChange: (id: string, next: DataSourceDraft) => void;
  onDiscard: (id: string) => void;
  /** Bumped every 30s so relative freshness ages re-humanize. */
  ageTick: number;
}

/**
 * One data source: header health readout, metadata fields in three clusters, the
 * credential-reference flow, and its own mutation instance so this card's failure
 * cannot disable any sibling card.
 */
function DataSourceCard({ view, draft, onDraftChange, onDiscard, ageTick }: DataSourceCardProps): ReactElement {
  const save = useUpdateDataSource();
  const diffModal = useModalTrigger();
  const credentialModal = useModalTrigger();

  const [touched, setTouched] = useState<Partial<Record<DraftFieldKey, boolean>>>({});
  const [showAllErrors, setShowAllErrors] = useState(false);

  const titleId = `ds-${view.id}-title`;
  const noticeId = `ds-${view.id}-mfa-notice`;
  const diffTitleId = `ds-${view.id}-diff-title`;
  const credentialTitleId = `ds-${view.id}-ref-title`;
  const credentialInputId = `ds-${view.id}-ref-input`;
  const credentialHelpId = `ds-${view.id}-ref-help`;

  const errors = useMemo(() => validateDraft(draft), [draft]);
  const isValid = Object.keys(errors).length === 0;
  const patch = useMemo(() => buildPatch(view, draft), [view, draft]);
  const isDirty = Object.keys(patch).length > 0;
  const entries = useMemo(() => buildDiff(view, patch), [view, patch]);

  const shownErrorFor = (field: DraftFieldKey): string | undefined => {
    const message = errors[field];
    if (message === undefined) return undefined;
    return touched[field] || showAllErrors ? message : undefined;
  };

  const setField = (field: DraftFieldKey, value: string): void => {
    onDraftChange(view.id, { ...draft, [field]: value });
  };

  const markTouched = (field: DraftFieldKey): void => {
    setTouched((current) => (current[field] ? current : { ...current, [field]: true }));
  };

  // Latest-callback refs keep the success-clearing effect keyed on stable members only.
  const discardRef = useRef(onDiscard);
  discardRef.current = onDiscard;
  const closeDiffRef = useRef(diffModal.close);
  closeDiffRef.current = diffModal.close;
  const clearedRef = useRef(false);

  // A save that lands clears this card's draft. The hook already fires the success
  // toast, so nothing is announced a second time here.
  useEffect(() => {
    if (!save.isSuccess) {
      clearedRef.current = false;
      return;
    }
    if (clearedRef.current) return;
    clearedRef.current = true;
    closeDiffRef.current();
    setTouched({});
    setShowAllErrors(false);
    discardRef.current(view.id);
    save.reset();
  }, [save.isSuccess, save.reset, view.id]);

  const handleSaveClick = (): void => {
    if (!isValid) {
      // Prevent the write instead of reporting it afterwards (Nielsen #5).
      setShowAllErrors(true);
      return;
    }
    diffModal.open();
  };

  const handleDispatch = (): void => {
    save.mutate({ id: view.id, patch });
  };

  const cancelDiff = (): void => {
    // A cancelled challenge or a dismissed confirmation leaves drafts intact.
    if (save.isError) save.reset();
    diffModal.close();
  };

  const error = save.error;
  const effectiveReference = draft.credentialReference ?? view.credentialReference;
  const referencePending = draft.credentialReference !== null && draft.credentialReference !== view.credentialReference;

  return (
    <li role="listitem">
      <section aria-labelledby={titleId} style={CARD_STYLE}>
        <header style={CARD_HEADER_STYLE}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
            <h2 id={titleId} style={CARD_TITLE_STYLE}>
              {view.name}
            </h2>
            <span style={{ fontSize: 'var(--text-sm, 14px)', color: 'var(--color-text-tertiary, #6B7280)' }}>
              {KIND_LABELS[view.kind]}
            </span>
          </div>
          {/* Reserved height absorbs the lengthening age string. `ageTick` reaches
              this subtree through the parent render, so the badges update in place
              rather than being remounted (a remount would re-announce the live region). */}
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              gap: 'var(--space-2, 8px)',
              minHeight: '32px',
            }}
            data-age-tick={ageTick}
          >
            <StatusIndicator
              freshness={view.freshnessStatus}
              age={view.lastSyncedAt}
              degraded={view.health === 'degraded' ? true : undefined}
            />
            <HealthChip health={view.health} healthLabel={view.healthLabel} />
          </div>
        </header>

        <form
          aria-labelledby={titleId}
          onSubmit={(event) => {
            event.preventDefault();
            handleSaveClick();
          }}
          style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6, 24px)' }}
        >
          <fieldset style={CLUSTER_STYLE}>
            <legend style={CLUSTER_LEGEND_STYLE}>Connection</legend>
            <div style={{ ...FIELD_STACK_STYLE, marginTop: 'var(--space-3, 12px)' }}>
              <FormRow
                id={`${titleId}-endpoint`}
                label="Endpoint URL"
                hint="Must use https:// — connections are encrypted in transit; http:// endpoints are not accepted."
                error={shownErrorFor('baseUrl')}
                required
                orientation="inline"
              >
                <input
                  type="url"
                  inputMode="url"
                  autoComplete="off"
                  spellCheck={false}
                  style={INPUT_STYLE}
                  value={draft.baseUrl}
                  onChange={(event) => setField('baseUrl', event.target.value)}
                  onBlur={() => markTouched('baseUrl')}
                />
              </FormRow>

              <FormRow
                id={`${titleId}-contract`}
                label="Schema contract ID"
                hint="Identifies the connector contract used to map this source's records."
                error={shownErrorFor('schemaContractId')}
                required
                orientation="inline"
              >
                <input
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={CONTRACT_ID_MAX_LENGTH}
                  style={INPUT_STYLE}
                  value={draft.schemaContractId}
                  onChange={(event) => setField('schemaContractId', event.target.value)}
                  onBlur={() => markTouched('schemaContractId')}
                />
              </FormRow>
            </div>
          </fieldset>

          <fieldset style={CLUSTER_STYLE}>
            <legend style={CLUSTER_LEGEND_STYLE}>Timeout &amp; circuit breaker</legend>
            <div style={{ ...FIELD_STACK_STYLE, marginTop: 'var(--space-3, 12px)' }}>
              <FormRow
                id={`${titleId}-timeout`}
                label="Request timeout (ms)"
                hint={`Between ${formatBound(TIMEOUT_MIN_MS)} ms and ${formatBound(TIMEOUT_MAX_MS)} ms (30 s).`}
                error={shownErrorFor('timeoutMs')}
                required
                orientation="inline"
              >
                <input
                  type="number"
                  inputMode="numeric"
                  min={TIMEOUT_MIN_MS}
                  max={TIMEOUT_MAX_MS}
                  step={100}
                  style={{ ...INPUT_STYLE, fontVariantNumeric: 'tabular-nums' }}
                  value={draft.timeoutMs}
                  onChange={(event) => setField('timeoutMs', event.target.value)}
                  onBlur={() => markTouched('timeoutMs')}
                />
              </FormRow>

              <FormRow
                id={`${titleId}-failures`}
                label="Failures before circuit opens"
                hint={`Consecutive failures tolerated before the circuit opens (${FAILURE_MIN}–${FAILURE_MAX}).`}
                error={shownErrorFor('consecutiveFailures')}
                orientation="inline"
              >
                <input
                  type="number"
                  inputMode="numeric"
                  min={FAILURE_MIN}
                  max={FAILURE_MAX}
                  step={1}
                  placeholder="Unchanged"
                  style={{ ...INPUT_STYLE, fontVariantNumeric: 'tabular-nums' }}
                  value={draft.consecutiveFailures}
                  onChange={(event) => setField('consecutiveFailures', event.target.value)}
                  onBlur={() => markTouched('consecutiveFailures')}
                />
              </FormRow>

              <FormRow
                id={`${titleId}-open-seconds`}
                label="Seconds before circuit re-checks"
                hint={`How long the circuit stays open before a probe is attempted (${OPEN_SECONDS_MIN}–${formatBound(OPEN_SECONDS_MAX)}).`}
                error={shownErrorFor('openSeconds')}
                orientation="inline"
              >
                <input
                  type="number"
                  inputMode="numeric"
                  min={OPEN_SECONDS_MIN}
                  max={OPEN_SECONDS_MAX}
                  step={5}
                  placeholder="Unchanged"
                  style={{ ...INPUT_STYLE, fontVariantNumeric: 'tabular-nums' }}
                  value={draft.openSeconds}
                  onChange={(event) => setField('openSeconds', event.target.value)}
                  onBlur={() => markTouched('openSeconds')}
                />
              </FormRow>

              <p style={{ margin: 0, fontSize: 'var(--text-xs, 12px)', color: 'var(--color-text-tertiary, #6B7280)' }}>
                Both breaker values are saved as a pair. Leave both blank to keep the values currently in force.
              </p>
            </div>
          </fieldset>

          {/* Separated by a rule: this cluster is the security boundary of the card. */}
          <fieldset
            style={{
              ...CLUSTER_STYLE,
              paddingTop: 'var(--space-6, 24px)',
              borderTop: '1px solid var(--color-border-subtle, #E5E7EB)',
            }}
          >
            <legend style={CLUSTER_LEGEND_STYLE}>Credential</legend>
            <div style={{ ...FIELD_STACK_STYLE, marginTop: 'var(--space-3, 12px)' }}>
              <FormRow
                id={`${titleId}-reference`}
                label="Credential reference"
                hint="Read-only. Only a reference path is stored here — never a secret value."
              >
                <input
                  type="text"
                  readOnly
                  style={READONLY_INPUT_STYLE}
                  value={effectiveReference}
                  onChange={() => undefined}
                  onFocus={(event) => event.currentTarget.select()}
                />
              </FormRow>
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--space-3, 12px)' }}>
                {referencePending && (
                  <span
                    role="status"
                    style={{ fontSize: 'var(--text-xs, 12px)', color: 'var(--status-stale-text, #92400E)' }}
                  >
                    New reference pending save
                  </span>
                )}
                <Tooltip id={credentialHelpId} content={CREDENTIAL_HELP} placement="right">
                  <Button
                    variant="secondary"
                    onClick={credentialModal.triggerProps.onClick}
                    aria-label={`Change credential reference for ${view.name}`}
                  >
                    Change reference
                  </Button>
                </Tooltip>
              </div>
            </div>
          </fieldset>

          {save.requiresMfa && (
            <p id={noticeId} role="status" style={{ ...PANEL_STYLE, margin: 0 }}>
              <span>
                Saving connection settings requires additional security verification, because these fields control how
                report data is reached. Your edits are held in memory only until you save.
              </span>
            </p>
          )}

          {error !== null && (
            <div role="alert" aria-live="assertive" style={{ ...ERROR_PANEL_STYLE, alignItems: 'flex-start' }}>
              <ErrorGlyph />
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2, 8px)' }}>
                <strong style={{ fontSize: 'var(--text-base, 16px)' }}>{error.title}</strong>
                <p style={{ margin: 0 }}>{error.message}</p>
                {error.nextSteps.length > 0 && (
                  <ul style={{ margin: 0, paddingLeft: 'var(--space-6, 24px)' }}>
                    {error.nextSteps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                )}
                {error.correlationId !== null && (
                  <p style={{ margin: 0, fontSize: 'var(--text-xs, 12px)' }}>
                    Reference for support: {error.correlationId}
                  </p>
                )}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3, 12px)' }}>
                  <Button
                    variant="secondary"
                    onClick={handleDispatch}
                    loading={save.isPending}
                    style={{ minWidth: '120px' }}
                  >
                    Retry save
                  </Button>
                  <Button variant="ghost" onClick={save.reset} disabled={save.isPending}>
                    Dismiss
                  </Button>
                </div>
              </div>
            </div>
          )}

          <footer style={FOOTER_STYLE}>
            {isDirty && (
              <span
                style={{
                  marginRight: 'auto',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 'var(--space-2, 8px)',
                  fontSize: 'var(--text-xs, 12px)',
                  color: 'var(--color-text-tertiary, #6B7280)',
                }}
              >
                <span
                  aria-hidden="true"
                  style={{
                    inlineSize: '8px',
                    blockSize: '8px',
                    borderRadius: 'var(--radius-full, 9999px)',
                    background: 'var(--color-primary)',
                  }}
                />
                Unsaved changes
              </span>
            )}
            <Button variant="secondary" onClick={() => onDiscard(view.id)} disabled={!isDirty || save.isPending}>
              Discard
            </Button>
            <Button
              variant="primary"
              onClick={handleSaveClick}
              loading={save.isPending}
              disabled={!isDirty}
              aria-describedby={save.requiresMfa ? noticeId : undefined}
              style={{ minWidth: '120px' }}
            >
              Save changes
            </Button>
          </footer>
        </form>

        <DiffConfirmModal
          open={diffModal.isOpen}
          sourceName={view.name}
          titleId={diffTitleId}
          entries={entries}
          pending={save.isPending}
          awaitingMfa={save.isAwaitingMFA}
          returnFocusTo={diffModal.returnFocusTo}
          onConfirm={handleDispatch}
          onCancel={cancelDiff}
        />

        <CredentialReferenceModal
          open={credentialModal.isOpen}
          sourceName={view.name}
          titleId={credentialTitleId}
          inputId={credentialInputId}
          currentReference={view.credentialReference}
          returnFocusTo={credentialModal.returnFocusTo}
          onCancel={credentialModal.close}
          onApply={(reference) => {
            onDraftChange(view.id, { ...draft, credentialReference: reference });
            credentialModal.close();
            // Feedback without echoing the reference value itself.
            toastBus.push({
              tone: 'info',
              title: 'Credential reference staged',
              description: 'The new reference takes effect when you save this data source.',
            });
          }}
        />
      </section>
    </li>
  );
}

interface PageErrorPanelProps {
  error: ConfigError | null;
  canRetry: boolean;
  onRetry: () => void;
}

function PageErrorPanel({ error, canRetry, onRetry }: PageErrorPanelProps): ReactElement {
  return (
    <section
      role="alert"
      aria-live="assertive"
      aria-labelledby="ds-error-title"
      style={{ ...ERROR_PANEL_STYLE, flexDirection: 'column', gap: 'var(--space-2, 8px)' }}
    >
      <div style={{ display: 'flex', gap: 'var(--space-3, 12px)', alignItems: 'center' }}>
        <ErrorGlyph size={24} />
        <h2 id="ds-error-title" style={{ margin: 0, fontSize: 'var(--text-xl, 20px)' }}>
          {error?.title ?? "Couldn't load data sources"}
        </h2>
      </div>
      <p style={{ margin: 0 }}>
        {error?.message ?? 'The data-source service did not respond. Your other admin panels are unaffected.'}
      </p>
      {error !== null && error.nextSteps.length > 0 && (
        <ul style={{ margin: 0, paddingLeft: 'var(--space-6, 24px)' }}>
          {error.nextSteps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ul>
      )}
      {error !== null && error.correlationId !== null && (
        <p style={{ margin: 0, fontSize: 'var(--text-xs, 12px)' }}>Reference for support: {error.correlationId}</p>
      )}
      {canRetry ? (
        <div>
          <Button variant="primary" onClick={onRetry} style={{ minWidth: '120px' }}>
            Retry
          </Button>
        </div>
      ) : (
        <p style={{ margin: 0, fontSize: 'var(--text-sm, 14px)' }}>Reload this page to request the list again.</p>
      )}
    </section>
  );
}

/**
 * Admin page for upstream data-source connection metadata at `/admin/data-sources`.
 *
 * Metadata and health only: credential values are never rendered or accepted, and
 * every write is issued behind the hook's MFA step-up gate.
 */
export default function DataSourceConfigPage(): JSX.Element {
  const sources = useDataSources();
  const meta = useMemo(() => readQueryMeta(sources), [sources]);
  const ageTick = useAgeTick();

  // In-memory only by design: drafts (including a staged credential reference) stay
  // out of sessionStorage, localStorage and formPersistence so a stored XSS payload
  // has nothing to enumerate. Losing them on a reload is the accepted trade-off on a
  // single-step admin page. `ageTick` is passed to the cards so a tick re-renders them
  // and their relative ages stay current.
  const [drafts, setDrafts] = useState<Record<string, DataSourceDraft>>({});

  const handleDraftChange = useCallback((id: string, next: DataSourceDraft) => {
    setDrafts((current) => ({ ...current, [id]: next }));
  }, []);

  const handleDiscard = useCallback((id: string) => {
    setDrafts((current) => {
      if (current[id] === undefined) return current;
      const next = { ...current };
      delete next[id];
      return next;
    });
  }, []);

  const dataSources: DataSourceView[] = sources.dataSources;
  const listStyle = dataSources.length > VISIBLE_BEFORE_SCROLL ? LIST_SCROLL_STYLE : LIST_STYLE;

  return (
    <main id="data-sources-main" style={PAGE_STYLE}>
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2, 8px)' }}>
        <h1
          id="ds-page-title"
          style={{
            margin: 0,
            fontSize: 'var(--text-3xl, 30px)',
            fontWeight: 'var(--font-bold, 700)',
            lineHeight: 'var(--leading-tight, 1.25)',
          }}
        >
          Data-Source Configuration
        </h1>
        <p style={{ margin: 0, maxWidth: '65ch', color: 'var(--color-text-secondary, #374151)' }}>
          Manage upstream connection metadata. Credentials live in the secrets manager and are never visible or
          editable here — only their references. Saving any field requires security verification.
        </p>
      </header>

      {meta.isLoading && !meta.isError && (
        <div role="status" aria-busy="true">
          <span style={VISUALLY_HIDDEN}>Loading data sources…</span>
          <ul role="list" style={listStyle}>
            {Array.from({ length: SKELETON_COUNT }, (_unused, index) => (
              <SkeletonCard key={index} />
            ))}
          </ul>
        </div>
      )}

      {!meta.isLoading && meta.isError && (
        <PageErrorPanel error={meta.error} canRetry={meta.canRetry} onRetry={meta.retry} />
      )}

      {!meta.isLoading && !meta.isError && sources.isEmpty && (
        <section
          aria-labelledby="ds-empty-title"
          style={{ ...CARD_STYLE, alignItems: 'center', textAlign: 'center' }}
        >
          <PlugGlyph />
          <h2
            id="ds-empty-title"
            style={{ margin: 0, fontSize: 'var(--text-lg, 18px)', fontWeight: 'var(--font-medium, 500)' }}
          >
            No data sources configured
          </h2>
          <p style={{ margin: 0, maxWidth: '65ch', color: 'var(--color-text-secondary, #374151)' }}>
            Data sources define the upstream connections that feed report generation. Ask your Application
            Administrator to register a connector before reports can read live data.
          </p>
        </section>
      )}

      {!meta.isLoading && !meta.isError && !sources.isEmpty && (
        <section
          aria-label="Configured data sources"
          style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
        >
          <p
            aria-live="polite"
            style={{ margin: 0, fontSize: 'var(--text-sm, 14px)', color: 'var(--color-text-secondary, #374151)' }}
          >
            {dataSources.length} configured data source{dataSources.length === 1 ? '' : 's'}
          </p>
          {meta.isStale && (
            <p role="status" style={{ ...NOTICE_PANEL_STYLE, margin: 0, fontSize: 'var(--text-sm, 14px)' }}>
              <WarningGlyph size={16} />
              <span>Health and freshness below may be several minutes old. They are re-read automatically.</span>
            </p>
          )}
          <ul role="list" style={listStyle}>
            {dataSources.map((view) => (
              <DataSourceCard
                key={view.id}
                view={view}
                draft={drafts[view.id] ?? emptyDraft(view)}
                onDraftChange={handleDraftChange}
                onDiscard={handleDiscard}
                ageTick={ageTick}
              />
            ))}
          </ul>
        </section>
      )}
    </main>
  );
}

export type { DataSourceDraft, DataSourcePatch, DiffEntry };
export { isHttpsUrl, looksLikeSecret, buildPatch, validateDraft };
