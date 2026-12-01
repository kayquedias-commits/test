import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CSSProperties,
  KeyboardEvent,
  ReactElement,
  ReactNode,
  RefObject,
} from 'react';

import { useQuery, useQueryClient } from '@tanstack/react-query';

import {
  ClientPreconditionError,
  getPermissions,
  listUsers,
  putDataRestrictions,
} from '../../api/users';
import { ApiError, StepUpInProgressError, useMfaStepUp } from '../../auth/useMfaStepUp';
import FilterChips from '../../components/forms/FilterChips';
import type { FilterChipsProps } from '../../components/forms/FilterChips';
import { FormRow } from '../../components/forms/FormRow';
import { Button } from '../../components/ui/Button';
import { Modal, useModalTrigger } from '../../components/ui/Modal';
import { toastBus } from '../../components/ui/Toast';

// Wire/permission types are derived from the api surface rather than imported from
// types/*, so every shape this page mutates stays pinned to what the transport
// actually accepts (DataRestriction in = DataRestriction out).
type DataRestriction = Awaited<ReturnType<typeof getPermissions>>['data']['data_restrictions'];
type UserItem = Awaited<ReturnType<typeof listUsers>>['data']['items'][number];
type ChipCriterion = FilterChipsProps['value'][number];

const ADMIN_USERS_QUERY_ROOT = ['admin', 'users'] as const;

// Assumed until a jurisdiction-config endpoint exists: the org's configured set.
// The server-loaded jurisdiction is always merged in so the current value renders.
const JURISDICTION_OPTIONS: readonly string[] = Object.freeze(['AU', 'EU', 'SG', 'UK', 'US']);

// Restriction values are opaque IDs; the same character budget the api layer gives
// opaque identifiers. Free text is accepted and validated locally (Tesler's law)
// rather than exposing a server regex to the admin.
const CHIP_VALUE_PATTERN = /^[A-Za-z0-9._/-]{1,64}$/;
const CHIP_FORMAT_HINT =
  'Letters, numbers, dots, dashes, underscores or slashes — up to 64 characters.';

// Upstream text can carry control chars or be huge; cap and strip before it reaches
// a toast description or an accessible name (CWE-79 / SR corruption).
const MAX_COPY_LENGTH = 280;
const SEARCH_LIMIT = 25;
const SEARCH_DEBOUNCE_MS = 200;
const LISTBOX_ID = 'dr-user-listbox';
const AUDIT_NOTICE_ID = 'dr-audit-notice';

const GENERIC_LOAD_TITLE = 'Unable to load restrictions for this user.';
const GENERIC_LOAD_DETAIL =
  'If the user is outside your management scope this is expected. Otherwise contact IT Support with the report time.';
const GENERIC_SAVE_TITLE = 'Could not save data restrictions';
const GENERIC_SAVE_DETAIL =
  'The change was not saved. Your edits are preserved — try again in a moment, or contact IT Support if this persists.';

interface ErrorCopy {
  title: string;
  detail: string;
}

const SR_ONLY: CSSProperties = {
  clipPath: 'inset(50%)',
  height: 1,
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: 1,
};

function safeText(value: unknown): string {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, MAX_COPY_LENGTH);
}

/**
 * Map a thrown value to render-safe copy. Only the auth seam's `ApiError.userMessage`
 * and the transport layer's localized `detail` field are rendered (as JSX text
 * nodes); raw `Error.message`/stacks never reach the DOM.
 */
export function describeSaveError(err: unknown): ErrorCopy {
  if (err instanceof ApiError) {
    const detail = safeText(err.userMessage);
    return { title: GENERIC_SAVE_TITLE, detail: detail.length > 0 ? detail : GENERIC_SAVE_DETAIL };
  }
  const detail = safeText((err as { detail?: unknown } | null)?.detail);
  if (detail.length > 0) {
    return { title: GENERIC_SAVE_TITLE, detail };
  }
  return { title: GENERIC_SAVE_TITLE, detail: GENERIC_SAVE_DETAIL };
}

// 403 and 404 render the same static copy so the UI cannot be used to enumerate
// which users exist vs. are merely out of the caller's management scope.
export function describeLoadError(): ErrorCopy {
  return { title: GENERIC_LOAD_TITLE, detail: GENERIC_LOAD_DETAIL };
}

/** Trim, drop blanks, de-duplicate while preserving entry order. */
export function normalizeIds(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

interface RestrictionDraft {
  jurisdiction: string | null;
  accountIds: string[];
  departmentIds: string[];
}

/** Server-state → local draft. Null/absent arrays normalize to empty lists. */
export function draftFromServer(dr: DataRestriction | null | undefined): RestrictionDraft {
  return {
    jurisdiction: dr?.jurisdiction ?? null,
    accountIds: normalizeIds(dr?.account_ids ?? []),
    departmentIds: normalizeIds(dr?.department_ids ?? []),
  };
}

function draftSignature(draft: RestrictionDraft): string {
  return JSON.stringify({
    jurisdiction: draft.jurisdiction,
    accounts: draft.accountIds,
    departments: draft.departmentIds,
  });
}

type DiffKind = 'added' | 'removed' | 'changed';

interface DiffLine {
  kind: DiffKind;
  text: string;
}

/**
 * Before/after summary between the last-loaded server state and the local draft.
 * Text prefixes ("Added"/"Removed") carry the meaning; color only supplements it.
 */
export function buildDiffSummary(
  server: RestrictionDraft,
  draft: RestrictionDraft,
): DiffLine[] {
  const lines: DiffLine[] = [];
  const serverAccounts = new Set(server.accountIds);
  const draftAccounts = new Set(draft.accountIds);
  const serverDepartments = new Set(server.departmentIds);
  const draftDepartments = new Set(draft.departmentIds);

  for (const value of draft.accountIds) {
    if (!serverAccounts.has(value)) lines.push({ kind: 'added', text: `Added account: ${value}` });
  }
  for (const value of server.accountIds) {
    if (!draftAccounts.has(value)) lines.push({ kind: 'removed', text: `Removed account: ${value}` });
  }
  for (const value of draft.departmentIds) {
    if (!serverDepartments.has(value)) {
      lines.push({ kind: 'added', text: `Added department: ${value}` });
    }
  }
  for (const value of server.departmentIds) {
    if (!draftDepartments.has(value)) {
      lines.push({ kind: 'removed', text: `Removed department: ${value}` });
    }
  }
  if (server.jurisdiction !== draft.jurisdiction) {
    lines.push({
      kind: 'changed',
      text: `Jurisdiction: ${server.jurisdiction ?? 'None'} → ${draft.jurisdiction ?? 'None'}`,
    });
  }
  return lines;
}

function toChips(values: readonly string[], dimension: ChipCriterion['dimension']): ChipCriterion[] {
  return values.map((value) => ({ dimension, op: 'in', values: [value] }));
}

function capitalize(value: string): string {
  return value.length === 0 ? value : value.charAt(0).toUpperCase() + value.slice(1);
}

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState<boolean>(() => safeMatches(query));

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let list: MediaQueryList;
    try {
      list = window.matchMedia(query);
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    setMatches(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, [query]);

  return matches;
}

function useDebouncedValue(value: string, delayMs: number): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

const INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-base, 16px)',
  height: 'var(--touch-target, 44px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: '0 var(--space-3, 12px)',
  width: '100%',
};

const BODY_COPY_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
};

const MUTED_COPY_STYLE: CSSProperties = {
  ...BODY_COPY_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
};

const HEADING2_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const PANEL_STYLE: CSSProperties = {
  alignSelf: 'start',
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  padding: 'var(--space-6, 24px)',
  width: '100%',
};

const LISTBOX_STYLE: CSSProperties = {
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05))',
  listStyle: 'none',
  margin: 0,
  maxHeight: '280px',
  overflowY: 'auto',
  padding: 0,
};

const LISTBOX_OPTION_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border-light, #E5E7EB)',
  cursor: 'pointer',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1, 4px)',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  transition: 'background-color var(--transition-fast, 150ms ease-out)',
};

const LISTBOX_META_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
};

interface WarningPanelProps {
  tone: 'warning' | 'danger';
  heading: string;
  children: ReactNode;
}

const WARNING_TONES = {
  warning: {
    background: 'var(--color-warning-bg, #FFFBEB)',
    border: '1px solid var(--color-warning-border, rgba(180, 83, 9, 0.35))',
    color: 'var(--color-warning-text, #92400E)',
  },
  danger: {
    background: 'var(--color-danger-bg, #FEF2F2)',
    border: '1px solid var(--color-danger, #DC2626)',
    color: 'var(--color-danger-text, #991B1B)',
  },
} as const;

/** Icon + text warning block: state is never carried by color alone (WCAG 1.4.1). */
function WarningPanel({ tone, heading, children }: WarningPanelProps): ReactElement {
  return (
    <div
      style={{
        ...WARNING_TONES[tone],
        borderRadius: 'var(--radius-md, 8px)',
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-3, 12px)',
        padding: 'var(--space-4, 16px)',
      }}
    >
      <span style={{ alignItems: 'center', display: 'flex', gap: 'var(--space-3, 12px)' }}>
        <svg
          aria-hidden="true"
          focusable="false"
          width={20}
          height={20}
          viewBox="0 0 20 20"
          fill="none"
          stroke="currentColor"
          strokeWidth={1.75}
          strokeLinecap="round"
          strokeLinejoin="round"
          style={{ flexShrink: 0 }}
        >
          <path d="M10 3 18 16.5H2Z" />
          <path d="M10 8v4" />
          <path d="M10 14.5h.01" />
        </svg>
        <strong style={{ fontSize: 'var(--text-sm, 14px)', fontWeight: 'var(--font-semibold, 600)' }}>
          {heading}
        </strong>
      </span>
      <div style={{ fontSize: 'var(--text-sm, 14px)', lineHeight: 'var(--leading-normal, 1.5)' }}>
        {children}
      </div>
    </div>
  );
}

const EMPTY_STATE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken, #F9FAFB)',
  border: '1px dashed var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-lg, 12px)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  justifyContent: 'center',
  minHeight: '280px',
  padding: 'var(--space-12, 48px)',
  textAlign: 'center',
};

const DIFF_LIST_STYLE: CSSProperties = {
  listStyle: 'none',
  margin: 'var(--space-3, 12px) 0 0',
  padding: 0,
};

const DIFF_ITEM_STYLE: CSSProperties = {
  fontFamily: 'var(--font-mono, monospace)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: 'var(--space-1, 4px) 0',
};

const DIFF_TONE: Record<DiffKind, string> = {
  added: 'var(--color-success-text, #166534)',
  removed: 'var(--color-danger-text, #B91C1C)',
  changed: 'var(--color-ink, #1F2937)',
};

const AUDIT_NOTICE_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #EFF6FF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink, #1E40AF)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-4, 16px) 0 0',
  padding: 'var(--space-4, 16px)',
};

const SKELETON_BAR_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #E5E7EB)',
  borderRadius: 'var(--radius-md, 8px)',
};

const SKELETON_CHIP_STYLE: CSSProperties = {
  ...SKELETON_BAR_STYLE,
  borderRadius: 'var(--radius-full, 9999px)',
  height: '32px',
  width: '120px',
};

interface ComboboxProps {
  query: string;
  activeIndex: number;
  items: readonly UserItem[];
  selectedUserId: string | null;
  listOpen: boolean;
  isSearching: boolean;
  onQueryChange(value: string): void;
  onActiveIndexChange(index: number): void;
  onListOpenChange(open: boolean): void;
  onSelect(user: UserItem): void;
}

/**
 * WAI-ARIA combobox over the debounced `listUsers` results: the input controls a
 * `role="listbox"` of options; Arrow/Home/End move the cursor, Enter selects,
 * Escape closes. Option text renders as JSX text nodes only (framework escaping).
 */
function UserCombobox({
  query,
  activeIndex,
  items,
  selectedUserId,
  listOpen,
  isSearching,
  onQueryChange,
  onActiveIndexChange,
  onListOpenChange,
  onSelect,
}: ComboboxProps): ReactElement {
  const listShown = listOpen && query.trim().length > 0;
  const boundedIndex = items.length > 0 ? Math.min(Math.max(activeIndex, 0), items.length - 1) : 0;

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (event.key === 'Escape') {
      onListOpenChange(false);
      return;
    }
    if (!listShown || items.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      onActiveIndexChange(Math.min(boundedIndex + 1, items.length - 1));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      onActiveIndexChange(Math.max(boundedIndex - 1, 0));
    } else if (event.key === 'End') {
      event.preventDefault();
      onActiveIndexChange(items.length - 1);
    } else if (event.key === 'Home') {
      event.preventDefault();
      onActiveIndexChange(0);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      const user = items[boundedIndex];
      if (user) onSelect(user);
    }
  };

  return (
    <>
      <FormRow
        id="dr-user-search"
        label="Search user"
        hint="Search by name or email. Results update as you type."
      >
        <input
          type="search"
          autoComplete="off"
          value={query}
          role="combobox"
          aria-expanded={listShown && items.length > 0}
          aria-controls={listShown ? LISTBOX_ID : undefined}
          aria-autocomplete="list"
          aria-activedescendant={
            listShown && items.length > 0 ? `dr-user-opt-${boundedIndex}` : undefined
          }
          onChange={(event) => {
            onQueryChange(event.target.value);
            onListOpenChange(true);
            onActiveIndexChange(0);
          }}
          onFocus={() => onListOpenChange(true)}
          onKeyDown={handleKeyDown}
          style={INPUT_STYLE}
        />
      </FormRow>

      {isSearching ? (
        <p role="status" style={MUTED_COPY_STYLE}>
          Searching…
        </p>
      ) : null}

      {listShown ? (
        items.length === 0 && !isSearching ? (
          <div style={LISTBOX_STYLE}>
            <p style={{ ...MUTED_COPY_STYLE, padding: 'var(--space-3, 12px) var(--space-4, 16px)' }}>
              No users match your search. Try a different name or email.
            </p>
          </div>
        ) : (
          <ul id={LISTBOX_ID} role="listbox" aria-label="User search results" style={LISTBOX_STYLE}>
            {items.map((user, index) => (
              <li
                key={user.id}
                id={`dr-user-opt-${index}`}
                role="option"
                aria-selected={user.id === selectedUserId}
                onMouseDown={(event) => {
                  // mousedown fires before the input's blur closes the list on some browsers.
                  event.preventDefault();
                  onSelect(user);
                }}
                style={{
                  ...LISTBOX_OPTION_STYLE,
                  background:
                    user.id === selectedUserId
                      ? 'var(--color-surface-sunken, #EEF2FF)'
                      : 'transparent',
                  fontWeight: user.id === selectedUserId ? 'var(--font-medium, 500)' : undefined,
                }}
              >
                <span style={{ color: 'var(--color-ink, #1F2937)', fontWeight: 'var(--font-medium, 500)' }}>
                  {user.display_name}
                </span>
                <span style={LISTBOX_META_STYLE}>{user.email}</span>
                {user.roles.length > 0 ? (
                  <span style={LISTBOX_META_STYLE}>{user.roles.map(capitalize).join(', ')}</span>
                ) : (
                  <span style={LISTBOX_META_STYLE}>No roles</span>
                )}
              </li>
            ))}
          </ul>
        )
      ) : null}
    </>
  );
}

interface ChipFieldProps {
  heading: string;
  headingId: string;
  chipsLabel: string;
  chips: readonly ChipCriterion[];
  addInputId: string;
  addLabel: string;
  addValue: string;
  addError: string | null;
  addDisabled: boolean;
  inputRef: RefObject<HTMLInputElement | null>;
  onAddValueChange(value: string): void;
  onAdd(): void;
  onRemove(index: number): void;
}

/** Chip collection + add row. FormRow wires label/hint/error on the add input itself. */
function ChipField({
  heading,
  headingId,
  chipsLabel,
  chips,
  addInputId,
  addLabel,
  addValue,
  addError,
  addDisabled,
  inputRef,
  onAddValueChange,
  onAdd,
  onRemove,
}: ChipFieldProps): ReactElement {
  return (
    <section
      aria-labelledby={headingId}
      style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
    >
      <h3 id={headingId} style={HEADING2_STYLE}>
        {heading}
      </h3>

      <FilterChips value={[...chips]} onRemove={onRemove} label={chipsLabel} />

      <div style={{ display: 'flex', gap: 'var(--space-3, 12px)', maxWidth: '480px' }}>
        <div style={{ flex: 1 }}>
          <FormRow id={addInputId} label={addLabel} hint={CHIP_FORMAT_HINT} error={addError ?? undefined}>
            <input
              type="text"
              autoComplete="off"
              value={addValue}
              ref={inputRef}
              maxLength={64}
              onChange={(event) => onAddValueChange(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !addDisabled) {
                  event.preventDefault();
                  onAdd();
                }
              }}
              style={INPUT_STYLE}
            />
          </FormRow>
        </div>
        <Button variant="secondary" size="md" disabled={addDisabled} onClick={onAdd}>
          Add
        </Button>
      </div>
    </section>
  );
}

/**
 * Admin editor for a single user's row-level data scope (accounts, departments,
 * jurisdiction). Draft state is kept separate from the last-loaded server state;
 * saving requires an explicit diff confirmation plus MFA step-up, and clearing
 * every restriction (granting full access) additionally requires typing the
 * target user's email. The backend stays authoritative on enforcement.
 */
export default function DataRestrictionsPage(): ReactElement {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();

  const [searchInput, setSearchInput] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const [listOpen, setListOpen] = useState(false);
  const [selectedUser, setSelectedUser] = useState<UserItem | null>(null);
  const [draft, setDraft] = useState<RestrictionDraft | null>(null);
  const [accountInput, setAccountInput] = useState('');
  const [departmentInput, setDepartmentInput] = useState('');
  const [addError, setAddError] = useState<string | null>(null);
  const [departmentAddError, setDepartmentAddError] = useState<string | null>(null);
  const [emailConfirmation, setEmailConfirmation] = useState('');
  const [saveError, setSaveError] = useState<ErrorCopy | null>(null);
  const [statusMessage, setStatusMessage] = useState('');
  const [saving, setSaving] = useState(false);

  const accountInputRef = useRef<HTMLInputElement | null>(null);
  const departmentInputRef = useRef<HTMLInputElement | null>(null);

  const {
    isOpen: confirmOpen,
    open: openConfirm,
    close: closeConfirm,
    triggerProps: confirmTriggerProps,
    returnFocusTo,
  } = useModalTrigger();

  const isWide = useMediaQuery('(min-width: 768px)');
  const trimmedQuery = searchInput.trim();
  const debouncedQuery = useDebouncedValue(trimmedQuery, SEARCH_DEBOUNCE_MS);

  const searchQuery = useQuery({
    queryKey: [...ADMIN_USERS_QUERY_ROOT, 'search', debouncedQuery],
    queryFn: ({ signal }) => listUsers({ query: debouncedQuery, limit: SEARCH_LIMIT }, { signal }),
    enabled: debouncedQuery.length > 0,
    staleTime: 30_000,
  });

  const permissionsQuery = useQuery({
    queryKey: [...ADMIN_USERS_QUERY_ROOT, selectedUser?.id ?? 'none', 'permissions'],
    queryFn: ({ signal }) => getPermissions(selectedUser?.id ?? '', { signal }),
    enabled: selectedUser !== null,
    // The editor holds unsaved local changes; a focus-driven refetch would clobber them.
    refetchOnWindowFocus: false,
  });

  const searchItems = useMemo(() => searchQuery.data?.data.items ?? [], [searchQuery.data]);

  const serverDraft = useMemo(
    () => draftFromServer(permissionsQuery.data?.data.data_restrictions),
    [permissionsQuery.data],
  );

  // Server state (fresh fetch, or the post-save invalidation re-fetch) is the source
  // of truth for the draft; changing selection resets the editor until the new
  // document arrives.
  useEffect(() => {
    setDraft(permissionsQuery.data ? draftFromServer(permissionsQuery.data.data.data_restrictions) : null);
  }, [permissionsQuery.data, selectedUser]);

  const dirty = useMemo(
    () => draft !== null && draftSignature(draft) !== draftSignature(serverDraft),
    [draft, serverDraft],
  );

  const draftEmpty = draft !== null && draft.accountIds.length === 0 && draft.departmentIds.length === 0;
  const serverRestricted = serverDraft.accountIds.length > 0 || serverDraft.departmentIds.length > 0;
  // Compared against last-loaded server truth, never the empty initial state: a user
  // who was already unrestricted stays out of the destructive gate.
  const grantsFullAccess = dirty && draftEmpty && serverRestricted;

  const targetEmail = (selectedUser?.email ?? '').trim();
  // Exact trimmed comparison, no case folding: the email is a confirmation token,
  // not an identity lookup.
  const emailMatches = targetEmail.length > 0 && emailConfirmation.trim() === targetEmail;

  const diffLines = useMemo(
    () => (draft === null ? [] : buildDiffSummary(serverDraft, draft)),
    [draft, serverDraft],
  );

  const jurisdictionOptions = useMemo(() => {
    const set = new Set<string>(JURISDICTION_OPTIONS);
    if (serverDraft.jurisdiction) set.add(serverDraft.jurisdiction);
    return [...set].sort();
  }, [serverDraft.jurisdiction]);

  const busy = isChallenging || saving;

  const handleSelectUser = useCallback((user: UserItem): void => {
    setSelectedUser(user);
    setListOpen(false);
    setSaveError(null);
    setStatusMessage('');
    setAccountInput('');
    setDepartmentInput('');
    setAddError(null);
    setDepartmentAddError(null);
  }, []);

  const handleCancelChallenge = useCallback((): void => {
    useMfaStepUp.cancelPending();
  }, []);

  const addFromField = (field: 'accountIds' | 'departmentIds'): void => {
    if (draft === null) return;
    const raw = field === 'accountIds' ? accountInput : departmentInput;
    const setError = field === 'accountIds' ? setAddError : setDepartmentAddError;
    const value = raw.trim();
    if (!CHIP_VALUE_PATTERN.test(value)) {
      setError(CHIP_FORMAT_HINT);
      return;
    }
    if (draft[field].includes(value)) {
      setError('That ID is already on this list.');
      return;
    }
    setError(null);
    setDraft({ ...draft, [field]: [...draft[field], value] });
    if (field === 'accountIds') {
      setAccountInput('');
      accountInputRef.current?.focus();
    } else {
      setDepartmentInput('');
      departmentInputRef.current?.focus();
    }
  };

  const removeChip = (field: 'accountIds' | 'departmentIds') => (index: number): void => {
    setDraft((prev) => {
      if (prev === null) return prev;
      const next = prev[field].slice();
      next.splice(index, 1);
      return { ...prev, [field]: next };
    });
  };

  const openConfirmFlow = (): void => {
    if (!dirty || busy || draft === null) return;
    setSaveError(null);
    setEmailConfirmation('');
    openConfirm();
  };

  const handleConfirmSave = async (): Promise<void> => {
    if (saving || selectedUser === null || draft === null) return;
    if (grantsFullAccess && !emailMatches) return;
    // Flipped before the first await so the button paints its spinner < 100ms.
    setSaving(true);
    setSaveError(null);
    try {
      // The step-up token exists only in this frame: never stored, cached, logged,
      // or rendered (useMfaStepUp contract). A rejection here aborts before any PUT.
      const stepUpToken = await requireStepUp('Update data restrictions');
      const payload: DataRestriction = {
        jurisdiction: draft.jurisdiction,
        account_ids: draft.accountIds,
        department_ids: draft.departmentIds,
      };
      await putDataRestrictions(selectedUser.id, payload, stepUpToken);
      await queryClient.invalidateQueries({
        queryKey: [...ADMIN_USERS_QUERY_ROOT, selectedUser.id, 'permissions'],
      });
      const name = safeText(selectedUser.display_name);
      setStatusMessage(`Data restrictions updated for ${name}. Changes apply at their next sign-in.`);
      toastBus.push({
        tone: 'success',
        title: 'Data restrictions updated',
        description: `Updated for ${name}. Changes apply at their next sign-in. This change cannot be undone — corrections require a new update.`,
      });
      closeConfirm();
    } catch (err) {
      if (err instanceof StepUpInProgressError) {
        // Never auto-retry: the first challenge is still live.
        toastBus.push({
          tone: 'info',
          title: 'Security check already running',
          description: 'Complete or cancel the verification in progress, then try again.',
        });
      } else if (err instanceof ClientPreconditionError) {
        setSaveError({
          title: GENERIC_SAVE_TITLE,
          detail: safeText(err.detail).length > 0 ? safeText(err.detail) : GENERIC_SAVE_DETAIL,
        });
      } else if (err instanceof ApiError) {
        // Exchange/initiation failure: keep the modal (and the typed email) open for retry.
        setSaveError(describeSaveError(err));
      } else if (safeText((err as { detail?: unknown } | null)?.detail).length > 0) {
        // Transport ApiError (server rejection): modal stays open, no auto-retry loop.
        setSaveError(describeSaveError(err));
      } else {
        // IdP challenge dismissed / session lapsed: no token, no mutation, form preserved.
        setStatusMessage('Verification cancelled. No changes were made.');
        toastBus.push({
          tone: 'info',
          title: 'Verification cancelled',
          description: 'No changes were saved. Your edits are still here.',
        });
        closeConfirm();
      }
    } finally {
      setSaving(false);
    }
  };

  const handleEditorKeyDown = (event: KeyboardEvent<HTMLElement>): void => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      openConfirmFlow();
      return;
    }
    if (event.key === 'Escape' && isChallenging) {
      event.preventDefault();
      handleCancelChallenge();
    }
  };

  return (
    <main style={{ margin: '0 auto', maxWidth: '1280px', padding: 'var(--space-4, 16px)' }}>
      <h1
        style={{
          color: 'var(--color-ink, #1F2937)',
          fontSize: 'var(--text-2xl, 24px)',
          fontWeight: 'var(--font-bold, 700)',
          lineHeight: 'var(--leading-tight, 1.25)',
          margin: '0 0 var(--space-6, 24px)',
        }}
      >
        Data Restrictions
      </h1>

      <div
        style={{
          alignItems: 'start',
          display: 'grid',
          gap: isWide ? 'var(--space-8, 32px)' : 'var(--space-6, 24px)',
          gridTemplateColumns: isWide ? '320px minmax(0, 1fr)' : '1fr',
        }}
      >
        <section aria-labelledby="dr-chooser-heading" style={PANEL_STYLE}>
          <h2 id="dr-chooser-heading" style={HEADING2_STYLE}>
            Select a user
          </h2>

          <UserCombobox
            query={searchInput}
            activeIndex={activeIndex}
            items={searchItems}
            selectedUserId={selectedUser?.id ?? null}
            listOpen={listOpen}
            isSearching={searchQuery.isFetching && debouncedQuery.length > 0}
            onQueryChange={setSearchInput}
            onActiveIndexChange={setActiveIndex}
            onListOpenChange={setListOpen}
            onSelect={handleSelectUser}
          />

          {selectedUser !== null ? (
            <p style={MUTED_COPY_STYLE}>
              Editing: <strong>{selectedUser.display_name}</strong>
            </p>
          ) : null}
        </section>

        <section
          aria-labelledby="dr-editor-heading"
          onKeyDown={handleEditorKeyDown}
          style={{ ...PANEL_STYLE, maxWidth: '720px' }}
        >
          <h2 id="dr-editor-heading" style={HEADING2_STYLE}>
            {selectedUser !== null ? `Restrictions for ${selectedUser.display_name}` : 'Restriction editor'}
          </h2>

          <div aria-live="polite" role="status" style={SR_ONLY}>
            {statusMessage}
          </div>

          {selectedUser === null ? (
            <div style={EMPTY_STATE_STYLE}>
              <p style={BODY_COPY_STYLE}>Select a user to view and edit their data scope.</p>
              <p style={MUTED_COPY_STYLE}>
                Search by name or email on the left. Restrictions limit which accounts, departments
                and jurisdiction this user can see.
              </p>
            </div>
          ) : permissionsQuery.isLoading ? (
            <div
              aria-busy="true"
              style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4, 16px)' }}
            >
              <p role="status" style={MUTED_COPY_STYLE}>
                Loading restrictions…
              </p>
              <div aria-hidden="true" style={{ ...SKELETON_BAR_STYLE, height: 'var(--touch-target, 44px)' }} />
              <div aria-hidden="true" style={{ display: 'flex', gap: 'var(--space-2, 8px)' }}>
                <div style={SKELETON_CHIP_STYLE} />
                <div style={{ ...SKELETON_CHIP_STYLE, width: '96px' }} />
                <div style={{ ...SKELETON_CHIP_STYLE, width: '140px' }} />
              </div>
              <div aria-hidden="true" style={{ display: 'flex', gap: 'var(--space-2, 8px)' }}>
                <div style={{ ...SKELETON_CHIP_STYLE, width: '110px' }} />
                <div style={{ ...SKELETON_CHIP_STYLE, width: '88px' }} />
              </div>
            </div>
          ) : permissionsQuery.isError ? (
            <div role="alert" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}>
              <p style={{ ...BODY_COPY_STYLE, fontWeight: 'var(--font-semibold, 600)' }}>
                {describeLoadError().title}
              </p>
              <p style={MUTED_COPY_STYLE}>{describeLoadError().detail}</p>
              <div>
                <Button variant="secondary" size="md" onClick={() => void permissionsQuery.refetch()}>
                  Retry
                </Button>
              </div>
            </div>
          ) : draft !== null ? (
            <>
              {isChallenging ? (
                <div
                  style={{
                    alignItems: 'center',
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: 'var(--space-3, 12px)',
                  }}
                >
                  <p role="status" style={MUTED_COPY_STYLE}>
                    Verifying your identity. Complete the security check in the browser window.
                  </p>
                  <Button variant="secondary" size="sm" onClick={handleCancelChallenge}>
                    Cancel verification
                  </Button>
                </div>
              ) : null}

              {draftEmpty ? (
                <WarningPanel tone="warning" heading="No restrictions defined">
                  <p style={BODY_COPY_STYLE}>
                    This user can access all financial data within their role. Add account or
                    department restrictions to limit their scope.
                  </p>
                </WarningPanel>
              ) : null}

              <FormRow
                id="dr-jurisdiction"
                label="Jurisdiction"
                hint="Limits which jurisdiction's data this user can see. Leave empty for no jurisdiction restriction."
              >
                <select
                  value={draft.jurisdiction ?? ''}
                  disabled={busy}
                  onChange={(event) =>
                    setDraft({
                      ...draft,
                      jurisdiction: event.target.value === '' ? null : event.target.value,
                    })
                  }
                  style={{ ...INPUT_STYLE, cursor: busy ? 'not-allowed' : 'pointer' }}
                >
                  <option value="">No jurisdiction restriction</option>
                  {jurisdictionOptions.map((code) => (
                    <option key={code} value={code}>
                      {code}
                    </option>
                  ))}
                </select>
              </FormRow>

              <ChipField
                heading="Account IDs"
                headingId="dr-accounts-heading"
                chipsLabel="Account restrictions"
                chips={toChips(draft.accountIds, 'account_range')}
                addInputId="dr-add-account"
                addLabel="Add account ID"
                addValue={accountInput}
                addError={addError}
                addDisabled={busy || accountInput.trim().length === 0}
                inputRef={accountInputRef}
                onAddValueChange={setAccountInput}
                onAdd={() => addFromField('accountIds')}
                onRemove={removeChip('accountIds')}
              />

              <ChipField
                heading="Department codes"
                headingId="dr-departments-heading"
                chipsLabel="Department restrictions"
                chips={toChips(draft.departmentIds, 'department')}
                addInputId="dr-add-department"
                addLabel="Add department code"
                addValue={departmentInput}
                addError={departmentAddError}
                addDisabled={busy || departmentInput.trim().length === 0}
                inputRef={departmentInputRef}
                onAddValueChange={setDepartmentInput}
                onAdd={() => addFromField('departmentIds')}
                onRemove={removeChip('departmentIds')}
              />

              <div
                style={{
                  alignItems: 'center',
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: 'var(--space-3, 12px)',
                  justifyContent: 'flex-end',
                }}
              >
                {dirty ? (
                  <span
                    style={{
                      alignItems: 'center',
                      color: 'var(--color-warning-text, #92400E)',
                      display: 'inline-flex',
                      fontSize: 'var(--text-sm, 14px)',
                      gap: 'var(--space-2, 8px)',
                    }}
                  >
                    <svg
                      aria-hidden="true"
                      focusable="false"
                      width={16}
                      height={16}
                      viewBox="0 0 20 20"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth={1.75}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <path d="M10 3 18 16.5H2Z" />
                      <path d="M10 8v4" />
                      <path d="M10 14.5h.01" />
                    </svg>
                    Unsaved changes
                  </span>
                ) : null}
                <Button
                  variant="primary"
                  size="lg"
                  loading={busy}
                  disabled={!dirty || busy}
                  aria-describedby={dirty ? 'dr-save-hint' : 'dr-save-disabled-hint'}
                  onClick={(event) => {
                    if (!dirty || busy) return;
                    setSaveError(null);
                    setEmailConfirmation('');
                    confirmTriggerProps.onClick(event);
                  }}
                >
                  {isChallenging ? 'Verifying identity…' : 'Save data restrictions'}
                </Button>
              </div>

              {saveError !== null ? (
                <div
                  role="alert"
                  style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
                >
                  <p
                    style={{
                      ...BODY_COPY_STYLE,
                      color: 'var(--color-danger-text, #B91B1B)',
                      fontWeight: 'var(--font-semibold, 600)',
                    }}
                  >
                    {saveError.title}
                  </p>
                  <p style={MUTED_COPY_STYLE}>{saveError.detail}</p>
                  <div>
                    <Button variant="secondary" size="md" onClick={openConfirmFlow}>
                      Retry save
                    </Button>
                  </div>
                </div>
              ) : null}

              <p id="dr-save-hint" style={MUTED_COPY_STYLE}>
                You&apos;ll review a summary and verify your identity before anything changes. Tip:
                press Ctrl+Enter to review changes.
              </p>
              <p id="dr-save-disabled-hint" style={MUTED_COPY_STYLE}>
                Save is available once you change at least one restriction.
              </p>
            </>
          ) : null}
        </section>
      </div>

      <Modal
        open={confirmOpen}
        title="Save data restrictions"
        titleId="dr-confirm-title"
        size="md"
        pending={saving}
        returnFocusTo={returnFocusTo}
        onClose={() => closeConfirm()}
        footer={
          <>
            <Button variant="secondary" size="md" disabled={saving} onClick={closeConfirm}>
              Cancel
            </Button>
            <Button
              variant={grantsFullAccess ? 'danger' : 'primary'}
              size="md"
              loading={saving}
              disabled={(grantsFullAccess && !emailMatches) || saving}
              aria-describedby={AUDIT_NOTICE_ID}
              onClick={() => void handleConfirmSave()}
            >
              {saving ? 'Saving…' : 'Confirm and save'}
            </Button>
          </>
        }
      >
        {draft !== null && selectedUser !== null ? (
          <>
            {diffLines.length > 0 ? (
              <ul style={DIFF_LIST_STYLE}>
                {diffLines.map((line) => (
                  <li
                    key={`${line.kind}-${line.text}`}
                    style={{ ...DIFF_ITEM_STYLE, color: DIFF_TONE[line.kind] }}
                  >
                    {line.kind === 'added' ? '+ Added' : line.kind === 'removed' ? '− Removed' : '~ Changed'}
                    {': '}
                    {line.text.replace(/^(Added|Removed) /, '')}
                  </li>
                ))}
              </ul>
            ) : (
              <p style={BODY_COPY_STYLE}>No field changes were detected.</p>
            )}

            {grantsFullAccess ? (
              <div style={{ marginTop: 'var(--space-4, 16px)' }}>
                <WarningPanel tone="danger" heading="You are about to grant full data access">
                  <p style={BODY_COPY_STYLE}>
                    Removing all account and department restrictions lets this user see every
                    financial record within their role.
                  </p>
                  <FormRow
                    id="dr-confirm-email"
                    label={`Type the user's email to confirm: ${targetEmail}`}
                    error={
                      emailConfirmation.length > 0 && !emailMatches ? "Email doesn't match" : undefined
                    }
                    required
                  >
                    <input
                      type="email"
                      autoComplete="off"
                      value={emailConfirmation}
                      disabled={saving}
                      onChange={(event) => setEmailConfirmation(event.target.value)}
                      style={INPUT_STYLE}
                    />
                  </FormRow>
                </WarningPanel>
              </div>
            ) : null}

            <p id={AUDIT_NOTICE_ID} role="note" style={AUDIT_NOTICE_STYLE}>
              This change is recorded in the immutable audit log and takes effect for the
              user&apos;s next session.
            </p>
          </>
        ) : null}
      </Modal>
    </main>
  );
}
