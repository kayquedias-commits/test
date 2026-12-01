import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  ChangeEvent,
  CSSProperties,
  FormEvent,
  MouseEvent as ReactMouseEvent,
  ReactElement,
} from 'react';

import { useMutation, useQueryClient } from '@tanstack/react-query';

import { useAssignRoles, useUsers, useUserSearch, usersQueryKeys } from '../../api/hooks/useUsers';
import { createUser, listUsers, updateUser } from '../../api/users';
import type { CreateUserDto, UpdateUserDto } from '../../api/users';
import { ApiError, useMfaStepUp } from '../../auth/useMfaStepUp';
import { FormRow } from '../../components/forms/FormRow';
import { Button } from '../../components/ui/Button';
import { CursorPaginator } from '../../components/ui/CursorPaginator';
import { EmptyState } from '../../components/ui/EmptyState';
import { Modal, useModalTrigger } from '../../components/ui/Modal';
import { SkeletonTable } from '../../components/ui/SkeletonScreen';
import RoleAssignmentMatrix from './RoleAssignmentMatrix';

// Wire types are derived from the api surface rather than imported from types/*,
// so the grid stays pinned to what the transport actually returns.
type UserRow = Awaited<ReturnType<typeof listUsers>>['data']['items'][number];
type AssignedRole = UserRow['roles'][number];

type PageSize = 25 | 50 | 100;

// Closed role set (client-side defence in depth; the backend stays authoritative).
const ALLOWED_ROLES: readonly AssignedRole[] = ['viewer', 'generator', 'approver', 'admin'];
const ROLE_LABELS: Record<AssignedRole, string> = {
  viewer: 'Viewer',
  generator: 'Generator',
  approver: 'Approver',
  admin: 'Admin',
};

// Miller's Law cap for a dense admin grid: 9 rows visible before vertical scroll.
const MAX_VISIBLE_ROWS = 9;
const ROW_HEIGHT = 48;
const GRID_MAX_HEIGHT = MAX_VISIBLE_ROWS * ROW_HEIGHT;
const SKELETON_ROWS = 6;
const COLUMN_COUNT = 6;

const MAX_DISPLAY_NAME_LENGTH = 255;
// UX feedback only — the backend performs the authoritative RFC 5322 validation.
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const REASON_CREATE_USER = 'Create a new user account';
const REASON_DEACTIVATE_USER = 'Deactivate a user account';

// Assumed until a jurisdiction-config endpoint exists: the org's configured set.
// Jurisdictions seen in loaded rows are merged in so a current value renders.
const JURISDICTION_OPTIONS: readonly string[] = Object.freeze(['AU', 'EU', 'SG', 'UK', 'US']);

const GENERIC_LOAD_TITLE = 'User accounts could not be loaded.';
const GENERIC_LOAD_DETAIL =
  'The directory is temporarily unavailable. Your search text is preserved — try again in a moment.';
const GENERIC_CREATE_TITLE = 'Account was not created';
const GENERIC_CREATE_DETAIL =
  'The account was not created. Your form entries are preserved — try again, or contact IT Support if this persists.';
const GENERIC_DEACTIVATE_TITLE = 'Account was not deactivated';
const GENERIC_DEACTIVATE_DETAIL =
  'The account is still active. Nothing was changed — try again, or contact IT Support if this persists.';
const GENERIC_ROLES_TITLE = 'Role assignments were not updated';
const GENERIC_ROLES_DETAIL =
  'The role assignments are unchanged. Your selection is preserved — try again, or contact IT Support if this persists.';

interface ErrorCopy {
  title: string;
  detail: string;
}

const SR_ONLY: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: 1,
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: 1,
};

const INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  fontFamily: 'var(--font-sans)',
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

const ERROR_COPY_STYLE: CSSProperties = {
  ...BODY_COPY_STYLE,
  color: 'var(--color-danger-text, #B91B1B)',
  fontWeight: 'var(--font-semibold, 600)',
};

const HEAD_CELL_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  borderBottom: '1px solid var(--color-border, #D1D5DB)',
  boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05))',
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  letterSpacing: '0.05em',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-2, 8px) var(--space-4, 16px)',
  position: 'sticky',
  textTransform: 'uppercase',
  top: 0,
  zIndex: 2,
};

// Background-color is the only animated property, so a row stays on one composite
// layer and the new-row highlight never dims its own text.
const CELL_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border-light, #E5E7EB)',
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-normal, 400)',
  lineHeight: 'var(--leading-tight, 1.25)',
  minHeight: `${ROW_HEIGHT}px`,
  padding: 'var(--space-2, 8px) var(--space-4, 16px)',
  textAlign: 'left',
  transition: 'background-color var(--transition-base, 200ms ease-out)',
  verticalAlign: 'middle',
};

// Deactivated rows are dimmed by a background shift, never by `opacity`: dropping
// the text's own opacity would push 14px body copy under the 4.5:1 AA floor.
const DEACTIVATED_CELL_STYLE: CSSProperties = {
  ...CELL_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
};

const DEACTIVATED_ROW_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F3F4F6)',
};

const HIGHLIGHT_ROW_STYLE: CSSProperties = {
  background: 'rgba(37, 99, 235, 0.12)',
};

const CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  borderColor: 'var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-full, 9999px)',
  borderWidth: '1px',
  borderStyle: 'solid',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  display: 'inline-flex',
  flexShrink: 0,
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-medium, 500)',
  gap: 'var(--space-1, 4px)',
  lineHeight: '1',
  padding: '4px var(--space-2, 8px)',
};

const BADGE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken, #F9FAFB)',
  border: '1px solid var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-sm, 4px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  display: 'inline-flex',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  gap: 'var(--space-1, 4px)',
  lineHeight: '1',
  padding: '4px var(--space-2, 8px)',
};

const CALLOUT_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F9FAFB)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-sm, 4px)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-4, 16px)',
};

const CHECKBOX_STYLE: CSSProperties = {
  accentColor: 'var(--color-primary, #2563EB)',
  cursor: 'pointer',
  height: 20,
  margin: 0,
  width: 20,
};

const HIT_AREA_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'inline-flex',
  height: 'var(--touch-target, 44px)',
  justifyContent: 'center',
  width: 'var(--touch-target, 44px)',
};

const ACTION_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  justifyContent: 'flex-end',
};

// The Button atom drops a disabled control's variant fill, which would leave the
// white primary label on the sunken light background (under 1.6:1). Applied to the
// disabled-not-loading state only: while `loading` the fill is kept, so the white
// label stays on the accent pair.
const DISABLED_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
};

function isCanonicalRole(value: unknown): value is AssignedRole {
  return typeof value === 'string' && (ALLOWED_ROLES as readonly string[]).includes(value);
}

/** Sorts, de-duplicates and drops any role outside the canonical four. */
function canonicalRoles(roles: readonly unknown[]): AssignedRole[] {
  const known = roles.filter(isCanonicalRole);
  return ALLOWED_ROLES.filter((role) => known.includes(role));
}

function safeText(value: unknown): string {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, 280);
}

/**
 * Maps a thrown value to static, render-safe copy. Only the `status` scalar and the
 * auth seam's own `ApiError.userMessage` are read; raw `detail`/`message` bodies,
 * stacks and correlation ids never reach the DOM (CWE-209).
 */
function describePageError(err: unknown, title: string, detail: string): ErrorCopy {
  if (err instanceof ApiError) {
    const safe = safeText(err.userMessage);
    return { title, detail: safe.length > 0 ? safe : detail };
  }
  const status = (err as { status?: unknown } | null)?.status;
  if (status === 401) {
    return {
      title: 'Your session expired',
      detail: 'Sign in again to continue managing accounts — your search text is preserved.',
    };
  }
  if (status === 403) {
    return {
      title: "You don't have permission to manage user accounts",
      detail: 'Ask your system administrator if you need access to this page.',
    };
  }
  if (typeof status === 'number' && status >= 500) {
    return { title, detail: `${detail} If it persists, contact IT Support.` };
  }
  return { title, detail };
}

interface UsersView {
  rows: UserRow[];
  nextCursor: string | null;
  hasMore: boolean;
}

interface PageLike {
  items?: unknown;
  next_cursor?: string | null;
  has_more?: boolean | null;
}

/** Reads rows/cursor out of an infinite-query cache shape without assuming the wrapper's type. */
function usersViewOf(data: unknown): UsersView {
  const wrapper = data as { pages?: unknown } | unknown[] | null | undefined;
  const pages: PageLike[] = Array.isArray(wrapper)
    ? (wrapper as PageLike[])
    : Array.isArray((wrapper as { pages?: unknown } | null)?.pages)
      ? ((wrapper as { pages: unknown }).pages as PageLike[])
      : [];
  const last = pages.length > 0 ? pages[pages.length - 1] : undefined;
  const collected = pages.flatMap((page) => (Array.isArray(page?.items) ? (page.items as unknown[]) : []));
  return {
    rows: collected.filter(
      (row): row is UserRow =>
        row !== null &&
        typeof row === 'object' &&
        typeof (row as { id?: unknown }).id === 'string',
    ),
    nextCursor: typeof last?.next_cursor === 'string' ? last.next_cursor : null,
    hasMore: last?.has_more === true,
  };
}

function RoleChipIcon({ role }: { role: AssignedRole }): ReactElement {
  // Decorative per-role glyph; the visible text label carries the meaning.
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={12}
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={1.75}
      viewBox="0 0 16 16"
      width={12}
    >
      {role === 'viewer' ? <circle cx="8" cy="8" r="3.25" /> : null}
      {role === 'generator' ? <path d="M3 13 4.6 8.4 11 2l3 3-6.4 6.4Z" /> : null}
      {role === 'approver' ? <path d="M8 2.5 13 4.5v4c0 3-2.2 4.6-5 5-2.8-.4-5-2-5-5v-4Z" /> : null}
      {role === 'admin' ? <path d="M2.5 8h11M8 2.5v11" /> : null}
    </svg>
  );
}

function WarningIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={16}
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={1.75}
      viewBox="0 0 20 20"
      width={16}
    >
      <path d="M10 3 18 16.5H2Z" />
      <path d="M10 8v4" />
      <path d="M10 14.5h.01" />
    </svg>
  );
}

function DeactivatedIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={12}
      stroke="currentColor"
      strokeLinecap="round"
      strokeWidth={1.75}
      viewBox="0 0 16 16"
      width={12}
    >
      <circle cx="8" cy="8" r="5.75" />
      <path d="M4 12 12 4" />
    </svg>
  );
}

/** Role grants as icon + text chips (never color alone); overflow collapses into a titled "+N more". */
function RoleChips({ roles }: { roles: readonly unknown[] }): ReactElement {
  const known = canonicalRoles(roles);
  if (known.length === 0) {
    return <span style={MUTED_COPY_STYLE}>No roles</span>;
  }
  const visible = known.slice(0, 3);
  const hidden = known.slice(3);

  return (
    <span
      style={{
        alignItems: 'center',
        display: 'inline-flex',
        flexWrap: 'wrap',
        gap: 'var(--space-1, 4px)',
        minWidth: 0,
      }}
    >
      {visible.map((role) => (
        <span aria-label={`Role: ${ROLE_LABELS[role]}`} className="users-page__chip" key={role} style={CHIP_STYLE}>
          <RoleChipIcon role={role} />
          {ROLE_LABELS[role]}
        </span>
      ))}
      {hidden.length > 0 ? (
        <span
          className="users-page__chip users-page__chip--more"
          style={CHIP_STYLE}
          title={`Also holds: ${hidden.map((role) => ROLE_LABELS[role]).join(', ')}`}
        >
          +{hidden.length} more
        </span>
      ) : null}
    </span>
  );
}

interface CreateDraft {
  displayName: string;
  email: string;
  jurisdiction: string;
  roles: AssignedRole[];
}

interface CreateErrors {
  displayName?: string;
  email?: string;
  roles?: string;
}

const EMPTY_DRAFT: CreateDraft = { displayName: '', email: '', jurisdiction: '', roles: [] };

function validateCreate(draft: CreateDraft): CreateErrors {
  const errors: CreateErrors = {};
  if (draft.displayName.trim().length === 0) {
    errors.displayName = 'Enter the name shown to other users.';
  } else if (draft.displayName.trim().length > MAX_DISPLAY_NAME_LENGTH) {
    errors.displayName = `Use ${MAX_DISPLAY_NAME_LENGTH} characters or fewer.`;
  }
  if (!EMAIL_PATTERN.test(draft.email.trim())) {
    errors.email = 'Enter a valid email address (e.g. name@company.com).';
  }
  if (draft.roles.length === 0) {
    errors.roles = 'Select at least one role.';
  }
  return errors;
}

/** Admin user-directory grid: debounced search, cursor-paged accounts, and step-up-gated create / deactivate / role-assignment flows. */
export default function UsersPage(): ReactElement {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();
  const search = useUserSearch();
  const createModal = useModalTrigger();

  const [pageSize, setPageSize] = useState<PageSize>(25);
  const [cursor, setCursor] = useState<string | null>(null);
  const [deactivateTarget, setDeactivateTarget] = useState<UserRow | null>(null);
  const [roleMatrixUser, setRoleMatrixUser] = useState<UserRow | null>(null);
  const [draftRoles, setDraftRoles] = useState<AssignedRole[]>([]);
  const [draft, setDraft] = useState<CreateDraft>(EMPTY_DRAFT);
  const [touched, setTouched] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [roleMatrixError, setRoleMatrixError] = useState<ErrorCopy | null>(null);
  const [highlightedUserId, setHighlightedUserId] = useState<string | null>(null);
  const deactivateTriggerRef = useRef<HTMLElement | null>(null);
  const matrixTriggerRef = useRef<HTMLElement | null>(null);
  const highlightTimerRef = useRef<number | null>(null);

  const usersQuery = useUsers({ searchKey: search.searchKey, cursor, limit: pageSize });
  const view = useMemo(() => usersViewOf(usersQuery.data), [usersQuery.data]);
  const rows = view.rows;

  const isFetching = usersQuery.isFetching === true;
  const showSkeleton = rows.length === 0 && (isFetching || usersQuery.isPending === true);
  const queryError =
    usersQuery.error != null && !showSkeleton
      ? describePageError(usersQuery.error, GENERIC_LOAD_TITLE, GENERIC_LOAD_DETAIL)
      : null;

  // A new filter or page size invalidates every outstanding cursor, so the parent
  // returns to the first page. Remounting the paginator (key below) is the second
  // half of that contract: its internal Back stack must not survive into the new
  // query's cursor space.
  useEffect(() => {
    setCursor(null);
  }, [search.searchKey, pageSize]);

  useEffect(
    () => () => {
      if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
    },
    [],
  );

  const highlightRow = useCallback((userId: string): void => {
    setHighlightedUserId(userId);
    if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = window.setTimeout(() => setHighlightedUserId(null), 1500);
  }, []);

  const invalidateUsers = useCallback((): void => {
    void queryClient.invalidateQueries({ queryKey: usersQueryKeys.root });
  }, [queryClient]);

  const createMutation = useMutation({
    mutationFn: async (input: CreateUserDto) => {
      let stepUpToken: string;
      try {
        stepUpToken = await requireStepUp(REASON_CREATE_USER);
      } catch {
        // Challenge dismissed or not completed: no token, no request, no error copy.
        return { cancelled: true as const };
      }
      try {
        // The elevated session carries the gate server-side; the token is never
        // placed on the DTO, in state, or in storage.
        const result = await createUser(input);
        return { cancelled: false as const, user: result.data };
      } finally {
        stepUpToken = '';
      }
    },
    onSuccess: (outcome) => {
      if (outcome.cancelled) return;
      invalidateUsers();
      createModal.close();
      setDraft(EMPTY_DRAFT);
      setTouched(false);
      if (outcome.user) highlightRow(outcome.user.id);
      setStatusMessage(
        outcome.user
          ? `Account created for ${outcome.user.email}. This change was recorded in the audit log.`
          : 'Account created. This change was recorded in the audit log.',
      );
    },
  });

  const deactivateMutation = useMutation({
    mutationFn: async (target: UserRow) => {
      let stepUpToken: string;
      try {
        stepUpToken = await requireStepUp(REASON_DEACTIVATE_USER);
      } catch {
        return { cancelled: true as const };
      }
      try {
        const dto: UpdateUserDto = { status: 'suspended' };
        await updateUser(target.id, dto);
        return { cancelled: false as const };
      } finally {
        stepUpToken = '';
      }
    },
    onSuccess: (outcome, target) => {
      if (outcome.cancelled) return;
      invalidateUsers();
      setDeactivateTarget(null);
      setStatusMessage(`${target.email} was deactivated. This change was recorded in the audit log.`);
    },
  });

  const assignRolesMutation = useAssignRoles();

  const createErrors = useMemo(() => validateCreate(draft), [draft]);
  const createValid =
    createErrors.displayName === undefined &&
    createErrors.email === undefined &&
    createErrors.roles === undefined;
  const createBusy = createMutation.isPending || isChallenging;
  const deactivateBusy = deactivateMutation.isPending || isChallenging;
  const matrixBusy = assignRolesMutation.isPending;

  const jurisdictionOptions = useMemo(() => {
    const seen = new Set<string>(JURISDICTION_OPTIONS);
    for (const row of rows) {
      if (typeof row.jurisdiction === 'string' && row.jurisdiction.length > 0) seen.add(row.jurisdiction);
    }
    return [...seen].sort();
  }, [rows]);

  const handleSearchChange = (event: ChangeEvent<HTMLInputElement>): void => {
    setStatusMessage(null);
    search.setTerm(event.target.value);
  };

  const handleCreateSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setTouched(true);
    if (!createValid || createBusy) return;
    createMutation.reset();
    createMutation.mutate({
      display_name: draft.displayName.trim(),
      email: draft.email.trim(),
      // Closed-set filter: a non-canonical role string never leaves the client.
      roles: canonicalRoles(draft.roles),
      jurisdiction: draft.jurisdiction === '' ? null : draft.jurisdiction,
    });
  };

  const handleDeactivateOpen = (row: UserRow) => (event: ReactMouseEvent<HTMLButtonElement>): void => {
    deactivateTriggerRef.current = event.currentTarget;
    deactivateMutation.reset();
    setStatusMessage(null);
    setDeactivateTarget(row);
  };

  const handleMatrixOpen = (row: UserRow) => (event: ReactMouseEvent<HTMLButtonElement>): void => {
    matrixTriggerRef.current = event.currentTarget;
    setRoleMatrixError(null);
    assignRolesMutation.reset();
    setDraftRoles(canonicalRoles(row.roles ?? []));
    setRoleMatrixUser(row);
  };

  const handleMatrixSave = useCallback(
    // The matrix mints its own single-use token for the challenge; the roles hook
    // obtains its own per request, so the token handed here is discarded, never stored.
    async (_mintedToken: string): Promise<void> => {
      const target = roleMatrixUser;
      if (target === null) return;
      setRoleMatrixError(null);
      try {
        await assignRolesMutation.mutateAsync({
          userId: target.id,
          roles: canonicalRoles(draftRoles),
          // Last server-confirmed set — the hook derives the POST/DELETE delta from it.
          previousRoles: canonicalRoles(target.roles ?? []),
          displayName: safeText(target.display_name),
        });
        setStatusMessage(
          `${target.email} role assignments were updated. This change was recorded in the audit log.`,
        );
        setRoleMatrixUser(null);
      } catch (err) {
        // Re-throwing is load-bearing: the matrix reports success if onSave resolves,
        // so swallowing the rejection would toast "Roles updated" over a failed save.
        const dismissed = (err as { isDismissed?: unknown } | null)?.isDismissed === true;
        if (!dismissed) {
          setRoleMatrixError(describePageError(err, GENERIC_ROLES_TITLE, GENERIC_ROLES_DETAIL));
        }
        throw err;
      }
    },
    [assignRolesMutation, draftRoles, roleMatrixUser],
  );

  const handleClearSearch = (): void => {
    search.clear();
    setStatusMessage(null);
  };

  const createErrorCopy = createMutation.error
    ? describePageError(createMutation.error, GENERIC_CREATE_TITLE, GENERIC_CREATE_DETAIL)
    : null;
  const deactivateErrorCopy = deactivateMutation.error
    ? describePageError(deactivateMutation.error, GENERIC_DEACTIVATE_TITLE, GENERIC_DEACTIVATE_DETAIL)
    : null;

  const clearSearchButton = (
    <Button size="md" variant="secondary" onClick={handleClearSearch}>
      Clear search
    </Button>
  );
  const createFirstUserButton = (
    <Button size="md" variant="secondary" onClick={createModal.open}>
      Create user
    </Button>
  );

  return (
    <main
      aria-busy={isFetching ? true : undefined}
      id="main-content"
      style={{
        display: 'grid',
        gap: 'var(--space-4, 16px)',
        marginInline: 'auto',
        maxWidth: 'var(--content-max-width, 1280px)',
        padding: 'var(--space-4, 16px)',
        width: '100%',
      }}
    >
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
        <h1
          style={{
            color: 'var(--color-ink, #1F2937)',
            fontSize: 'var(--text-2xl, 24px)',
            fontWeight: 'var(--font-semibold, 600)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
          }}
        >
          Users
        </h1>
        <p style={MUTED_COPY_STYLE}>All user and role changes are recorded in the audit log.</p>
      </header>

      <section aria-label="User accounts" style={{ display: 'grid', gap: 'var(--space-6, 24px)' }}>
        <div
          className="users-page__toolbar"
          style={{
            alignItems: 'flex-end',
            display: 'flex',
            flexWrap: 'wrap',
            gap: 'var(--space-3, 12px)',
            justifyContent: 'space-between',
          }}
        >
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              flex: '1 1 280px',
              gap: 'var(--space-1, 4px)',
              minWidth: 0,
            }}
          >
            <label htmlFor="user-search" style={{ ...MUTED_COPY_STYLE, fontWeight: 'var(--font-medium, 500)' }}>
              Search users
            </label>
            <div style={{ alignItems: 'center', display: 'flex', gap: 'var(--space-2, 8px)' }}>
              <input
                aria-busy={search.isPendingCommit ? true : undefined}
                autoComplete="off"
                className="users-page__search"
                id="user-search"
                onChange={handleSearchChange}
                placeholder="Search by name or email"
                role="searchbox"
                style={INPUT_STYLE}
                type="search"
                value={search.term}
              />
              {search.term.length > 0 ? (
                <Button iconOnlyLabel="Clear search" size="sm" variant="ghost" onClick={handleClearSearch}>
                  <span aria-hidden="true">✕</span>
                </Button>
              ) : null}
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
            <Button loading={createBusy} size="md" style={{ minWidth: 160 }} variant="primary" onClick={createModal.open}>
              {isChallenging ? 'Verifying identity…' : 'Create user'}
            </Button>
            <p style={{ ...MUTED_COPY_STYLE, fontSize: 'var(--text-xs, 12px)' }}>
              Creating accounts requires identity verification.
            </p>
          </div>
        </div>

        {statusMessage !== null ? (
          <p aria-live="polite" className="users-page__result-status" role="status" style={BODY_COPY_STYLE}>
            {statusMessage}
          </p>
        ) : null}

        {queryError !== null ? (
          <div
            aria-live="assertive"
            className="users-page__error"
            role="alert"
            style={{ alignItems: 'flex-start', display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
          >
            <p style={ERROR_COPY_STYLE}>{queryError.title}</p>
            <p style={MUTED_COPY_STYLE}>{queryError.detail}</p>
            <div>
              <Button
                size="md"
                variant="secondary"
                onClick={() => {
                  if (typeof usersQuery.refetch === 'function') void usersQuery.refetch();
                }}
              >
                Retry
              </Button>
            </div>
          </div>
        ) : showSkeleton ? (
          <div className="users-page__skeleton" style={{ minHeight: GRID_MAX_HEIGHT }}>
            <SkeletonTable
              cols={COLUMN_COUNT}
              rowHeight={ROW_HEIGHT}
              rows={SKELETON_ROWS}
              srLabel="Loading user accounts"
            />
          </div>
        ) : rows.length === 0 ? (
          <div className="users-page__empty" style={{ minHeight: GRID_MAX_HEIGHT }}>
            <EmptyState
              action={search.applied.length > 0 ? clearSearchButton : createFirstUserButton}
              description={
                search.applied.length > 0
                  ? 'Check the spelling, or clear the filter to see every account in your scope.'
                  : 'Create the first account to give someone access to financial reports.'
              }
              title={search.applied.length > 0 ? `No users match “${search.applied}”` : 'No user accounts yet'}
            >
              Deactivated accounts stay in this list with an explicit status, so an account is never
              silently missing.
            </EmptyState>
          </div>
        ) : (
          <>
            <div
              className="users-page__table-wrapper users-page__table-wrapper--capped"
              style={{
                border: '1px solid var(--color-border, #D1D5DB)',
                borderRadius: 'var(--radius-md, 8px)',
                boxSizing: 'border-box',
                contain: 'layout style',
                maxHeight: `${GRID_MAX_HEIGHT}px`,
                overflowX: 'auto',
                overflowY: 'auto',
              }}
            >
              <table
                className="users-page__table"
                style={{ borderCollapse: 'collapse', minWidth: 960, tableLayout: 'fixed', width: '100%' }}
              >
                <caption className="visually-hidden" style={SR_ONLY}>
                  User accounts
                </caption>
                <thead className="users-page__thead--sticky">
                  <tr>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '18%' }}>
                      Name
                    </th>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '22%' }}>
                      Email
                    </th>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '20%' }}>
                      Roles
                    </th>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '12%' }}>
                      Jurisdiction
                    </th>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '10%' }}>
                      Status
                    </th>
                    <th scope="col" style={{ ...HEAD_CELL_STYLE, width: '18%' }}>
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody aria-busy={isFetching ? true : undefined}>
                  {rows.map((row) => {
                    const deactivated = row.status === 'suspended';
                    const cellStyle = deactivated ? DEACTIVATED_CELL_STYLE : CELL_STYLE;
                    return (
                      <tr
                        aria-busy={deactivateTarget?.id === row.id && deactivateBusy ? true : undefined}
                        className={deactivated ? 'users-page__row users-page__row--deactivated' : 'users-page__row'}
                        key={row.id}
                        style={
                          highlightedUserId === row.id
                            ? HIGHLIGHT_ROW_STYLE
                            : deactivated
                              ? DEACTIVATED_ROW_STYLE
                              : undefined
                        }
                      >
                        <td style={cellStyle}>{row.display_name}</td>
                        <td style={{ ...cellStyle, overflow: 'hidden', textOverflow: 'ellipsis' }}>{row.email}</td>
                        <td style={cellStyle}>
                          <RoleChips roles={row.roles ?? []} />
                        </td>
                        <td style={cellStyle}>
                          {typeof row.jurisdiction === 'string' && row.jurisdiction.length > 0 ? row.jurisdiction : '—'}
                        </td>
                        <td style={cellStyle}>
                          {deactivated ? (
                            <span className="users-page__badge users-page__badge--deactivated" style={BADGE_STYLE}>
                              <DeactivatedIcon />
                              Deactivated
                            </span>
                          ) : (
                            'Active'
                          )}
                        </td>
                        <td style={{ ...cellStyle, textAlign: 'right' }}>
                          <span
                            style={{
                              alignItems: 'center',
                              display: 'inline-flex',
                              flexWrap: 'wrap',
                              gap: 'var(--space-2, 8px)',
                              justifyContent: 'flex-end',
                            }}
                          >
                            <Button
                              aria-label={`Manage roles for ${row.email}`}
                              disabled={deactivateBusy || matrixBusy}
                              size="sm"
                              variant="ghost"
                              onClick={handleMatrixOpen(row)}
                            >
                              Manage roles
                            </Button>
                            {deactivated ? (
                              <span style={MUTED_COPY_STYLE}>—</span>
                            ) : (
                              <Button
                                aria-label={`Deactivate account for ${row.email}`}
                                disabled={deactivateBusy || createBusy}
                                size="sm"
                                variant="secondary"
                                onClick={handleDeactivateOpen(row)}
                              >
                                Deactivate
                              </Button>
                            )}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <p aria-live="polite" className="users-page__result-status" role="status" style={MUTED_COPY_STYLE}>
              Showing {rows.length} user {rows.length === 1 ? 'account' : 'accounts'}
              {search.applied.length > 0 ? ` for “${search.applied}”` : ''}
            </p>

            <CursorPaginator
              hasMore={view.hasMore}
              key={`${search.searchKey}:${pageSize}`}
              label="User accounts pagination"
              loading={isFetching}
              nextCursor={view.nextCursor}
              onCursor={setCursor}
              onPageSize={(size) => setPageSize(size)}
              pageSize={pageSize}
            />
          </>
        )}
      </section>

      <Modal
        onClose={() => createModal.close()}
        open={createModal.isOpen}
        pending={createBusy}
        returnFocusTo={createModal.returnFocusTo}
        size="md"
        title="Create user account"
        titleId="users-create-modal-title"
      >
        <form onSubmit={handleCreateSubmit} style={{ display: 'grid', gap: 'var(--space-4, 16px)' }}>
          <FormRow
            error={touched ? createErrors.displayName : undefined}
            hint={`Shown across the console. Up to ${MAX_DISPLAY_NAME_LENGTH} characters.`}
            id="create-display-name"
            label="Display name"
            required
          >
            <input
              autoComplete="off"
              disabled={createBusy}
              onChange={(event) => setDraft({ ...draft, displayName: event.target.value })}
              style={INPUT_STYLE}
              type="text"
              value={draft.displayName}
            />
          </FormRow>

          <FormRow
            error={touched ? createErrors.email : undefined}
            hint="Used to sign in. Account provisioning happens in your identity provider."
            id="create-email"
            label="Email"
            required
          >
            <input
              autoComplete="off"
              disabled={createBusy}
              inputMode="email"
              onChange={(event) => setDraft({ ...draft, email: event.target.value })}
              style={INPUT_STYLE}
              type="email"
              value={draft.email}
            />
          </FormRow>

          <FormRow hint="Leave empty for no jurisdiction restriction." id="create-jurisdiction" label="Jurisdiction">
            <select
              disabled={createBusy}
              onChange={(event) => setDraft({ ...draft, jurisdiction: event.target.value })}
              style={{ ...INPUT_STYLE, cursor: createBusy ? 'not-allowed' : 'pointer' }}
              value={draft.jurisdiction}
            >
              <option value="">No jurisdiction restriction</option>
              {jurisdictionOptions.map((code) => (
                <option key={code} value={code}>
                  {code}
                </option>
              ))}
            </select>
          </FormRow>

          <fieldset
            aria-describedby={touched && createErrors.roles !== undefined ? 'create-roles-error' : undefined}
            disabled={createBusy}
            style={{
              border: '1px solid var(--color-border, #D1D5DB)',
              borderRadius: 'var(--radius-md, 8px)',
              display: 'grid',
              gap: 'var(--space-2, 8px)',
              margin: 0,
              padding: 'var(--space-4, 16px)',
            }}
          >
            <legend style={{ ...BODY_COPY_STYLE, fontWeight: 'var(--font-medium, 500)', padding: '0 var(--space-2, 8px)' }}>
              Initial role
            </legend>
            {ALLOWED_ROLES.map((role) => (
              <span
                key={role}
                style={{
                  alignItems: 'center',
                  display: 'inline-flex',
                  gap: 'var(--space-3, 12px)',
                  minHeight: 'var(--touch-target, 44px)',
                }}
              >
                <span style={HIT_AREA_STYLE}>
                  <input
                    checked={draft.roles.includes(role)}
                    disabled={createBusy}
                    id={`create-role-${role}`}
                    onChange={(event) =>
                      setDraft({
                        ...draft,
                        roles: event.target.checked
                          ? canonicalRoles([...draft.roles, role])
                          : draft.roles.filter((candidate) => candidate !== role),
                      })
                    }
                    style={CHECKBOX_STYLE}
                    type="checkbox"
                  />
                </span>
                <label htmlFor={`create-role-${role}`} style={{ ...BODY_COPY_STYLE, cursor: 'pointer' }}>
                  {ROLE_LABELS[role]}
                </label>
              </span>
            ))}
            {touched && createErrors.roles !== undefined ? (
              <p id="create-roles-error" role="alert" style={ERROR_COPY_STYLE}>
                {createErrors.roles}
              </p>
            ) : null}
          </fieldset>

          <p id="users-create-mfa-hint" style={MUTED_COPY_STYLE}>
            You&apos;ll verify your identity before the account is created.
          </p>
          {!createValid ? (
            <p id="users-create-disabled-hint" style={MUTED_COPY_STYLE}>
              Complete the required fields to enable account creation.
            </p>
          ) : null}

          {createErrorCopy !== null ? (
            <div aria-live="assertive" role="alert" style={{ display: 'grid', gap: 'var(--space-2, 8px)' }}>
              <p style={ERROR_COPY_STYLE}>{createErrorCopy.title}</p>
              <p style={MUTED_COPY_STYLE}>{createErrorCopy.detail}</p>
            </div>
          ) : null}

          <div style={ACTION_ROW_STYLE}>
            <Button variant="secondary" size="md" disabled={createBusy} onClick={() => createModal.close()}>
              Cancel
            </Button>
            {/* Native submit inside the form: Enter works, and `disabled` genuinely blocks
                the mutation instead of relying on a handler-side guard alone. */}
            <Button
              aria-describedby={createValid ? 'users-create-mfa-hint' : 'users-create-disabled-hint'}
              loading={createBusy}
              size="md"
              style={createValid || createBusy ? undefined : DISABLED_LABEL_STYLE}
              type="submit"
              variant="primary"
            >
              {isChallenging ? 'Verifying identity…' : 'Create user'}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        onClose={() => setDeactivateTarget(null)}
        open={deactivateTarget !== null}
        pending={deactivateBusy}
        returnFocusTo={deactivateTriggerRef.current}
        size="sm"
        title="Deactivate account"
        titleId="users-deactivate-modal-title"
        footer={
          <>
            <Button variant="secondary" size="md" disabled={deactivateBusy} onClick={() => setDeactivateTarget(null)}>
              Cancel
            </Button>
            <Button
              aria-describedby="users-deactivate-target"
              disabled={deactivateBusy}
              loading={deactivateBusy}
              size="md"
              variant="secondary"
              onClick={() => {
                if (deactivateTarget === null) return;
                deactivateMutation.mutate(deactivateTarget);
              }}
            >
              <WarningIcon />
              Deactivate
            </Button>
          </>
        }
      >
        {deactivateTarget !== null ? (
          <div style={{ display: 'grid', gap: 'var(--space-4, 16px)' }}>
            <div style={CALLOUT_STYLE}>
              <p id="users-deactivate-target" style={BODY_COPY_STYLE}>
                Account: <strong>{deactivateTarget.email}</strong>
              </p>
              {safeText(deactivateTarget.display_name).length > 0 ? (
                <p style={MUTED_COPY_STYLE}>Name: {deactivateTarget.display_name}</p>
              ) : null}
            </div>
            <p style={MUTED_COPY_STYLE}>
              Deactivated accounts cannot sign in. Existing reports are not affected, and this change
              is recorded in the audit log.
            </p>
            {isChallenging ? (
              <p role="status" style={MUTED_COPY_STYLE}>
                Verifying your identity. Complete the security check in the browser window.
              </p>
            ) : null}
            {deactivateErrorCopy !== null ? (
              <div aria-live="assertive" role="alert" style={{ display: 'grid', gap: 'var(--space-2, 8px)' }}>
                <p style={ERROR_COPY_STYLE}>{deactivateErrorCopy.title}</p>
                <p style={MUTED_COPY_STYLE}>{deactivateErrorCopy.detail}</p>
              </div>
            ) : null}
          </div>
        ) : null}
      </Modal>

      <Modal
        onClose={() => setRoleMatrixUser(null)}
        open={roleMatrixUser !== null}
        pending={matrixBusy}
        returnFocusTo={matrixTriggerRef.current}
        size="lg"
        title="Manage roles"
        titleId="users-role-matrix-modal-title"
        footer={
          <Button variant="secondary" size="md" disabled={matrixBusy} onClick={() => setRoleMatrixUser(null)}>
            Close
          </Button>
        }
      >
        {roleMatrixUser !== null ? (
          <div style={{ display: 'grid', gap: 'var(--space-4, 16px)' }}>
            <p style={MUTED_COPY_STYLE}>
              Roles for <strong>{roleMatrixUser.email}</strong>. You&apos;ll verify your identity
              before any grant changes, and each change is recorded in the audit log.
            </p>
            <RoleAssignmentMatrix
              onChange={setDraftRoles}
              onSave={handleMatrixSave}
              roles={draftRoles}
              userId={roleMatrixUser.id}
            />
            {roleMatrixError !== null ? (
              <div aria-live="assertive" role="alert" style={{ display: 'grid', gap: 'var(--space-2, 8px)' }}>
                <p style={ERROR_COPY_STYLE}>{roleMatrixError.title}</p>
                <p style={MUTED_COPY_STYLE}>{roleMatrixError.detail}</p>
              </div>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </main>
  );
}
