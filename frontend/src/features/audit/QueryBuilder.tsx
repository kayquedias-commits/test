import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type {
  FocusEvent as ReactFocusEvent,
  FormEvent,
  KeyboardEvent as ReactKeyboardEvent,
  MouseEvent as ReactMouseEvent,
} from 'react';

import { listUsers } from '@/api/users';
import type { UserSummary } from '@/api/users';
import { FormRow } from '@/components/forms/FormRow';
import { Select } from '@/components/forms/Select';
import type { SelectOption } from '@/components/forms/Select';
import type { Action } from '@/types/auth';
import { parseUtc } from '@/utils/dates';

const AUTOCOMPLETE_DEBOUNCE_MS = 200;
const USER_QUERY_MIN_CHARS = 2;
const AUTOCOMPLETE_RESULT_LIMIT = 8;
const MAX_USER_ID_LENGTH = 64;
const MAX_USER_QUERY_LENGTH = 80;
const MAX_RESOURCE_ID_LENGTH = 128;
const MAX_SUGGESTION_LABEL_LENGTH = 120;

// Mirrors the opaque-id guard in api/users.ts: a value failing it can never reach a request
// body or a DOM id, whatever its origin (URL param, server echo, or a raw keystroke).
const USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const RESOURCE_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;
const INVISIBLE_CHARS = /[\u200b-\u200f\u2060\ufeff]/g;
const DATE_MIN = '1970-01-01';
const DATE_MAX = '2100-12-31';

const DATE_RANGE_ERROR = 'End date must be on or after start date.';
const RESOURCE_ID_ERROR =
  'Resource ID may contain letters, numbers, hyphens, underscores, dots or colons — for example RPT-2024-00472.';
const SEARCH_UNAVAILABLE_STATUS = 'User search is temporarily unavailable. Enter a user ID instead.';
const NO_MATCHES_HINT = 'No matching users. Try a full email address.';
const FIX_ERRORS_HINT = 'Fix the errors above to search';

export interface AuditQueryFilters {
  /** Opaque user id, or `''` for "any user". */
  userId: string;
  /** UTC calendar day `YYYY-MM-DD`, or `''` for "no lower bound". Never a local-tz instant. */
  dateFrom: string;
  dateTo: string;
  /** Canonical actions to include; `[]` means "every action". */
  actions: Action[];
  resourceId: string;
}

export interface QueryBuilderProps {
  /** Draft seed, typically hydrated by the page from its URL parameters. Passing a new value
   * re-seeds the form — that is how the parent reflects applied-filter chip removal. */
  initial?: Partial<AuditQueryFilters>;
  onApply: (filters: AuditQueryFilters) => void;
  /** Parent-owned: true while the query emitted by the last `onApply` is in flight. */
  isSubmitting?: boolean;
}

export const EMPTY_AUDIT_QUERY: AuditQueryFilters = Object.freeze({
  userId: '',
  dateFrom: '',
  dateTo: '',
  actions: [] as Action[],
  resourceId: '',
});

interface AuditActionOption extends SelectOption {
  value: Action;
}

const GROUP_REPORT = 'Report events';
const GROUP_APPROVAL = 'Approval events';
const GROUP_AUDIT_ACCESS = 'Audit & access events';
const GROUP_ADMIN = 'Administration events';

// Grouped because the taxonomy exceeds Hick's-Law capacity: `Select` renders the headings and
// switches to its grouped combobox presentation past 7 options on its own.
const AUDIT_ACTION_OPTIONS: readonly AuditActionOption[] = Object.freeze([
  { value: 'generate_report', label: 'Report Generated', group: GROUP_REPORT },
  { value: 'view_report', label: 'Report Viewed', group: GROUP_REPORT },
  { value: 'annotate_report', label: 'Report Annotated', group: GROUP_REPORT },
  { value: 'export_report', label: 'Report Exported', group: GROUP_REPORT },
  { value: 'approve_report', label: 'Report Approved', group: GROUP_APPROVAL },
  { value: 'reject_report', label: 'Report Rejected', group: GROUP_APPROVAL },
  { value: 'view_audit_logs', label: 'Audit Log Viewed', group: GROUP_AUDIT_ACCESS },
  { value: 'export_audit_trail', label: 'Audit Trail Exported', group: GROUP_AUDIT_ACCESS },
  { value: 'view_history', label: 'Report History Viewed', group: GROUP_AUDIT_ACCESS },
  { value: 'view_health', label: 'System Health Viewed', group: GROUP_AUDIT_ACCESS },
  { value: 'manage_users', label: 'User Account Changed', group: GROUP_ADMIN },
  { value: 'assign_roles', label: 'Role Assigned or Removed', group: GROUP_ADMIN },
  { value: 'manage_data_restrictions', label: 'Data Restriction Changed', group: GROUP_ADMIN },
  { value: 'manage_templates', label: 'Report Template Changed', group: GROUP_ADMIN },
  { value: 'schedule_templates', label: 'Template Schedule Changed', group: GROUP_ADMIN },
  { value: 'manage_configuration', label: 'Configuration Changed', group: GROUP_ADMIN },
]);

/** Chip labels for applied filters — the same lookup this form renders, so the applied payload
 * and the visible chips can never disagree about what an action means. */
export const AUDIT_ACTION_LABELS: Readonly<Record<Action, string>> = Object.freeze(
  Object.fromEntries(AUDIT_ACTION_OPTIONS.map((option) => [option.value, option.label])),
) as Readonly<Record<Action, string>>;

const AUDIT_ACTION_VALUES: ReadonlySet<string> = new Set(
  AUDIT_ACTION_OPTIONS.map((option) => option.value),
);

// Copied, not shared: `SelectProps.options` is a mutable array, so handing out the frozen
// module taxonomy would let a consumer mutate every instance's choices.
const ACTION_OPTIONS: SelectOption[] = AUDIT_ACTION_OPTIONS.map((option) => ({ ...option }));

/**
 * Audit-log query builder: a controlled draft form whose values are emitted only on submit.
 *
 * Ownership boundary: this component owns the **draft**. The parent page owns the **applied**
 * filters and their removable chips, and reflects a chip removal by passing a new `initial` (or
 * by remounting with a new `key`) — a chip is never un-applied from in here.
 * Draft state is in-memory only: query context (target user ids, resource ids) is never written
 * to browser storage or to the URL by this component.
 */
export function QueryBuilder({ initial, onApply, isSubmitting = false }: QueryBuilderProps) {
  // Dependencies are the scalar signature of `initial`, not the object: callers rebuild it
  // inline each render, so its identity carries no meaning. `actions` is flattened for the same
  // reason — a fresh array holding the same actions must not re-seed, and a changed set must.
  const rawActions = initial?.actions;
  const actionSignature = Array.isArray(rawActions)
    ? rawActions.join(',')
    : typeof rawActions === 'string'
      ? rawActions
      : '';
  const seed = useMemo(
    () => hydrate(initial),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [initial?.userId, initial?.dateFrom, initial?.dateTo, actionSignature, initial?.resourceId],
  );

  const [userQuery, setUserQuery] = useState(() => seed.userId);
  const [selectedUserId, setSelectedUserId] = useState('');
  const [selectedUserLabel, setSelectedUserLabel] = useState('');
  const [dateFrom, setDateFrom] = useState(seed.dateFrom);
  const [dateTo, setDateTo] = useState(seed.dateTo);
  const [actions, setActions] = useState<Action[]>(seed.actions);
  const [resourceId, setResourceId] = useState(seed.resourceId);

  const [suggestions, setSuggestions] = useState<UserSummary[]>([]);
  const [isOpen, setIsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [isSearching, setIsSearching] = useState(false);
  const [searchFailed, setSearchFailed] = useState(false);
  const [statusText, setStatusText] = useState('');
  const [discardOpen, setDiscardOpen] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const comboRef = useRef<HTMLDivElement | null>(null);
  const listRef = useRef<HTMLUListElement | null>(null);
  const keepEditingRef = useRef<HTMLButtonElement | null>(null);
  const discardRef = useRef<HTMLButtonElement | null>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);
  const seedRef = useRef(seed);

  // useId() emits colons, which FormRow's id validation would reject and silently un-wire.
  const baseId = `audit-query-builder-${useId().replace(/[^A-Za-z0-9_-]/g, '')}`;
  const userFieldId = `${baseId}-user`;
  const fromFieldId = `${baseId}-from`;
  const toFieldId = `${baseId}-to`;
  const actionsFieldId = `${baseId}-actions`;
  const resourceIdFieldId = `${baseId}-resource`;
  const listboxId = `${userFieldId}-listbox`;
  const blockedReasonId = `${baseId}-blocked`;
  const dialogTitleId = `${baseId}-discard-title`;
  const optionId = (index: number) => `${listboxId}-opt-${index}`;

  const resetToSeed = useCallback((filters: AuditQueryFilters) => {
    abortRef.current?.abort();
    setUserQuery(filters.userId);
    setSelectedUserId('');
    setSelectedUserLabel('');
    setDateFrom(filters.dateFrom);
    setDateTo(filters.dateTo);
    setActions(filters.actions);
    setResourceId(filters.resourceId);
    setSuggestions([]);
    setIsOpen(false);
    setActiveIndex(-1);
    setIsSearching(false);
    setSearchFailed(false);
    setStatusText('');
  }, []);

  useEffect(() => {
    if (seed === seedRef.current) {
      return;
    }
    seedRef.current = seed;
    resetToSeed(seed);
  }, [seed, resetToSeed]);

  useEffect(
    () => () => {
      abortRef.current?.abort();
    },
    [],
  );

  const runUserSearch = useCallback(async (rawQuery: string) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const response = await listUsers(
        { query: sanitizeUserQueryText(rawQuery), limit: AUTOCOMPLETE_RESULT_LIMIT },
        { signal: controller.signal },
      );
      // A superseded response must not paint over the newest keystroke's result.
      if (controller.signal.aborted || abortRef.current !== controller) {
        return;
      }
      const items = response.data.items
        .filter((user) => USER_ID_PATTERN.test(user.id))
        .slice(0, AUTOCOMPLETE_RESULT_LIMIT);
      setSuggestions(items);
      setSearchFailed(false);
      setIsOpen(true);
      setActiveIndex(-1);
      setStatusText(
        items.length === 0
          ? NO_MATCHES_HINT
          : `${items.length} ${items.length === 1 ? 'user' : 'users'} found`,
      );
    } catch {
      if (controller.signal.aborted) {
        return;
      }
      // The thrown detail is untrusted server text: only static copy reaches the DOM.
      setSuggestions([]);
      setIsOpen(false);
      setSearchFailed(true);
      setStatusText(SEARCH_UNAVAILABLE_STATUS);
    } finally {
      if (abortRef.current === controller) {
        setIsSearching(false);
      }
    }
  }, []);

  useEffect(() => {
    const text = userQuery.trim();
    if (text === selectedUserLabel && selectedUserId !== '') {
      return undefined;
    }
    if (text.length < USER_QUERY_MIN_CHARS) {
      setSuggestions([]);
      setIsOpen(false);
      setActiveIndex(-1);
      setIsSearching(false);
      setSearchFailed(false);
      setStatusText('');
      return undefined;
    }
    setIsSearching(true);
    const timer = window.setTimeout(() => {
      void runUserSearch(text);
    }, AUTOCOMPLETE_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [userQuery, selectedUserId, selectedUserLabel, runUserSearch]);

  const trimmedUserQuery = userQuery.trim();
  const resolvedUserId = selectedUserId !== '' ? selectedUserId : trimmedUserQuery;
  const userUnresolved =
    trimmedUserQuery !== '' && selectedUserId === '' && !USER_ID_PATTERN.test(trimmedUserQuery);
  const datesInverted =
    dateFrom !== '' && dateTo !== '' && parseUtc(dateTo).getTime() < parseUtc(dateFrom).getTime();
  const resourceIdInvalid =
    resourceId.trim() !== '' && !RESOURCE_ID_PATTERN.test(resourceId.trim());

  const userError = userUnresolved
    ? `No user matches “${truncate(trimmedUserQuery, MAX_USER_QUERY_LENGTH)}”. Enter a user ID, or choose one of the suggestions.`
    : undefined;
  const dateToError = datesInverted ? DATE_RANGE_ERROR : undefined;
  const resourceIdError = resourceIdInvalid ? RESOURCE_ID_ERROR : undefined;

  const hasErrors = Boolean(userError || dateToError || resourceIdError);
  const isBlocked = hasErrors || isSubmitting;

  const draftSignature = signatureOf({
    userId: resolvedUserId,
    dateFrom,
    dateTo,
    actions,
    resourceId,
  });
  const isDirty = draftSignature !== signatureOf(seed);
  const isPristine = draftSignature === signatureOf(EMPTY_AUDIT_QUERY);

  const selectSuggestion = useCallback((user: UserSummary) => {
    const id = sanitizeUserId(user.id);
    if (id === '') {
      return;
    }
    abortRef.current?.abort();
    const label = truncate(user.display_name, MAX_SUGGESTION_LABEL_LENGTH) || id;
    setSelectedUserId(id);
    setSelectedUserLabel(label);
    setUserQuery(label);
    setSuggestions([]);
    setIsOpen(false);
    setActiveIndex(-1);
    setIsSearching(false);
    setStatusText(`${label} selected`);
  }, []);

  const handleListClick = (event: ReactMouseEvent<HTMLUListElement>) => {
    const node = (event.target as HTMLElement).closest('[data-suggestion-id]');
    const id = node?.getAttribute('data-suggestion-id');
    if (!id) {
      return;
    }
    const user = suggestions.find((candidate) => candidate.id === id);
    if (user) {
      selectSuggestion(user);
    }
  };

  const handleComboKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Escape') {
      // Precedence: an open suggestion list consumes Escape before the discard-draft flow.
      if (isOpen) {
        event.preventDefault();
        event.stopPropagation();
        setIsOpen(false);
      }
      return;
    }

    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (suggestions.length === 0) {
        return;
      }
      if (!isOpen) {
        setIsOpen(true);
        setActiveIndex(0);
        return;
      }
      const direction = event.key === 'ArrowDown' ? 1 : -1;
      setActiveIndex((current) => (current + direction + suggestions.length) % suggestions.length);
      return;
    }

    if (event.key === 'Enter' && isOpen && activeIndex >= 0) {
      const user = suggestions[activeIndex];
      if (user) {
        // Blocks the native form submit that Enter would otherwise trigger from here.
        event.preventDefault();
        selectSuggestion(user);
      }
      return;
    }

    if (event.key === 'Tab') {
      setIsOpen(false);
    }
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    // Never a browser navigation: the form has no `action`, and auth stays in the Authorization
    // header of the fetches the parent issues.
    event.preventDefault();
    if (isBlocked) {
      return;
    }
    onApply({
      userId: sanitizeUserId(resolvedUserId),
      dateFrom: sanitizeIsoDate(dateFrom),
      dateTo: sanitizeIsoDate(dateTo),
      actions: actions.filter((action) => AUDIT_ACTION_VALUES.has(action)),
      resourceId: sanitizeResourceId(resourceId),
    });
  };

  const handleFormKeyDown = (event: ReactKeyboardEvent<HTMLFormElement>) => {
    if (event.key !== 'Escape' || discardOpen) {
      return;
    }
    if (!isDirty) {
      resetToSeed(seed);
      return;
    }
    lastFocusedRef.current =
      typeof document === 'undefined' ? null : (document.activeElement as HTMLElement | null);
    abortRef.current?.abort();
    setIsOpen(false);
    setDiscardOpen(true);
  };

  useEffect(() => {
    if (discardOpen) {
      // Safe default takes focus: the destructive reading of this dialog needs an explicit pick.
      keepEditingRef.current?.focus();
      return;
    }
    const target = lastFocusedRef.current;
    if (target?.isConnected) {
      target.focus();
    }
  }, [discardOpen]);

  const handleDialogKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      setDiscardOpen(false);
      return;
    }
    if (event.key !== 'Tab') {
      return;
    }
    const focusables = [keepEditingRef.current, discardRef.current].filter(
      (node): node is HTMLButtonElement => node !== null,
    );
    if (focusables.length === 0) {
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = typeof document === 'undefined' ? null : document.activeElement;
    const inside = (focusables as Element[]).includes(active as Element);
    if (event.shiftKey && (active === first || !inside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !inside)) {
      event.preventDefault();
      first.focus();
    }
  };

  const discardDraft = () => {
    // Local state only — no mutation, so no step-up and no network call behind this dialog.
    resetToSeed(seed);
    setDiscardOpen(false);
  };

  const userDescribedBy = [
    `${userFieldId}-hint`,
    userError ? `${userFieldId}-error` : null,
    searchFailed ? `${userFieldId}-status` : null,
  ]
    .filter((token): token is string => token !== null)
    .join(' ');

  const handleUserBlur = (event: ReactFocusEvent<HTMLInputElement>) => {
    const next = event.relatedTarget as Element | null;
    if (next !== null && (comboRef.current?.contains(next) || listRef.current?.contains(next))) {
      return;
    }
    setIsOpen(false);
  };

  return (
    <section className="audit-query-builder" aria-labelledby={`${baseId}-title`}>
      <h3 id={`${baseId}-title`} className="audit-query-builder__title">
        Query the audit log
      </h3>
      <p className="audit-query-builder__subtitle">
        Search the immutable audit trail. Results are read-only.
      </p>

      <form
        className="audit-query-builder__form"
        noValidate
        onSubmit={handleSubmit}
        onKeyDown={handleFormKeyDown}
      >
        <FormRow
          id={userFieldId}
          label="User"
          hint="Type at least two characters to search, or paste a user ID."
          error={userError}
        >
          {/* data-manages-wiring keeps FormRow from claiming the wrapper as the control: the
              describedby set here also depends on the transient network-failure notice. */}
          <div ref={comboRef} className="audit-query-builder__combo" data-manages-wiring>
            <div className="audit-query-builder__combo-field">
              <input
                id={userFieldId}
                className="audit-query-builder__input"
                type="text"
                inputMode="search"
                value={userQuery}
                placeholder="Name, email or user ID"
                maxLength={MAX_USER_QUERY_LENGTH}
                autoComplete="off"
                spellCheck={false}
                role="combobox"
                aria-autocomplete="list"
                aria-expanded={isOpen}
                aria-controls={listboxId}
                aria-activedescendant={activeIndex >= 0 && isOpen ? optionId(activeIndex) : undefined}
                aria-describedby={userDescribedBy || undefined}
                aria-invalid={userError ? true : undefined}
                onChange={(event) => {
                  const text = event.currentTarget.value;
                  // An id typed by hand is as good a selection as a picked one, so it stops the
                  // autocomplete instead of re-flagging a valid id as unresolved.
                  const typedId = text.trim();
                  if (USER_ID_PATTERN.test(typedId)) {
                    abortRef.current?.abort();
                    setSelectedUserId(typedId);
                    setSelectedUserLabel(text);
                    setSuggestions([]);
                    setIsOpen(false);
                    setIsSearching(false);
                  } else {
                    setSelectedUserId('');
                    setSelectedUserLabel('');
                  }
                  setUserQuery(text);
                }}
                onKeyDown={handleComboKeyDown}
                onBlur={handleUserBlur}
              />
              {isSearching && (
                <span className="audit-query-builder__field-spinner" aria-hidden="true">
                  <SpinnerIcon />
                </span>
              )}
            </div>

            {searchFailed && (
              <p
                id={`${userFieldId}-status`}
                className="audit-query-builder__warning"
                role="alert"
              >
                {SEARCH_UNAVAILABLE_STATUS}
              </p>
            )}

            <span className="visually-hidden" role="status" aria-live="polite">
              {statusText}
            </span>

            {isOpen && (
              <ul
                ref={listRef}
                id={listboxId}
                className="audit-query-builder__listbox"
                role="listbox"
                aria-label="Matching users"
                // Keeps focus on the combobox so the blur handler cannot unmount an option
                // before its click is delivered.
                onMouseDown={(event) => event.preventDefault()}
                onClick={handleListClick}
              >
                {isSearching &&
                  [0, 1].map((row) => (
                    <li
                      className="audit-query-builder__skeleton"
                      role="presentation"
                      key={`skeleton-${row}`}
                    >
                      <span className="audit-query-builder__skeleton-bar" />
                    </li>
                  ))}

                {!isSearching &&
                  suggestions.map((user, index) => (
                    <li
                      id={optionId(index)}
                      // Server id, never the array index: a filtered list must not reuse one DOM
                      // node across two different users.
                      key={user.id}
                      data-suggestion-id={user.id}
                      role="option"
                      aria-selected={index === activeIndex}
                      className={`audit-query-builder__suggestion${
                        index === activeIndex ? ' audit-query-builder__suggestion--active' : ''
                      }`}
                    >
                      <span className="audit-query-builder__suggestion-name">
                        {truncate(user.display_name, MAX_SUGGESTION_LABEL_LENGTH)}
                      </span>
                      <span className="audit-query-builder__suggestion-email">{user.email}</span>
                    </li>
                  ))}

                {!isSearching && suggestions.length === 0 && (
                  <li className="audit-query-builder__empty" role="status">
                    {NO_MATCHES_HINT}
                  </li>
                )}
              </ul>
            )}
          </div>
        </FormRow>

        <div className="audit-query-builder__date-pair">
          <FormRow id={fromFieldId} label="Period from" hint="UTC calendar date.">
            <input
              className="audit-query-builder__input"
              type="date"
              value={dateFrom}
              min={DATE_MIN}
              max={DATE_MAX}
              autoComplete="off"
              onChange={(event) => setDateFrom(sanitizeIsoDate(event.currentTarget.value))}
            />
          </FormRow>

          <span className="audit-query-builder__date-separator" aria-hidden="true">
            {'\u2013'}
          </span>

          <FormRow id={toFieldId} label="Period to" hint="UTC calendar date." error={dateToError}>
            <input
              className="audit-query-builder__input"
              type="date"
              value={dateTo}
              min={DATE_MIN}
              max={DATE_MAX}
              autoComplete="off"
              onChange={(event) => setDateTo(sanitizeIsoDate(event.currentTarget.value))}
            />
          </FormRow>
        </div>

        <Select
          id={actionsFieldId}
          label="Actions"
          options={ACTION_OPTIONS}
          value={actions}
          searchable
          placeholder="All event types"
          hint="Leave empty to search every event type."
          onChange={(value) => {
            const next = Array.isArray(value) ? value : [value];
            setActions(next.filter((entry): entry is Action => AUDIT_ACTION_VALUES.has(entry)));
          }}
        />

        <FormRow
          id={resourceIdFieldId}
          label="Resource ID"
          hint="Enter a report or template identifier (e.g. RPT-2024-00472)."
          error={resourceIdError}
        >
          <input
            className="audit-query-builder__input audit-query-builder__input--mono"
            type="text"
            value={resourceId}
            placeholder="RPT-2024-00472"
            maxLength={MAX_RESOURCE_ID_LENGTH}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => setResourceId(event.currentTarget.value)}
          />
        </FormRow>

        <div className="audit-query-builder__actions">
          <button
            type="submit"
            className="audit-query-builder__submit"
            aria-disabled={isBlocked || undefined}
            aria-busy={isSubmitting || undefined}
            aria-describedby={isBlocked && hasErrors ? blockedReasonId : undefined}
            title={hasErrors ? FIX_ERRORS_HINT : undefined}
          >
            {isSubmitting ? (
              <>
                <SpinnerIcon />
                Searching…
              </>
            ) : (
              'Search'
            )}
          </button>

          <button
            type="button"
            className="audit-query-builder__reset"
            onClick={() => resetToSeed(seed)}
          >
            Clear
          </button>
        </div>

        {hasErrors && (
          <p
            id={blockedReasonId}
            className="audit-query-builder__status"
            role="status"
            aria-live="polite"
          >
            Search is unavailable until the errors above are corrected.
          </p>
        )}

        {isSubmitting && (
          <p className="audit-query-builder__status" role="status" aria-live="polite">
            Searching the audit trail…
          </p>
        )}

        {isPristine && !isSubmitting && (
          <p className="audit-query-builder__empty-hint">
            No filters set yet — press Search to view the most recent audit events.
          </p>
        )}
      </form>

      {discardOpen && (
        <div className="audit-query-builder__backdrop">
          <div
            className="audit-query-builder__dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby={dialogTitleId}
            onKeyDown={handleDialogKeyDown}
          >
            <h4 id={dialogTitleId} className="audit-query-builder__dialog-title">
              Clear current selections?
            </h4>
            <p className="audit-query-builder__dialog-body">
              Your unsaved filters will be replaced by the filters you started with.
            </p>
            <div className="audit-query-builder__dialog-actions">
              <button
                type="button"
                ref={keepEditingRef}
                className="audit-query-builder__dialog-primary"
                onClick={() => setDiscardOpen(false)}
              >
                Keep editing
              </button>
              <button
                type="button"
                ref={discardRef}
                className="audit-query-builder__dialog-secondary"
                onClick={discardDraft}
              >
                Discard
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

function signatureOf(filters: AuditQueryFilters): string {
  return [
    filters.userId,
    filters.dateFrom,
    filters.dateTo,
    filters.actions.join(','),
    filters.resourceId,
  ].join('|');
}

/** Hydrates a draft from untrusted page/URL input: every value is shape-checked first. */
function hydrate(initial?: Partial<AuditQueryFilters>): AuditQueryFilters {
  if (initial === undefined || initial === null || typeof initial !== 'object') {
    return EMPTY_AUDIT_QUERY;
  }
  return {
    userId: sanitizeUserId(initial.userId),
    dateFrom: sanitizeIsoDate(initial.dateFrom),
    dateTo: sanitizeIsoDate(initial.dateTo),
    actions: sanitizeActions(initial.actions),
    resourceId: sanitizeResourceId(initial.resourceId),
  };
}

function sanitizeUserId(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }
  const candidate = value.replace(INVISIBLE_CHARS, '').trim().slice(0, MAX_USER_ID_LENGTH);
  return USER_ID_PATTERN.test(candidate) ? candidate : '';
}

/** Accepts only a real UTC calendar day: `2024-02-30` and any `…T…Z` instant become `''`. */
function sanitizeIsoDate(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }
  const candidate = value.trim();
  if (!ISO_DATE_PATTERN.test(candidate)) {
    return '';
  }
  return Number.isNaN(parseUtc(candidate).getTime()) ? '' : candidate;
}

function sanitizeActions(value: unknown): Action[] {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  const seen = new Set<Action>();
  for (const entry of raw) {
    // Unknown or malformed entries are dropped silently: they can never be rendered or sent.
    if (typeof entry === 'string' && AUDIT_ACTION_VALUES.has(entry)) {
      seen.add(entry as Action);
    }
    if (seen.size >= AUDIT_ACTION_VALUES.size) {
      break;
    }
  }
  return Array.from(seen);
}

function sanitizeResourceId(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }
  // Control characters, null bytes and zero-width characters are stripped, then the backend's
  // cap is applied. The remainder is kept so validation can explain the expected format rather
  // than silently blanking a shared link.
  return truncate(
    value.replace(CONTROL_CHARS, '').replace(INVISIBLE_CHARS, '').trim(),
    MAX_RESOURCE_ID_LENGTH,
  );
}

function sanitizeUserQueryText(value: string): string {
  return truncate(value.replace(CONTROL_CHARS, '').trim(), MAX_USER_QUERY_LENGTH);
}

function truncate(value: string, max: number): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value.length > max ? value.slice(0, max) : value;
}

function SpinnerIcon() {
  return (
    <svg
      className="audit-query-builder__icon-spinner"
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M21 12a9 9 0 1 1-6.219-8.56" />
    </svg>
  );
}
