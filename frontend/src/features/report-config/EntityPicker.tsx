import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent } from 'react';

import { apiClient, ApiError } from '@/api/client';
import { useAuth } from '@/auth/AuthProvider';
import { FormRow } from '@/components/forms/FormRow';

const DEBOUNCE_MS = 200;
const FETCH_LIMIT = 50;
const RENDER_CAP = 25;
const MAX_QUERY_LENGTH = 120;
const MAX_ENTITY_ID_LENGTH = 64;
const MAX_DISPLAY_NAME_LENGTH = 160;
const SCOPE_HINT_CEILING = 100;
const ENTITY_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
const SAFE_HTML_ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]*$/;
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;
const INVISIBLE_CHARS = /[\u200b-\u200f\u2060\ufeff]/g;

const ENTITY_NOT_FOUND_ERROR = 'Entity not found — select from the suggestions.';
const PEAK_LOAD_ERROR_MESSAGE = 'System is processing peak load — please try again shortly.';
const SESSION_ERROR_MESSAGE = 'Your session expired. Please sign in again.';
const LOAD_ERROR_MESSAGE = "We couldn't load the entity list. Check your connection and try again.";

/** A chosen entity; `entityId` is what the generation request carries as `entity_id`. */
export interface EntitySelection {
  entityId: string;
  displayName: string;
}

export interface EntityPickerProps {
  value: EntitySelection | null;
  onChange: (next: EntitySelection | null) => void;
  /** The wizard step gate consumes this; `true` only ever accompanies a concrete selection. */
  onValidityChange?: (valid: boolean, message?: string) => void;
  id?: string;
  required?: boolean;
  error?: string | null;
  disabled?: boolean;
}

interface EntitySummary {
  entity_id?: unknown;
  display_name?: unknown;
}

interface EntityPage {
  items?: EntitySummary[] | null;
  next_cursor?: string | null;
  has_more?: boolean;
}

/** Strip control/zero-width characters and cap length before a value is echoed or sent upstream. */
function sanitizeText(value: string, maxLength: number): string {
  return value
    .replace(CONTROL_CHARS, '')
    .replace(INVISIBLE_CHARS, '')
    .trim()
    .slice(0, maxLength);
}

/**
 * Entity allow-list from the decoded JWT claims. Anything malformed, absent or empty
 * means "no explicit allow-list": the server's row-level policies stay the only gate.
 */
function readEntityAllowList(principal: unknown): ReadonlySet<string> | null {
  const holder = principal as { data_restrictions?: { entity_ids?: unknown } } | null | undefined;
  const ids = holder?.data_restrictions?.entity_ids;
  if (!Array.isArray(ids)) return null;
  const allowed = new Set(
    ids.filter((id): id is string => typeof id === 'string' && ENTITY_ID_PATTERN.test(id)),
  );
  return allowed.size > 0 ? allowed : null;
}

/** Validates one wire-format entity; returns null for shapes that cannot be selected. */
function toSelection(item: EntitySummary | null | undefined): EntitySelection | null {
  if (item === null || item === undefined || typeof item !== 'object') return null;
  const { entity_id: entityId, display_name: displayName } = item;
  if (typeof entityId !== 'string' || !ENTITY_ID_PATTERN.test(entityId)) return null;
  if (typeof displayName !== 'string') return null;
  const name = sanitizeText(displayName, MAX_DISPLAY_NAME_LENGTH);
  if (name.length === 0) return null;
  return { entityId: entityId.slice(0, MAX_ENTITY_ID_LENGTH), displayName: name };
}

function SpinnerIcon() {
  return (
    <svg
      className="entity-picker__spinner"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M21 12a9 9 0 1 1-6.219-8.56" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M18 6 6 18" />
      <path d="m6 6 12 12" />
    </svg>
  );
}

/**
 * Debounced, scope-constrained ARIA combobox for choosing the reporting entity of a
 * report request. Free text is never accepted: a commit either carries a concrete
 * EntitySelection taken from the suggestions or clears the value with an inline error,
 * so a typo can never become a persisted report parameter.
 *
 * Intersecting results with `principal.data_restrictions.entity_ids` is a display-only
 * nicety — the signed JWT claims and the backend row-level security policies are the
 * authoritative scope, and the response is already jurisdiction-filtered server-side.
 * Entity names reach the DOM only as JSX text nodes; nothing here uses innerHTML or
 * dangerouslySetInnerHTML, and the query travels as an encoded query param.
 */
export function EntityPicker(props: EntityPickerProps) {
  const { value, onChange, onValidityChange, required = false, error, disabled = false } = props;

  const rawId = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLUListElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const debounceRef = useRef<number | null>(null);
  const tokenRef = useRef(0);

  const [queryText, setQueryText] = useState('');
  const [suggestions, setSuggestions] = useState<EntitySelection[]>([]);
  const [isTruncated, setIsTruncated] = useState(false);
  const [isOpen, setIsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [isLoading, setIsLoading] = useState(false);
  const [emptyQuery, setEmptyQuery] = useState<string | null>(null);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [notFoundMessage, setNotFoundMessage] = useState<string | null>(null);

  const fallbackId = `entity-picker-${rawId.replace(/[^A-Za-z0-9_-]/g, '')}`;
  const candidateId = props.id ?? fallbackId;
  const inputId = SAFE_HTML_ID_PATTERN.test(candidateId) ? candidateId : fallbackId;
  const listboxId = `${inputId}-listbox`;
  const optionId = (index: number) => `${listboxId}-opt-${index}`;

  const { principal } = useAuth();
  const allowedEntityIds = useMemo(() => readEntityAllowList(principal), [principal]);

  const clearPendingSearch = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
  }, []);

  const runSearch = useCallback(
    async (rawQuery: string) => {
      const query = sanitizeText(rawQuery, MAX_QUERY_LENGTH);

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const myToken = ++tokenRef.current;

      setIsLoading(true);
      setRequestError(null);

      try {
        const response = await apiClient.request<EntityPage>('/entities', {
          method: 'GET',
          signal: controller.signal,
          query: { q: query, limit: FETCH_LIMIT },
        });

        // Discard superseded or post-teardown responses before touching state.
        if (controller.signal.aborted || tokenRef.current !== myToken) return;

        const page = response.data;
        const rawItems = Array.isArray(page?.items) ? page.items : [];
        const visible: EntitySelection[] = [];
        for (const item of rawItems) {
          const selection = toSelection(item);
          if (selection === null) continue;
          // Display filter only; never a security control (§5.2 — RLS is authoritative).
          if (allowedEntityIds !== null && !allowedEntityIds.has(selection.entityId)) continue;
          visible.push(selection);
        }

        setSuggestions(visible.slice(0, RENDER_CAP));
        setIsTruncated(page?.has_more === true || visible.length > RENDER_CAP);
        setEmptyQuery(visible.length === 0 && query.length > 0 ? query : null);
        setActiveIndex(-1);
        setIsOpen(true);
        setIsLoading(false);
      } catch (caught: unknown) {
        if (caught instanceof Error && (caught.name === 'AbortError' || caught.name === 'TimeoutError')) {
          return;
        }
        if (controller.signal.aborted || tokenRef.current !== myToken) return;

        let message = LOAD_ERROR_MESSAGE;
        if (caught instanceof ApiError && caught.status === 401) message = SESSION_ERROR_MESSAGE;
        else if (caught instanceof ApiError && caught.status === 429) message = PEAK_LOAD_ERROR_MESSAGE;

        setSuggestions([]);
        setIsTruncated(false);
        setEmptyQuery(null);
        setRequestError(message);
        setActiveIndex(-1);
        setIsOpen(true);
        setIsLoading(false);
      }
    },
    [allowedEntityIds],
  );

  const scheduleSearch = useCallback(
    (text: string) => {
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
      debounceRef.current = window.setTimeout(() => {
        debounceRef.current = null;
        void runSearch(text);
      }, DEBOUNCE_MS);
    },
    [runSearch],
  );

  useEffect(() => {
    setQueryText(value ? value.displayName : '');
  }, [value?.entityId ?? '', value?.displayName ?? '']);

  useEffect(
    () => () => {
      abortRef.current?.abort();
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
    },
    [],
  );

  useEffect(() => {
    if (!isOpen || activeIndex < 0) return;
    listRef.current?.querySelector('[data-active="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex, isOpen]);

  const closeList = useCallback(() => {
    setIsOpen(false);
    setActiveIndex(-1);
    setIsLoading(false);
    setRequestError(null);
    setEmptyQuery(null);
  }, []);

  const commit = useCallback(
    (next: EntitySelection | null, invalidMessage?: string) => {
      clearPendingSearch();
      onChange(next);
      onValidityChange?.(next !== null, next === null ? invalidMessage : undefined);
      closeList();
      setNotFoundMessage(invalidMessage ?? null);
      if (next !== null) setQueryText(next.displayName);
    },
    [onChange, onValidityChange, clearPendingSearch, closeList],
  );

  const commitTypedText = useCallback(() => {
    const text = queryText.trim();
    if (text.length === 0) {
      if (value === null) {
        closeList();
        return;
      }
      commit(null);
      return;
    }
    const needle = text.toLocaleLowerCase();
    const match = suggestions.find(
      (entity) =>
        entity.displayName.toLocaleLowerCase() === needle ||
        entity.entityId.toLocaleLowerCase() === needle,
    );
    if (match !== undefined) {
      commit(match);
      return;
    }
    commit(null, ENTITY_NOT_FOUND_ERROR);
  }, [queryText, suggestions, value, commit, closeList]);

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (disabled) return;

    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!isOpen) {
        setIsOpen(true);
        if (suggestions.length === 0 && !isLoading && requestError === null) {
          void runSearch(queryText);
        }
        setActiveIndex(
          suggestions.length > 0 ? (event.key === 'ArrowUp' ? suggestions.length - 1 : 0) : -1,
        );
        return;
      }
      if (event.key === 'ArrowDown') {
        setActiveIndex((index) => Math.min(index + 1, suggestions.length - 1));
        return;
      }
      if (activeIndex <= 0) {
        setIsOpen(false);
        setActiveIndex(-1);
        setQueryText(value ? value.displayName : '');
        return;
      }
      setActiveIndex((index) => Math.max(index - 1, 0));
      return;
    }

    if (event.key === 'Enter') {
      event.preventDefault();
      if (isOpen && activeIndex >= 0 && suggestions[activeIndex] !== undefined) {
        commit(suggestions[activeIndex]);
        return;
      }
      if (isOpen && suggestions.length === 1) {
        commit(suggestions[0]);
        return;
      }
      commitTypedText();
      return;
    }

    if (event.key === 'Escape') {
      event.preventDefault();
      clearPendingSearch();
      closeList();
      setQueryText(value ? value.displayName : '');
      return;
    }

    if (event.key === 'Tab' && isOpen) {
      if (activeIndex >= 0 && suggestions[activeIndex] !== undefined) {
        commit(suggestions[activeIndex]);
        return;
      }
      commit(value ?? null);
    }
  };

  const handleListClick = (event: ReactMouseEvent<HTMLUListElement>) => {
    const target = event.target as HTMLElement | null;
    const optionNode = target?.closest('[data-entity-id]') as HTMLElement | null;
    const entityId = optionNode?.getAttribute('data-entity-id');
    if (typeof entityId !== 'string') return;
    const entity = suggestions.find((candidate) => candidate.entityId === entityId);
    if (entity === undefined) return;
    commit(entity);
    inputRef.current?.focus();
  };

  const handleQueryChange = (nextText: string) => {
    if (disabled) return;
    setQueryText(nextText);
    setNotFoundMessage(null);
    setIsOpen(true);
    setActiveIndex(-1);
    setEmptyQuery(null);
    setRequestError(null);
    scheduleSearch(nextText);
  };

  const displayError = error ?? notFoundMessage ?? undefined;
  const scopeSize = allowedEntityIds === null ? null : allowedEntityIds.size;
  const scopeHint =
    scopeSize !== null && scopeSize < SCOPE_HINT_CEILING
      ? `Showing entities in your authorized scope (${scopeSize})`
      : undefined;
  const describedBy =
    [
      scopeHint !== undefined ? `${inputId}-hint` : undefined,
      displayError !== undefined ? `${inputId}-error` : undefined,
    ]
      .filter((token): token is string => typeof token === 'string')
      .join(' ') || undefined;
  const showClearButton = !isLoading && !disabled && (value !== null || queryText.length > 0);
  const showEmptyHint =
    !isLoading &&
    requestError === null &&
    suggestions.length === 0 &&
    emptyQuery === null &&
    queryText.trim().length === 0;

  return (
    <FormRow
      id={inputId}
      label="Reporting entity"
      required={required}
      hint={scopeHint}
      error={displayError}
    >
      <div className="entity-picker" data-manages-wiring>
        <div className="entity-picker__field">
          <input
            ref={inputRef}
            id={inputId}
            type="text"
            role="combobox"
            className={`entity-picker__input${displayError !== undefined ? ' entity-picker__input--error' : ''}`}
            placeholder="Search entities…"
            autoComplete="off"
            spellCheck={false}
            maxLength={MAX_QUERY_LENGTH}
            disabled={disabled}
            aria-disabled={disabled || undefined}
            aria-required={required || undefined}
            aria-autocomplete="list"
            aria-expanded={isOpen}
            aria-controls={listboxId}
            aria-activedescendant={isOpen && activeIndex >= 0 ? optionId(activeIndex) : undefined}
            aria-busy={isLoading || undefined}
            aria-invalid={displayError !== undefined ? true : undefined}
            aria-describedby={describedBy}
            value={queryText}
            onChange={(event) => handleQueryChange(event.target.value)}
            onKeyDown={handleKeyDown}
            onBlur={() => {
              closeList();
              commitTypedText();
            }}
            onClick={() => {
              if (!disabled) setIsOpen(true);
            }}
          />
          {isLoading && (
            <span className="entity-picker__status" role="status">
              <SpinnerIcon />
              <span className="sr-only">Searching entities</span>
            </span>
          )}
          {showClearButton && (
            <button
              type="button"
              className="entity-picker__clear"
              aria-label="Clear entity selection"
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => {
                commit(null);
                inputRef.current?.focus();
              }}
            >
              <CloseIcon />
            </button>
          )}
        </div>
        {isOpen && (
          <ul
            ref={listRef}
            id={listboxId}
            role="listbox"
            aria-label="Entity suggestions"
            className="entity-picker__listbox"
            onMouseDown={(event) => event.preventDefault()}
            onClick={handleListClick}
          >
            {isLoading &&
              [0, 1, 2].map((row) => (
                <li className="entity-picker__skeleton" role="presentation" key={`skeleton-${row}`} />
              ))}
            {!isLoading && requestError !== null && (
              <li className="entity-picker__error-panel" role="presentation">
                <p role="alert">{requestError}</p>
                <button
                  type="button"
                  className="entity-picker__retry"
                  onClick={() => {
                    void runSearch(queryText);
                    inputRef.current?.focus();
                  }}
                >
                  Try again
                </button>
              </li>
            )}
            {!isLoading && requestError === null && suggestions.length === 0 && emptyQuery !== null && (
              <li className="entity-picker__empty" role="presentation">
                <p role="status">
                  No authorized entities match <strong>{emptyQuery}</strong>. If you expected to see an
                  entity here, contact an administrator about your access scope.
                </p>
              </li>
            )}
            {showEmptyHint && (
              <li className="entity-picker__hint" role="presentation">
                Start typing to find an entity
              </li>
            )}
            {!isLoading &&
              suggestions.map((entity, index) => (
                <li
                  id={optionId(index)}
                  key={entity.entityId}
                  data-entity-id={entity.entityId}
                  data-active={index === activeIndex || undefined}
                  role="option"
                  tabIndex={-1}
                  aria-selected={index === activeIndex}
                  title={entity.displayName}
                  className={`entity-picker__option${index === activeIndex ? ' entity-picker__option--active' : ''}`}
                >
                  <span className="entity-picker__option-name">{entity.displayName}</span>
                  <span className="entity-picker__option-id">{entity.entityId}</span>
                </li>
              ))}
            {!isLoading && isTruncated && suggestions.length > 0 && (
              <li className="entity-picker__notice" role="presentation">
                Keep typing to narrow
              </li>
            )}
          </ul>
        )}
      </div>
    </FormRow>
  );
}
