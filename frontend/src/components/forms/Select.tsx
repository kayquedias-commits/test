import {
  forwardRef,
  Fragment,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import type {
  ForwardedRef,
  KeyboardEvent as ReactKeyboardEvent,
  MouseEvent as ReactMouseEvent,
  ReactNode,
} from 'react';

import { FormRow } from './FormRow';

const SEARCH_DEBOUNCE_MS = 150;
const TYPE_AHEAD_RESET_MS = 500;
const RENDER_CAP = 200;
const HICKS_GROUP_THRESHOLD = 7;

const DEFAULT_PLACEHOLDER = 'Select an option';
const EMPTY_OPTIONS_MESSAGE = 'No options available';
const NO_MATCHES_MESSAGE = 'No matches found';
const FILTERING_MESSAGE = 'Filtering…';
const NARROW_NOTICE = 'Keep typing to narrow results';

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
  group?: string;
  meta?: Record<string, string | number>;
}

export interface SelectProps {
  /** Base DOM id for the control and its `-hint` / `-error` / `-listbox` companions. */
  id?: string;
  label: ReactNode;
  options: SelectOption[];
  value: string | string[] | null;
  onChange: (value: string | string[]) => void;
  searchable?: boolean;
  error?: string | null;
  hint?: string;
  groupBy?: (option: SelectOption) => string;
  disabled?: boolean;
  required?: boolean;
  placeholder?: string;
  name?: string;
  emptyMessage?: string;
  size?: 'md' | 'lg';
}

interface RenderedOption {
  option: SelectOption;
  index: number;
  groupIndex: number | null;
}

interface RenderedGroup {
  name: string | null;
  /** Null for the implicit ungrouped block, which renders no heading. */
  groupIndex: number | null;
  entries: RenderedOption[];
}

/**
 * Canonical finite-choice control for every option set in the app (report types, fiscal
 * calendars, jurisdictions, rounding conventions, chart types, audit actions, page sizes).
 *
 * Renders a native `<select>` wherever the platform control suffices, and a WAI-ARIA 1.2
 * combobox when the set needs search, multi-selection or grouped rich rendering. Controlled
 * through `value`/`onChange` only; internal state is limited to open/active/search text, and
 * the component performs no I/O.
 *
 * @param id        Base id for the control; defaults to a sanitized `useId()` value.
 * @param options   Choices to render. `option.meta` is deliberately never rendered.
 * @param value     Raw selected `value` (string) or ordered selection (string[] -> multi mode).
 * @param onChange  Receives the raw `option.value`, or a `string[]` in multi mode.
 */
export const Select = forwardRef<HTMLSelectElement | HTMLButtonElement, SelectProps>(
  function Select(
    {
      id,
      label,
      options,
      value,
      onChange,
      searchable = false,
      error = null,
      hint,
      groupBy,
      disabled = false,
      required = false,
      placeholder = DEFAULT_PLACEHOLDER,
      name,
      emptyMessage,
      size = 'md',
    },
    forwardedRef,
  ) {
    const [isOpen, setIsOpen] = useState(false);
    const [activeIndex, setActiveIndex] = useState(-1);
    const [searchText, setSearchText] = useState('');
    const [committedSearch, setCommittedSearch] = useState('');
    const [isFiltering, setIsFiltering] = useState(false);

    const rootRef = useRef<HTMLDivElement | null>(null);
    const triggerRef = useRef<HTMLButtonElement | null>(null);
    const selectRef = useRef<HTMLSelectElement | null>(null);
    const searchInputRef = useRef<HTMLInputElement | null>(null);
    const typeAheadRef = useRef<{ buffer: string; timer: number | null }>({
      buffer: '',
      timer: null,
    });

    // useId() emits colon-delimited ids. Colons break both FormRow's id validation (which would
    // silently drop the label wiring) and getElementById lookups, so the id is normalized first.
    const controlId = id ?? `select-${useId().replace(/[^A-Za-z0-9_-]/g, '')}`;
    const listboxId = `${controlId}-listbox`;
    const labelId = `${controlId}-label`;
    const optionId = (index: number) => `${listboxId}-opt-${index}`;
    const groupHeadingId = (groupIndex: number) => `${listboxId}-group-${groupIndex}`;

    const multiple = Array.isArray(value);
    // Native mode is only safe below Hick's-Law capacity: a grouped list past 7 items needs the
    // combobox's headings and type-ahead, and a list past the render cap needs its narrow notice —
    // the cap would otherwise drop the tail of a native <select> with no visible explanation.
    const isCombobox =
      searchable ||
      multiple ||
      (Boolean(groupBy) && options.length > HICKS_GROUP_THRESHOLD) ||
      options.length > RENDER_CAP;

    const selectedValues: string[] = multiple
      ? (value as string[])
      : value === null || value === undefined || value === ''
        ? []
        : [value as string];
    const selectedSet = new Set(selectedValues);

    const resolveGroup = useCallback(
      (option: SelectOption) => (groupBy ? groupBy(option) : option.group),
      [groupBy],
    );
    const hasGroups =
      Boolean(groupBy) ||
      (options.length > 0 && options.some((option) => option.group !== undefined));

    const query = committedSearch.trim().toLowerCase();
    const filtered = useMemo(() => {
      if (!query) {
        return options;
      }
      // Case-insensitive substring comparison only: the query is never compiled into a RegExp
      // (ReDoS) and never rendered back into the DOM (XSS).
      return options.filter((option) => {
        const group = resolveGroup(option);
        return (
          option.label.toLowerCase().includes(query) ||
          (option.description?.toLowerCase().includes(query) ?? false) ||
          (group?.toLowerCase().includes(query) ?? false)
        );
      });
    }, [options, query, resolveGroup]);

    const { groups, entries } = useMemo(
      () => buildGroups(filtered.slice(0, RENDER_CAP), resolveGroup, hasGroups),
      [filtered, resolveGroup, hasGroups],
    );

    const selectedOptions = selectedValues
      .map((selectedValue) => options.find((option) => option.value === selectedValue))
      .filter((option): option is SelectOption => option !== undefined);

    // Derived-state adjustment during render: keying on the rendered values (not the array
    // identity) keeps the keyboard position stable for callers that pass an inline `groupBy`.
    const entriesSignature = entries.map((entry) => entry.option.value).join('\n');
    const [seenSignature, setSeenSignature] = useState(entriesSignature);
    if (seenSignature !== entriesSignature) {
      setSeenSignature(entriesSignature);
      setActiveIndex(firstEnabledIndex(entries, -1, 1));
    }

    useEffect(() => {
      if (searchText === committedSearch) {
        setIsFiltering(false);
        return;
      }
      setIsFiltering(true);
      const timer = window.setTimeout(() => {
        setCommittedSearch(searchText);
        setIsFiltering(false);
      }, SEARCH_DEBOUNCE_MS);
      return () => window.clearTimeout(timer);
    }, [searchText, committedSearch]);

    useEffect(() => {
      if (isOpen && searchable) {
        searchInputRef.current?.focus();
      }
    }, [isOpen, searchable]);

    useEffect(() => {
      if (!isOpen || activeIndex < 0) {
        return;
      }
      // The id is the useId-derived base plus a safe integer index, so this lookup can never be
      // driven by option data.
      document.getElementById(optionId(activeIndex))?.scrollIntoView({ block: 'nearest' });
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [isOpen, activeIndex]);

    useEffect(() => {
      if (!isOpen || disabled) {
        return;
      }
      const handlePointerDown = (event: PointerEvent) => {
        const root = rootRef.current;
        if (!root) {
          return;
        }
        const path = typeof event.composedPath === 'function' ? event.composedPath() : [];
        if (!path.includes(root) && !root.contains(event.target as Node)) {
          setIsOpen(false);
        }
      };
      document.addEventListener('pointerdown', handlePointerDown, {
        passive: true,
        capture: true,
      });
      return () => {
        document.removeEventListener('pointerdown', handlePointerDown, { capture: true });
      };
    }, [isOpen, disabled]);

    useEffect(() => {
      const typeAhead = typeAheadRef.current;
      return () => {
        if (typeAhead.timer !== null) {
          window.clearTimeout(typeAhead.timer);
        }
      };
    }, []);

    const bindTriggerRef = useCallback(
      (node: HTMLButtonElement | null) => {
        triggerRef.current = node;
        attach(forwardedRef, node);
      },
      [forwardedRef],
    );

    const bindSelectRef = useCallback(
      (node: HTMLSelectElement | null) => {
        selectRef.current = node;
        attach(forwardedRef, node);
      },
      [forwardedRef],
    );

    const describedBy = [
      hint ? `${controlId}-hint` : null,
      error ? `${controlId}-error` : null,
    ]
      .filter((token): token is string => token !== null)
      .join(' ');

    const focusTrigger = () => triggerRef.current?.focus();

    const openList = (preferredIndex?: number) => {
      if (disabled) {
        return;
      }
      setSearchText('');
      setCommittedSearch('');
      setIsFiltering(false);
      setIsOpen(true);
      setActiveIndex(preferredIndex ?? firstEnabledIndex(entries, -1, 1));
    };

    const closeList = () => {
      setIsOpen(false);
      setSearchText('');
      setCommittedSearch('');
      setIsFiltering(false);
      setActiveIndex(-1);
    };

    const toggleList = () => {
      if (disabled) {
        return;
      }
      if (isOpen) {
        closeList();
      } else {
        openList(activeIndexOfSelected(entries, selectedSet));
      }
    };

    const commitOption = (option: SelectOption) => {
      if (option.disabled) {
        return;
      }
      if (multiple) {
        onChange(
          selectedValues.includes(option.value)
            ? selectedValues.filter((selectedValue) => selectedValue !== option.value)
            : [...selectedValues, option.value],
        );
        return;
      }
      onChange(option.value);
      closeList();
      focusTrigger();
    };

    const removeValue = (removed: string) => {
      onChange(selectedValues.filter((selectedValue) => selectedValue !== removed));
    };

    const removeLastValue = () => {
      if (selectedValues.length > 0) {
        removeValue(selectedValues[selectedValues.length - 1]);
      }
    };

    const moveActive = (direction: 1 | -1) => {
      setActiveIndex((current) => firstEnabledIndex(entries, current, direction));
    };

    const jumpActive = (toStart: boolean) => {
      setActiveIndex(
        firstEnabledIndex(entries, toStart ? -1 : entries.length, toStart ? 1 : -1),
      );
    };

    const jumpToTypeAhead = (character: string) => {
      const typeAhead = typeAheadRef.current;
      const buffer = (typeAhead.buffer + character).toLowerCase();
      const startAfter = isOpen && activeIndex >= 0 ? activeIndex : -1;
      const matchIndex = findLabelMatch(entries, buffer, startAfter);

      typeAhead.buffer = buffer;
      if (typeAhead.timer !== null) {
        window.clearTimeout(typeAhead.timer);
      }
      // The buffer resets so a repeated letter inside the window advances to the next match,
      // while the same letter pressed after the reset returns to the first one.
      typeAhead.timer = window.setTimeout(() => {
        typeAhead.buffer = '';
        typeAhead.timer = null;
      }, TYPE_AHEAD_RESET_MS);

      if (matchIndex < 0) {
        return;
      }
      if (!isOpen) {
        setIsOpen(true);
      }
      setActiveIndex(matchIndex);
    };

    const handleTriggerKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
      if (disabled) {
        return;
      }
      const { key } = event;

      switch (key) {
        case 'ArrowDown':
        case 'ArrowUp': {
          event.preventDefault();
          if (isOpen) {
            moveActive(key === 'ArrowDown' ? 1 : -1);
          } else {
            openList(activeIndexOfSelected(entries, selectedSet));
          }
          return;
        }
        case 'Home':
        case 'End': {
          if (!isOpen) {
            openList();
            return;
          }
          event.preventDefault();
          jumpActive(key === 'Home');
          return;
        }
        case 'Enter':
        case ' ': {
          event.preventDefault();
          if (!isOpen) {
            openList(activeIndexOfSelected(entries, selectedSet));
            return;
          }
          const active = entries[activeIndex];
          if (active) {
            commitOption(active.option);
          }
          return;
        }
        case 'Escape': {
          if (!isOpen) {
            return;
          }
          // Closes without committing: the trigger keeps showing the last committed value.
          event.preventDefault();
          closeList();
          focusTrigger();
          return;
        }
        case 'Tab': {
          if (isOpen) {
            const active = entries[activeIndex];
            if (!multiple && active) {
              commitOption(active.option);
            } else {
              closeList();
            }
          }
          return;
        }
        case 'Backspace': {
          if (multiple && searchText === '') {
            event.preventDefault();
            removeLastValue();
          }
          return;
        }
        default:
          break;
      }

      const isTypingKey = key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey;
      if (!isTypingKey) {
        return;
      }
      if (searchable) {
        // Seed the search field with the typed character so the keystroke is not lost.
        setSearchText((current) => current + key);
        setIsOpen(true);
        return;
      }
      jumpToTypeAhead(key);
    };

    const handleSearchKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
      if (disabled) {
        return;
      }
      switch (event.key) {
        case 'ArrowDown':
          event.preventDefault();
          moveActive(1);
          return;
        case 'ArrowUp':
          event.preventDefault();
          moveActive(-1);
          return;
        case 'Home':
          event.preventDefault();
          jumpActive(true);
          return;
        case 'End':
          event.preventDefault();
          jumpActive(false);
          return;
        case 'Enter': {
          event.preventDefault();
          const active = entries[activeIndex];
          if (active) {
            commitOption(active.option);
          }
          return;
        }
        case 'Escape':
          event.preventDefault();
          closeList();
          focusTrigger();
          return;
        case 'Backspace':
          if (multiple && searchText === '') {
            event.preventDefault();
            removeLastValue();
          }
          return;
        default:
          break;
      }
    };

    const handleOptionClick = (event: ReactMouseEvent<HTMLLIElement>, option: SelectOption) => {
      // Committed on click (pointerup) so pressing and dragging away cancels (WCAG 2.5.1/2.5.2).
      event.preventDefault();
      commitOption(option);
      if (multiple) {
        (searchable ? searchInputRef : triggerRef).current?.focus();
      }
    };

    const rootClasses = [
      'select',
      size === 'lg' ? 'select--lg' : null,
      error ? 'select--error' : null,
      disabled ? 'select--disabled' : null,
      multiple ? 'select--multiple' : null,
      isCombobox ? 'select--combobox' : 'select--native',
    ]
      .filter(Boolean)
      .join(' ');

    const controlClasses = [
      'select__control',
      disabled ? 'select__control--disabled' : null,
      error ? 'select__control--error' : null,
    ]
      .filter(Boolean)
      .join(' ');

    const triggerLabel = multiple
      ? selectedOptions.length > 0
        ? `${selectedOptions.length} selected`
        : placeholder
      : (selectedOptions[0]?.label ?? placeholder);

    const emptyMessageText =
      emptyMessage ?? (options.length === 0 ? EMPTY_OPTIONS_MESSAGE : NO_MATCHES_MESSAGE);

    if (!isCombobox) {
      return (
        <FormRow
          id={controlId}
          label={label}
          hint={hint}
          error={error ?? undefined}
          required={required}
        >
          <div ref={rootRef} className={rootClasses} data-manages-wiring="true">
            <select
              ref={bindSelectRef}
              id={controlId}
              className={`${controlClasses} select__native-control`}
              name={name}
              disabled={disabled}
              required={required || undefined}
              aria-invalid={error ? true : undefined}
              aria-describedby={describedBy || undefined}
              aria-required={required || undefined}
              value={selectedValues[0] ?? ''}
              onChange={(event) => onChange(event.currentTarget.value)}
            >
              {selectedValues.length === 0 && (
                // An explicit empty choice stops the browser silently committing the first
                // option, which would make an untouched required field read as valid.
                <option value="" disabled hidden>
                  {placeholder}
                </option>
              )}
              {buildGroups(options, resolveGroup, hasGroups).groups.map((group) =>
                group.name === null ? (
                  group.entries.map((option) => (
                    <option
                      key={option.value}
                      value={option.value}
                      disabled={option.disabled || undefined}
                      title={option.description}
                    >
                      {option.label}
                    </option>
                  ))
                ) : (
                  <optgroup key={`group-${group.name}`} label={group.name}>
                    {group.entries.map((option) => (
                      <option
                        key={option.value}
                        value={option.value}
                        disabled={option.disabled || undefined}
                        title={option.description}
                      >
                        {option.label}
                      </option>
                    ))}
                  </optgroup>
                ),
              )}
            </select>
            <span className="select__native-chevron" aria-hidden="true">
              <ChevronIcon />
            </span>
          </div>
        </FormRow>
      );
    }

    return (
      <FormRow
        id={controlId}
        label={label}
        hint={hint}
        error={error ?? undefined}
        required={required}
      >
        <div ref={rootRef} className={rootClasses} data-manages-wiring="true">
          {/* A <button> is not labelable, so the `<label for>` FormRow emits cannot name it;
              this mirrored node supplies the accessible name via aria-labelledby. */}
          <span id={labelId} className="visually-hidden">
            {label}
          </span>

          <button
            ref={bindTriggerRef}
            type="button"
            id={controlId}
            className={`${controlClasses} select__trigger`}
            role="combobox"
            aria-haspopup="listbox"
            aria-expanded={isOpen}
            aria-controls={isOpen ? listboxId : undefined}
            aria-activedescendant={
              isOpen && entries[activeIndex] ? optionId(activeIndex) : undefined
            }
            aria-labelledby={labelId}
            aria-describedby={describedBy || undefined}
            aria-invalid={error ? true : undefined}
            aria-required={required || undefined}
            aria-disabled={disabled || undefined}
            disabled={disabled}
            onClick={toggleList}
            onKeyDown={handleTriggerKeyDown}
          >
            <span
              className={selectedOptions.length === 0 ? 'select__placeholder' : 'select__value'}
            >
              {triggerLabel}
            </span>
            <span className={`select__chevron${isOpen ? ' select__chevron--open' : ''}`}>
              <ChevronIcon />
            </span>
          </button>

          {multiple && (
            // Chips sit outside the trigger: a remove button nested inside a <button> is invalid
            // HTML and unreachable by keyboard.
            <div className="select__chips">
              {selectedOptions.map((option) => (
                <span className="select__chip" key={option.value}>
                  <span className="select__chip-label">{option.label}</span>
                  <button
                    type="button"
                    className="select__chip-remove"
                    aria-label={`Remove ${option.label}`}
                    disabled={disabled}
                    onClick={() => {
                      removeValue(option.value);
                      focusTrigger();
                    }}
                  >
                    <CloseIcon />
                  </button>
                </span>
              ))}
            </div>
          )}

          <span className="visually-hidden" role="status" aria-live="polite">
            {multiple ? `${selectedOptions.length} selected` : ''}
          </span>

          {isOpen && (
            <div className="select__panel">
              {searchable && (
                <input
                  ref={searchInputRef}
                  type="search"
                  className="select__search-input"
                  value={searchText}
                  placeholder="Search"
                  aria-label={
                    typeof label === 'string' ? `Search ${label.toLowerCase()}` : 'Search options'
                  }
                  onChange={(event) => setSearchText(event.currentTarget.value)}
                  onKeyDown={handleSearchKeyDown}
                />
              )}

              <span className="visually-hidden" role="status" aria-live="polite">
                {isFiltering ? FILTERING_MESSAGE : entries.length === 0 ? emptyMessageText : ''}
              </span>

              <ul
                id={listboxId}
                role="listbox"
                className={`select__listbox${isFiltering ? ' select__listbox--pending' : ''}`}
                aria-labelledby={labelId}
                aria-multiselectable={multiple || undefined}
              >
                {groups.map((group) => (
                  <Fragment key={group.name ?? 'ungrouped'}>
                    {group.name !== null && group.groupIndex !== null && (
                      // Presentation-only row: ARIA permits only options as listbox children, so
                      // the heading reaches assistive tech via each option's aria-describedby.
                      <li
                        id={groupHeadingId(group.groupIndex)}
                        className="select__group-heading"
                        role="presentation"
                      >
                        {group.name}
                      </li>
                    )}
                    {group.entries.map(({ option, index, groupIndex }) => {
                      const isSelected = selectedSet.has(option.value);
                      const describedParts = [
                        groupIndex !== null ? groupHeadingId(groupIndex) : null,
                        option.description ? `${optionId(index)}-desc` : null,
                      ].filter((token): token is string => token !== null);

                      return (
                        <li
                          key={option.value}
                          id={optionId(index)}
                          role="option"
                          aria-selected={isSelected}
                          aria-disabled={option.disabled || undefined}
                          aria-labelledby={`${optionId(index)}-label`}
                          aria-describedby={describedParts.join(' ') || undefined}
                          className={[
                            'select__option',
                            index === activeIndex ? 'select__option--active' : null,
                            isSelected ? 'select__option--selected' : null,
                            option.disabled ? 'select__option--disabled' : null,
                            groupIndex !== null ? 'select__option--grouped' : null,
                          ]
                            .filter(Boolean)
                            .join(' ')}
                          onMouseEnter={() => {
                            if (!option.disabled) {
                              setActiveIndex(index);
                            }
                          }}
                          onClick={(event) => handleOptionClick(event, option)}
                        >
                          <span className="select__option-check" aria-hidden="true">
                            {isSelected && <CheckIcon />}
                          </span>
                          <span id={`${optionId(index)}-label`} className="select__option-label">
                            {option.label}
                          </span>
                          {option.description && (
                            <span
                              id={`${optionId(index)}-desc`}
                              className="select__option-description"
                            >
                              {option.description}
                            </span>
                          )}
                        </li>
                      );
                    })}
                  </Fragment>
                ))}

                {entries.length === 0 && (
                  <li className="select__empty-message" role="presentation">
                    {emptyMessageText}
                  </li>
                )}

                {filtered.length > RENDER_CAP && (
                  <li className="select__narrow-notice" role="presentation">
                    {NARROW_NOTICE}
                  </li>
                )}
              </ul>
            </div>
          )}
        </div>
      </FormRow>
    );
  },
);

function attach<T>(ref: ForwardedRef<T>, node: T | null): void {
  if (typeof ref === 'function') {
    ref(node);
    return;
  }
  if (ref) {
    ref.current = node;
  }
}

/** Groups options in first-appearance order; ungrouped options collapse into one heading-less block. */
function buildGroups(
  options: SelectOption[],
  resolveGroup: (option: SelectOption) => string | undefined,
  hasGroups: boolean,
): { groups: RenderedGroup[]; entries: RenderedOption[] } {
  const groups: RenderedGroup[] = [];
  const byName = new Map<string, RenderedGroup>();
  const entries: RenderedOption[] = [];
  let ungrouped: RenderedGroup | null = null;

  options.forEach((option) => {
    const name = hasGroups ? resolveGroup(option) : undefined;
    let group: RenderedGroup;

    if (name === undefined) {
      if (!ungrouped) {
        ungrouped = { name: null, groupIndex: null, entries: [] };
        groups.push(ungrouped);
      }
      group = ungrouped;
    } else {
      const existing = byName.get(name);
      if (existing) {
        group = existing;
      } else {
        group = { name, groupIndex: groups.length, entries: [] };
        byName.set(name, group);
        groups.push(group);
      }
    }

    group.entries.push({ option, index: entries.length, groupIndex: group.groupIndex });
    entries.push(group.entries[group.entries.length - 1]);
  });

  return { groups, entries };
}

function firstEnabledIndex(entries: RenderedOption[], from: number, direction: 1 | -1): number {
  const total = entries.length;
  if (total === 0) {
    return -1;
  }
  let cursor = from;
  for (let step = 0; step < total; step += 1) {
    cursor = (cursor + direction + total) % total;
    if (!entries[cursor].option.disabled) {
      return cursor;
    }
  }
  return -1;
}

function activeIndexOfSelected(entries: RenderedOption[], selected: Set<string>): number {
  const index = entries.findIndex(
    (entry) => selected.has(entry.option.value) && !entry.option.disabled,
  );
  return index >= 0 ? index : firstEnabledIndex(entries, -1, 1);
}

function findLabelMatch(entries: RenderedOption[], buffer: string, afterIndex: number): number {
  const total = entries.length;
  for (let step = 1; step <= total; step += 1) {
    const index = (afterIndex + step + total) % total;
    const { option } = entries[index];
    if (!option.disabled && option.label.trim().toLowerCase().startsWith(buffer)) {
      return index;
    }
  }
  return -1;
}

function ChevronIcon() {
  return (
    <svg
      className="select__icon-chevron"
      aria-hidden="true"
      focusable="false"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={3}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2.5}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <line x1="18" y1="6" x2="6" y2="18" />
      <line x1="6" y1="6" x2="18" y2="18" />
    </svg>
  );
}
