import { memo, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type {
  ChangeEvent,
  FocusEvent,
  KeyboardEvent as ReactKeyboardEvent,
  ReactElement,
} from 'react';

import { getFocusable } from '../../../utils/a11y';
import type { ChartDirective } from '../../../types/report';

/** Chart types the Generation Engine may suggest; `'none'` renders no chart at all. */
export type ChartType = Exclude<ChartDirective['suggested_type'], 'none'>;

/** One toggleable series. `label` is display text only — account codes and amounts must never reach a label. */
export interface ChartSeriesOption {
  id: string;
  label: string;
}

/** Controlled value owned by ChartPanel; the toolbar only emits this exact shape. */
export interface ChartToolbarValue {
  chartType: ChartType;
  seriesIds: string[];
  paletteId: string;
}

export interface ChartToolbarProps {
  availableSeries: ChartSeriesOption[];
  value: ChartToolbarValue;
  onChange: (next: ChartToolbarValue) => void;
  /** Role-gating (e.g. Viewer on a published report) is decided by ChartPanel. */
  disabled?: boolean;
}

/** Finite palette registry. Text names are the accessible identity; ids are opaque enum keys. */
export const CHART_PALETTES: ReadonlyArray<{ id: string; name: string }> = [
  { id: 'high-contrast', name: 'Default (High Contrast)' },
  { id: 'okabe-ito', name: 'Color-Blind Safe (Okabe-Ito)' },
  { id: 'blue-orange', name: 'Color-Blind Safe (Blue/Orange)' },
  { id: 'grayscale', name: 'Grayscale (Print)' },
];

const CHART_TYPE_OPTIONS: ReadonlyArray<{ id: ChartType; label: string }> = [
  { id: 'bar', label: 'Bar' },
  { id: 'line', label: 'Line' },
  { id: 'area', label: 'Area' },
];

const MAX_SERIES_ID_LENGTH = 128;
const SERIES_GROUP_SCROLL_AFTER = 7;
const ROVING_ARROW_KEYS = ['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'];

const TOOLBAR_STYLE_ID = 'frga-chart-toolbar-styles';

// Static string, never interpolated, written via textContent: keeps the injected
// node inside style-src 'self' and out of any HTML-parsing path (CWE-79/CWE-74).
const TOOLBAR_CSS = `
.chart-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  gap: var(--space-4);
  padding: var(--space-3);
  background: var(--color-surface-sunken);
  border: 1px solid var(--color-border);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-sm);
}
.chart-toolbar__group {
  min-width: 0;
  margin: 0;
  padding: 0;
  border: 0;
}
.chart-toolbar__legend {
  display: block;
  padding: 0;
  font-size: var(--text-sm);
  font-weight: var(--font-medium);
  line-height: var(--leading-tight);
  color: var(--color-ink-muted);
}
.chart-toolbar__items {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
}
.chart-toolbar__items--scrollable {
  max-height: 160px;
  overflow-y: auto;
  padding-right: var(--space-1);
}
.chart-toolbar__option {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  min-width: var(--touch-target);
  min-height: var(--touch-target);
  padding: 0 var(--space-3);
  border: 1px solid var(--color-border);
  border-radius: var(--radius-sm);
  background: var(--color-surface);
  color: var(--color-ink);
  font-size: var(--text-sm);
  font-weight: var(--font-medium);
  line-height: var(--leading-tight);
  cursor: pointer;
  transition: background-color var(--transition-fast), border-color var(--transition-fast);
}
.chart-toolbar__option:hover {
  background: var(--color-surface-hover);
}
.chart-toolbar__option--selected {
  border-color: var(--color-primary);
  font-weight: var(--font-semibold);
}
.chart-toolbar__option--disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.chart-toolbar__option--disabled:hover {
  background: var(--color-surface);
}
.chart-toolbar__option input {
  width: 16px;
  height: 16px;
  flex: 0 0 auto;
  margin: 0;
  accent-color: var(--color-primary);
}
.chart-toolbar__option input:disabled {
  cursor: not-allowed;
}
.chart-toolbar__option:focus-within {
  border-color: var(--color-primary);
}
.chart-toolbar__option input:focus-visible,
.chart-toolbar__select:focus-visible {
  outline: 2px solid var(--color-primary);
  outline-offset: 2px;
}
.chart-toolbar__select {
  display: block;
  min-width: 120px;
  min-height: var(--touch-target);
  max-width: 100%;
  margin-top: var(--space-1);
  padding: 0 var(--space-2);
  border: 1px solid var(--color-border);
  border-radius: var(--radius-sm);
  background: var(--color-surface);
  color: var(--color-ink);
  font-family: inherit;
  font-size: var(--text-sm);
  line-height: var(--leading-tight);
}
.chart-toolbar__select:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.chart-toolbar__empty {
  flex: 1 1 100%;
  margin: 0;
  font-size: var(--text-sm);
  line-height: var(--leading-normal);
  color: var(--color-ink-muted);
}
.chart-toolbar__sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  margin: -1px;
  padding: 0;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  clip-path: inset(50%);
  white-space: nowrap;
  border-style: none;
}
@media (min-width: 768px) {
  .chart-toolbar {
    flex-wrap: nowrap;
    gap: var(--space-6);
  }
}
@media (min-width: 1024px) {
  .chart-toolbar__select {
    min-width: 140px;
  }
}
@media (prefers-reduced-motion: reduce) {
  .chart-toolbar *,
  .chart-toolbar *::before,
  .chart-toolbar *::after {
    transition-duration: 0ms;
    animation-duration: 0ms;
  }
}
`;

function optionClass(selected: boolean, disabledState: boolean): string {
  let className = 'chart-toolbar__option';
  if (selected) {
    className += ' chart-toolbar__option--selected';
  }
  if (disabledState) {
    className += ' chart-toolbar__option--disabled';
  }
  return className;
}

/** Injects the toolbar stylesheet once per document; idempotent across mounts and HMR. */
function ensureToolbarStyles(): void {
  if (typeof document === 'undefined') {
    return;
  }
  if (document.getElementById(TOOLBAR_STYLE_ID)) {
    return;
  }
  const style = document.createElement('style');
  style.id = TOOLBAR_STYLE_ID;
  style.textContent = TOOLBAR_CSS;
  document.head.appendChild(style);
}

/**
 * Keyboard-operable chart display controls (type / series / palette) for
 * ChartPanel. Pure state emitter: renders nothing but controls, performs no data
 * transformation, and never reads the store.
 */
function ChartToolbarComponent({
  availableSeries,
  value,
  onChange,
  disabled = false,
}: ChartToolbarProps): ReactElement {
  const rawId = useId();
  // Colons are valid in an id attribute but illegal in CSS selectors; strip and
  // keep the id derived from React, never from an untrusted series id (CWE-74).
  const base = `chart-toolbar${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`;

  const containerRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<Record<string, HTMLInputElement | HTMLSelectElement | null>>({});
  const [activeKey, setActiveKey] = useState<string | null>(null);

  useEffect(() => {
    ensureToolbarStyles();
  }, []);

  // Shape guard: malformed entries are dropped rather than rendered as
  // `undefined` / `[object Object]` into DOM attributes.
  const series = useMemo(
    () =>
      Array.isArray(availableSeries)
        ? availableSeries.filter(
            (item) =>
              item != null &&
              typeof item.id === 'string' &&
              item.id.length > 0 &&
              item.id.length <= MAX_SERIES_ID_LENGTH &&
              typeof item.label === 'string' &&
              item.label.length > 0,
          )
        : [],
    [availableSeries],
  );

  const isEmpty = series.length === 0;
  const allDisabled = isEmpty || disabled;

  const controlKeys = useMemo(
    () => [
      ...CHART_TYPE_OPTIONS.map((option) => `type-${option.id}`),
      ...series.map((item, index) => `series-${index}`),
      'palette',
    ],
    [series],
  );

  // Roving default: the checked chart type, matching what the user sees selected.
  const rovingKey = useMemo(() => {
    const preferred = `type-${value.chartType}`;
    const fallback = controlKeys.includes(preferred) ? preferred : controlKeys[0];
    return activeKey && controlKeys.includes(activeKey) ? activeKey : fallback;
  }, [activeKey, controlKeys, value.chartType]);

  const handleFocusCapture = useCallback((event: FocusEvent<HTMLDivElement>) => {
    const target = event.target;
    const refs = itemRefs.current;
    for (const key of Object.keys(refs)) {
      if (refs[key] === target) {
        setActiveKey(key);
        return;
      }
    }
  }, []);

  const handleKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLDivElement>) => {
      if (allDisabled) {
        return;
      }
      const { key } = event;
      const isArrow = ROVING_ARROW_KEYS.includes(key);
      if (!isArrow && key !== 'Home' && key !== 'End') {
        return;
      }

      const target = event.target as HTMLElement | null;
      if (!target) {
        return;
      }
      // Native radio arrows move focus AND selection; native select arrows change
      // the option. Re-implementing either would fight the platform (Jakob's Law),
      // so focus sync happens in handleFocusCapture instead.
      const isNativeSurface =
        target.closest('[data-roving="native"]') !== null || target.tagName === 'SELECT';
      if (isArrow && isNativeSurface) {
        return;
      }
      if (!isArrow && target.tagName === 'SELECT') {
        return;
      }

      const container = containerRef.current;
      if (!container || !container.isConnected) {
        return;
      }
      const items = getFocusable(container);
      if (items.length === 0) {
        return;
      }
      const active = document.activeElement as HTMLElement | null;
      const index = active ? items.indexOf(active) : -1;
      if (index === -1) {
        return;
      }

      event.preventDefault();
      let nextIndex: number;
      if (key === 'Home') {
        nextIndex = 0;
      } else if (key === 'End') {
        nextIndex = items.length - 1;
      } else {
        const forward = key === 'ArrowRight' || key === 'ArrowDown';
        nextIndex = (index + (forward ? 1 : -1) + items.length) % items.length;
      }
      items[nextIndex].focus();
    },
    [allDisabled],
  );

  const handleChartTypeChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const nextType = CHART_TYPE_OPTIONS.find((option) => option.id === event.target.value)?.id;
      if (!nextType) {
        return;
      }
      onChange({ ...value, chartType: nextType });
    },
    [onChange, value],
  );

  const handleSeriesToggle = useCallback(
    (toggledId: string, checked: boolean) => {
      // Rebuilt in canonical series order so emitted order never depends on click order.
      const seriesIds = series
        .map((item) => item.id)
        .filter((id) => (id === toggledId ? checked : value.seriesIds.includes(id)));
      onChange({ ...value, seriesIds });
    },
    [onChange, series, value],
  );

  const handlePaletteChange = useCallback(
    (event: ChangeEvent<HTMLSelectElement>) => {
      const nextPalette = CHART_PALETTES.find((palette) => palette.id === event.target.value);
      if (!nextPalette) {
        return;
      }
      onChange({ ...value, paletteId: nextPalette.id });
    },
    [onChange, value],
  );

  const tabIndexFor = (key: string): number => (key === rovingKey ? 0 : -1);
  const typeRadioName = `${base}-chart-type`;
  const selectedPalette = CHART_PALETTES.find((palette) => palette.id === value.paletteId);

  return (
    <div
      ref={containerRef}
      className="chart-toolbar"
      role="toolbar"
      aria-label="Chart display options"
      aria-orientation="horizontal"
      aria-disabled={allDisabled || undefined}
      aria-describedby={`${base}-help`}
      title={disabled ? 'Chart display options are locked for published reports.' : undefined}
      onFocusCapture={handleFocusCapture}
      onKeyDown={handleKeyDown}
    >
      <fieldset className="chart-toolbar__group" data-roving="native" disabled={allDisabled}>
        <legend className="chart-toolbar__legend">Chart type</legend>
        <div className="chart-toolbar__items">
          {CHART_TYPE_OPTIONS.map((option) => {
            const key = `type-${option.id}`;
            const checked = value.chartType === option.id;
            return (
              <label
                key={option.id}
                className={optionClass(checked, allDisabled)}
                htmlFor={`${base}-type-${option.id}`}
              >
                <input
                  id={`${base}-type-${option.id}`}
                  ref={(element) => {
                    itemRefs.current[key] = element;
                  }}
                  type="radio"
                  name={typeRadioName}
                  value={option.id}
                  checked={checked}
                  disabled={allDisabled}
                  tabIndex={tabIndexFor(key)}
                  onChange={handleChartTypeChange}
                />
                {option.label}
              </label>
            );
          })}
        </div>
      </fieldset>

      <fieldset className="chart-toolbar__group" disabled={allDisabled}>
        <legend className="chart-toolbar__legend">Data series</legend>
        {isEmpty ? (
          <p className="chart-toolbar__empty" aria-live="polite">
            No data series available for the current report parameters.
          </p>
        ) : (
          <div
            className={
              series.length > SERIES_GROUP_SCROLL_AFTER
                ? 'chart-toolbar__items chart-toolbar__items--scrollable'
                : 'chart-toolbar__items'
            }
          >
            {series.map((item, index) => {
              const key = `series-${index}`;
              const checked = value.seriesIds.includes(item.id);
              return (
                <label
                  key={item.id}
                  className={optionClass(checked, allDisabled)}
                  htmlFor={`${base}-series-${index}`}
                  title={item.label}
                >
                  <input
                    id={`${base}-series-${index}`}
                    ref={(element) => {
                      itemRefs.current[key] = element;
                    }}
                    type="checkbox"
                    value={item.id}
                    checked={checked}
                    disabled={allDisabled}
                    tabIndex={tabIndexFor(key)}
                    aria-label={`Show or hide ${item.label}`}
                    onChange={(event) => handleSeriesToggle(item.id, event.target.checked)}
                  />
                  {item.label}
                </label>
              );
            })}
          </div>
        )}
      </fieldset>

      <div className="chart-toolbar__group">
        <label className="chart-toolbar__legend" htmlFor={`${base}-palette`}>
          Color palette
        </label>
        <select
          className="chart-toolbar__select"
          id={`${base}-palette`}
          ref={(element) => {
            itemRefs.current['palette'] = element;
          }}
          value={selectedPalette ? value.paletteId : CHART_PALETTES[0].id}
          disabled={allDisabled}
          tabIndex={tabIndexFor('palette')}
          aria-label="Color palette"
          onChange={handlePaletteChange}
        >
          {CHART_PALETTES.map((palette) => (
            <option key={palette.id} value={palette.id}>
              {palette.name}
            </option>
          ))}
        </select>
      </div>

      <p id={`${base}-help`} className="chart-toolbar__sr-only">
        Use the arrow keys to move between chart display controls. Within chart type, the
        arrow keys change the selected type. On a data series, the arrow keys move focus and
        the spacebar shows or hides the series. In the color palette list, use the arrow keys
        to choose an option.
      </p>
    </div>
  );
}

export const ChartToolbar = memo(ChartToolbarComponent);
