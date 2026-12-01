/**
 * Lazy-loaded chart host for one report section (Module F, §6.6).
 *
 * Default-exported so `ReportViewerPage` can mount it via `React.lazy` +
 * `Suspense` behind its own dimension-reserving skeleton and per-module
 * `ErrorBoundary`; nothing here may assume it is eagerly evaluated.
 *
 * It performs no financial computation: every plotted figure and every
 * rendered string originates in the cached backend artifact. Parsed numbers
 * drive pixel geometry ONLY — the tooltip, the accessible live region, and
 * the sibling data table all render the backend decimal string reformatted
 * textually, so no IEEE-754 value ever reaches the user (§2.4 display rule).
 *
 * SECURITY CONTRACT: server/template text is emitted only as a JSX text node
 * or an `aria-label` value; no `innerHTML`, no `dangerouslySetInnerHTML`, no
 * prop-derived `href`/`src`/`style`, no network calls, no storage writes, and
 * financial values never reach `console.*`.
 */

import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import { useReportStore } from '../../../app/store';
import { fiscalPeriodLabel, parseUtc } from '../../../utils/dates';
import type {
  CellKind,
  PrecisionMode,
  PresentationHints,
  ReportColumn,
  TypedCell,
} from '../../../types/report';
import { CHART_PALETTES, ChartToolbar } from './ChartToolbar';
import type { ChartSeriesOption, ChartToolbarValue, ChartType } from './ChartToolbar';
import ChartDataTable, { chartDataTableId } from './ChartDataTable';
import type { ChartDataCategory, ChartDataSeries } from './ChartDataTable';

export interface ChartPanelProps {
  /** Opaque report identifier (UUIDv4/ULID). Cache key only — never displayed. */
  reportId: string;
  /** Opaque section identifier. Cache key only — never displayed. */
  sectionId: string;
  /** Backend rendering directives; the chart-type suggestion is authoritative. */
  hints: PresentationHints;
}

/** Above this plotted-point count, per-point animation is disabled and the plot is GPU-composited (§6.7). */
const LARGE_DATASET_POINTS = 500;
/** Beyond this the tab risks a raster/heap blowout; refuse and point at the table instead. */
const HARD_CAP_POINTS = 5000;
const NULL_SENTINEL = '\u2014';
const MAX_PIECE_LENGTH = 200;
const MAX_LABEL_LENGTH = 600;
const DEFAULT_PALETTE_ID = CHART_PALETTES[0].id;

/**
 * Fixed color-blind-safe registries keyed by the toolbar's opaque palette ids.
 * Hex values are module constants — never prop- or server-derived — so no
 * backend string can ever reach an SVG `fill`/`stroke`.
 */
const PALETTES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'high-contrast': Object.freeze(['#2563EB', '#B91C1C', '#047857', '#7C3AED', '#B45309', '#0F766E']),
  'okabe-ito': Object.freeze(['#0072B2', '#D55E00', '#009E73', '#CC79A7', '#E69F00', '#56B4E9']),
  'blue-orange': Object.freeze(['#0072B2', '#E69F00', '#56B4E9', '#F0E442', '#009E73', '#CC79A7']),
  grayscale: Object.freeze(['#0F172A', '#475569', '#64748B', '#94A3B8', '#334155', '#1E293B']),
});

const FALLBACK_PRECISION: PrecisionMode = Object.freeze({
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
});

const TYPE_WORD: Readonly<Record<ChartType, string>> = Object.freeze({
  bar: 'Bar',
  line: 'Line',
  area: 'Area',
});

const PANEL_STYLE_ID = 'frga-chart-panel-styles';

// Static string, never interpolated, written via textContent: stays inside
// style-src 'self' and out of any HTML-parsing path (CWE-79/CWE-74).
const PANEL_CSS = `
.chart-panel {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
  padding: var(--space-6);
  background: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-sm);
  overflow: hidden;
}
.chart-panel__title {
  margin: 0;
  font-size: var(--text-lg);
  font-weight: var(--font-semibold);
  line-height: var(--leading-tight);
  color: var(--color-ink);
}
.chart-panel__figure {
  margin: 0;
  position: relative;
  animation: chartPanelFadeIn var(--transition-base) ease-out;
}
.chart-panel__plot,
.chart-panel__state {
  position: relative;
  width: 100%;
  height: 280px;
  min-height: 280px;
}
.chart-panel__plot--accelerated {
  will-change: transform;
  transform: translateZ(0);
}
.chart-panel__badge {
  position: absolute;
  top: var(--space-2);
  right: var(--space-2);
  padding: var(--space-1) var(--space-3);
  border-radius: var(--radius-md);
  background: #1E293B;
  color: #F8FAFC;
  font-size: var(--text-sm);
  font-weight: var(--font-medium);
  line-height: var(--leading-tight);
  box-shadow: var(--shadow-md);
}
.chart-panel__tooltip {
  min-width: 160px;
  max-width: 320px;
  padding: var(--space-2) var(--space-3);
  border-radius: var(--radius-md);
  background: #1E293B;
  color: #F8FAFC;
  font-size: var(--text-sm);
  font-weight: var(--font-medium);
  line-height: var(--leading-normal);
  box-shadow: var(--shadow-md);
}
.chart-panel__tooltip-list {
  margin: var(--space-1) 0 0;
  padding: 0;
  list-style: none;
}
.chart-panel__tooltip-row {
  display: flex;
  align-items: baseline;
  gap: var(--space-2);
}
.chart-panel__tooltip-swatch {
  width: 10px;
  height: 10px;
  flex: 0 0 auto;
  border-radius: var(--radius-full);
  border: 1px solid #F8FAFC;
}
.chart-panel__tooltip-name {
  overflow: hidden;
  max-width: 24ch;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.chart-panel__tooltip-value {
  margin-left: auto;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.chart-panel__state {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: center;
  gap: var(--space-2);
  font-size: var(--text-sm);
  line-height: var(--leading-normal);
  color: var(--color-ink-muted);
}
.chart-panel__state-title {
  margin: 0;
  font-size: var(--text-base);
  font-weight: var(--font-medium);
  color: var(--color-ink);
}
.chart-panel__state-text {
  margin: 0;
  max-width: 65ch;
}
.chart-panel__sr-only {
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
@keyframes chartPanelFadeIn {
  from {
    opacity: 0;
    transform: translateY(4px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}
@media (min-width: 768px) {
  .chart-panel__plot,
  .chart-panel__state {
    height: 320px;
    min-height: 320px;
  }
}
@media (min-width: 1024px) {
  .chart-panel__plot,
  .chart-panel__state {
    height: 360px;
    min-height: 360px;
    max-height: 480px;
  }
}
@media (prefers-reduced-motion: reduce) {
  .chart-panel__figure {
    animation-duration: 0ms;
  }
}
`;

/** Injects the panel stylesheet once per document; idempotent across mounts and HMR. */
function ensurePanelStyles(): void {
  if (typeof document === 'undefined') {
    return;
  }
  if (document.getElementById(PANEL_STYLE_ID)) {
    return;
  }
  const style = document.createElement('style');
  style.id = PANEL_STYLE_ID;
  style.textContent = PANEL_CSS;
  document.head.appendChild(style);
}

/**
 * Plain-text guard for anything composed into an `aria-label`: strips control
 * characters and angle brackets and caps length, so a malformed server string
 * cannot corrupt the accessibility tree (CWE-79 defence-in-depth).
 */
function plain(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value.replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, MAX_PIECE_LENGTH);
}

const DECIMAL_PARTS = /^(-?)(\d+)(?:\.(\d+))?$/;

/** Decimal places the report's precision assigns to this cell kind. */
function dpFor(kind: CellKind, precision: PrecisionMode): number {
  if (kind === 'currency') return precision.currency_dp;
  if (kind === 'rate') return precision.rate_dp;
  if (kind === 'integer') return 0;
  return -1;
}

function groupThousands(digits: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function isMissingCell(cell: TypedCell | undefined): boolean {
  return cell === undefined || cell.value === null || String(cell.value).trim() === '';
}

/**
 * Text-only reformat of a backend decimal string: thousands grouping and
 * fraction padding to the report's configured precision. The fraction is never
 * truncated — the backend already applied precision and rounding, and
 * re-rounding client-side would break the determinism guarantee (§2.4).
 * Negatives follow the report's convention (parentheses by default), so colour
 * is never the sole negative signal.
 */
function formatCellText(cell: TypedCell | undefined, precision: PrecisionMode): {
  text: string;
  negative: boolean;
} {
  if (isMissingCell(cell)) {
    return { text: NULL_SENTINEL, negative: false };
  }
  const typed = cell as TypedCell;
  const raw = String(typed.value).trim();

  if (typed.kind === 'text' || typed.kind === 'boolean') {
    return { text: raw, negative: false };
  }

  const match = DECIMAL_PARTS.exec(raw.replace(/[,_\s]/g, ''));
  if (match === null) {
    // Unparseable numeric: show the server string verbatim rather than invent a number.
    return { text: raw, negative: raw.startsWith('-') };
  }

  const [, minus, integerDigits, fractionDigits = ''] = match;
  const negative = minus === '-';
  const dp = Math.max(dpFor(typed.kind, precision), 0);
  const fraction = fractionDigits.padEnd(dp, '0');

  let text = groupThousands(integerDigits);
  if (dp > 0) {
    text += `.${fraction}`;
  }
  if (typed.kind === 'currency') {
    text = `$${text}`;
  }
  if (negative) {
    text = precision.negative_convention === 'parentheses' ? `(${text})` : `-${text}`;
  }
  return { text, negative };
}

/** Number that drives pixel geometry only; never shown to a user as a figure. */
function toPlotNumber(cell: TypedCell | undefined): number | null {
  if (isMissingCell(cell)) {
    return null;
  }
  const raw = String((cell as TypedCell).value).trim().replace(/[,_\s]/g, '');
  if (!DECIMAL_PARTS.test(raw)) {
    return null;
  }
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

/** Axis abbreviation — full precision stays in the tooltip and the data table. */
function abbreviateAxisValue(value: number): string {
  if (!Number.isFinite(value)) {
    return NULL_SENTINEL;
  }
  const magnitude = Math.abs(value);
  let scaled: string;
  if (magnitude >= 1e9) scaled = `${(magnitude / 1e9).toFixed(1)}B`;
  else if (magnitude >= 1e6) scaled = `${(magnitude / 1e6).toFixed(1)}M`;
  else if (magnitude >= 1e3) scaled = `${(magnitude / 1e3).toFixed(1)}K`;
  else scaled = magnitude.toFixed(0);

  const withSymbol = `$${scaled.replace(/\.0(?=[KMB]?$)/, '')}`;
  return value < 0 ? `(${withSymbol})` : withSymbol;
}

interface TooltipEntryLike {
  dataKey?: string | number;
  name?: string;
  payload?: Record<string, unknown>;
}

interface ChartTooltipProps {
  active?: boolean;
  payload?: TooltipEntryLike[];
  label?: unknown;
  colorBySeries?: Readonly<Record<string, string>>;
}

function tooltipDisplay(entry: TooltipEntryLike): string {
  const key = typeof entry.dataKey === 'string' ? entry.dataKey : '';
  const display = entry.payload?.[`${key}__display`];
  return typeof display === 'string' ? display : NULL_SENTINEL;
}

/** Visual tooltip; its content is mirrored in a polite live region for AT users. */
function ChartTooltip({
  active,
  payload,
  label,
  colorBySeries,
}: ChartTooltipProps): ReactElement | null {
  if (!active || !Array.isArray(payload) || payload.length === 0) {
    return null;
  }
  return (
    <div className="chart-panel__tooltip" aria-hidden="true">
      <span>{plain(label)}</span>
      <ul className="chart-panel__tooltip-list">
        {payload.map((entry, index) => {
          const key = typeof entry.dataKey === 'string' ? entry.dataKey : `entry-${index}`;
          return (
            <li key={`${key}-${index}`} className="chart-panel__tooltip-row">
              <span
                className="chart-panel__tooltip-swatch"
                style={{ backgroundColor: colorBySeries?.[key] ?? 'transparent' }}
              />
              <span className="chart-panel__tooltip-name">{plain(entry.name)}</span>
              <span className="chart-panel__tooltip-value">{tooltipDisplay(entry)}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function tooltipLiveText(state: unknown): string {
  if (typeof state !== 'object' || state === null) {
    return '';
  }
  const candidate = state as { activeLabel?: unknown; activePayload?: TooltipEntryLike[] };
  if (!Array.isArray(candidate.activePayload) || candidate.activePayload.length === 0) {
    return '';
  }
  const parts = candidate.activePayload.map((entry) => {
    const key = typeof entry.dataKey === 'string' ? entry.dataKey : '';
    return `${plain(entry.name)}: ${tooltipDisplay(entry)}`.trim();
  });
  return `${plain(candidate.activeLabel)} ${parts.join('; ')}`.slice(0, MAX_LABEL_LENGTH);
}

function paletteColors(paletteId: string): readonly string[] {
  return PALETTES[paletteId] ?? PALETTES[DEFAULT_PALETTE_ID];
}

/**
 * Renders one report section as a chart (Recharts), a visually-hidden
 * equivalent data table, and a polite live region mirroring the active
 * tooltip. Chart-local state only (type / series / palette); no fetch, no
 * storage, no financial computation.
 */
export default function ChartPanel({ reportId, sectionId, hints }: ChartPanelProps): ReactElement {
  const rawId = useId();
  // Colons are valid in an id attribute but illegal in CSS selectors; ids stay
  // React-derived or opaque-id-derived, never label-derived (CWE-74).
  const base = `chart-panel${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`;
  const titleId = `${base}-title`;
  const liveId = `${base}-tooltip-live`;

  useEffect(() => {
    ensurePanelStyles();
  }, []);

  const view = useReportStore(useCallback((state) => state.select(reportId), [reportId]));

  const section = useMemo(() => {
    const sections = view?.sections;
    if (!Array.isArray(sections)) {
      return null;
    }
    return sections.find((item) => item.id === sectionId) ?? null;
  }, [view, sectionId]);

  const precision = view?.metadata.precision ?? FALLBACK_PRECISION;

  const directive = useMemo(() => {
    const directives = Array.isArray(hints?.chart_directives) ? hints.chart_directives : [];
    return directives.find((item) => item?.section_id === sectionId) ?? null;
  }, [hints, sectionId]);

  const columnsById = useMemo(() => {
    const map: Record<string, ReportColumn> = {};
    if (section) {
      for (const column of section.columns) {
        map[column.id] = column;
      }
    }
    return map;
  }, [section]);

  const series: ChartDataSeries[] = useMemo(() => {
    const ids = directive && Array.isArray(directive.series_columns) ? directive.series_columns : [];
    return ids
      .map((id) => columnsById[id])
      .filter((column): column is ReportColumn => column !== undefined)
      .map((column) => ({ id: column.id, name: column.label }));
  }, [directive, columnsById]);

  const availableSeries: ChartSeriesOption[] = useMemo(
    () => series.map((item) => ({ id: item.id, label: item.name })),
    [series],
  );

  const categoryColumnId = directive?.category_column ?? '';

  const categories: ChartDataCategory[] = useMemo(() => {
    if (!section) {
      return [];
    }
    return section.rows.map((row, index) => {
      const fromColumn = columnsById[categoryColumnId] ? row.cells?.[categoryColumnId]?.value : null;
      const label = fromColumn ?? row.label ?? row.id ?? `row-${index + 1}`;
      const values: Record<string, TypedCell> = {};
      for (const item of series) {
        const cell = row.cells?.[item.id];
        if (cell !== undefined) {
          values[item.id] = cell;
        }
      }
      return { id: row.id ?? `${sectionId}-${index}`, label: String(label), values };
    });
  }, [section, series, columnsById, categoryColumnId, sectionId]);

  const suggestedType: ChartType =
    directive && directive.suggested_type !== 'none' ? directive.suggested_type : 'bar';

  const seriesSignature = series.map((item) => item.id).join('|');

  const [toolbar, setToolbar] = useState<ChartToolbarValue>(() => ({
    chartType: suggestedType,
    seriesIds: series.map((item) => item.id),
    paletteId: DEFAULT_PALETTE_ID,
  }));

  // Render-phase state sync (no intermediate paint) when the directive or the
  // series set changes — e.g. section rows arrive after the first render.
  const resetKey = `${sectionId}|${suggestedType}|${seriesSignature}`;
  const [lastResetKey, setLastResetKey] = useState(resetKey);
  if (lastResetKey !== resetKey) {
    setLastResetKey(resetKey);
    setToolbar({
      chartType: suggestedType,
      seriesIds: series.map((item) => item.id),
      paletteId: toolbar.paletteId,
    });
  }

  const visibleSeries = useMemo(
    () => series.filter((item) => toolbar.seriesIds.includes(item.id)),
    [series, toolbar.seriesIds],
  );

  const colors = paletteColors(toolbar.paletteId);
  const colorBySeries = useMemo(() => {
    const map: Record<string, string> = {};
    series.forEach((item, index) => {
      map[item.id] = colors[index % colors.length];
    });
    return Object.freeze(map);
  }, [series, colors]);

  const plotData = useMemo(() => {
    return categories.map((category) => {
      const row: Record<string, unknown> = { __category: category.label };
      for (const item of series) {
        row[item.id] = toPlotNumber(category.values[item.id]);
        row[`${item.id}__display`] = formatCellText(category.values[item.id], precision).text;
      }
      return row;
    });
  }, [categories, series, precision]);

  const pointCount = categories.length * Math.max(visibleSeries.length, 1);
  const overHardCap = pointCount > HARD_CAP_POINTS;
  const isLarge = pointCount > LARGE_DATASET_POINTS && !overHardCap;

  const [settling, setSettling] = useState(false);
  useEffect(() => {
    if (!isLarge) {
      setSettling(false);
      return undefined;
    }
    setSettling(true);
    // Single rAF handoff (never a persistent loop): unmount must not leave a
    // frame callback holding the subtree alive.
    const frame = requestAnimationFrame(() => setSettling(false));
    return () => cancelAnimationFrame(frame);
  }, [isLarge, pointCount, toolbar.chartType, toolbar.paletteId, seriesSignature]);

  const [liveText, setLiveText] = useState('');
  const handleTooltipChange = useCallback((next: unknown) => {
    const nextText = tooltipLiveText(next);
    setLiveText((current) => (current === nextText ? current : nextText));
  }, []);

  const periodText = useMemo(() => {
    const period = view?.metadata.period;
    if (!period) {
      return '';
    }
    if (typeof period.label === 'string' && period.label.trim().length > 0) {
      return plain(period.label);
    }
    try {
      const year = parseUtc(period.end_utc).getUTCFullYear();
      if (!Number.isFinite(year)) {
        return '';
      }
      const boundary = {
        label: '',
        fiscal_year: year,
        start_utc: period.start_utc,
        end_utc: period.end_utc,
      } as Parameters<typeof fiscalPeriodLabel>[0];
      return plain(fiscalPeriodLabel(boundary));
    } catch {
      // A malformed boundary degrades to "no period text", never to a throw
      // that would take the chart down — the table stays authoritative.
      return '';
    }
  }, [view]);

  const chartSummaryLabel = useMemo(() => {
    const pieces = [
      `${TYPE_WORD[toolbar.chartType]} chart: ${plain(section?.title) || 'Report section'}`,
      periodText,
      visibleSeries.length > 0
        ? `Series: ${visibleSeries.map((item) => plain(item.name)).join(', ')}`
        : 'No data series shown',
      `${pointCount} data points`,
    ].filter((piece) => piece.length > 0);
    return pieces.join('. ').slice(0, MAX_LABEL_LENGTH);
  }, [toolbar.chartType, section, periodText, visibleSeries, pointCount]);

  const chartId = `${reportId}-${sectionId}`;
  const tableId = chartDataTableId(chartId);
  const categoryAxisLabel = columnsById[categoryColumnId]?.label ?? 'Category';

  let stateMessage: { title: string; text: string } | null = null;
  if (directive === null || directive.suggested_type === 'none') {
    stateMessage = {
      title: 'No chart for this section',
      text: 'No chartable data for this section. The full figures remain available in the report table.',
    };
  } else if (overHardCap) {
    stateMessage = {
      title: 'Too much data to chart',
      text: `This section has ${pointCount} plotted points, more than the chart view can render reliably. Use the report table or an export instead.`,
    };
  } else if (view === null || categories.length === 0) {
    stateMessage = {
      title: 'No chartable data for this section',
      text: 'No rows were returned for the current report parameters. Adjust the filters or view the report table.',
    };
  } else if (visibleSeries.length === 0) {
    stateMessage = {
      title: 'All data series are hidden',
      text: 'Select at least one data series above to display the chart.',
    };
  }

  const sharedAxes = (
    <>
      <CartesianGrid stroke="var(--color-border)" strokeOpacity={0.6} strokeDasharray="3 3" />
      <XAxis
        dataKey="__category"
        tick={{ fontSize: 14, fill: 'var(--color-ink-muted)' }}
        tickMargin={8}
        minTickGap={16}
      />
      <YAxis
        tick={{ fontSize: 14, fill: 'var(--color-ink-muted)' }}
        tickMargin={8}
        tickFormatter={abbreviateAxisValue}
        width={72}
      />
    </>
  );

  let chartBody: ReactNode = null;
  if (stateMessage === null) {
    const tooltip = (
      <Tooltip
        content={<ChartTooltip colorBySeries={colorBySeries} />}
        isAnimationActive={false}
        onChange={handleTooltipChange}
      />
    );
    const legend = <Legend wrapperStyle={{ fontSize: 14 }} />;

    if (toolbar.chartType === 'bar') {
      chartBody = (
        <BarChart data={plotData} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
          {sharedAxes}
          {visibleSeries.map((item) => (
            <Bar
              key={item.id}
              dataKey={item.id}
              name={item.name}
              fill={colorBySeries[item.id]}
              radius={[3, 3, 0, 0]}
              maxBarSize={48}
              isAnimationActive={!isLarge}
            />
          ))}
          {tooltip}
          {legend}
        </BarChart>
      );
    } else if (toolbar.chartType === 'line') {
      chartBody = (
        <LineChart data={plotData} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
          {sharedAxes}
          {visibleSeries.map((item) => (
            <Line
              key={item.id}
              type="monotone"
              dataKey={item.id}
              name={item.name}
              stroke={colorBySeries[item.id]}
              strokeWidth={2.5}
              // Shape redundancy so series stay separable without colour (WCAG 1.4.1).
              strokeDasharray={visibleSeries.length > 1 ? '6 4' : undefined}
              dot={!isLarge}
              connectNulls={false}
              isAnimationActive={!isLarge}
            />
          ))}
          {tooltip}
          {legend}
        </LineChart>
      );
    } else {
      chartBody = (
        <AreaChart data={plotData} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
          {sharedAxes}
          {visibleSeries.map((item) => (
            <Area
              key={item.id}
              type="monotone"
              dataKey={item.id}
              name={item.name}
              stroke={colorBySeries[item.id]}
              fill={colorBySeries[item.id]}
              fillOpacity={0.15}
              strokeWidth={2.5}
              connectNulls={false}
              isAnimationActive={!isLarge}
            />
          ))}
          {tooltip}
          {legend}
        </AreaChart>
      );
    }
  }

  return (
    <section className="chart-panel" aria-labelledby={titleId} aria-busy={settling || undefined}>
      <h3 id={titleId} className="chart-panel__title">
        {section?.title ?? 'Report section'}
      </h3>

      <ChartToolbar
        availableSeries={availableSeries}
        value={toolbar}
        onChange={setToolbar}
        disabled={overHardCap || categories.length === 0}
      />

      {chartBody !== null ? (
        <figure
          className="chart-panel__figure"
          role="img"
          aria-label={chartSummaryLabel}
          aria-describedby={`${liveId} ${tableId}`}
        >
          <div
            className={
              isLarge ? 'chart-panel__plot chart-panel__plot--accelerated' : 'chart-panel__plot'
            }
          >
            <ResponsiveContainer width="100%" height="100%">
              {chartBody}
            </ResponsiveContainer>
            {settling && isLarge ? (
              <span className="chart-panel__badge" role="status">
                {`Rendering ${pointCount.toLocaleString('en-US')} points\u2026`}
              </span>
            ) : null}
          </div>
        </figure>
      ) : null}

      {stateMessage !== null ? (
        <div className="chart-panel__state" role="status" aria-live="polite">
          <p className="chart-panel__state-title">{stateMessage.title}</p>
          <p className="chart-panel__state-text">{stateMessage.text}</p>
        </div>
      ) : null}

      {/* Mirrors the visual tooltip for keyboard/AT users; the SVG tooltip itself is aria-hidden. */}
      <p id={liveId} className="chart-panel__sr-only" role="status" aria-live="polite">
        {liveText}
      </p>

      <ChartDataTable
        chartId={chartId}
        chartLabel={chartSummaryLabel}
        categoryAxisLabel={plain(categoryAxisLabel) || 'Category'}
        categories={categories}
        series={visibleSeries}
        precision={precision}
      />
    </section>
  );
}
