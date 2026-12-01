/**
 * Accessibility and interaction contract gate for the critical-path financial
 * table (WCAG 2.1 AA). Locks the semantic markup (`<caption>`, `th scope`,
 * `aria-sort`), the sticky-header positioning contract, the closed 25/50/100
 * page-size control, the accounting negative/null conventions, the bounded DOM
 * of the virtualized path, and framework-native escaping of server text.
 *
 * `ReportTable` is presentational: it performs no fetch. Sort and page-size
 * changes are therefore asserted at the callback boundary and through the
 * parent-driven `loading` lifecycle — the auth/CSRF surface of the resulting
 * cursor request belongs to the API-client and query suites.
 *
 * Every fixture is synthetic with opaque identifiers; no credential-, PII- or
 * account-shaped value appears in a test name or assertion string.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import ReportTable from './ReportTable';
import { makeCell, makeRow, renderWithProviders } from '../../test/renderWithProviders';
import { CSV_FORMULA_TEXT, ENTITY_UNICODE, XSS_HTML } from '../../test/mocks';

type Props = React.ComponentProps<typeof ReportTable>;
type Section = Props['section'];
type Column = Section['columns'][number];
type Row = Section['rows'][number];

const PRECISION: Props['precision'] = {
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
};

const SORT_NONE: Props['sort'] = { columnKey: '', direction: 'none' };

const COLUMNS: Column[] = [
  { id: 'col-amount', label: 'Amount (USD)', kind: 'currency', sortable: true, default_visible: true, width_hint: 160 },
  { id: 'col-rate', label: 'Effective rate', kind: 'rate', sortable: true, default_visible: true, width_hint: 120 },
  { id: 'col-note', label: 'Note', kind: 'text', sortable: false, default_visible: true },
];

const PERIOD_LABEL = 'FY2024 Q3 (Jul 1 – Sep 30, 2024)';
const SCRIPT_PAYLOAD = '<script>alert("xss")</script>';
const LARGE_FIXTURE_ROWS = 1200;

const VIEWER_PRINCIPAL = { sub: 'user-mock-0001', roles: ['viewer'], jurisdiction: 'US', mfa_acr: null };

afterEach(() => {
  vi.unstubAllGlobals();
});

function makeSection(rows: Row[], overrides: Partial<Section> = {}): Section {
  return {
    id: 'sec-mock-0001',
    title: 'Income Statement',
    columns: COLUMNS,
    rows,
    next_cursor: null,
    has_more: false,
    missing_data_flags: [],
    ...overrides,
  };
}

function makeFigureRow(label: string, accountCode: string, amount: string | 'missing'): Row {
  return makeRow(
    {
      'col-amount': amount === 'missing' ? makeCell({ missing: true }) : makeCell({ value: amount }),
      'col-rate': makeCell({ kind: 'rate', value: '0.1235' }),
      'col-note': makeCell({ kind: 'text', value: 'synthetic note' }),
    },
    { id: `row-mock-${accountCode}`, label, account_code: accountCode, level: 0, is_subtotal: false },
  );
}

function defaultRows(): Row[] {
  return [
    makeFigureRow('Revenue', '4000-00', '1234.56'),
    makeFigureRow('Provisions', '6000-00', 'missing'),
  ];
}

function tableProps(props: Partial<Props> = {}): Props {
  return {
    columns: COLUMNS,
    onSort: () => undefined,
    precision: PRECISION,
    section: makeSection(defaultRows()),
    sort: SORT_NONE,
    ...props,
  };
}

function renderTable(props: Partial<Props> = {}) {
  return renderWithProviders(<ReportTable {...tableProps(props)} />, { principal: VIEWER_PRINCIPAL });
}

/**
 * Cell lookup by rendered text. Used instead of `getByRole('cell', { name })`
 * for figure cells so the assertion pins the accounting text the analyst
 * reads, independently of `NumericCell`'s own `aria-label` phrasing.
 */
function cellByText(container: HTMLElement, pattern: RegExp): HTMLElement | undefined {
  return Array.from(container.querySelectorAll('td, th')).find((node) => pattern.test(node.textContent ?? ''));
}

function accountHeaders(container: HTMLElement): Element[] {
  return Array.from(container.querySelectorAll('th[scope="row"]'));
}

/** Gives jsdom a non-zero viewport so the row window produces measurable items. */
function stubViewport(height: number): () => void {
  const prototype = HTMLElement.prototype as unknown as Record<string, unknown>;
  const originalRect = HTMLElement.prototype.getBoundingClientRect;
  const keys = ['clientHeight', 'offsetHeight', 'scrollHeight', 'clientWidth', 'offsetWidth'];
  const originals = keys.map((key) => [key, Object.getOwnPropertyDescriptor(HTMLElement.prototype, key)] as const);

  HTMLElement.prototype.getBoundingClientRect = (): DOMRect =>
    ({
      bottom: height,
      height,
      left: 0,
      right: 800,
      top: 0,
      width: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    }) as DOMRect;

  for (const key of keys) {
    Object.defineProperty(HTMLElement.prototype, key, { configurable: true, get: () => height });
  }

  return () => {
    HTMLElement.prototype.getBoundingClientRect = originalRect;
    for (const [key, descriptor] of originals) {
      if (descriptor) Object.defineProperty(HTMLElement.prototype, key, descriptor);
      else delete prototype[key];
    }
  };
}

describe('ReportTable — semantic table contract', () => {
  it('renders exactly one caption and ties it to the table region', () => {
    const { container } = renderTable({
      periodLabel: PERIOD_LABEL,
      section: makeSection([makeFigureRow('Revenue', '4000-00', '1234.56')], { title: ENTITY_UNICODE }),
    });

    const captions = container.querySelectorAll('caption');
    expect(captions).toHaveLength(1);
    expect(captions[0]?.textContent).toContain(ENTITY_UNICODE);
    expect(captions[0]?.textContent).toContain(PERIOD_LABEL);

    const labelId = screen.getByRole('region').getAttribute('aria-labelledby');
    expect(labelId).toBeTruthy();
    // useId emits colon-containing ids, so resolve by getElementById, not a selector.
    expect(container.ownerDocument.getElementById(String(labelId))).toBe(captions[0] ?? null);
  });

  it('scopes header cells — columns as columnheaders, account labels as rowheaders', async () => {
    const { container } = renderTable();
    await screen.findByRole('table');

    const columnHeaders = screen.getAllByRole('columnheader');
    expect(columnHeaders).toHaveLength(COLUMNS.length + 1);
    for (const header of columnHeaders) {
      expect(header.tagName).toBe('TH');
      expect(header.getAttribute('scope')).toBe('col');
    }

    const rowHeaders = accountHeaders(container);
    expect(rowHeaders).toHaveLength(2);
    for (const header of rowHeaders) {
      expect(header.getAttribute('scope')).toBe('row');
    }
    expect(rowHeaders[0]?.textContent).toContain('4000-00');
    expect(rowHeaders[0]?.textContent).toContain('Revenue');

    expect(container.querySelector('[data-testid="report-table-body-plain"]')).not.toBeNull();
    await expect(container).toBeAccessible();
  });

  it('labels each account row with its code and label for assistive tech', () => {
    const { container } = renderTable();
    const headers = accountHeaders(container);
    expect(headers[0]?.getAttribute('aria-label')).toBe('4000-00 — Revenue');
    expect(headers[1]?.getAttribute('aria-label')).toBe('6000-00 — Provisions');
  });

  it('offers a sort control only for sortable columns', () => {
    renderTable();

    expect(screen.getByRole('button', { name: 'Sort by Amount (USD)' })).toBeDefined();
    expect(screen.getByRole('button', { name: 'Sort by Effective rate' })).toBeDefined();
    expect(screen.queryByRole('button', { name: /Sort by Note/ })).toBeNull();
    expect(screen.getByRole('columnheader', { name: 'Note' }).getAttribute('aria-sort')).toBeNull();
    expect(screen.getByRole('columnheader', { name: 'Account' }).getAttribute('aria-sort')).toBeNull();
  });

  it('honours the account-column header override', () => {
    renderTable({ firstColumnHeader: 'Account code' });
    expect(screen.getByRole('columnheader', { name: 'Account code' })).toBeDefined();
  });
});

describe('ReportTable — sort contract', () => {
  it('bubbles the column key once per activation and issues no request itself', async () => {
    const onSort = vi.fn();
    const fetchSpy = vi.fn(async () => new Response('', { status: 200 }));
    vi.stubGlobal('fetch', fetchSpy);

    const { user } = renderTable({ onSort });
    await user.click(screen.getByRole('button', { name: 'Sort by Amount (USD)' }));

    expect(onSort).toHaveBeenCalledTimes(1);
    expect(onSort).toHaveBeenCalledWith('col-amount');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('maps the sort state to aria-sort on the column header', () => {
    const { rerender } = renderTable();
    const activeHeader = () => screen.getByRole('button', { name: 'Sort by Amount (USD)' }).closest('th');
    const inactiveHeader = () => screen.getByRole('columnheader', { name: 'Effective rate' });

    expect(activeHeader()?.getAttribute('aria-sort')).toBe('none');
    expect(inactiveHeader().getAttribute('aria-sort')).toBe('none');

    rerender(<ReportTable {...tableProps({ sort: { columnKey: 'col-amount', direction: 'ascending' } })} />);
    expect(activeHeader()?.getAttribute('aria-sort')).toBe('ascending');
    expect(inactiveHeader().getAttribute('aria-sort')).toBe('none');

    rerender(<ReportTable {...tableProps({ sort: { columnKey: 'col-amount', direction: 'descending' } })} />);
    expect(activeHeader()?.getAttribute('aria-sort')).toBe('descending');
  });

  it('discloses that an active sort is scoped to the loaded page only', () => {
    const { container, rerender } = renderTable();
    expect(container.textContent).not.toContain('Sorting applies to the loaded page');

    rerender(<ReportTable {...tableProps({ sort: { columnKey: 'col-amount', direction: 'ascending' } })} />);
    expect(container.textContent).toContain('Sorting applies to the loaded page');
  });

  it('preserves engine row order at sort none and reorders only the loaded page when sorting', () => {
    const rows = [
      makeFigureRow('Row C', 'C-00', '300.00'),
      makeFigureRow('Row A', 'A-00', '100.00'),
      makeFigureRow('Row B', 'B-00', '200.00'),
    ];
    const section = makeSection(rows);
    const order = (container: HTMLElement) => accountHeaders(container).map((header) => header.textContent);

    const { container, rerender } = renderTable({ section });
    expect(order(container)).toEqual(['C-00 — Row C', 'A-00 — Row A', 'B-00 — Row B']);

    rerender(<ReportTable {...tableProps({ section, sort: { columnKey: 'col-amount', direction: 'ascending' } })} />);
    expect(order(container)).toEqual(['A-00 — Row A', 'B-00 — Row B', 'C-00 — Row C']);

    rerender(<ReportTable {...tableProps({ section, sort: { columnKey: 'col-amount', direction: 'descending' } })} />);
    expect(order(container)).toEqual(['C-00 — Row C', 'B-00 — Row B', 'A-00 — Row A']);
  });
});

describe('ReportTable — loading status visibility', () => {
  it('announces an in-flight cursor page, marks the region busy and disables controls', () => {
    const { container, rerender } = renderTable();

    expect(screen.getByRole('region').getAttribute('aria-busy')).toBeNull();
    expect(container.querySelector('[data-testid="report-table-body-loading"]')).toBeNull();

    rerender(<ReportTable {...tableProps({ loading: true })} />);

    expect(screen.getByRole('region').getAttribute('aria-busy')).toBe('true');
    const skeletons = container.querySelector('[data-testid="report-table-body-loading"]');
    expect(skeletons).not.toBeNull();
    expect(skeletons?.querySelectorAll('tr[aria-hidden="true"]')).toHaveLength(3);

    const loadingStatus = container.querySelector('p[role="status"][aria-live="polite"]');
    expect(loadingStatus?.textContent).toContain('Loading report data');
    expect(screen.getByRole('button', { name: 'Sort by Amount (USD)' }).hasAttribute('disabled')).toBe(true);
    expect(container.querySelector('[data-testid="report-table-body-plain"]')).toBeNull();

    rerender(<ReportTable {...tableProps()} />);

    expect(screen.getByRole('region').getAttribute('aria-busy')).toBeNull();
    expect(container.querySelector('[data-testid="report-table-body-loading"]')).toBeNull();
    expect(container.querySelector('[data-testid="report-table-body-plain"]')).not.toBeNull();
    expect(screen.getByRole('button', { name: 'Sort by Amount (USD)' }).hasAttribute('disabled')).toBe(false);
  });
});

describe('ReportTable — sticky header contract', () => {
  it('pins the header row and the intersection cell by class and positioning', () => {
    const { container } = renderTable();

    expect(container.querySelector('thead.report-table__thead')).not.toBeNull();

    const headers = screen.getAllByRole('columnheader');
    for (const header of headers) {
      expect(header.classList.contains('report-table__th')).toBe(true);
      const style = window.getComputedStyle(header);
      expect(style.position).toBe('sticky');
      expect(style.top).toBe('0px');
      expect(Number.parseInt(style.zIndex, 10)).toBeGreaterThan(0);
    }

    expect(headers[0]?.classList.contains('report-table__th--sticky-column')).toBe(true);
    const cornerStyle = window.getComputedStyle(headers[0] as Element);
    const dataStyle = window.getComputedStyle(headers[1] as Element);
    expect(Number.parseInt(cornerStyle.zIndex, 10)).toBeGreaterThan(Number.parseInt(dataStyle.zIndex, 10));
    expect(cornerStyle.left).toBe('0px');
  });

  it('styles by class name only — no data-derived inline style or injected stylesheet', () => {
    const { container } = renderTable({
      section: makeSection([makeFigureRow(XSS_HTML, '4000-00', '1234.56')], { title: ENTITY_UNICODE }),
    });

    expect(container.querySelectorAll('style')).toHaveLength(0);
    for (const node of Array.from(container.querySelectorAll('[style]'))) {
      const style = node.getAttribute('style') ?? '';
      expect(style).not.toMatch(/Müller|script|onerror|alert/i);
    }
  });
});

describe('ReportTable — page-size control', () => {
  it('offers the closed 25/50/100 set and bubbles the chosen limit as a number', async () => {
    const onPageSizeChange = vi.fn();
    const { container, user } = renderTable({ onPageSizeChange, pageSize: 25 });

    const select = screen.getByLabelText('Rows per page') as HTMLElement;
    expect(container.querySelector('label[for]')?.textContent).toBe('Rows per page');
    expect(within(select).getAllByRole('option').map((option) => option.textContent)).toEqual(['25', '50', '100']);
    expect((select as HTMLSelectElement).value).toBe('25');

    await user.selectOptions(select, '50');
    expect(onPageSizeChange).toHaveBeenCalledTimes(1);
    expect(onPageSizeChange).toHaveBeenCalledWith(50);

    const style = window.getComputedStyle(select);
    expect(Number.parseInt(style.minHeight, 10)).toBeGreaterThanOrEqual(44);
    expect(Number.parseInt(style.minWidth, 10)).toBeGreaterThanOrEqual(44);
    expect(select.classList.contains('report-table__page-size-select')).toBe(true);
  });

  it('goes busy then settles when the parent applies a new limit', () => {
    const { container, rerender } = renderTable({ onPageSizeChange: vi.fn(), pageSize: 25 });
    const select = () => screen.getByLabelText('Rows per page') as HTMLElement;

    rerender(<ReportTable {...tableProps({ loading: true, onPageSizeChange: vi.fn(), pageSize: 50 })} />);

    expect(screen.getByRole('region').getAttribute('aria-busy')).toBe('true');
    expect(select().hasAttribute('disabled')).toBe(true);
    expect(select().getAttribute('aria-busy')).toBe('true');

    rerender(<ReportTable {...tableProps({ onPageSizeChange: vi.fn(), pageSize: 50 })} />);

    expect((select() as HTMLSelectElement).value).toBe('50');
    expect(screen.getByRole('region').getAttribute('aria-busy')).toBeNull();
    expect(container.querySelector('[data-testid="report-table-body-plain"]')).not.toBeNull();
  });

  it('omits the control when the parent does not own paging', () => {
    const { container } = renderTable();
    expect(screen.queryByLabelText('Rows per page')).toBeNull();
    expect(container.querySelector('.report-table__pagination')).toBeNull();
  });
});

describe('ReportTable — accounting figure conventions', () => {
  it('renders negatives in parentheses, never with a leading minus sign', () => {
    const { container } = renderTable({
      section: makeSection([makeFigureRow('Purchases', '5000-00', '-1234.56')]),
    });

    const cell = cellByText(container, /\(\$1,234\.56\)/);
    expect(cell).toBeDefined();
    expect(cell?.textContent).toContain('($1,234.56)');
    expect(cell?.textContent?.trim().startsWith('-')).toBe(false);
    // Parentheses must be accompanied by text, never carried by colour alone.
    expect(String(cell?.getAttribute('aria-label') ?? cell?.textContent)).toMatch(/negative|minus|\(/i);
  });

  it('renders a missing figure as the sentinel and keeps zero distinguishable', () => {
    const { container } = renderTable({
      section: makeSection([
        makeFigureRow('Provisions', '6000-00', 'missing'),
        makeFigureRow('Net result', '9000-00', '0.00'),
      ]),
    });

    const missingCell = cellByText(container, /^\s*—\s*$/);
    expect(missingCell).toBeDefined();
    expect(missingCell?.textContent?.trim()).toBe('—');
    expect(missingCell?.textContent).not.toContain('0');
    expect(String(missingCell?.getAttribute('aria-label'))).toMatch(/no data|not available/i);

    const zeroCell = cellByText(container, /\$0\.00/);
    expect(zeroCell).toBeDefined();
    expect(zeroCell).not.toBe(missingCell);
  });

  it('labels a missing text cell with the same no-data wording', () => {
    const { container } = renderTable({
      section: makeSection([
        makeRow(
          {
            'col-amount': makeCell({ value: '1234.56' }),
            'col-rate': makeCell({ kind: 'rate', missing: true, missing_reason: 'not_applicable' }),
            'col-note': makeCell({ kind: 'text', missing: true }),
          },
          { id: 'row-mock-note', label: 'Disclosure', account_code: '7000-00' },
        ),
      ]),
    });

    const noteCell = cellByText(container, /^\s*—\s*$/);
    expect(noteCell?.textContent?.trim()).toBe('—');
    expect(noteCell?.getAttribute('aria-label')).toMatch(/no data/i);
  });
});

describe('ReportTable — virtualized body above the mandated threshold', () => {
  it('bounds the DOM, keeps absolute row positions, and moves focus row by row', async () => {
    const restore = stubViewport(660);
    try {
      const rows = Array.from({ length: LARGE_FIXTURE_ROWS }, (_, index) =>
        makeFigureRow(`Row ${String(index)}`, `A-${String(index).padStart(4, '0')}`, '100.00'),
      );
      const { container, user } = renderTable({ section: makeSection(rows, { title: 'Trial Balance' }) });

      const firstRow = await waitFor(() => {
        const candidate = container.querySelector('tr[data-row-index]');
        expect(candidate).not.toBeNull();
        return candidate as HTMLElement;
      });
      const rowGroup = firstRow.closest('tbody') as HTMLElement;
      const renderedRows = () => Array.from(rowGroup.querySelectorAll('tr[data-row-index]'));

      expect(renderedRows().length).toBeGreaterThan(0);
      // Miller's law / INP contract: the window is rows-plus-buffer, never 1,200.
      expect(renderedRows().length).toBeLessThan(100);

      for (const row of renderedRows()) {
        expect(row.getAttribute('aria-setsize')).toBe(String(LARGE_FIXTURE_ROWS));
        expect(Number(row.getAttribute('aria-posinset'))).toBeGreaterThan(0);
        // Header offset per WAI-ARIA: the first data row is announced as row 2.
        expect(Number(row.getAttribute('aria-rowindex'))).toBeGreaterThanOrEqual(2);
      }
      expect(rowGroup.getAttribute('aria-busy')).not.toBe('true');
      expect(rowGroup.querySelectorAll('th[data-row-index][tabindex="0"]')).toHaveLength(1);
      expect(container.querySelectorAll('script, iframe, object, embed')).toHaveLength(0);

      act(() => {
        firstRow.querySelector<HTMLElement>('th[data-row-index]')?.focus();
      });
      const startIndex = Number(firstRow.getAttribute('data-row-index'));
      expect(document.activeElement).toBe(firstRow.querySelector('th[data-row-index]'));

      await user.keyboard('{ArrowDown}');
      await user.keyboard('{ArrowDown}');
      await user.keyboard('{ArrowDown}');

      await waitFor(() => {
        expect(document.activeElement?.getAttribute('data-row-index')).toBe(String(startIndex + 3));
      });
      expect(document.activeElement?.tagName).toBe('TH');
      expect(renderedRows().length).toBeLessThan(100);
      expect(container.querySelector('caption')?.textContent).toContain('Trial Balance');
    } finally {
      restore();
    }
  });
});

describe('ReportTable — escaping of server-sourced text', () => {
  it('renders a script-bearing entity title as inert text', () => {
    const { container } = renderTable({
      section: makeSection([makeFigureRow('Revenue', '4000-00', '1234.56')], {
        title: `Q3 ${SCRIPT_PAYLOAD} ${ENTITY_UNICODE}`,
      }),
    });

    const captionTitle = container.querySelector('.report-table__caption-title');
    expect(captionTitle?.textContent).toContain(SCRIPT_PAYLOAD);
    // Injected markup must reach the DOM as a text node, never a parsed element.
    expect(captionTitle?.firstChild?.nodeType).toBe(3);
    expect(container.querySelectorAll('script')).toHaveLength(0);
    expect(container.innerHTML).not.toContain('<script');
    expect(container.innerHTML).not.toMatch(/onerror=|onload=/i);
  });

  it('renders markup, spreadsheet-formula, and mixed-script row text as literal text', () => {
    const { container } = renderTable({
      section: makeSection([
        makeRow(
          {
            'col-amount': makeCell({ value: '1234.56' }),
            'col-rate': makeCell({ kind: 'rate', value: '0.1235' }),
            'col-note': makeCell({ kind: 'text', value: CSV_FORMULA_TEXT }),
          },
          { id: 'row-mock-xss', label: XSS_HTML, account_code: ENTITY_UNICODE },
        ),
      ]),
    });

    const header = accountHeaders(container)[0];
    expect(header?.getAttribute('aria-label')).toBe(`${ENTITY_UNICODE} — ${XSS_HTML}`);
    expect(header?.textContent).toContain('<img');
    expect(header?.querySelector('img')).toBeNull();
    expect(cellByText(container, /=cmd\|\/S/)).toBeDefined();
    expect(container.querySelectorAll('script, img, iframe, object, embed')).toHaveLength(0);
    expect(container.innerHTML).not.toMatch(/onerror=|onload=/i);
    // Credential hygiene: no JWT-shaped value ever lands in the rendered markup.
    expect(container.innerHTML).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\./);
  });
});

describe('ReportTable — empty result set', () => {
  it('announces an informative empty state instead of a blank table', async () => {
    const message = 'No records match the current filters — widen the period or clear filters.';
    const { container } = renderTable({
      emptyMessage: message,
      section: makeSection([], { title: 'Cash Flow' }),
    });

    const emptyBody = container.querySelector('[data-testid="report-table-body-empty"]');
    expect(emptyBody).not.toBeNull();
    const messageCell = emptyBody?.querySelector('td');
    expect(messageCell?.getAttribute('aria-live')).toBe('polite');
    expect(messageCell?.textContent).toBe(message);
    expect(accountHeaders(container)).toHaveLength(0);
    expect(container.querySelector('[data-testid="report-table-body-plain"]')).toBeNull();

    await expect(container).toBeAccessible();
  });

  it('falls back to the artifact-level zero-value wording when no message is supplied', () => {
    const { container } = renderTable({ section: makeSection([], { title: 'Cash Flow' }) });
    const messageCell = container
      .querySelector('[data-testid="report-table-body-empty"]')
      ?.querySelector('td');
    expect(messageCell?.textContent).toContain('zero-value rows');
  });

  it('keeps the table region keyboard-operable and accessible for a page of data', async () => {
    const { container } = renderTable();
    expect(screen.getByRole('region').getAttribute('tabindex')).toBe('0');
    await waitFor(() => expect(accountHeaders(container).length).toBeGreaterThan(0));
    await expect(container).toBeAccessible();
  });
});
