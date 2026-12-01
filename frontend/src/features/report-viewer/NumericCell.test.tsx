/**
 * Financial display invariant lock for the atomic numeric cell.
 *
 * Three hard invariants are re-asserted on every fixture:
 *  (a) a missing data point renders the `—` sentinel and is NEVER zero-coerced;
 *  (b) a negative is parenthetical in the text node AND carries a spoken sign in
 *      the accessible name, so colour is never the sole carrier of meaning;
 *  (c) the cell performs no arithmetic — displayed text is byte-identical to the
 *      `formatAmount` output for the same payload (backend-authoritative value).
 *
 * Pure-render suite: no handlers, no store, no router. The component reads its
 * whole input from props, so `render` is called directly and every test asserts
 * that zero network traffic happens while a figure is typeset.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/react';

import { ENTITY_UNICODE, XSS_HTML, makeCell } from '../../test/mocks';
import { MISSING_DISPLAY, NEGATIVE_CONVENTION, formatAmount } from '../../utils/formatting';
import type { PrecisionMode, TypedCell } from '../../types/report';

import { NumericCell } from './NumericCell';

const CURRENCY_PRECISION: PrecisionMode = {
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
};

const SIGN_PRECISION: PrecisionMode = {
  ...CURRENCY_PRECISION,
  negative_convention: 'sign',
};

const VALUE_SELECTOR = '.report-viewer-numeric-cell__value';
const NEGATIVE_CLASS = 'report-viewer-numeric-cell--negative';
const MISSING_CLASS = 'report-viewer-numeric-cell--missing';
const TOTAL_CLASS = 'report-viewer-numeric-cell--total';

/** JWT-shaped substring never appears in a rendered cell. */
const JWT_SHAPE = /eyJ[A-Za-z0-9_-]{10,}/;

const mounts: Array<{ unmount: () => void }> = [];

interface CellRender {
  container: HTMLElement;
  td: HTMLTableCellElement | null;
  /** Text of the value span only: a missing cell's <td> also holds the footnote glyph. */
  displayed: string | null;
}

function renderCell(
  cell: TypedCell,
  precision: PrecisionMode = CURRENCY_PRECISION,
  props: { isTotal?: boolean; flagId?: string } = {},
): CellRender {
  const result = render(
    <table>
      <tbody>
        <tr>
          <NumericCell value={cell} precision={precision} {...props} />
        </tr>
      </tbody>
    </table>,
  );
  mounts.push(result);
  const td = result.container.querySelector('td');
  return {
    container: result.container,
    td,
    displayed: td?.querySelector(VALUE_SELECTOR)?.textContent ?? null,
  };
}

function renderRow(cells: TypedCell[], precision: PrecisionMode = CURRENCY_PRECISION): HTMLElement {
  const result = render(
    <table>
      <tbody>
        <tr>
          {cells.map((cell, index) => (
            <NumericCell key={index} value={cell} precision={precision} />
          ))}
        </tr>
      </tbody>
    </table>,
  );
  mounts.push(result);
  return result.container;
}

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(() => {
      throw new Error('NumericCell must not perform network I/O');
    }),
  );
  vi.stubGlobal('XMLHttpRequest', vi.fn());
});

afterEach(() => {
  while (mounts.length > 0) mounts.pop()?.unmount();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('NumericCell — report precision convention', () => {
  it('binds the accounting parentheses convention as the document-wide default', () => {
    expect(NEGATIVE_CONVENTION).toBe('parentheses');
    expect(CURRENCY_PRECISION.negative_convention).toBe(NEGATIVE_CONVENTION);
  });
});

describe('NumericCell — positive currency figure', () => {
  const cell = makeCell();

  it('renders the grouped 2 dp currency figure for the report precision mode', () => {
    const { displayed, td } = renderCell(cell);

    expect(displayed).toBe('$1,234.56');
    expect(td?.getAttribute('aria-label')).toBe('$1,234 dollars 56 cents');
  });

  it('delegates all string assembly to formatting.formatAmount', () => {
    const { displayed } = renderCell(cell);

    expect(displayed).toBe(formatAmount(cell, CURRENCY_PRECISION).text);
  });

  it('never emits raw unformatted digits', () => {
    const { displayed } = renderCell(cell);

    expect(displayed).not.toBe(cell.value);
    expect(displayed).toContain(',');
  });

  it('applies only the base design-token class for a positive value', () => {
    const { td } = renderCell(cell);
    const classes = td?.className ?? '';

    expect(classes).toContain('report-viewer-numeric-cell');
    expect(classes).not.toContain(NEGATIVE_CLASS);
    expect(classes).not.toContain(MISSING_CLASS);
  });

  it('right-aligns figures and keeps tabular digits for column alignment', () => {
    const { td } = renderCell(cell);

    expect(td?.style.textAlign).toBe('end');
    expect(td?.style.fontVariantNumeric).toBe('tabular-nums');
  });
});

describe('NumericCell — negative figure (accounting convention)', () => {
  const cell = makeCell({ negative: true });

  it('renders the parenthetical amount with no bare minus as the sign', () => {
    const { displayed } = renderCell(cell);

    expect(displayed).toBe('($1,234.56)');
    expect(displayed).not.toBe('-$1,234.56');
  });

  it('states the sign in words in the accessible name', () => {
    const { td } = renderCell(cell);

    expect(td?.getAttribute('aria-label')).toBe('negative $1,234 dollars 56 cents');
  });

  it('carries the semantic negative class as the structural token hook', () => {
    const { td } = renderCell(cell);

    expect(td?.className).toContain(NEGATIVE_CLASS);
  });

  it('conveys negativity from text alone once colour classes are stripped', () => {
    const { td, displayed } = renderCell(cell);
    td?.setAttribute('class', 'report-viewer-numeric-cell');

    expect(displayed).toBe('($1,234.56)');
    expect(td?.textContent).toContain('(');
    expect(td?.textContent).toContain(')');
  });

  it('honours the sign convention when the report configures it', () => {
    const { displayed, td } = renderCell(cell, SIGN_PRECISION);

    expect(displayed).toBe('-$1,234.56');
    expect(td?.getAttribute('aria-label')).toBe('negative $1,234 dollars 56 cents');
  });

  it('preserves an explicit negative-zero under the configured convention', () => {
    const negativeZero = makeCell({ value: '-0.00' });

    expect(renderCell(negativeZero).displayed).toBe('($0.00)');
    expect(renderCell(negativeZero, SIGN_PRECISION).displayed).toBe('-$0.00');
  });
});

describe('NumericCell — zero-valued figure', () => {
  const cell = makeCell({ zero: true });

  it('renders 0.00 at the report currency precision', () => {
    const { displayed, td } = renderCell(cell);

    expect(displayed).toBe('$0.00');
    expect(td?.getAttribute('aria-label')).toBe('$0 dollars 00 cents');
    expect(td?.className).not.toContain(NEGATIVE_CLASS);
    expect(td?.className).not.toContain(MISSING_CLASS);
  });

  it('is textually distinguishable from a missing data point', () => {
    const zero = renderCell(cell);
    const missing = renderCell(makeCell({ missing: true }));

    expect(zero.displayed).not.toBe(missing.displayed);
    expect(zero.displayed).toBe('$0.00');
    expect(missing.displayed).toBe(MISSING_DISPLAY);
  });
});

describe('NumericCell — missing data point (never coerced to zero)', () => {
  const cell = makeCell({ missing: true });

  it('renders the em-dash sentinel instead of a zero or an empty cell', () => {
    const { displayed, td } = renderCell(cell);

    expect(displayed).toBe('—');
    expect(displayed).toBe(MISSING_DISPLAY);
    expect(displayed).not.toBe('$0.00');
    expect(displayed).not.toBe('');
    expect(td?.className).toContain(MISSING_CLASS);
  });

  it('names the cell as having no data rather than reading the glyph', () => {
    const { td } = renderCell(cell);

    expect(td?.getAttribute('aria-label')).toBe('no data available');
  });

  it('maps the not-applicable reason to a fixed aria phrase', () => {
    const { td, displayed } = renderCell(
      makeCell({ missing: true, missing_reason: 'not_applicable' }),
    );

    expect(td?.getAttribute('aria-label')).toBe('not applicable');
    expect(displayed).toBe(MISSING_DISPLAY);
  });

  it('exposes a named footnote control wired to a rendered tooltip target', () => {
    const { container, td } = renderCell(cell);
    const button = container.querySelector('button');
    const describedById = button?.getAttribute('aria-describedby');

    expect(button).not.toBeNull();
    expect(button?.getAttribute('type')).toBe('button');
    expect(button?.getAttribute('aria-label')).toBe('View missing-data footnote');
    expect(describedById).toBeTruthy();

    const tooltip = document.getElementById(String(describedById));
    expect(tooltip?.getAttribute('role')).toBe('tooltip');
    expect(tooltip?.textContent).toContain('Value not available');
    expect(td?.getAttribute('aria-label')).toContain('no data available');
  });

  it('links the footnote flag to the report footer anchor for a valid flag id', () => {
    const { container, td } = renderCell(cell, CURRENCY_PRECISION, { flagId: '12' });
    const link = container.querySelector('a');

    expect(link?.getAttribute('href')).toBe('#missing-data-flag-12');
    expect(td?.getAttribute('aria-label')).toBe('no data available, see missing-data footnote');
  });

  it('renders no anchor when the flag id is not a safe opaque token', () => {
    const { container } = renderCell(cell, CURRENCY_PRECISION, { flagId: XSS_HTML });

    expect(container.querySelector('a')).toBeNull();
    expect(container.innerHTML).not.toContain('onerror');
  });

  it('omits the footnote affordance for cells that carry a value', () => {
    const { container } = renderCell(makeCell());

    expect(container.querySelector('button')).toBeNull();
    expect(container.querySelector('[role="tooltip"]')).toBeNull();
  });
});

describe('NumericCell — rate precision', () => {
  const cell = makeCell({ kind: 'rate', value: '0.1235' });

  it('displays four decimal places from the report rate precision', () => {
    const { displayed, td } = renderCell(cell);

    expect(displayed).toBe('0.1235');
    expect(displayed).not.toBe('0.12');
    expect(td?.getAttribute('aria-label')).toBe('0 point 1235');
  });

  it('delegates the rate string to formatAmount unchanged', () => {
    const { displayed } = renderCell(cell);

    expect(displayed).toBe(formatAmount(cell, CURRENCY_PRECISION).text);
  });
});

describe('NumericCell — no local arithmetic (backend-authoritative value)', () => {
  const boundaryValues = ['1234.565', '1234.555', '0.005', '1234.500'];

  it.each(boundaryValues)(
    'displays the backend string %s verbatim without half-up or half-even drift',
    (value) => {
      const cell = makeCell({ value });

      expect(renderCell(cell).displayed).toBe(formatAmount(cell, CURRENCY_PRECISION).text);
    },
  );

  it('does not truncate a 3 dp payload to the 2 dp display width', () => {
    const { displayed } = renderCell(makeCell({ value: '1234.565' }));

    expect(displayed).toBe('$1,234.565');
    expect(displayed).not.toBe('$1,234.56');
    expect(displayed).not.toBe('$1,234.57');
  });

  it('does not round a half-way thousandth to a currency cent', () => {
    const { displayed } = renderCell(makeCell({ value: '0.005' }));

    expect(displayed).toBe('$0.005');
    expect(displayed).not.toBe('$0.00');
    expect(displayed).not.toBe('$0.01');
  });

  it('keeps trailing display zeros without float normalisation', () => {
    expect(renderCell(makeCell({ value: '1234.00' })).displayed).toBe('$1,234.00');
  });

  it('emits no whitespace or width drift around the figure', () => {
    const { displayed } = renderCell(makeCell({ value: '1234.565' }));

    expect(displayed).toBe(displayed?.trim());
    expect(displayed).toBe(displayed?.normalize('NFC'));
  });

  it('preserves grouping and sign for large magnitudes as pure text', () => {
    expect(renderCell(makeCell({ value: '1234567890.12' })).displayed).toBe('$1,234,567,890.12');
    expect(renderCell(makeCell({ value: '-1234567890.12' })).displayed).toBe('($1,234,567,890.12)');
  });
});

describe('NumericCell — accessible-name generation', () => {
  const cases: Array<[string, TypedCell, PrecisionMode]> = [
    ['positive currency', makeCell(), CURRENCY_PRECISION],
    ['negative currency', makeCell({ negative: true }), CURRENCY_PRECISION],
    ['zero currency', makeCell({ zero: true }), CURRENCY_PRECISION],
    ['missing', makeCell({ missing: true }), CURRENCY_PRECISION],
    ['not applicable', makeCell({ missing: true, missing_reason: 'not_applicable' }), CURRENCY_PRECISION],
    ['rate', makeCell({ kind: 'rate', value: '0.1235' }), CURRENCY_PRECISION],
    ['integer', makeCell({ kind: 'integer', value: '1234' }), CURRENCY_PRECISION],
  ];

  it.each(cases)('produces a non-empty label for the %s cell kind', (_name, cell, precision) => {
    const label = formatAmount(cell, precision).ariaLabel;

    expect(typeof label).toBe('string');
    expect(label.length).toBeGreaterThan(0);
  });

  it.each(cases)(
    'renders that label as the cell accessible name for the %s cell kind',
    (_name, cell, precision) => {
      const { td } = renderCell(cell, precision);

      expect(td?.getAttribute('aria-label')).toBe(formatAmount(cell, precision).ariaLabel);
    },
  );

  it('states the sign in words for every negative kind', () => {
    const negatives = [
      makeCell({ negative: true }),
      makeCell({ kind: 'rate', value: '-0.1235' }),
      makeCell({ kind: 'integer', value: '-1234' }),
    ];

    for (const cell of negatives) {
      expect(formatAmount(cell, CURRENCY_PRECISION).ariaLabel).toMatch(/^negative /);
    }
  });

  it('keeps the missing label digit-free and independent of the glyph', () => {
    const label = formatAmount(makeCell({ missing: true }), CURRENCY_PRECISION).ariaLabel;

    expect(label).toBe('no data available');
    expect(label).not.toMatch(/\d/);
    expect(label).not.toContain(MISSING_DISPLAY);
  });

  it('is independent of surrounding UTF-8 entity text', () => {
    const expected = formatAmount(makeCell(), CURRENCY_PRECISION).ariaLabel;
    const container = renderRow([makeCell({ kind: 'text', value: ENTITY_UNICODE }), makeCell()]);
    const cells = Array.from(container.querySelectorAll('td'));

    expect(cells).toHaveLength(2);
    expect(cells[1]?.getAttribute('aria-label')).toBe(expected);
    expect(cells[0]?.getAttribute('aria-label')).toBe('no data available');
    expect(container.textContent).not.toContain(ENTITY_UNICODE);
  });
});

describe('NumericCell — total-row emphasis', () => {
  it('prefixes the accessible name without touching the digits', () => {
    const { td, displayed } = renderCell(makeCell({ negative: true }), CURRENCY_PRECISION, {
      isTotal: true,
    });

    expect(td?.getAttribute('aria-label')).toBe('Total: negative $1,234 dollars 56 cents');
    expect(displayed).toBe('($1,234.56)');
    expect(td?.className).toContain(TOTAL_CLASS);
  });
});

describe('NumericCell — accessibility structural contract', () => {
  const cells = [
    makeCell(),
    makeCell({ negative: true }),
    makeCell({ zero: true }),
    makeCell({ missing: true }),
    makeCell({ kind: 'rate', value: '0.1235' }),
  ];

  it('gives every rendered cell a non-empty accessible name', () => {
    const container = renderRow(cells);

    for (const td of Array.from(container.querySelectorAll('td'))) {
      expect((td.getAttribute('aria-label') ?? '').trim().length).toBeGreaterThan(0);
    }
  });

  it('hides the glyph from AT so only the aria-label is announced', () => {
    const container = renderRow(cells);

    for (const value of Array.from(container.querySelectorAll(VALUE_SELECTOR))) {
      expect(value.getAttribute('aria-hidden')).toBe('true');
    }
  });

  it('keeps the static figure out of the tab order', () => {
    const container = renderRow(cells);

    expect(container.querySelector('[tabindex]')).toBeNull();
    expect(container.querySelectorAll('button')).toHaveLength(1);
    expect(container.querySelector('button')?.closest('td')?.className).toContain(MISSING_CLASS);
  });

  it('maps each semantic state to its design-token class', () => {
    const container = renderRow(cells);
    const classes = Array.from(container.querySelectorAll('td')).map((td) => td.className);

    expect(classes[1]).toContain(NEGATIVE_CLASS);
    expect(classes[3]).toContain(MISSING_CLASS);
    expect(classes[0]).not.toMatch(/--(negative|missing|total)/);
  });

  it('differentiates states with text, never with colour alone', () => {
    const container = renderRow(cells);
    const texts = Array.from(container.querySelectorAll(VALUE_SELECTOR)).map(
      (node) => node.textContent,
    );

    expect(new Set(texts).size).toBe(texts.length);
    expect(texts).toEqual(['$1,234.56', '($1,234.56)', '$0.00', MISSING_DISPLAY, '0.1235']);
  });
});

describe('NumericCell — render-path security invariants', () => {
  it.each([XSS_HTML, '<script>alert("xss")</script>', '<svg/onload=alert(1)>'])(
    'never lets the payload %s reach the DOM',
    (payload) => {
      const { container, displayed } = renderCell(makeCell({ value: payload }));

      expect(container.querySelector('script')).toBeNull();
      expect(container.querySelector('img')).toBeNull();
      expect(container.querySelector('svg')).toBeNull();
      expect(container.innerHTML).not.toMatch(/onerror|onload|alert\(/i);
      expect(displayed).toBe(MISSING_DISPLAY);
    },
  );

  it('escapes a hostile flag id instead of interpolating it into the DOM', () => {
    const { td } = renderCell(makeCell({ missing: true }), CURRENCY_PRECISION, {
      flagId: 'a" onfocus="alert(1)',
    });

    expect(td?.querySelector('a')).toBeNull();
    expect(td?.getAttribute('onfocus')).toBeNull();
    expect(td?.getAttribute('href')).toBeNull();
  });

  it('keeps the formatter result free of any raw-HTML channel', () => {
    const formatted = formatAmount(makeCell(), CURRENCY_PRECISION);

    expect(formatted).not.toHaveProperty('html');
    expect(formatted).not.toHaveProperty('innerHTML');
    expect(typeof formatted.text).toBe('string');
  });

  it('does not leak token-shaped material into the rendered markup', () => {
    const container = renderRow([
      makeCell(),
      makeCell({ negative: true }),
      makeCell({ missing: true }),
    ]);

    expect(container.innerHTML).not.toMatch(JWT_SHAPE);
  });

  it('performs no network I/O while typesetting a row of figures', () => {
    renderRow([
      makeCell(),
      makeCell({ negative: true }),
      makeCell({ zero: true }),
      makeCell({ missing: true }),
      makeCell({ kind: 'rate', value: '0.1235' }),
    ]);

    expect(fetch).not.toHaveBeenCalled();
    expect(XMLHttpRequest).not.toHaveBeenCalled();
  });

  it('treats wire values as decimal strings, never numbers', () => {
    expect(typeof makeCell().value).toBe('string');
    expect(typeof makeCell({ negative: true }).value).toBe('string');
    expect(makeCell({ missing: true }).value).toBeNull();
  });
});

describe('NumericCell — bulk render stability', () => {
  it('renders a 200-cell fixture row without missing accessible names', () => {
    const cells = Array.from({ length: 200 }, (_unused, index) =>
      index % 4 === 0 ? makeCell({ missing: true }) : makeCell({ value: `${index}.56` }),
    );

    const container = renderRow(cells);
    const tds = Array.from(container.querySelectorAll('td'));

    expect(tds).toHaveLength(200);
    expect(tds.every((td) => (td.getAttribute('aria-label') ?? '').length > 0)).toBe(true);
  });

  it('renders a fresh tree on re-render (memo bailout keeps props pure)', () => {
    const cell = makeCell();
    renderCell(cell).td?.setAttribute('data-marker', 'kept');
    const second = renderCell(cell);

    expect(second.displayed).toBe('$1,234.56');
    expect(second.td?.getAttribute('data-marker')).toBeNull();
  });
});
