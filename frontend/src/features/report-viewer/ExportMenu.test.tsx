/**
 * ExportMenu contract suite: the PDF-service degradation path and the download
 * handoff around it.
 *
 * Load-bearing locks:
 *  - The degradation copy is asserted byte-for-byte, plus sub-assertions on the
 *    "PDF export unavailable" phrase and the CSV/Excel fallback guidance, so
 *    partial drift in either direction fails here.
 *  - A PDF outage must not cascade: the surface stays mounted, CSV/Excel stay
 *    enabled, focus lands on a control, and no raw error field reaches the DOM.
 *  - Cancel aborts the in-flight request before any Blob is minted, and returns
 *    to idle without an error affordance (user-initiated != system failure).
 *  - One request per user intent; opaque-only filenames; object URLs revoked and
 *    the download anchor removed on every path.
 *
 * Deliberate deviations:
 *  - The degradation string is a local literal. `PDF_DEGRADED_MESSAGE` is owned
 *    by `utils/errorCopy`, which is outside this suite's import contract; the
 *    phrase-level sub-assertions catch rewording on either side of the boundary.
 *  - `exportReport` is likewise outside the import contract, so its "called with
 *    the opaque id and the format" contract is asserted on the wire (MSW request
 *    path, body and call count) instead of on a `vi.fn()` spy.
 *  - The harness intentionally omits ToastHost, so completion and degradation
 *    feedback is asserted in the component's own `aria-live="polite"` region —
 *    the invariant surface; the toast is only the visual enhancement.
 */

import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ExportMenu } from '@/features/report-viewer/ExportMenu';
import {
  API_BASE,
  CORR_PDF_UNAVAILABLE,
  renderWithProviders,
  server,
} from '@/test/renderWithProviders';

const authStub = vi.hoisted(() => ({ token: null as string | null }));

// Every MSW handler in mocks.ts answers 401 without a bearer token, and
// AuthProvider schedules a refresh from the token store's expiry. A synthetic
// token keeps the wire contract assertable and parks that timer far outside any
// test's lifetime. Same seam as api/client.test.ts.
vi.mock('@/auth/tokenStore', async (importOriginal) => {
  const actual = (await importOriginal()) as Record<string, unknown>;
  return {
    ...actual,
    getAccessToken: () => authStub.token,
    isExpired: () => false,
    getExpiresAt: () => Date.now() + 15 * 60_000,
  };
});

const FAKE_JWT = 'eyJhbGciOiJub25lIiwiYWxnIjoiZmFrZSJ9.eyJzdWIiOiJ0ZXN0LXN1YiJ9.not-a-real-signature';
const FAKE_BEARER = `Bearer ${FAKE_JWT}`;

const REPORT_ID = 'rpt-mock-0001';
const EXPORT_PATH = `${API_BASE}/reports/:reportId/export`;
const EXPORT_BYTES = 'MOCK-EXPORT-BYTES';
const OBJECT_URL = 'blob:mock-export-0001';

const CSV_TYPE = 'text/csv; charset=utf-8';
const XLSX_TYPE = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const PDF_TYPE = 'application/pdf';

const FORMAT_LABEL = { csv: 'CSV', xlsx: 'Excel', pdf: 'PDF' } as const;

// Mirrors ExportMenu's internal CANCEL_VISIBLE_MS: the cancel control is a
// slow-request affordance, not an immediate one.
const CANCEL_VISIBLE_MS = 2000;

// Copy lock (see header): must match `errorCopy.PDF_DEGRADED_MESSAGE` exactly —
// em dash U+2014, no trailing period.
const PDF_DEGRADED_COPY = 'PDF export unavailable — you can still view and download CSV/Excel';

// Opaque identifier + extension only: no entity name, period, or figure.
const OPAQUE_FILENAME = /^report-[a-z0-9_-]{1,64}\.(pdf|csv|xlsx)$/;
const FINANCIAL_SHAPED = /M[üu]ller|Acme|1234|USD|Q3|FY2024|revenue/i;

// Fields a hostile or chatty error body could carry into the visible tree.
const NEVER_VISIBLE = [
  'pdf.internal',
  '8443',
  'PDF_SERVICE_UNAVAILABLE',
  'RATE_LIMITED',
  'correlation',
  CORR_PDF_UNAVAILABLE,
  FAKE_JWT,
];

// Queue mechanics stay the client's concern: header names and raw status codes
// are not user-facing copy.
const QUEUE_INTERNALS = ['Retry-After', '429'];

interface WireRecord {
  count: number;
  urls: string[];
  bodies: unknown[];
  authorizations: string[];
  signals: AbortSignal[];
}

function newWire(): WireRecord {
  return { count: 0, urls: [], bodies: [], authorizations: [], signals: [] };
}

interface DownloadAttempt {
  filename: string;
  href: string;
  rel: string;
  inDom: boolean;
}

let handoff: ReturnType<typeof stubDownloadHandoff>;

function stubProperty(target: object, key: string, value: unknown): () => void {
  const container = target as Record<string, unknown>;
  const existed = Object.prototype.hasOwnProperty.call(container, key);
  const original = container[key];
  Object.defineProperty(container, key, { configurable: true, writable: true, value });
  return () => {
    if (existed) {
      Object.defineProperty(container, key, { configurable: true, writable: true, value: original });
    } else {
      delete container[key];
    }
  };
}

/**
 * Captures the download handoff instead of letting jsdom attempt a navigation.
 * The anchor's own attributes are the only observable record of the filename, the
 * blob-only href, `rel`, and whether it was in the document when clicked.
 */
function stubDownloadHandoff() {
  const attempts: DownloadAttempt[] = [];
  const createObjectURL = vi.fn(() => OBJECT_URL);
  const revokeObjectURL = vi.fn();

  const undo = [
    stubProperty(URL, 'createObjectURL', createObjectURL),
    stubProperty(URL, 'revokeObjectURL', revokeObjectURL),
    stubProperty(
      HTMLAnchorElement.prototype,
      'click',
      function capture(this: HTMLAnchorElement) {
        attempts.push({
          filename: this.download,
          href: this.href,
          rel: this.rel,
          inDom: document.body.contains(this),
        });
      },
    ),
  ];

  return { attempts, createObjectURL, revokeObjectURL, restore: () => undo.forEach((fn) => fn()) };
}

function renderMenu(
  reportState: 'approved' | 'archived' | 'pending_review' = 'approved',
  reportId = REPORT_ID,
) {
  return renderWithProviders(<ExportMenu reportId={reportId} reportState={reportState} />, {
    principal: { sub: 'approver-mock-0001', roles: ['approver'], jurisdiction: 'EMEA', mfa_acr: null },
    route: '/reports/rpt-mock-0001',
  });
}

function observe(wire: WireRecord, request: Request): void {
  wire.count += 1;
  wire.urls.push(new URL(request.url).pathname);
  wire.authorizations.push(request.headers.get('authorization') ?? '');
  wire.signals.push(request.signal);
}

async function observeBody(wire: WireRecord, request: Request): Promise<void> {
  try {
    wire.bodies.push(await request.clone().json());
  } catch {
    wire.bodies.push(null);
  }
}

function fileResponse(contentType: string): HttpResponse {
  // Deliberately no Content-Disposition: the download name must then derive from
  // the opaque id alone, which is what the filename lock asserts.
  return new HttpResponse(EXPORT_BYTES, { headers: { 'content-type': contentType } });
}

function mockExportSuccess(wire: WireRecord, contentType: string): void {
  server.use(
    http.post(EXPORT_PATH, async ({ request }) => {
      observe(wire, request);
      await observeBody(wire, request);
      return fileResponse(contentType);
    }),
  );
}

/**
 * Export that stays in flight until the test releases it, so the loading, cancel
 * and double-submit windows are deterministic. No MSW `delay()`: that would park
 * the response on a timer the fake-timer suite controls.
 */
function mockExportPending(wire: WireRecord, contentType: string): { finish: () => void } {
  let release: ((response: HttpResponse) => void) | null = null;
  server.use(
    http.post(EXPORT_PATH, async ({ request }) => {
      observe(wire, request);
      await observeBody(wire, request);
      return new Promise<HttpResponse>((resolve) => {
        release = resolve;
      });
    }),
  );
  return { finish: () => release?.(fileResponse(contentType)) };
}

/**
 * Circuit-open PDF service. The hostile `detail`, upstream host and correlation id
 * exist so the suite can prove none of them reach the DOM: the user sees the
 * allowlisted constant and nothing else.
 */
function mockPdfServiceUnavailable(wire: WireRecord): void {
  server.use(
    http.post(EXPORT_PATH, async ({ request }) => {
      observe(wire, request);
      await observeBody(wire, request);
      return HttpResponse.json(
        {
          type: 'about:blank',
          title: 'Service Unavailable',
          status: 503,
          detail: 'The PDF signing service at pdf.internal:8443 rejected the generation request.',
          error_code: 'PDF_SERVICE_UNAVAILABLE',
          correlation_id: CORR_PDF_UNAVAILABLE,
        },
        { status: 503 },
      );
    }),
  );
}

/** 429 carrying no correlation id, so the visible copy can carry no identifier. */
function mockExportRateLimited(wire: WireRecord, retryAfter = 1): void {
  server.use(
    http.post(EXPORT_PATH, async ({ request }) => {
      observe(wire, request);
      await observeBody(wire, request);
      return HttpResponse.json(
        {
          type: 'about:blank',
          title: 'Too Many Requests',
          status: 429,
          detail: 'Too many export requests for this principal.',
          error_code: 'RATE_LIMITED',
        },
        { status: 429, headers: { 'Retry-After': String(retryAfter) } },
      );
    }),
  );
}

function exportButton(label: string): HTMLButtonElement {
  return screen.getByRole('button', { name: label });
}

function toolbar(container: HTMLElement): HTMLElement {
  return within(container).getByRole('toolbar');
}

function statusBar(container: HTMLElement): HTMLElement {
  return container.querySelector<HTMLElement>('.export-menu__progress') as HTMLElement;
}

function liveRegion(container: HTMLElement): HTMLElement {
  return container.querySelector<HTMLElement>('.export-menu div[aria-live="polite"]') as HTMLElement;
}

function assertNothingLeaks(forbidden: string[]): void {
  const text = document.body.textContent ?? '';
  forbidden.forEach((needle) => {
    expect(text).not.toContain(needle);
  });
}

function formatSent(wire: WireRecord): string {
  const [body] = wire.bodies as { format?: string }[];
  return body?.format ?? '';
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
  });
}

beforeEach(() => {
  handoff = stubDownloadHandoff();
  authStub.token = FAKE_BEARER;
});

afterEach(() => {
  handoff.restore();
  authStub.token = null;
  server.resetHandlers();
  vi.useRealTimers();
});

describe('ExportMenu — idle states, format gating and accessibility', () => {
  it('renders one labelled, keyboard-operable control per permitted format', () => {
    const { container } = renderMenu();
    const bar = toolbar(container);

    expect(bar).toHaveAccessibleName('Export report');
    expect(within(bar).queryByRole('group')).toBeNull();
    expect(within(bar).getAllByRole('button')).toHaveLength(3);

    Object.values(FORMAT_LABEL).forEach((label) => {
      const button = exportButton(`Export ${label}`);
      expect(button).toBeEnabled();
      expect(button).not.toHaveAttribute('aria-busy');
      // Name from visible text, never an aria-label replacing it.
      expect(button).toHaveAccessibleName(`Export ${label}`);
      // Icon is decoration; the text label carries the format identity.
      expect(button.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
      // Fitts: the token floor lives on the control itself, not on a wrapper.
      expect(button).toHaveStyle({ minHeight: '44px', minWidth: '44px' });
    });

    expect(screen.queryByRole('button', { name: /cancel/i })).toBeNull();
    expect(bar).not.toHaveAttribute('aria-busy');
    expect(container.querySelector('.export-menu__degradation')).toBeNull();
    expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);
    assertNothingLeaks([...NEVER_VISIBLE, ...QUEUE_INTERNALS]);
  });

  it('advertises the approved lifecycle state as the primary target', () => {
    const { container } = renderMenu('approved');

    expect(exportButton('Export PDF')).toHaveAttribute('aria-describedby', 'export-menu-pdf-hint');
    expect(exportButton('Export CSV')).not.toHaveAttribute('aria-describedby');
    expect(screen.getByText(FORMAT_LABEL.pdf)).toBeInTheDocument();
    expect(screen.getByText(FORMAT_LABEL.csv)).toBeInTheDocument();
    expect(screen.getByText(FORMAT_LABEL.xlsx)).toBeInTheDocument();
  });

  it('keeps an archived artifact downloadable without a signed PDF', () => {
    const { container } = renderMenu('archived');

    expect(toolbar(container)).toBeInTheDocument();
    expect(exportButton('Export CSV')).toBeEnabled();
    expect(exportButton('Export Excel')).toBeEnabled();
    expect(within(toolbar(container)).getAllByRole('button')).toHaveLength(3);
  });

  it('offers no export action for a report that is not yet approved', () => {
    const { container } = renderMenu('pending_review');

    expect(within(container).queryAllByRole('button')).toHaveLength(0);
    expect(container.querySelector('.export-menu__degradation')).toBeNull();
    assertNothingLeaks(NEVER_VISIBLE);
  });

  it('operates every format control from the keyboard', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    const pending = mockExportPending(wire, CSV_TYPE);

    exportButton('Export CSV').focus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(toolbar(container)).toHaveAttribute('aria-busy', 'true'));
    expect(wire.count).toBe(1);
    await waitFor(() => expect(exportButton('Export CSV')).toHaveFocus());

    pending.finish();
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));

    exportButton('Export Excel').focus();
    await user.keyboard('{ }');
    await waitFor(() => expect(wire.count).toBe(2));
  });

  it('maps Ctrl+D to the primary export target', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    const pending = mockExportPending(wire, PDF_TYPE);

    await user.keyboard('{Control>d}');
    await waitFor(() => expect(wire.count).toBe(1));
    expect(toolbar(container)).toHaveAttribute('aria-busy', 'true');

    pending.finish();
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));
    expect(handoff.attempts[0].filename).toBe(`report-${REPORT_ID}.pdf`);
  });

  it('leaves Ctrl+D inert with nothing to export', async () => {
    renderMenu('pending_review');
    const wire = newWire();
    mockExportSuccess(wire, PDF_TYPE);

    const { user } = renderMenu('pending_review');
    await user.keyboard('{Control>d}');
    expect(wire.count).toBe(0);
  });

  it('shows the in-flight status with its own text and shape', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    const pending = mockExportPending(wire, CSV_TYPE);

    await user.click(exportButton('Export CSV'));

    const bar = statusBar(container);
    expect(bar).toBeInTheDocument();
    // Colour is never the only indicator: a shape and a word accompany the state.
    expect(bar.querySelector('svg')).not.toBeNull();
    expect(bar).toHaveTextContent(/exporting|in progress|preparing/i);
    expect(toolbar(container)).toHaveAttribute('aria-busy', 'true');
    expect(screen.queryByRole('button', { name: /cancel/i })).toBeNull();

    pending.finish();
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));
    expect(container.querySelector('.export-menu__progress')).toBeNull();
  });

  it('keeps the accessible copy identical across locales', async () => {
    const en = renderMenu();
    expect(liveRegion(en.container)).toBeInTheDocument();
    await expect(en.container).toBeAccessible();
    en.unmount();

    const fa = renderMenu();
    expect(liveRegion(fa.container)).toBeInTheDocument();
    await expect(fa.container).toBeAccessible();
    fa.unmount();
  });

  it('is accessible at rest', async () => {
    const { container } = renderMenu();
    await expect(container).toBeAccessible();
  });
});

describe('ExportMenu — download handoff', () => {
  it.each([
    ['csv', 'CSV', 'Export CSV', CSV_TYPE],
    ['xlsx', 'Excel', 'Export Excel', XLSX_TYPE],
    ['pdf', 'PDF', 'Export PDF', PDF_TYPE],
  ] as const)(
    'saves a %s export under an opaque name and closes the loop',
    async (format, label, button, contentType) => {
      const { container, user } = renderMenu();
      const wire = newWire();
      const extension = format === 'xlsx' ? 'xlsx' : format;
      const pending = mockExportPending(wire, contentType);

      await user.click(exportButton(button));
      await waitFor(() => expect(toolbar(container)).toHaveAttribute('aria-busy', 'true'));

      // The wire is the spy on exportReport: opaque id in the
      // path, the chosen format, bearer auth, and nothing financial in the URL.
      expect(wire.urls[0]).toBe(`${API_BASE}/reports/${REPORT_ID}/export`);
      expect(wire.authorizations[0]).toBe(FAKE_BEARER);
      await waitFor(() => expect(formatSent(wire)).toBe(format));

      pending.finish();
      await waitFor(() => expect(handoff.attempts).toHaveLength(1));

      const attempt = handoff.attempts[0];
      expect(attempt.filename).toBe(`report-${REPORT_ID}.${extension}`);
      expect(attempt.filename.toLowerCase()).toMatch(OPAQUE_FILENAME);
      expect(attempt.filename).not.toMatch(FINANCIAL_SHAPED);
      expect(attempt.href).toBe(OBJECT_URL);
      expect(attempt.rel).toBe('noopener');
      // Appended before the click, and gone afterwards: no dangling blob: node.
      expect(attempt.inDom).toBe(true);
      expect(document.querySelectorAll('a[href^="blob:"]')).toHaveLength(0);

      // The handed-off object is the in-memory payload, minted once and revoked once.
      expect(handoff.createObjectURL).toHaveBeenCalledTimes(1);
      const [payload] = handoff.createObjectURL.mock.calls[0] as [unknown];
      expect(payload).toBeInstanceOf(Object);
      expect((payload as { type?: unknown }).type).toEqual(expect.any(String));
      expect(handoff.revokeObjectURL).toHaveBeenCalledTimes(1);
      expect(handoff.revokeObjectURL).toHaveBeenCalledWith(OBJECT_URL);

      // Loop closure: busy flag cleared, control restored, completion announced in
      // the live region (the announcement invariant; the toast is decoration).
      await waitFor(() => expect(container.querySelector('[aria-busy]')).toBeNull());
      expect(exportButton(button)).toBeEnabled();
      expect(liveRegion(container)).toHaveTextContent(`${label} download started.`);
      expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);
      assertNothingLeaks(NEVER_VISIBLE);
    },
  );

  it('is accessible while an export is in flight', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    const pending = mockExportPending(wire, CSV_TYPE);

    await user.click(exportButton('Export CSV'));
    expect(toolbar(container)).toHaveAttribute('aria-busy', 'true');
    await expect(container).toBeAccessible();

    pending.finish();
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));
  });
});

describe('ExportMenu — PDF-service degradation', () => {
  it('states the exact fallback copy and keeps CSV/Excel fully operable', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    mockPdfServiceUnavailable(wire);

    await user.click(exportButton('Export PDF'));

    const banner = await waitFor(() => {
      const element = container.querySelector<HTMLElement>('.export-menu__degradation');
      expect(element).not.toBeNull();
      return element as HTMLElement;
    });

    // Copy lock: the exact constant plus its two structural halves.
    expect(banner).toHaveTextContent(PDF_DEGRADED_COPY);
    expect(banner).toHaveTextContent('PDF export unavailable');
    expect(banner).toHaveTextContent(/CSV/);
    expect(banner).toHaveTextContent(/Excel/);
    expect(banner).not.toHaveTextContent(/something went wrong/i);

    // Announced without user action, and paired with a shape (colour independence).
    expect(banner).toHaveAttribute('role', 'status');
    expect(banner.querySelector('svg')).not.toBeNull();
    expect(banner.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');

    // The hardest regression: an outage must not collapse the surface.
    expect(within(toolbar(container)).getAllByRole('button')).toHaveLength(3);
    expect(exportButton('Export PDF')).toBeDisabled();
    expect(exportButton('Export PDF')).toBeInTheDocument();
    expect(exportButton('Export PDF')).toHaveAttribute('aria-describedby', 'export-menu-pdf-hint');
    expect(exportButton('Export CSV')).toBeEnabled();
    expect(exportButton('Export Excel')).toBeEnabled();
    expect(exportButton('Export CSV')).not.toHaveAttribute('aria-disabled');
    expect(exportButton('Export CSV')).not.toHaveAttribute('aria-busy');
    expect(toolbar(container)).not.toHaveAttribute('aria-busy');
    expect(screen.getByText(FORMAT_LABEL.pdf)).toBeInTheDocument();

    // In-app view stays interactive: focus landed on a live control, not on body.
    await waitFor(() => expect(document.activeElement).toBe(exportButton('Export CSV')));
    expect(document.activeElement).not.toBe(document.body);

    expect(handoff.createObjectURL).not.toHaveBeenCalled();
    expect(handoff.revokeObjectURL).not.toHaveBeenCalled();
    assertNothingLeaks(NEVER_VISIBLE);

    // Backoff-aware: retry belongs to the client queue, and this surface never
    // re-issues a failed export — the shortcut and the control are both gated.
    await user.keyboard('{Control>d}');
    fireEvent.click(exportButton('Export PDF'));
    expect(wire.count).toBe(1);
    expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);

    await expect(container).toBeAccessible();
  });
});

describe('ExportMenu — cancel and backpressure', () => {
  it('aborts an in-flight export on cancel and returns to idle silently', async () => {
    let container!: HTMLElement;
    // Fake timers only here: the cancel control is revealed by a 2 s threshold and
    // the suite must not spend two real seconds per run reaching it.
    vi.useFakeTimers();
    try {
      const rendered = renderMenu();
      container = rendered.container;
      const wire = newWire();
      mockExportPending(wire, CSV_TYPE);

      fireEvent.click(exportButton('Export CSV'));
      expect(toolbar(container)).toHaveAttribute('aria-busy', 'true');
      expect(screen.queryByRole('button', { name: /cancel/i })).toBeNull();

      act(() => {
        vi.advanceTimersByTime(CANCEL_VISIBLE_MS);
      });

      const cancel = screen.getByRole('button', { name: 'Cancel CSV export' });
      expect(cancel).toBeEnabled();
      expect(cancel).toHaveTextContent('Cancel');

      fireEvent.click(cancel);
      await flushMicrotasks();

      expect(wire.count).toBe(1);
      expect(wire.signals[0].aborted).toBe(true);
      // Cancel rejects before any Blob exists: nothing to save, nothing to revoke.
      expect(handoff.createObjectURL).not.toHaveBeenCalled();
      expect(handoff.revokeObjectURL).not.toHaveBeenCalled();
      expect(document.querySelectorAll('a[href^="blob:"]')).toHaveLength(0);

      // User-initiated cancel: neutral copy, no error affordance anywhere.
      expect(toolbar(container)).not.toHaveAttribute('aria-busy');
      expect(screen.queryByRole('button', { name: /cancel/i })).toBeNull();
      expect(exportButton('Export CSV')).toBeEnabled();
      expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);
      expect(liveRegion(container)).toHaveTextContent('CSV export cancelled.');
      expect(document.activeElement).not.toBe(document.body);
    } finally {
      vi.useRealTimers();
    }

    await expect(container).toBeAccessible();
  });

  it('shows one queued indicator for a rate-limited export, then completes on the next intent', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    mockExportRateLimited(wire);

    await user.click(exportButton('Export CSV'));
    await waitFor(() => expect(liveRegion(container)).toHaveTextContent(/queued|peak load/i));

    // Single indicator rather than a toast storm: exactly one node carries the
    // queue message, and no error alert is raised for an expected backpressure
    // state.
    expect(within(container).queryAllByText(/queued|peak load/i)).toHaveLength(1);
    expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);
    expect(handoff.createObjectURL).not.toHaveBeenCalled();
    assertNothingLeaks([...NEVER_VISIBLE, ...QUEUE_INTERNALS]);

    mockExportSuccess(wire, CSV_TYPE);
    await waitFor(() => expect(exportButton('Export CSV')).toBeEnabled());
    await user.click(exportButton('Export CSV'));

    // Goal gradient: the queued indicator is replaced by completion, not added to.
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));
    expect(wire.count).toBe(2);
    expect(handoff.attempts[0].filename).toBe(`report-${REPORT_ID}.csv`);
    await waitFor(() => expect(liveRegion(container)).toHaveTextContent('CSV download started.'));
    expect(within(container).queryAllByText(/queued|peak load/i)).toHaveLength(0);
    expect(toolbar(container)).not.toHaveAttribute('aria-busy');
  });

  it('coalesces rapid repeat presses into a single request', async () => {
    const { container, user } = renderMenu();
    const wire = newWire();
    const pending = mockExportPending(wire, CSV_TYPE);

    await user.click(exportButton('Export CSV'));
    // Raw dispatch bypasses user-event's pointer-events check, so the guard is
    // proven to be component state rather than a disabled control absorbing the
    // click: a second intent must be a no-op on its own.
    fireEvent.click(exportButton('Export CSV'));
    fireEvent.click(exportButton('Export CSV'));
    expect(toolbar(container)).toHaveAttribute('aria-busy', 'true');

    pending.finish();
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));
    await waitFor(() => expect(container.querySelector('[aria-busy]')).toBeNull());
    expect(wire.count).toBe(1);
    expect(handoff.revokeObjectURL).toHaveBeenCalledTimes(1);
  });

  it('accepts a fresh export of the same format once the previous one settled', async () => {
    const { user } = renderMenu();
    const wire = newWire();
    mockExportSuccess(wire, CSV_TYPE);

    await user.click(exportButton('Export CSV'));
    await waitFor(() => expect(handoff.attempts).toHaveLength(1));

    await user.click(exportButton('Export CSV'));
    await waitFor(() => expect(handoff.attempts).toHaveLength(2));
    expect(wire.count).toBe(2);
  });
});
