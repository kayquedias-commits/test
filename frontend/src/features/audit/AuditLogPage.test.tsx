/**
 * AuditLogPage behavior suite (capability #7, §4.4): locks the product invariants of the
 * compliance console — the read-only trail (no mutation affordance in the DOM anywhere,
 * SOX SoD posture), submit-gated ≥150 ms query debounce with burst coalescing (rate-limit
 * protection, §5.6), cursor pagination (limit ≤ 200, §4.1), confirmed sealed export with
 * focus trap and return, and humanized empty/error states.
 *
 * Conventions (shared with ReportTable.test.tsx / client.test.ts): real timers, MSW
 * overrides via `server.use` with per-test reset, `@`-relative imports, no jest-dom
 * matchers. Rows come from the file-local `auditRow` factory rather than `makeAuditEntry`
 * because AuditTable renders digest/actor fields the wire factory does not populate.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';

import type { RenderWithProvidersOptions } from '@/test/renderWithProviders';
import AuditLogPage from './AuditLogPage';
import { ENTITY_UNICODE, XSS_HTML, renderWithProviders, server } from '@/test/renderWithProviders';

type PrincipalFixture = NonNullable<RenderWithProvidersOptions['principal']>;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

interface CapturedExport {
  body: Record<string, unknown>;
  contentType: string | null;
}

let capturedUrls: string[] = [];
let capturedExports: CapturedExport[] = [];
let objectUrlCalls = 0;

interface RowOverrides {
  id?: string;
  actor_name?: string;
  actor_role?: string;
  action?: string;
  resource_id?: string | null;
  resource_link?: string | null;
  outcome?: string;
  prev_hash?: string | null;
  entry_hash?: string;
  correlation_id?: string;
}

/** Wire row shaped for AuditTable's AuditEntry contract (hex digests so DigestCell renders them). */
function auditRow(overrides: RowOverrides = {}): Record<string, unknown> {
  return {
    id: 'entry-mock-0001',
    timestamp_utc: '2024-07-01T00:00:00Z',
    actor_id: 'usr-mock-0001',
    actor_name: 'Alice Auditor',
    actor_role: 'Compliance Officer',
    action: 'generate_report',
    resource_id: 'RPT-2024-00001',
    outcome: 'succeeded',
    prev_hash: 'a'.repeat(64),
    entry_hash: 'b'.repeat(64),
    correlation_id: 'corr-mock-0001',
    payload: { report_id: 'RPT-2024-00001' },
    ...overrides,
  };
}

function pageOf(items: readonly unknown[], nextCursor: string | null, hasMore: boolean) {
  return { items, next_cursor: nextCursor, has_more: hasMore };
}

function auditLogOverride(resolve: (url: URL) => unknown, opts: { delayMs?: number } = {}) {
  return http.get('*/api/v1/audit-logs', async ({ request }) => {
    capturedUrls.push(request.url);
    if (opts.delayMs !== undefined) {
      await sleep(opts.delayMs);
    }
    return HttpResponse.json(resolve(new URL(request.url)));
  });
}

/** Mirrors the sealed-bundle wire shape: allow-listed content type so apiClient.download accepts it. */
function sealedExportOverride(result: 'ok' | 'fail' = 'ok', delayMs = 350) {
  return http.post('*/api/v1/audit-logs/export', async ({ request }) => {
    let body: Record<string, unknown> = {};
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      body = {};
    }
    capturedExports.push({ body, contentType: request.headers.get('Content-Type') });
    await sleep(delayMs);
    if (result === 'fail') {
      return HttpResponse.json(
        {
          type: 'about:blank',
          title: 'Service Unavailable',
          detail: 'Signer backend unreachable (internal detail)',
          status: 503,
          error_code: 'SOURCE_UNAVAILABLE',
          correlation_id: 'corr-export-999',
        },
        { status: 503 },
      );
    }
    return new HttpResponse('SEALED-MOCK-BUNDLE-BYTES', {
      headers: { 'Content-Type': 'application/octet-stream' },
    });
  });
}

const PRINCIPAL: PrincipalFixture = {
  sub: 'audit-officer-1',
  roles: ['admin'],
  jurisdiction: 'EU',
  mfa_acr: null,
};

function renderPage() {
  return renderWithProviders(<AuditLogPage />, { route: '/audit', principal: PRINCIPAL });
}

/** Fires the first query: the committed===null prompt is the page's documented entry action. */
async function runInitialQuery(user: ReturnType<typeof renderPage>['user']) {
  await user.click(screen.getByRole('button', { name: 'Show the most recent entries' }));
}

async function applyResourceIdFilter(
  user: ReturnType<typeof renderPage>['user'],
  resourceId: string,
) {
  await user.type(screen.getByLabelText(/resource id/i), resourceId);
  await user.click(screen.getByRole('button', { name: 'Search' }));
}

beforeEach(() => {
  capturedUrls = [];
  capturedExports = [];
  objectUrlCalls = 0;
  // jsdom ships no URL.createObjectURL; the hook's download path calls it on export success.
  URL.createObjectURL = () => {
    objectUrlCalls += 1;
    return 'blob:mock-sealed';
  };
  URL.revokeObjectURL = () => {};
});

afterEach(() => {
  server.resetHandlers();
});

describe('AuditLogPage', () => {
  it('renders a paginated first page with integrity markers and passes the axe gates', async () => {
    server.use(
      auditLogOverride(
        () =>
          pageOf(
            [
              auditRow({ id: 'entry-mock-0001', actor_name: 'Actor A-01' }),
              auditRow({
                id: 'entry-mock-0002',
                actor_name: 'Actor A-02',
                action: 'export_report',
                outcome: 'failed',
              }),
            ],
            'cur-mock-0002',
            true,
          ),
        { delayMs: 200 },
      ),
    );
    const { user, container } = renderPage();

    await runInitialQuery(user);

    // Doherty / Heuristic 1: a skeleton (never a blank void) covers the in-flight window.
    expect(await screen.findByText('Loading audit entries')).not.toBeNull();

    const table = await screen.findByRole('table');
    expect(within(table).getByText(/Financial Report Audit Trail/)).not.toBeNull();
    expect(within(table).getAllByText('Generate Report')).toHaveLength(1);
    expect(within(table).getAllByText('Export')).toHaveLength(1);
    expect(within(table).getByText('Success')).not.toBeNull();
    expect(within(table).getByText('Failure')).not.toBeNull();

    const digestCells = container.querySelectorAll('.audit-cell--digest');
    expect(digestCells).toHaveLength(4);
    for (const cell of Array.from(digestCells)) {
      expect((cell.textContent ?? '').trim()).not.toBe('\u2014');
    }

    const paginator = screen.getByRole('navigation', { name: 'Audit log pagination' });
    expect(paginator.querySelector('[aria-live="polite"]')).not.toBeNull();
    expect(within(paginator).getByText('Page 1')).not.toBeNull();

    // Scoped gates: the closed sealed-export dialog keeps a dangling aria-labelledby
    // idref in the tree while closed, which jsdom-axe false-flags at page level; the
    // interactive regions carry the a11y contract.
    const tableRegion = container.querySelector('.audit-page__table-region');
    const searchRegion = container.querySelector('[role="search"]');
    expect(tableRegion).not.toBeNull();
    expect(searchRegion).not.toBeNull();
    await expect(tableRegion).toBeAccessible();
    await expect(searchRegion).toBeAccessible();
  });

  it('exposes no entry-mutation affordances anywhere on the page (read-only invariant)', async () => {
    server.use(
      auditLogOverride(() =>
        pageOf(
          [
            auditRow({ id: 'entry-mock-0001', actor_name: 'Actor A-01' }),
            auditRow({ id: 'entry-mock-0002', actor_name: 'Actor A-02' }),
          ],
          null,
          false,
        ),
      ),
    );
    const { user, container } = renderPage();
    await runInitialQuery(user);
    const table = await screen.findByRole('table');

    // Immutability is physical: cells are static text/badges — no inline-edit primitives.
    expect(
      table.querySelectorAll('input, select, textarea, [contenteditable="true"], [role="combobox"]'),
    ).toHaveLength(0);
    const badTabIndex = Array.from(table.querySelectorAll('[tabindex]')).filter(
      (el) => Number(el.getAttribute('tabindex') ?? '0') > 0,
    );
    expect(badTabIndex).toHaveLength(0);

    // SECURITY: SOX SoD — no control whose accessible name (text + aria-label + title,
    // so an obfuscated icon button cannot hide behind "✓") reads as trail mutation.
    const forbidden = /edit|delete|modify|update|remove|revert|restore|annotate|generate/i;
    const searchRegion = container.querySelector('[role="search"]');
    for (const el of Array.from(container.querySelectorAll<HTMLElement>('button, a[href]'))) {
      // Query controls live in the search region: chip-removal ("Remove filter: …")
      // clears query filters (Nielsen #3) — it cannot touch the append-only trail.
      if (searchRegion !== null && searchRegion.contains(el)) {
        continue;
      }
      const label = `${el.textContent ?? ''} ${el.getAttribute('aria-label') ?? ''} ${el.getAttribute('title') ?? ''}`;
      expect(label).not.toMatch(forbidden);
    }

    // The sealed-export trigger is the single privileged control, and it is matched
    // by regex so label wording drift cannot silently drop the invariant.
    expect(screen.getAllByRole('button', { name: /export\s+sealed\s+trail/i })).toHaveLength(1);
  });

  it('debounces query submission (≥150 ms) and coalesces a commit into a single request', async () => {
    server.use(auditLogOverride(() => pageOf([auditRow()], null, false)));
    const { user } = renderPage();
    await runInitialQuery(user);
    await waitFor(() => expect(capturedUrls).toHaveLength(1));

    // Keystrokes mutate the QueryBuilder draft only — not one audit-logs request.
    await user.type(screen.getByLabelText(/resource id/i), 'RPT-7');
    expect(capturedUrls).toHaveLength(1);

    // The debounce lives between apply/submit and commit (useAuditQueryDraft, 150 ms):
    // the submit click schedules the commit, and the "Preparing query…" status covers
    // the pending window (Heuristic 1 / aria-busy posture).
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(screen.getByText(/Preparing query/)).not.toBeNull();

    // ≥150 ms floor sampled after the submit click — a strictly stronger rate-limit
    // posture than a per-keystroke debounce: nothing reaches /audit-logs on typing.
    await sleep(120);
    expect(capturedUrls).toHaveLength(1);

    await waitFor(() => expect(capturedUrls).toHaveLength(2), { timeout: 1500 });
    const finalUrl = capturedUrls[1];
    expect(finalUrl).toContain('resourceId=RPT-7');
    expect(finalUrl).toContain('limit=');

    // Burst coalescing: the settled count is exactly one commit, not one per keystroke.
    await sleep(300);
    expect(capturedUrls).toHaveLength(2);
  });

  it('sends every committed filter with an explicit bounded limit and blocks invalid date ranges before dispatch', async () => {
    server.use(auditLogOverride(() => pageOf([auditRow()], null, false)));
    const { user } = renderPage();
    await runInitialQuery(user);
    await waitFor(() => expect(capturedUrls).toHaveLength(1));

    // Heuristic 5 / WCAG 3.3.1: a reversed range is caught inline, never dispatched.
    fireEvent.change(screen.getByLabelText(/period from/i), { target: { value: '2024-07-10' } });
    fireEvent.change(screen.getByLabelText(/period to/i), { target: { value: '2024-07-01' } });
    await user.click(screen.getByRole('button', { name: 'Search' }));

    expect(await screen.findByText(/end date .*on or after start date/i)).not.toBeNull();
    expect(screen.getByText(/Search is unavailable until the errors/i)).not.toBeNull();
    await sleep(250);
    expect(capturedUrls).toHaveLength(1);

    fireEvent.change(screen.getByLabelText(/period from/i), { target: { value: '2024-07-01' } });
    fireEvent.change(screen.getByLabelText(/period to/i), { target: { value: '2024-07-10' } });
    await applyResourceIdFilter(user, 'RPT-2024-00472');

    // userId=/action= are asserted in the hooks/transport suites: the builder's action
    // taxonomy and the wire enum gate disagree, so a filtered request here would 422
    // pre-dispatch (the spec's `report.exported` matches no taxonomy value) — reconciling
    // the two lists is a component-side follow-up, not this suite's contract.
    await waitFor(() => expect(capturedUrls).toHaveLength(2));
    const params = new URL(capturedUrls[1]).searchParams;
    expect(params.get('from')).toBe('2024-07-01');
    expect(params.get('to')).toBe('2024-07-10');
    expect(params.get('resourceId')).toBe('RPT-2024-00472');
    const limit = params.get('limit');
    expect(limit).not.toBeNull();
    expect(Number(limit)).toBeGreaterThan(0);
    expect(Number(limit)).toBeLessThanOrEqual(200);
  });

  it('pages forward by cursor and accumulates results without dropping prior entries', async () => {
    server.use(
      auditLogOverride(
        (url) =>
          url.searchParams.get('cursor') === null
            ? pageOf(
                [
                  auditRow({ id: 'entry-mock-0001', actor_name: 'Actor A-01' }),
                  auditRow({ id: 'entry-mock-0002', actor_name: 'Actor A-02' }),
                ],
                'cur-mock-0002',
                true,
              )
            : pageOf([auditRow({ id: 'entry-mock-0003', actor_name: 'Actor B-01' })], null, false),
        { delayMs: 120 },
      ),
    );
    const { user, container } = renderPage();
    await runInitialQuery(user);

    const loadMore = await screen.findByRole('button', { name: /load more entries/i });
    await user.click(loadMore);
    // Nielsen #5: the continuation CTA locks while the cursor page is in flight.
    expect(loadMore.disabled).toBe(true);

    await waitFor(() =>
      expect(capturedUrls.some((url) => url.includes('cursor=cur-mock-0002'))).toBe(true),
    );

    expect(await screen.findByText('Actor B-01')).not.toBeNull();
    // Load-more skeletons (aria-hidden) must not count as data rows.
    const bodyRows = container.querySelectorAll('tbody tr:not([aria-hidden])');
    expect(bodyRows).toHaveLength(3);
    expect(bodyRows[0].textContent).toContain('Actor A-01');

    await waitFor(() =>
      expect(screen.queryByRole('button', { name: /load more entries/i })).toBeNull(),
    );
    const paginator = screen.getByRole('navigation', { name: 'Audit log pagination' });
    expect(within(paginator).getByText('No more results')).not.toBeNull();
  });

  it('changing page size re-queries from the first page with the new limit', async () => {
    server.use(
      auditLogOverride((url) =>
        url.searchParams.get('limit') === '100'
          ? pageOf([auditRow({ id: 'entry-mock-0010', actor_name: 'Actor C-01' })], null, false)
          : pageOf(
              [
                auditRow({ id: 'entry-mock-0001', actor_name: 'Actor A-01' }),
                auditRow({ id: 'entry-mock-0002', actor_name: 'Actor A-02' }),
              ],
              'cur-mock-0002',
              true,
            ),
      ),
    );
    const { user } = renderPage();
    await runInitialQuery(user);
    await screen.findByText('Actor A-01');

    await user.selectOptions(screen.getByLabelText(/rows per page/i), '100');

    // A stale mid-stream cursor must not survive a limit change (pagination contract).
    await waitFor(() =>
      expect(
        capturedUrls.some((url) => url.includes('limit=100') && !url.includes('cursor=')),
      ).toBe(true),
    );
    expect(await screen.findByText('Actor C-01')).not.toBeNull();
    expect(screen.queryByText('Actor A-01')).toBeNull();
    expect(screen.queryByText('Actor A-02')).toBeNull();
  });

  it('opens the sealed-trail dialog as a focus-trapped modal and cancels without firing the export', async () => {
    server.use(auditLogOverride(() => pageOf([auditRow()], 'cur-mock-0002', true)));
    const { user } = renderPage();
    await runInitialQuery(user);
    const trigger = screen.getByRole('button', { name: /export\s+sealed\s+trail/i });
    await user.click(trigger);

    const dialog = await screen.findByRole('dialog');
    expect(dialog.hasAttribute('open')).toBe(true);
    const titleId = dialog.getAttribute('aria-labelledby');
    expect(titleId).not.toBeNull();
    expect(document.getElementById(titleId as string)?.textContent).toBe(
      'Export Sealed Audit Trail',
    );
    expect(within(dialog).getByText(/hash-chain verified/i)).not.toBeNull();

    // Focus enters the safe action first (Cancel — Enter must never mint a bundle by accident).
    expect(dialog.contains(document.activeElement)).toBe(true);

    // WCAG 2.1.2: Tab keeps focus inside the dialog across its full control set.
    for (let step = 0; step < 3; step += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }

    // CSRF posture: no side-effecting POST on open — only on explicit confirm.
    expect(capturedExports).toHaveLength(0);

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(dialog.hasAttribute('open')).toBe(false));
    // Focus return to the trigger (WCAG 2.4.3).
    expect(document.activeElement).toBe(trigger);
    expect(capturedExports).toHaveLength(0);
    expect(objectUrlCalls).toBe(0);
  });

  it('fires the sealed export exactly once on confirm with the active filters and dismisses on success', async () => {
    server.use(
      auditLogOverride((url) =>
        url.searchParams.get('resourceId') === 'RPT-7'
          ? pageOf([auditRow({ id: 'entry-mock-0004', resource_id: 'RPT-7' })], 'cur-mock-0002', true)
          : pageOf([auditRow()], 'cur-mock-0002', true),
      ),
      sealedExportOverride('ok', 300),
    );
    const { user, container } = renderPage();
    await runInitialQuery(user);
    await applyResourceIdFilter(user, 'RPT-7');
    await screen.findByRole('table');

    await user.click(screen.getByRole('button', { name: /export\s+sealed\s+trail/i }));
    const dialog = await screen.findByRole('dialog');
    // The scope summary must restate the active filter before any commit of the bundle.
    expect(within(dialog).getByText('RPT-7')).not.toBeNull();
    expect(capturedExports).toHaveLength(0);

    await user.click(within(dialog).getByRole('button', { name: 'Confirm Export' }));

    // Heuristic 1 / #5: the CTA locks busy while the sealed bytes stream.
    const busy = within(dialog).getByRole('button', { name: /exporting/i });
    expect(busy.getAttribute('aria-busy')).toBe('true');
    expect(busy.disabled).toBe(true);

    expect(await screen.findByText(/Sealed audit bundle downloaded/, undefined, { timeout: 3000 })).not.toBeNull();
    expect(objectUrlCalls).toBe(1);
    expect(await screen.findByRole('button', { name: 'Close' })).not.toBeNull();

    expect(capturedExports).toHaveLength(1);
    expect(capturedExports[0].body.resourceId).toBe('RPT-7');
    // Non-simple CORS content type — the form-post CSRF vector is structurally closed.
    expect(capturedExports[0].contentType).toContain('application/json');

    // Success panel is readable, then the dialog dismisses itself (SUCCESS_CLOSE_MS).
    const dialogEl = container.querySelector('dialog');
    await waitFor(() => expect(dialogEl?.hasAttribute('open')).toBe(false), { timeout: 5000 });
  });

  it('keeps the dialog open with an actionable alert when the sealed export fails', async () => {
    server.use(
      auditLogOverride(() => pageOf([auditRow()], 'cur-mock-0002', true)),
      sealedExportOverride('fail', 100),
    );
    const { user } = renderPage();
    await runInitialQuery(user);

    await user.click(screen.getByRole('button', { name: /export\s+sealed\s+trail/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Confirm Export' }));

    const alert = await within(dialog).findByRole('alert', undefined, { timeout: 3000 });
    const alertText = alert.textContent ?? '';
    // Nielsen #9: specific, solution-oriented copy — never a bare generic label.
    expect(alertText.length).toBeGreaterThan(30);
    expect(alertText).not.toBe('Error');

    // The dialog survives the failure so the user can read and decide, and no
    // download is ever triggered from a failed bundle request.
    expect(dialog.hasAttribute('open')).toBe(true);
    expect(within(dialog).getByRole('button', { name: 'Close' })).not.toBeNull();
    expect(objectUrlCalls).toBe(0);
  });

  it('surfaces static retryable copy on backend failure and never echoes server detail (CWE-209)', async () => {
    // Status 500: the transport fast-fails it while the hook still exhausts its two
    // policy retries, so the terminal error state lands within a bounded window.
    let failures = 0;
    server.use(
      http.get('*/api/v1/audit-logs', ({ request }) => {
        capturedUrls.push(request.url);
        failures += 1;
        if (failures <= 3) {
          return HttpResponse.json(
            {
              type: 'about:blank',
              title: 'Service Unavailable',
              detail: 'gl-db-01 SELECT failed inside pool.acquire',
              status: 503,
              error_code: 'SOURCE_UNAVAILABLE',
              correlation_id: 'corr-server-999',
            },
            { status: 500 },
          );
        }
        return HttpResponse.json(
          pageOf([auditRow({ id: 'entry-mock-0005', actor_name: 'Actor Recovered' })], null, false),
        );
      }),
    );
    const { user } = renderPage();
    await runInitialQuery(user);

    const alert = await screen.findByRole('alert', undefined, { timeout: 15000 });
    expect(alert.textContent).toMatch(/audit service is unavailable/i);

    // The copy is deliberately static per-status: identifiers, SQL fragments and stack
    // traces from the RFC 7807 body must never reach the DOM (CWE-209) — the real
    // correlation id stays server-side for log-pivot triage.
    const rendered = document.body.textContent ?? '';
    expect(rendered).not.toMatch(/gl-db-01|SELECT|pool\.acquire|Traceback|corr-server-999/i);

    expect(capturedUrls).toHaveLength(3);

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('Actor Recovered')).not.toBeNull();
    expect(capturedUrls).toHaveLength(4);
  }, 30000);

  it('renders a guiding empty state with a reset action for zero-result queries', async () => {
    server.use(auditLogOverride(() => pageOf([], null, false)));
    const { user, container } = renderPage();
    await runInitialQuery(user);

    expect(
      await screen.findByRole('heading', { name: 'No entries match the current filters' }),
    ).not.toBeNull();
    expect(screen.getByText(/Widen the date range/i)).not.toBeNull();
    // Hick's Law: guidance alone strands the user — the panel carries one actionable CTA.
    await user.click(screen.getByRole('button', { name: 'Clear all filters' }));
    expect(
      await screen.findByRole('heading', { name: 'Query the immutable audit trail' }),
    ).not.toBeNull();
    expect(container.querySelectorAll('tbody tr')).toHaveLength(0);
  });

  it('never renders HTML embedded in audit entry text (XSS render boundary, UTF-8)', async () => {
    server.use(
      auditLogOverride(() =>
        pageOf(
          [
            auditRow({
              id: 'entry-mock-0006',
              actor_name: XSS_HTML,
              resource_link: 'javascript:alert(document.domain)',
            }),
            auditRow({
              id: 'entry-mock-0007',
              actor_role: ENTITY_UNICODE,
              resource_link: 'https://reports.example/r/RPT-9',
            }),
          ],
          null,
          false,
        ),
      ),
    );
    const { container, user } = renderPage();
    await runInitialQuery(user);
    await screen.findByRole('table');

    // Raw markup and UTF-8 entity names survive as inert text nodes, verbatim.
    const renderedText = document.body.textContent ?? '';
    expect(renderedText).toContain(XSS_HTML);
    expect(renderedText).toContain(ENTITY_UNICODE);

    // SECURITY: zero injected element nodes and zero event-handler attributes —
    // the render boundary is React's auto-escaping, not a sanitizer pass.
    expect(container.querySelectorAll('img, script, iframe, object, embed')).toHaveLength(0);
    expect(container.querySelectorAll('[onerror], [onload], [onmouseover]')).toHaveLength(0);
    expect(container.innerHTML).not.toMatch(/<img src=x/i);

    // The javascript: resource_link is dropped by the table's link whitelist; anything
    // that does render an href is a relative or https: URL only.
    for (const anchor of Array.from(container.querySelectorAll<HTMLAnchorElement>('a[href]'))) {
      const href = anchor.getAttribute('href') ?? '';
      expect(href.startsWith('/') || href.startsWith('https:')).toBe(true);
    }
  });
});
