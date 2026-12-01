/**
 * Shared render harness: mounts component/route suites under the production
 * provider topology (QueryClient -> AuthProvider -> Router). ToastHost and the
 * global error boundary are intentionally omitted — toast animations make
 * status/visual assertions flaky, and a thrown render error must fail the
 * suite loudly instead of rendering fallback UI. No React.StrictMode either:
 * its double-render would fire QueryClient effects and store subscriptions
 * twice, producing duplicate MSW requests.
 *
 * Every call runs reset -> seed -> hydrate -> render synchronously with a
 * fresh QueryClient, so no cache, session, or draft state leaks between tests.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, type RenderResult } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom';

import {
  resetAllStoresForTests,
  useReportParametersStore,
  useSessionStore,
} from '@/app/store';
import { AuthProvider } from '@/auth/AuthProvider';
import { XSS_HTML, server } from '@/test/mocks';
import type { AuthPrincipal } from '@/types/auth';
import type { GenerateRequest } from '@/types/report';

// One import site for consumers: MSW `server`, `mock*` factories and fixtures
// come through the harness alongside the render helpers.
export * from '@/test/mocks';

// Fixture-hygiene guard: OIDC `sub` values are opaque identifiers; an
// email-shaped sub means a real-PII fixture leaked into a test.
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * XSS/SQLi-shaped synthetic claims (framework escaping must render these as
 * inert text). Synthetic only — never real PII.
 */
export const MALICIOUS_PRINCIPAL: AuthPrincipal = {
  sub: XSS_HTML,
  roles: ['viewer'],
  jurisdiction: 'US',
  mfa_acr: null,
};

// Same function reference as the store-barrel reset (one implementation
// shared by render and non-render suites such as client.test.ts).
export const resetAllStores = resetAllStoresForTests;

export interface RenderWithProvidersOptions {
  /**
   * Path seeded into MemoryRouter; defaults to '/' — never '', which React
   * Router matches as a wildcard and would bypass route-level guards.
   */
  route?: string;
  /**
   * Explicit `null` clears the session via `seedSession(null)` (logged-out
   * code path); omitting the key leaves the post-reset store untouched
   * (never-logged-in path). Both observe `isAuthenticated === false`.
   */
  principal?: AuthPrincipal | null;
  /**
   * Report-parameter draft hydrated into the parameters slice before render
   * (session-timeout recovery: SessionExpiredPage / RedirectContextReplay).
   */
  page?: GenerateRequest;
}

/**
 * Seed the session slice with a synthetic principal; `null` yields the
 * explicit unauthenticated state. Writes decoded claims only — never a token
 * string, keeping store snapshots free of credential-shaped data.
 */
export function seedSession(principal: AuthPrincipal | null): void {
  const session = useSessionStore.getState();
  if (principal === null) {
    session.clear();
    return;
  }
  if (EMAIL_SHAPE.test(principal.sub)) {
    throw new Error(
      '[test] seedSession: principal.sub must be a synthetic opaque id, never an email address',
    );
  }
  session.setPrincipal(principal);
  session.setMfaAcr(principal.mfa_acr ?? null);
}

export interface RenderResultWithProviders extends RenderResult {
  user: UserEvent;
  server: typeof server;
}

/**
 * Render `ui` under the production provider stack with per-test determinism:
 * all stores reset, optional principal/draft seeded, fresh QueryClient
 * (retry/gcTime/staleTime zeroed, focus-refetch off), MemoryRouter at `route`.
 */
export function renderWithProviders(
  ui: ReactElement,
  opts: RenderWithProvidersOptions = {},
): RenderResultWithProviders {
  // Order is load-bearing: reset -> seed -> hydrate -> render, so the first
  // committed render observes clean, fully-hydrated state.
  resetAllStores();
  if ('principal' in opts) seedSession(opts.principal ?? null);
  if (opts.page !== undefined) useReportParametersStore.getState().setParams(opts.page);

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0, staleTime: 0, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  });

  const renderResult = render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <MemoryRouter initialEntries={[opts.route ?? '/']}>
          {ui}
          {/* polite live region: WCAG 4.1.3 assertion surface for toast/aria-live
              announcements that would otherwise ride the omitted ToastHost. */}
          <div aria-live="polite" role="status" data-testid="live-region" />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );

  // user-event v14 resolves document/window from globals and RTL mounts into
  // the same document, so setup() after render dispatches real pointer/keyboard
  // events through the mounted DOM (v14 has no container option).
  const user = userEvent.setup();

  return { ...renderResult, user, server };
}
