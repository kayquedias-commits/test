/**
 * Composition root — the persistent chrome every persona's page renders inside.
 *
 * Owns the router context (AuthProvider's `useNavigate` and AppShell's `Link`
 * and route-derived breadcrumbs all sit above `<main>`, so the router has to be
 * the outermost context here), the auth context, the fault-isolated route
 * outlet, and the single global toast host. The inner boundary wraps only the
 * content region: a crashing chart page or admin grid replaces the canvas and
 * never unmounts the nav, breadcrumbs, or notifications, leaving the user an
 * escape path and their session intact.
 *
 * @security Presentation shell only — no data fetching, no store writes, and no
 * credential material anywhere in the render path. The Suspense fallback is
 * static markup carrying no user-, role- or entity-derived text, so a slow
 * lazy-chunk fetch cannot leak context while a role bundle loads. Styling is
 * class-based via a co-located `<style>` block (same mechanism AppShell uses),
 * so no inline-style sink is introduced and no `dangerouslySetInnerHTML`,
 * `innerHTML` or DOM manipulation exists in this tree. Any future network-client
 * provider must be mounted *inside* AuthProvider so every request inherits the
 * bearer token and anti-CSRF configuration.
 */

import { Suspense } from 'react';
import type { ReactElement } from 'react';
import { BrowserRouter, useLocation } from 'react-router-dom';

import AppRouter from './app/router';
import AuthProvider from './auth/AuthProvider';
import AppShell from './components/layout/AppShell';
import ErrorBoundary from './components/ui/ErrorBoundary';
import ToastHost from './features/notifications/ToastHost';

const PAGE_SKELETON_CSS = `
.app-page-skeleton {
  display: flex;
  flex-direction: column;
  gap: var(--space-6, 24px);
  min-height: 400px;
  padding: var(--space-2, 8px) 0;
  width: 100%;
}

.app-page-skeleton__block {
  background-color: var(--color-skeleton, #e2e8f0);
  border-radius: var(--radius-sm, 4px);
}

.app-page-skeleton__block--title {
  height: 32px;
  width: 45%;
}

.app-page-skeleton__block--subtitle {
  height: 16px;
  width: 60%;
}

.app-page-skeleton__block--body {
  height: 160px;
  width: 100%;
}

.app-page-skeleton__block--row {
  height: 44px;
  width: 80%;
}

/* Read by assistive tech in place of the placeholder shapes, which are decorative. */
.app-page-skeleton__label {
  border: 0;
  clip-path: inset(50%);
  height: 1px;
  overflow: hidden;
  position: absolute;
  white-space: nowrap;
  width: 1px;
}

@media (prefers-reduced-motion: reduce) {
  .app-page-skeleton__block {
    animation: none;
  }
}
`;

/**
 * Reserved-dimension stand-in for a lazy role bundle. Static markup only, with
 * fixed block heights approximating the post-load heading/body/table pattern, so
 * the fallback resolves in the same paint that starts the chunk fetch (Doherty)
 * and the swap to real content cannot shift the layout (CLS ≤ 0.1).
 */
function PageSuspenseFallback(): ReactElement {
  return (
    <>
      <style>{PAGE_SKELETON_CSS}</style>
      <div aria-busy="true" aria-live="polite" className="app-page-skeleton" role="status">
        <span className="app-page-skeleton__label">Loading content</span>
        <span aria-hidden="true" className="app-page-skeleton__block app-page-skeleton__block--title" />
        <span aria-hidden="true" className="app-page-skeleton__block app-page-skeleton__block--subtitle" />
        <span aria-hidden="true" className="app-page-skeleton__block app-page-skeleton__block--body" />
        <span aria-hidden="true" className="app-page-skeleton__block app-page-skeleton__block--row" />
        <span aria-hidden="true" className="app-page-skeleton__block app-page-skeleton__block--row" />
      </div>
    </>
  );
}

/**
 * Route outlet, rendered inside the router context so the location is readable.
 * `resetKey` on pathname+search scopes error state to one location: "Try again"
 * remounts the same route with its query parameters intact, while navigating
 * somewhere else hands the boundary a fresh slate instead of a stale fallback.
 */
function RoutedContent(): ReactElement {
  const { pathname, search } = useLocation();

  return (
    <ErrorBoundary label="content" resetKey={`${pathname}${search}`} scope="app">
      <Suspense fallback={<PageSuspenseFallback />}>
        <AppRouter />
      </Suspense>
    </ErrorBoundary>
  );
}

/**
 * Auth context + shell + route outlet + toast host. Mounted by `main.tsx` below
 * `QueryClientProvider` and the root boundary. `ToastHost` is a sibling of the
 * content boundary, not a descendant, so boundary-recovery and session-expiry
 * notifications always render regardless of which module crashed. `aside` stays
 * null at shell level so no annotation track is reserved until a page needs one.
 */
export function App(): ReactElement {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppShell aside={null}>
          <RoutedContent />
          <ToastHost />
        </AppShell>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
