/**
 * Client-side routing surface: lazy-loaded, role-guarded routes for all five
 * personas plus the auth/edge screens (Tech Spec §6.3, Module G).
 *
 * Two properties are load-bearing for the rest of the app:
 *
 * 1. CODE SPLITTING. Every page module arrives via `React.lazy`, so a persona's
 *    bundle contains only the chunks its own routes can reach — a Viewer
 *    entering `/dashboard` never downloads the wizard, virtualized grids, or
 *    approval-diff code (§6.7 FCP protection). Charting stays lazy deeper
 *    still (ChartPanel), never at this level.
 *
 * 2. GUARD ORDERING. `RequireRole` wraps the Suspense boundary rather than
 *    sitting inside it: while the session boots, the guard's own page-shaped
 *    skeleton is the first frame, and on a pass the guard emits zero DOM so
 *    the page's layout tracks are untouched. Denials render in place via
 *    ForbiddenPage — no navigate, so no history entry a Back press re-triggers.
 *
 * Route `id`s are dot-delimited mirrors of the URL path and are the single
 * source of truth for breadcrumb derivation — no parallel label map. They
 * carry no role arrays or endpoint names, so breadcrumb metadata is safe to
 * surface in the DOM.
 *
 * @security ROUTE GUARDS ARE UX-ONLY ACCESS CONTROL. ALL DATA-ENDPOINT
 * AUTHORIZATION IS ENFORCED SERVER-SIDE (Tech Spec §5.2). NEVER REMOVE
 * RequireRole WITHOUT VERIFYING BACKEND SCOPE COVERAGE. (CWE-668)
 *
 * Corollaries honored by this file specifically:
 * - It reads no `location.search` / `location.state` and calls no `navigate`,
 *   so it cannot open-redirect (CWE-601). Return-path and redirect-context
 *   validation live in RequireRole and RedirectContextReplay, which apply the
 *   same-origin allowlist.
 * - It renders no route params. `:reportId` / `:templateId` stay single-segment
 *   opaque ids and reach the DOM only through the page components' JSX text
 *   nodes (§6.10: no financial data in URLs; CWE-79).
 * - It performs no fetch/XHR and never reads raw JWT claims — role evaluation
 *   flows exclusively through RequireRole → auth store.
 * - Nothing from the route table (paths, role arrays) is logged; the error
 *   boundary logs error objects/classes only, and its fallback renders static
 *   copy, since chunk-load messages can carry asset paths.
 * - No route triggers a state mutation on GET/mount; mutations originate as
 *   Bearer-authenticated calls inside page components with component-generated
 *   idempotency keys (CSRF: SameSite=Strict + Authorization header).
 */

import { Component, lazy, Suspense } from 'react';
import type {
  ComponentType,
  CSSProperties,
  ErrorInfo,
  LazyExoticComponent,
  ReactElement,
  ReactNode,
} from 'react';
import { BrowserRouter, Link, Navigate, Outlet, useRoutes } from 'react-router-dom';
import type { RouteObject } from 'react-router-dom';

import { RedirectContextReplay } from '../auth/RedirectContextReplay';
import { RequireRole } from '../auth/RequireRole';
import type { Role } from '../types/auth';

// "Any authenticated principal": RequireRole denies an empty role array, so the
// set is spelled out in full rather than left implicit.
const ANY_AUTHENTICATED: Role[] = ['viewer', 'generator', 'approver', 'admin'];
const APPROVAL_ROLES: Role[] = ['approver', 'admin'];
const ADMIN_ROLES: Role[] = ['admin'];

interface PageModule {
  default?: ComponentType;
  [exportName: string]: unknown;
}

/**
 * Wraps a page module loader so a named-only export still satisfies
 * `React.lazy`, and fails loudly (caught by the route error boundary) if
 * neither the default nor the named page symbol resolves.
 */
function lazyPage(
  loader: () => Promise<PageModule>,
  exportName: string,
): LazyExoticComponent<ComponentType> {
  return lazy(async () => {
    const mod = await loader();
    const Page = (mod.default ?? mod[exportName]) as ComponentType | undefined;
    if (!Page) {
      throw new Error(`Route component "${exportName}" failed to resolve.`);
    }
    return { default: Page };
  });
}

const LoginPage = lazyPage(() => import('../pages/LoginPage'), 'LoginPage');
const SessionExpiredPage = lazyPage(() => import('../pages/SessionExpiredPage'), 'SessionExpiredPage');
const ForbiddenPage = lazyPage(() => import('../pages/ForbiddenPage'), 'ForbiddenPage');
const NotFoundPage = lazyPage(() => import('../pages/NotFoundPage'), 'NotFoundPage');
const ExecutiveDashboardPage = lazyPage(
  () => import('../features/dashboard/ExecutiveDashboardPage'),
  'ExecutiveDashboardPage',
);
const ReportWizardPage = lazyPage(
  () => import('../features/report-config/ReportWizardPage'),
  'ReportWizardPage',
);
const ReportViewerPage = lazyPage(
  () => import('../features/report-viewer/ReportViewerPage'),
  'ReportViewerPage',
);
const ReportHistoryPage = lazyPage(
  () => import('../features/report-history/ReportHistoryPage'),
  'ReportHistoryPage',
);
const TemplateGalleryPage = lazyPage(
  () => import('../features/templates/TemplateGalleryPage'),
  'TemplateGalleryPage',
);
const TemplateEditorPage = lazyPage(
  () => import('../features/templates/TemplateEditorPage'),
  'TemplateEditorPage',
);
const ApprovalQueuePage = lazyPage(
  () => import('../features/approval/ApprovalQueuePage'),
  'ApprovalQueuePage',
);
const ApprovalDetailPage = lazyPage(
  () => import('../features/approval/ApprovalDetailPage'),
  'ApprovalDetailPage',
);
const AdminLayout = lazyPage(() => import('../features/admin/AdminLayout'), 'AdminLayout');
const AuditLogPage = lazyPage(() => import('../features/audit/AuditLogPage'), 'AuditLogPage');

// Same 400px floor as RequireRole's boot skeleton: the chunk-swap stays a plain
// DOM replacement inside a reserved box, so lazy loading contributes ~0 to CLS.
const FALLBACK_WRAPPER_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  contain: 'layout',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4)',
  minHeight: 400,
  padding: 'var(--space-8)',
  width: '100%',
};

const FALLBACK_BAR_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F3F4F6)',
  borderRadius: 'var(--radius-md, 8px)',
};

const VISUALLY_HIDDEN_STYLE: CSSProperties = {
  border: 0,
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: 1,
  overflow: 'hidden',
  padding: 0,
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: 1,
};

/**
 * Suspense fallback for a lazy chunk: static, dimension-reserving bars with an
 * assistive-tech label. No route-derived value reaches the DOM and no inline
 * size depends on any parameter, so the fallback is inert by construction.
 */
function RouteFallback(): ReactElement {
  return (
    <div aria-busy="true" role="status" style={FALLBACK_WRAPPER_STYLE}>
      <span style={VISUALLY_HIDDEN_STYLE}>Loading this page</span>
      <div style={{ ...FALLBACK_BAR_STYLE, height: 32, width: '45%' }} />
      <div style={{ ...FALLBACK_BAR_STYLE, height: 16, width: '100%' }} />
      <div style={{ ...FALLBACK_BAR_STYLE, height: 16, width: '70%' }} />
    </div>
  );
}

interface RouteErrorBoundaryProps {
  children: ReactNode;
}

interface RouteErrorBoundaryState {
  failed: boolean;
}

const ERROR_PAGE_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  fontFamily: 'var(--font-sans)',
  padding: 'var(--space-6)',
};

const ERROR_CARD_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxShadow: 'var(--shadow-sm)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
  marginInline: 'auto',
  maxWidth: 640,
  padding: 'var(--space-12) var(--space-8)',
  width: '100%',
};

const ERROR_HEADING_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-3xl)',
  fontWeight: 'var(--font-bold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const ERROR_BODY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-base)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length, 65ch)',
};

const ERROR_ACTIONS_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
};

const ERROR_PRIMARY_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-primary)',
  border: 'none',
  borderRadius: 'var(--radius-md)',
  color: '#FFFFFF',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-semibold)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-2) var(--space-6)',
  textDecoration: 'none',
  transition: 'background-color var(--transition-fast)',
};

const ERROR_SECONDARY_STYLE: CSSProperties = {
  ...ERROR_PRIMARY_STYLE,
  background: 'transparent',
  border: '1px solid var(--color-border)',
  color: 'var(--color-ink)',
  fontWeight: 'var(--font-medium)',
  textDecoration: 'none',
};

/**
 * Last boundary under the router: catches a rejected lazy-chunk import (failed
 * deploy, offline flake) before it unwires the whole app shell. Copy is static
 * — `error.message` never reaches the DOM, because chunk-load messages embed
 * asset paths. Recovery is one reload, which re-fetches the manifest.
 */
class RouteErrorBoundary extends Component<RouteErrorBoundaryProps, RouteErrorBoundaryState> {
  override state: RouteErrorBoundaryState = { failed: false };

  static getDerivedStateFromError(): RouteErrorBoundaryState {
    return { failed: true };
  }

  override componentDidCatch(error: Error, _info: ErrorInfo): void {
    console.error('RouteErrorBoundary: route render failed.', error.constructor.name, error);
  }

  override render(): ReactNode {
    if (!this.state.failed) return this.props.children;

    return (
      <main style={ERROR_PAGE_STYLE}>
        <section aria-labelledby="route-error-title" style={ERROR_CARD_STYLE}>
          <h1 id="route-error-title" tabIndex={-1} style={ERROR_HEADING_STYLE}>
            This page failed to load
          </h1>
          <p style={ERROR_BODY_STYLE}>
            We couldn&rsquo;t load this screen&rsquo;s latest version. This is usually a connection
            hiccup or a just-published update &mdash; nothing in your reports or drafts was changed.
          </p>
          <div style={ERROR_ACTIONS_STYLE}>
            <button
              onClick={() => window.location.reload()}
              style={ERROR_PRIMARY_STYLE}
              type="button"
            >
              Try again
            </button>
            <Link style={ERROR_SECONDARY_STYLE} to="/dashboard">
              Go to dashboard
            </Link>
          </div>
        </section>
      </main>
    );
  }
}

/** Suspense wrapper for a lazy route element. */
function Suspended({ children }: { children: ReactNode }): ReactElement {
  return <Suspense fallback={<RouteFallback />}>{children}</Suspense>;
}

/**
 * Parent element for the authenticated subtree. `RedirectContextReplay` renders
 * null (it is a replay bridge, not a view), so it needs a sibling `Outlet` to
 * be a legal layout element: on the unauthenticated→authenticated edge it
 * returns the user to the interrupted view with draft parameters intact (§7
 * navigation-context preservation), replays once, and renders nothing itself.
 */
function AuthenticatedShell(): ReactElement {
  return (
    <>
      <RedirectContextReplay />
      <Outlet />
    </>
  );
}

/** Guard + lazy-page composition: the guard's boot skeleton precedes the chunk fetch. */
function Guarded({ roles, children }: { roles: Role[]; children: ReactNode }): ReactElement {
  return (
    <RequireRole roles={roles}>
      <Suspended>{children}</Suspended>
    </RequireRole>
  );
}

/**
 * Route table. Unguarded auth/edge routes are declared first, then the shared
 * authenticated parent, then the catch-all — matching evaluation order
 * explicitly even though React Router ranks static segments over dynamic ones.
 */
export const routes: RouteObject[] = [
  // --- Unauthenticated / edge screens -------------------------------------
  {
    id: 'login',
    path: '/login',
    element: (
      <Suspended>
        <LoginPage />
      </Suspended>
    ),
  },
  {
    id: 'session.expired',
    path: '/session-expired',
    element: (
      <Suspended>
        <SessionExpiredPage />
      </Suspended>
    ),
  },
  // RequireRole denies in place; this standalone path serves bookmarked or
  // externally linked 403s, and renders its own generic missing-capability copy.
  {
    id: 'forbidden',
    path: '/403',
    element: (
      <Suspended>
        <ForbiddenPage />
      </Suspended>
    ),
  },

  // --- Authenticated, role-gated ------------------------------------------
  {
    path: '/',
    element: <AuthenticatedShell />,
    children: [
      { index: true, element: <Navigate replace to="/dashboard" /> },
      {
        id: 'dashboard',
        path: 'dashboard',
        element: (
          <Guarded roles={['viewer', 'approver', 'admin']}>
            <ExecutiveDashboardPage />
          </Guarded>
        ),
      },
      {
        id: 'generate',
        path: 'generate',
        element: (
          <Guarded roles={['generator', 'approver', 'admin']}>
            <ReportWizardPage />
          </Guarded>
        ),
      },
      // Single-segment opaque id: no financial meaning in the URL or history.
      {
        id: 'report.view',
        path: 'reports/:reportId',
        element: (
          <Guarded roles={ANY_AUTHENTICATED}>
            <ReportViewerPage />
          </Guarded>
        ),
      },
      {
        id: 'history',
        path: 'history',
        element: (
          <Guarded roles={ANY_AUTHENTICATED}>
            <ReportHistoryPage />
          </Guarded>
        ),
      },
      {
        id: 'templates.gallery',
        path: 'templates',
        element: (
          <Guarded roles={ANY_AUTHENTICATED}>
            <TemplateGalleryPage />
          </Guarded>
        ),
      },
      {
        id: 'templates.edit',
        path: 'templates/:templateId/edit',
        element: (
          <Guarded roles={APPROVAL_ROLES}>
            <TemplateEditorPage />
          </Guarded>
        ),
      },
      {
        id: 'approval.queue',
        path: 'approval',
        element: (
          <Guarded roles={APPROVAL_ROLES}>
            <ApprovalQueuePage />
          </Guarded>
        ),
      },
      {
        id: 'approval.detail',
        path: 'approval/:reportId',
        element: (
          <Guarded roles={APPROVAL_ROLES}>
            <ApprovalDetailPage />
          </Guarded>
        ),
      },
      {
        id: 'admin',
        path: 'admin',
        // AdminLayout owns its own sidebar and the children below it
        // (users, restrictions, configuration, fiscal-calendars, data-sources,
        // health, logs), so they resolve inside that module's imports; the
        // index redirect lands on Users without an empty-state frame.
        element: (
          <RequireRole roles={ADMIN_ROLES}>
            <Suspended>
              <AdminLayout />
            </Suspended>
          </RequireRole>
        ),
        children: [{ index: true, element: <Navigate replace to="users" /> }],
      },
      // Compliance-officer scoping is enforced server-side; the client role
      // union has no 'compliance' member, so the console is admin-gated here.
      {
        id: 'audit',
        path: 'audit',
        element: (
          <Guarded roles={ADMIN_ROLES}>
            <AuditLogPage />
          </Guarded>
        ),
      },
    ],
  },

  // --- Catch-all ----------------------------------------------------------
  {
    id: 'not.found',
    path: '*',
    element: (
      <Suspended>
        <NotFoundPage />
      </Suspended>
    ),
  },
];

/** Declared inside the router context: `useRoutes` needs the location provider. */
function RoutedRoutes(): ReactElement | null {
  return <RouteErrorBoundary>{useRoutes(routes)}</RouteErrorBoundary>;
}

/**
 * Application router: one BrowserRouter around the guarded route table.
 * `v7_startTransition` keeps a slow lazy-chunk fetch from blocking the paint of
 * the surrounding chrome — the previous view stays committed until the next one
 * is ready, which is the Doherty's-Law contract for route changes. That flag is
 * also the entire route-transition visual behavior: no route-change animation is
 * layered on here.
 */
export function AppRouter(): ReactElement {
  return (
    <BrowserRouter future={{ v7_startTransition: true }}>
      <RoutedRoutes />
    </BrowserRouter>
  );
}

export default AppRouter;
