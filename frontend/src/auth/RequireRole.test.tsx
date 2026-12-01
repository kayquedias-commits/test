/**
 * RequireRole / useHasPermission — role-gate acceptance suite.
 *
 * The guard shapes visibility only; the backend stays the sole authorization
 * authority (Tech Spec §5.2). The contracts pinned here are therefore the
 * visible ones: permitted → children with zero wrapper DOM; denied →
 * ForbiddenPage naming the required role, with zero privileged affordances
 * anywhere in the document; anonymous → /login carrying a path-only return path.
 *
 * `AuthProvider` is replaced by a claims stub (see the module mock below).
 * `RequireRole` reads exactly four fields off `useAuth()`, while the real
 * provider derives `isAuthenticated` from the module-scoped tokenStore and
 * latches boot once per page life — under the harness (which seeds the Zustand
 * session slice but no token) that would pin every render to a boot skeleton or
 * an anonymous redirect regardless of the seeded fixture. Session boot, token
 * restore and the step-up exchange belong to AuthProvider's own suite. The
 * harness still seeds the store with the same fixture, so store and stub never
 * disagree.
 *
 * Assertions avoid `await waitFor` for any permission decision: the guard is a
 * synchronous in-memory claim evaluation, so a settled-wait here would mask an
 * async guard. `waitFor` appears only where a component defers focus to the
 * next animation frame or settles a committed router navigation.
 */

import { screen, waitFor, within } from '@testing-library/react';
import type { ReactElement, ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { RequireRole, useHasPermission } from './RequireRole';
import { ROLE_LABELS, ROLE_PERMISSIONS, can } from './permissions';
import type { Action, Resource } from './permissions';
import { MALICIOUS_PRINCIPAL, renderWithProviders } from '../test/renderWithProviders';

type CanonicalRole = keyof typeof ROLE_LABELS;
type FixturePrincipal = typeof MALICIOUS_PRINCIPAL;

// Expected declaration order of the label/permission maps: the additive tier
// ladder (viewer ⊂ generator ⊂ approver ⊂ admin). Asserting both the order and
// each adjacent pair keeps the documented hierarchy from silently re-ordering.
const TIER_ORDER: readonly CanonicalRole[] = ['viewer', 'generator', 'approver', 'admin'];
const TIER_PAIRS: readonly [CanonicalRole, CanonicalRole][] = [
  ['viewer', 'generator'],
  ['generator', 'approver'],
  ['approver', 'admin'],
];
const CANONICAL_ROLES: CanonicalRole[] = Object.keys(ROLE_LABELS) as CanonicalRole[];

// Keyed `action:resource` pairs from permissions.ts's own vocabulary. Audit
// viewing is `view` on the `audit_log` resource — `view_audit` is the API-facing
// union in types/auth.ts, not this module's.
const PROBES: ReadonlyArray<readonly [Action, Resource]> = [
  ['generate', 'report'],
  ['approve', 'report'],
  ['manage_users', 'user'],
  ['view', 'audit_log'],
];

const PROTECTED_COPY = 'Protected Generator Content';

// Mock-local convention: a non-null `mfa_acr` satisfies the guard's
// `requiresMfaStepUp` flag. The server-issued constant lives in oidc.ts, which
// this suite does not import — the stub owns the comparison.
const STEP_UP_ACR = 'step-up-mock-acr';

// A well-formed access token must never surface in rendered text, attributes or
// the router location (Tech Spec §5.1: the token stays in tokenStore/apiClient).
const JWT_SHAPED = /eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/;

const authStub = vi.hoisted(() => ({ value: null as unknown }));

// React is resolved dynamically rather than through JSX here: a `vi.mock`
// factory runs mid-graph-evaluation, before this module's own hoisted
// jsx-runtime import is guaranteed to be initialized.
vi.mock('@/auth/AuthProvider', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/auth/AuthProvider')>();
  const { createElement, Fragment } = await import('react');
  const ClaimsStubProvider = ({ children }: { children?: ReactNode }): ReactElement =>
    createElement(Fragment, null, children);
  return {
    ...original,
    AuthProvider: ClaimsStubProvider,
    useAuth: () => authStub.value,
  };
});

interface StubAuthOptions {
  isLoading?: boolean;
  requiresMfaStepUp?: boolean;
}

/**
 * Publish the claims view that `RequireRole`/`useHasPermission` read, with the
 * same referential stability the real provider's memoized value gives.
 */
function stubAuth(principal: FixturePrincipal | null, options: StubAuthOptions = {}): void {
  const mfaAcr = principal?.mfa_acr ?? null;
  authStub.value = {
    principal,
    user: principal,
    isAuthenticated: principal !== null,
    isLoading: options.isLoading ?? false,
    mfaAcr,
    requiresMfaStepUp: options.requiresMfaStepUp ?? mfaAcr === null,
    login: (): void => undefined,
    logout: (): void => undefined,
    refreshSession: async (): Promise<boolean> => false,
  };
}

/** Fixture principal with JWT-shaped claims: roles, jurisdiction, data_restrictions, acr. */
function principalWith(
  roles: CanonicalRole[],
  overrides: Partial<FixturePrincipal> = {},
): FixturePrincipal {
  return {
    sub: 'usr-mock-0001',
    roles,
    jurisdiction: 'EMEA',
    data_restrictions: null,
    mfa_acr: null,
    ...overrides,
  };
}

function GuardedChild(): ReactElement {
  return <div data-testid="guarded-child">Guarded screen content</div>;
}

function GeneratorScreen(): ReactElement {
  return (
    <div data-testid="generator-screen">
      <p>{PROTECTED_COPY}</p>
      <button type="button" data-testid="generate-cta">Generate report</button>
    </div>
  );
}

function ApprovalScreen(): ReactElement {
  return <div data-testid="approval-screen">Reports awaiting review</div>;
}

function AdminScreen(): ReactElement {
  return (
    <div data-testid="admin-screen">
      <p>Role assignment console</p>
      <button type="button" data-testid="admin-save">Save role assignment</button>
    </div>
  );
}

/** Renders the hook's verdict as data attributes so it can be compared to the rule source. */
function PermissionProbe({
  action,
  resource,
}: {
  action: Action;
  resource: Resource;
}): ReactElement {
  const allowed = useHasPermission(action, resource);
  return (
    <span data-allowed={String(allowed)} data-testid="permission-probe">
      permission probe
    </span>
  );
}

/**
 * Reads the router's own view of the redirect: pathname, query and the
 * memory-only `returnTo` the guard hands to LoginPage/RedirectContextReplay.
 */
function LocationProbe(): ReactElement {
  const location = useLocation();
  const returnTo =
    typeof (location.state as { returnTo?: unknown } | null)?.returnTo === 'string'
      ? String((location.state as { returnTo: string }).returnTo)
      : '';
  return (
    <span
      aria-hidden="true"
      data-pathname={location.pathname}
      data-return-to={returnTo}
      data-search={location.search}
      data-testid="location-probe"
    >
      location probe
    </span>
  );
}

interface RenderGuardedOptions {
  auth?: StubAuthOptions;
  child?: ReactNode;
  mfa?: boolean;
  principal: FixturePrincipal | null;
  roles: CanonicalRole[];
  route: string;
}

/** Mounts the guard at `route` with the same principal in the stub and the store. */
function renderGuarded({
  auth = {},
  child = <GuardedChild />,
  mfa = false,
  principal,
  roles,
  route,
}: RenderGuardedOptions) {
  stubAuth(principal, auth);
  return renderWithProviders(
    <>
      <RequireRole roles={roles} mfa={mfa}>
        {child}
      </RequireRole>
      <LocationProbe />
    </>,
    { principal, route },
  );
}

/** Mounts only the affordance hook, to compare its verdict against the rule source. */
function renderPermissionProbe(
  action: Action,
  resource: Resource,
  principal: FixturePrincipal | null,
) {
  stubAuth(principal);
  return renderWithProviders(<PermissionProbe action={action} resource={resource} />, {
    principal,
    route: '/',
  });
}

function probeValue(container: Element, attribute: string): string | null {
  return (
    container.querySelector('[data-testid="permission-probe"]')?.getAttribute(attribute) ?? null
  );
}

/** The viewer-at-/generate denial used by the error-prevention and a11y suites. */
function renderDeniedViewer() {
  return renderGuarded({
    child: <GeneratorScreen />,
    principal: principalWith(['viewer']),
    roles: ['generator'],
    route: '/generate',
  });
}

/**
 * Every button/link-like node in the whole document whose accessible name
 * (text content or `aria-label`) matches `pattern` — the query shape the
 * error-prevention invariant needs, deliberately scoped to `document.body`.
 */
function affordancesNamed(pattern: RegExp): HTMLElement[] {
  const isNamed = (element: HTMLElement): boolean =>
    pattern.test(element.textContent ?? '') ||
    pattern.test(element.getAttribute('aria-label') ?? '');
  return [
    ...within(document.body).queryAllByRole('button'),
    ...within(document.body).queryAllByRole('link'),
    ...within(document.body).queryAllByRole('menuitem'),
  ].filter(isNamed);
}

/** Attribute values are the leak surface `textContent` cannot see. */
function renderedAttributes(): string[] {
  return Array.from(document.body.querySelectorAll('*')).flatMap((element) =>
    element.getAttributeNames().map((name) => `${name}=${element.getAttribute(name) ?? ''}`),
  );
}

function expectNoCredentialLeak(): void {
  const surfaces = [
    document.body.textContent ?? '',
    ...renderedAttributes(),
    window.location.href,
    window.location.search,
  ];
  for (const surface of surfaces) {
    const lower = surface.toLowerCase();
    expect(surface).not.toMatch(JWT_SHAPED);
    expect(lower).not.toContain('bearer');
    expect(lower).not.toContain('token=');
    expect(lower).not.toContain('refresh_token');
  }
}

beforeEach(() => {
  // Anonymous by default: a test that renders without seeding must observe the
  // logged-out branch, never a null-destructure crash.
  stubAuth(null);
});

afterEach(() => {
  authStub.value = null;
});

describe('RequireRole — permitted role', () => {
  it('renders the protected children for an approver on /approval', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['approver'], { mfa_acr: STEP_UP_ACR }),
      roles: ['approver'],
      route: '/approval',
    });

    expect(container.querySelector('[data-testid="approval-screen"]')).not.toBeNull();
    expect(screen.queryByRole('heading', { name: /you don.t have access/i })).toBeNull();
    expect(container.querySelector('main')).toBeNull();
  });

  it('adds zero wrapper DOM so parent grid/flex tracks are untouched', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['approver'], { mfa_acr: STEP_UP_ACR }),
      roles: ['approver'],
      route: '/approval',
    });
    const child = screen.getByTestId('approval-screen');

    // The child is hoisted straight onto the mount node: no guard element sits
    // between it and its siblings, so the guard cannot steal a grid/flex track
    // or split an aria-live container.
    expect(child.parentElement).toBe(container);
    expect(container.firstElementChild).toBe(child);
  });

  for (const role of CANONICAL_ROLES) {
    it(`renders children for ${role} on a route that lists that role`, () => {
      const { container } = renderGuarded({
        child: <GuardedChild />,
        principal: principalWith([role], { mfa_acr: STEP_UP_ACR }),
        roles: [role],
        route: `/${role}`,
      });

      expect(container.querySelector('[data-testid="guarded-child"]')).not.toBeNull();
      expect(container.querySelector('main')).toBeNull();
    });
  }

  it('grants access when one of several required roles is held', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['approver'], { mfa_acr: STEP_UP_ACR }),
      roles: ['admin', 'approver'],
      route: '/approval',
    });

    expect(container.querySelector('[data-testid="approval-screen"]')).not.toBeNull();
  });
});

describe('RequireRole — denied role (error-prevention invariant)', () => {
  it('shows ForbiddenPage naming the required role from ROLE_LABELS', () => {
    const { container } = renderDeniedViewer();

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).toContain(ROLE_LABELS.generator);
    expect(container.querySelectorAll('h1')).toHaveLength(1);
    // The guard withholds the principal's own roles, so the denial never
    // enumerates which roles which accounts hold.
    expect(container.textContent).not.toContain(ROLE_LABELS.viewer);
  });

  it('keeps the privileged affordance out of the whole document, not just the guard subtree', () => {
    renderDeniedViewer();

    // Zero nodes at all: rules out conditional *visibility* (hidden/aria-hidden/
    // opacity) leaving the button focusable and in the accessibility tree.
    expect(document.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(0);
    expect(affordancesNamed(/generate/i)).toHaveLength(0);
    expect(document.body.textContent).not.toContain(PROTECTED_COPY);
  });

  it('positive control: the same queries find the CTA once access is granted', () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['generator'], { mfa_acr: STEP_UP_ACR }),
      roles: ['generator'],
      route: '/generate',
    });

    expect(document.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(1);
    expect(within(document.body).getAllByRole('button', { name: /generate/i })).toHaveLength(1);
  });

  it('names the boundary in role terms, without jargon or a server-side claim', () => {
    const { container } = renderDeniedViewer();
    const copy = container.textContent ?? '';

    expect(copy).toMatch(/restricted to people with the/i);
    expect(copy).not.toMatch(/RBAC|JWT|bearer|endpoint|scope/i);
    expect(copy).not.toMatch(/server|backend|authoriz/i);
    expect(copy).not.toMatch(/Access Denied|403 Forbidden/i);
    expect(copy).not.toContain('undefined');
    expect(copy).not.toContain('NaN');
  });

  it('offers a bounded, ordered set of safe next steps and moves focus to the denial', () => {
    const { container } = renderDeniedViewer();
    const heading = screen.getByRole('heading', { level: 1 });
    const primary = screen.getByRole('button', { name: /back to my dashboard/i });

    expect(screen.getByRole('link', { name: /sign in with a different account/i })).not.toBeNull();
    // Reading order: heading → explanation → recovery action (single task per screen).
    expect(heading.compareDocumentPosition(primary) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const recoveryActions = container.querySelectorAll('main a, main button');
    expect(recoveryActions.length).toBeGreaterThan(0);
    expect(recoveryActions.length).toBeLessThanOrEqual(3);
    expect(document.activeElement).toBe(heading);
  });
});

describe('RequireRole — additive role hierarchy', () => {
  it('lets an admin through an approver route without a role-switch ceremony', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['admin'], { mfa_acr: STEP_UP_ACR }),
      roles: ['approver'],
      route: '/approval',
    });

    expect(container.querySelector('[data-testid="approval-screen"]')).not.toBeNull();
    expect(container.querySelector('main')).toBeNull();
  });

  it('denies an approver an admin-only route and its admin affordances', () => {
    const { container } = renderGuarded({
      child: <AdminScreen />,
      principal: principalWith(['approver'], { mfa_acr: STEP_UP_ACR }),
      roles: ['admin'],
      route: '/admin',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).toContain(ROLE_LABELS.admin);
    expect(document.querySelectorAll('[data-testid="admin-save"]')).toHaveLength(0);
    expect(affordancesNamed(/save role assignment/i)).toHaveLength(0);
  });

  it('resolves the hierarchy through the same rule source as the guard', () => {
    expect(can(['admin'], 'approve', 'report')).toBe(true);
    expect(can(['approver'], 'manage_users', 'user')).toBe(false);
  });

  it('keeps every tier a strict superset of the tier below it', () => {
    expect(Object.keys(ROLE_LABELS)).toEqual([...TIER_ORDER]);

    for (const [lowerRole, higherRole] of TIER_PAIRS) {
      const lower = ROLE_PERMISSIONS[lowerRole];
      const higher = ROLE_PERMISSIONS[higherRole];

      for (const permission of lower) {
        expect(higher.has(permission)).toBe(true);
      }
      expect(higher.size).toBeGreaterThan(lower.size);
    }
  });
});

describe('RequireRole — jurisdiction and data-restriction claims are pass-through', () => {
  // Deviation from the scenario list: the guard exposes only `roles`/`mfa`, and
  // its module contract assigns jurisdiction/row scoping to server-side RLS.
  // These cases pin that boundary — a scope claim can never substitute for a
  // role, and the guard never becomes a second, weaker data filter. A
  // jurisdiction-scoped *deny* needs its own guard (e.g. RequireJurisdiction).
  it('renders children for an in-scope approver without evaluating the jurisdiction claim', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['approver'], { jurisdiction: 'EMEA', mfa_acr: STEP_UP_ACR }),
      roles: ['approver'],
      route: '/approval',
    });

    expect(container.querySelector('[data-testid="approval-screen"]')).not.toBeNull();
    expect(container.textContent).not.toContain('EMEA');
  });

  it('never lets a jurisdiction claim stand in for a missing role', () => {
    const { container } = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['viewer'], { jurisdiction: 'EMEA' }),
      roles: ['generator'],
      route: '/generate',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(document.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(0);
  });

  it('renders no identifier from the data-restriction claim', () => {
    const { container } = renderGuarded({
      child: <ApprovalScreen />,
      principal: principalWith(['approver'], {
        data_restrictions: {
          jurisdiction: 'EMEA',
          entity_ids: ['ent-mock-0001'],
          account_ids: ['acc-mock-0001'],
          department_ids: ['dep-mock-0001'],
        },
        mfa_acr: STEP_UP_ACR,
      }),
      roles: ['approver'],
      route: '/approval',
    });

    expect(container.querySelector('[data-testid="approval-screen"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('ent-mock-0001');
    expect(renderedAttributes().join(' ')).not.toMatch(/ent-mock|acc-mock|dep-mock/);
  });
});

describe('RequireRole — MFA step-up', () => {
  it('blocks the privileged screen and shows a step-up prompt instead', () => {
    renderGuarded({
      child: <AdminScreen />,
      mfa: true,
      principal: principalWith(['admin']),
      roles: ['admin'],
      route: '/admin',
    });

    expect(screen.getByRole('heading', { name: /additional verification required/i })).not.toBeNull();
    expect(document.body.textContent).toMatch(/verify\s+to\s+continue/i);
    expect(document.querySelectorAll('[data-testid="admin-save"]')).toHaveLength(0);
    expect(document.body.textContent).not.toContain('Role assignment console');
  });

  it('is a distinct state from a permission denial, never a terminal 403', () => {
    renderGuarded({
      child: <AdminScreen />,
      mfa: true,
      principal: principalWith(['admin']),
      roles: ['admin'],
      route: '/admin',
    });

    expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
    expect(document.querySelector('main')).toBeNull();
    expect(document.body.textContent).not.toContain('Error 403');
  });

  it('offers only the verification action and an escape, with no bypass', async () => {
    renderGuarded({
      child: <AdminScreen />,
      mfa: true,
      principal: principalWith(['admin']),
      roles: ['admin'],
      route: '/admin',
    });
    const panel = screen.getByRole('complementary');

    expect(within(panel).queryAllByRole('button')).toHaveLength(2);
    expect(affordancesNamed(/skip|without verification|continue anyway|not now/i)).toHaveLength(0);
    // Focus reaches the primary action one frame after mount (rAF-deferred).
    await waitFor(() =>
      expect(document.activeElement).toBe(
        within(panel).getByRole('button', { name: /verify with mfa/i }),
      ),
    );
  });

  it('renders the privileged screen once the session carries the step-up acr', () => {
    const { container } = renderGuarded({
      child: <AdminScreen />,
      mfa: true,
      principal: principalWith(['admin'], { mfa_acr: STEP_UP_ACR }),
      roles: ['admin'],
      route: '/admin',
    });

    expect(container.querySelector('[data-testid="admin-save"]')).not.toBeNull();
    expect(screen.queryByRole('heading', { name: /additional verification required/i })).toBeNull();
  });

  it('denies outright rather than inviting verification when the role is missing', () => {
    const { container } = renderGuarded({
      child: <AdminScreen />,
      mfa: true,
      principal: principalWith(['viewer']),
      roles: ['admin'],
      route: '/admin',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).toContain(ROLE_LABELS.admin);
    expect(affordancesNamed(/verify with mfa/i)).toHaveLength(0);
  });
});

describe('RequireRole — unauthenticated session', () => {
  it('never paints the protected subtree before the redirect commits', () => {
    const { container } = renderGuarded({
      child: <GeneratorScreen />,
      principal: null,
      roles: ['generator'],
      route: '/generate',
    });

    // Synchronous, immediately after the first committed render: no
    // content-then-redirect frame in which privileged DOM ever existed.
    expect(container.textContent).not.toContain(PROTECTED_COPY);
    expect(container.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(0);
    expect(container.querySelectorAll('h1, main, button, a')).toHaveLength(0);
    // A spinner would imply an async authorization check; the decision is sync.
    expect(container.querySelectorAll('[role="progressbar"], [aria-busy="true"]')).toHaveLength(0);
  });

  it('redirects to /login preserving the requested path in memory-only router state', async () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: null,
      roles: ['generator'],
      route: '/generate',
    });
    const probe = screen.getByTestId('location-probe');

    // Only the *resulting* location needs settling — the guard's decision
    // itself is synchronous and renders no intermediate content.
    await waitFor(() => expect(probe.getAttribute('data-pathname')).toBe('/login'));

    expect(probe.getAttribute('data-return-to')).toBe('/generate');
    expect(probe.getAttribute('data-search')).toBe('');
    // Internal path only: no scheme, no origin, no protocol-relative authority.
    expect(probe.getAttribute('data-return-to')).toMatch(/^\/[a-z0-9\-_/]*$/i);
    expect(screen.queryByText(PROTECTED_COPY)).toBeNull();
  });

  it('hands over an opaque deep link as a path-only returnTo, query stripped', async () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: null,
      roles: ['generator'],
      route: '/reports/rpt-mock-0001?entity=ent-mock-0001',
    });
    const probe = screen.getByTestId('location-probe');
    await waitFor(() => expect(probe.getAttribute('data-pathname')).toBe('/login'));

    expect(probe.getAttribute('data-return-to')).toBe('/reports/rpt-mock-0001');
    expect(probe.getAttribute('data-return-to')).not.toContain('?');
    expect(probe.getAttribute('data-return-to')).not.toMatch(/entity|filter|draft/i);
  });

  it('carries no credential-shaped value into text, attributes or the location', () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: null,
      roles: ['generator'],
      route: '/generate',
    });

    expectNoCredentialLeak();
  });

  it('keeps the anonymous state distinct from a wrong-role denial', () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: null,
      roles: ['generator'],
      route: '/generate',
    });

    // Unknown user → identify; known user without the role → explain. Only the
    // latter renders the 403 page and its role vocabulary.
    expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
    expect(document.querySelector('main')).toBeNull();
    for (const label of Object.values(ROLE_LABELS)) {
      expect(document.body.textContent).not.toContain(label);
    }
  });
});

describe('RequireRole — boot loading, malformed claims and nested guards', () => {
  it('shows the page-shaped skeleton and no privileged affordance while the session boots', () => {
    const { container } = renderGuarded({
      auth: { isLoading: true },
      child: <GeneratorScreen />,
      principal: principalWith(['generator']),
      roles: ['generator'],
      route: '/generate',
    });

    expect(container.querySelector('[role="status"][aria-busy="true"]')).not.toBeNull();
    expect(screen.getByText('Loading this page')).not.toBeNull();
    expect(document.body.textContent).not.toContain(PROTECTED_COPY);
    expect(document.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(0);
  });

  it('denies a principal with no roles rather than defaulting to allow', () => {
    const { container } = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith([]),
      roles: ['generator'],
      route: '/generate',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).toContain(ROLE_LABELS.generator);
    expect(container.querySelector('[data-testid="generator-screen"]')).toBeNull();
  });

  it('denies a route configured with no roles using the admin-contact copy', () => {
    const { container } = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['generator'], { mfa_acr: STEP_UP_ACR }),
      roles: [],
      route: '/generate',
    });

    // A misconfigured route fails closed; with no required role to name the page
    // falls back to contacting an administrator rather than naming "undefined".
    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).toMatch(/permissions your account doesn.t currently include/i);
    expect(container.textContent).not.toContain('undefined');
    expect(container.querySelector('[data-testid="generator-screen"]')).toBeNull();
  });

  it('degrades an unrecognized role claim to a denial without rendering the raw claim', () => {
    const { container } = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['superadmin' as unknown as CanonicalRole]),
      roles: ['viewer'],
      route: '/dashboard',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(container.textContent).not.toContain('undefined');
    expect(document.body.textContent).not.toContain('superadmin');
  });

  it('treats an XSS-shaped claim as inert data and renders no markup from it', () => {
    renderGuarded({
      child: <GeneratorScreen />,
      principal: { ...MALICIOUS_PRINCIPAL },
      roles: ['generator'],
      route: '/generate',
    });

    expect(screen.getByRole('heading', { level: 1, name: /you don.t have access/i })).not.toBeNull();
    expect(document.querySelectorAll('img')).toHaveLength(0);
    expect(document.querySelectorAll('script')).toHaveLength(0);
    expect(document.body.textContent).not.toContain('onerror');
    expect(renderedAttributes().join(' ')).not.toMatch(/onerror|onload|javascript:/i);
  });

  it('answers once when guards nest: only the outer denial renders', () => {
    const principal = principalWith(['generator']);
    stubAuth(principal);
    const { container } = renderWithProviders(
      <RequireRole roles={['admin']}>
        <RequireRole roles={['viewer']}>
          <GeneratorScreen />
        </RequireRole>
      </RequireRole>,
      { principal, route: '/generate' },
    );

    expect(container.querySelectorAll('h1')).toHaveLength(1);
    expect(container.textContent).toContain(ROLE_LABELS.admin);
    expect(container.textContent).not.toContain(ROLE_LABELS.viewer);
    expect(document.querySelectorAll('[data-testid="generate-cta"]')).toHaveLength(0);
  });
});

describe('RequireRole — gate latency', () => {
  it('evaluates claims in memory and issues no network request', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['generator'], { mfa_acr: STEP_UP_ACR }),
      roles: ['generator'],
      route: '/generate',
    });

    // A permission fetch per render would both break the <400ms feedback budget
    // and require the async-waiting assertions this suite deliberately avoids.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('commits the permitted or denied state synchronously', () => {
    const permitted = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['generator'], { mfa_acr: STEP_UP_ACR }),
      roles: ['generator'],
      route: '/generate',
    });
    expect(permitted.container.querySelector('[data-testid="generate-cta"]')).not.toBeNull();
    permitted.unmount();

    const denied = renderGuarded({
      child: <GeneratorScreen />,
      principal: principalWith(['viewer']),
      roles: ['generator'],
      route: '/generate',
    });
    expect(denied.container.querySelector('main')).not.toBeNull();
  });
});

describe('useHasPermission — parity with permissions.ts', () => {
  for (const role of CANONICAL_ROLES) {
    for (const [action, resource] of PROBES) {
      it(`reports ${action}:${resource} for ${role} exactly as the rule source does`, () => {
        const { container } = renderPermissionProbe(action, resource, principalWith([role]));

        // Derived from the map rather than 16 hand-written rows: the hook, the
        // resolver and the table must agree, or this fails on drift.
        const key = `${action}:${resource}`;
        expect(probeValue(container, 'data-allowed')).toBe(String(can([role], action, resource)));
        expect(can([role], action, resource)).toBe(ROLE_PERMISSIONS[role].has(key));
      });
    }
  }

  it('anchors the truth table on the invariants each role is defined by', () => {
    // Absolute rows: if the whole table were mutated the parity loop above
    // could still pass, these cannot.
    const anchors: ReadonlyArray<readonly [CanonicalRole, Action, Resource, boolean]> = [
      ['viewer', 'view', 'report', true],
      ['viewer', 'export', 'report', true],
      ['viewer', 'generate', 'report', false],
      ['viewer', 'approve', 'report', false],
      ['viewer', 'view', 'audit_log', false],
      ['generator', 'generate', 'report', true],
      ['generator', 'approve', 'report', false],
      ['generator', 'manage_users', 'user', false],
      ['approver', 'approve', 'report', true],
      ['approver', 'view', 'audit_log', true],
      ['approver', 'manage_users', 'user', false],
      ['admin', 'manage_users', 'user', true],
      ['admin', 'view', 'audit_log', true],
    ];

    for (const [role, action, resource, expected] of anchors) {
      expect(can([role], action, resource)).toBe(expected);
    }
  });

  it('fails closed for an empty, null or unrecognized role list', () => {
    expect(can([], 'view', 'report')).toBe(false);
    expect(can(null as unknown as CanonicalRole[], 'view', 'report')).toBe(false);
    expect(can(['superadmin' as unknown as CanonicalRole], 'view', 'report')).toBe(false);
  });

  it('unions the permissions of a multi-role principal', () => {
    const unioned = principalWith(['viewer', 'generator']);

    expect(
      probeValue(renderPermissionProbe('generate', 'report', unioned).container, 'data-allowed'),
    ).toBe('true');
    expect(
      probeValue(renderPermissionProbe('view', 'report', unioned).container, 'data-allowed'),
    ).toBe('true');
    expect(
      probeValue(
        renderPermissionProbe('approve', 'report', principalWith(['viewer', 'generator'])).container,
        'data-allowed',
      ),
    ).toBe('false');
    expect(can(['viewer', 'generator'], 'approve', 'report')).toBe(false);
  });
});

describe('RequireRole — accessibility of the denied state', () => {
  it('passes the axe gate under guard', async () => {
    const { container } = renderDeniedViewer();

    await expect(container).toBeAccessible();
  });

  it('carries the denial in text and landmarks, never color alone', () => {
    const { container } = renderDeniedViewer();

    // The message is announced through the labelled status region and heading.
    expect(screen.getByRole('status', { name: /you don.t have access/i })).not.toBeNull();
    expect(screen.getByRole('heading', { level: 1 }).textContent).not.toBe('');
    expect(screen.getByRole('heading', { level: 2, name: /what to do next/i })).not.toBeNull();
    // The lock glyph is decorative: the heading owns the meaning.
    expect(container.querySelectorAll('span[aria-hidden="true"] svg')).toHaveLength(1);
  });
});
