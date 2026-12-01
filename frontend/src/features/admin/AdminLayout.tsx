/**
 * Admin section shell: the persistent frame (title, audit notice, breadcrumbs, grouped
 * sub-navigation and content region) around the `/admin/*` subtree. This module is also
 * the single owner of that subtree's route table (`ADMIN_ROUTES`) and of the navigation
 * descriptor derived from it (`ADMIN_NAV`), so the two can never drift apart.
 *
 * @security `RequireRole(['admin'])` is a UX-only guard: the backend is the authoritative
 * access-control boundary, and this shell fetches nothing and renders no privileged data.
 * Every visible string (nav labels, audit notice, breadcrumb labels) is a compile-time
 * literal — URL segments are only ever matched against `ADMIN_NAV`, never displayed — so
 * no path or query text can reach the DOM (CWE-79). No `dangerouslySetInnerHTML`, no
 * `window.location`, no direct `history` use: navigation goes through React Router only.
 *
 * Convention: this shell owns the page `<h1>`; child admin pages title themselves `<h2>`.
 */
import { createElement, useMemo } from 'react';
import type { ComponentType } from 'react';
import { Link, NavLink, Navigate, Outlet, useLocation } from 'react-router-dom';
import type { RouteObject } from 'react-router-dom';

import { RequireRole } from '@/auth/RequireRole';
import Breadcrumbs from '@/components/layout/Breadcrumbs';
import type { Crumb } from '@/components/layout/Breadcrumbs';
import ConfigurationPage from './ConfigurationPage';
import DataRestrictionsPage from './DataRestrictionsPage';
import DataSourceConfigPage from './DataSourceConfigPage';
import FiscalCalendarPage from './FiscalCalendarPage';
import GenerationLogsPage from './GenerationLogsPage';
import SystemHealthPage from './SystemHealthPage';
import UsersPage from './UsersPage';

/** Canonical list of admin child paths, owned here next to the table that declares them. */
export type AdminRoutePath =
  | 'users'
  | 'restrictions'
  | 'configuration'
  | 'fiscal-calendars'
  | 'data-sources'
  | 'health'
  | 'logs';

type AdminNavGroup = 'access' | 'platform' | 'operations';
type AdminNavSection = AdminNavGroup | 'library';

interface AdminRouteMeta {
  readonly path: AdminRoutePath;
  readonly label: string;
  readonly group: AdminNavGroup;
}

/** One row per admin page: route, visible label and navigation group. */
const ADMIN_ROUTE_META: readonly AdminRouteMeta[] = [
  { path: 'users', label: 'Users', group: 'access' },
  { path: 'restrictions', label: 'Data restrictions', group: 'access' },
  { path: 'configuration', label: 'Configuration', group: 'platform' },
  { path: 'fiscal-calendars', label: 'Fiscal calendars', group: 'platform' },
  { path: 'data-sources', label: 'Data sources', group: 'platform' },
  { path: 'health', label: 'System health', group: 'operations' },
  { path: 'logs', label: 'Generation logs', group: 'operations' },
];

const ADMIN_NAV_SECTION_ORDER: readonly AdminNavSection[] = [
  'access',
  'platform',
  'operations',
  'library',
];

const ADMIN_NAV_SECTION_LABELS: Record<AdminNavSection, string> = {
  access: 'Access',
  platform: 'Platform',
  operations: 'Operations',
  library: 'Library',
};

const ADMIN_PAGE_COMPONENTS: Record<AdminRoutePath, ComponentType> = {
  users: UsersPage,
  restrictions: DataRestrictionsPage,
  configuration: ConfigurationPage,
  'fiscal-calendars': FiscalCalendarPage,
  'data-sources': DataSourceConfigPage,
  health: SystemHealthPage,
  logs: GenerationLogsPage,
};

/** Children of the `/admin` branch, consumed by `app/router.tsx`. */
export const ADMIN_ROUTES: RouteObject[] = [
  { index: true, element: <Navigate replace to="users" /> },
  ...ADMIN_ROUTE_META.map((route) => ({
    path: route.path as string,
    element: createElement(ADMIN_PAGE_COMPONENTS[route.path]),
  })),
];

export interface AdminNavItem {
  readonly to: string;
  readonly label: string;
  readonly group: AdminNavSection;
  /** Display metadata only; the guard below stays a hardcoded literal. */
  readonly roles: readonly string[];
}

const ADMIN_ITEM_ROLES: readonly string[] = ['admin'];
const LIBRARY_LINK_ROLES: readonly string[] = ['viewer', 'generator', 'approver', 'admin'];

/** Sub-navigation, derived from the same table as `ADMIN_ROUTES`. */
export const ADMIN_NAV: readonly AdminNavItem[] = [
  ...ADMIN_ROUTE_META.map((route) => ({
    to: `/admin/${route.path}`,
    label: route.label,
    group: route.group,
    roles: ADMIN_ITEM_ROLES,
  })),
  {
    to: '/templates',
    label: 'Template library',
    group: 'library',
    roles: LIBRARY_LINK_ROLES,
  },
];

const ADMIN_NAV_SECTIONS: readonly {
  readonly group: AdminNavSection;
  readonly items: readonly AdminNavItem[];
}[] = ADMIN_NAV_SECTION_ORDER.map((group) => ({
  group,
  items: ADMIN_NAV.filter((item) => item.group === group),
}));

/**
 * Breadcrumb trail for the admin subtree: root crumb plus the matched nav label.
 * @param pathname current location pathname
 * @returns crumbs whose labels come exclusively from `ADMIN_NAV`
 */
function buildAdminCrumbs(pathname: string): Crumb[] {
  const root: Crumb = { label: 'Admin', to: '/admin' };
  const match = ADMIN_NAV.find((item) => item.to === pathname);
  // An unmatched segment (typo, encoded payload, deep child route) adds no crumb: the
  // raw pathname is never used as display text, which keeps this trail inert.
  if (match === undefined) {
    return [root];
  }
  return [root, { label: match.label }];
}

const ADMIN_LAYOUT_CSS = `
.admin-shell {
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: var(--space-6);
  width: 100%;
  max-width: var(--content-max-width, 1280px);
  margin-inline: auto;
  padding: var(--space-4);
}
.admin-shell__header {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}
.admin-shell__title {
  margin: 0;
  font-size: var(--text-2xl);
  font-weight: var(--font-bold);
  line-height: var(--leading-tight);
  color: var(--color-ink);
}
.admin-shell__back {
  display: inline-flex;
  align-items: center;
  gap: var(--space-1);
  align-self: flex-start;
  min-height: var(--touch-target, 44px);
  font-size: var(--text-sm);
  color: var(--color-ink-muted);
  text-decoration: none;
}
.admin-shell__back:hover {
  text-decoration: underline;
  text-underline-offset: 3px;
}
.admin-shell__audit {
  display: flex;
  align-items: flex-start;
  gap: var(--space-3);
  margin: 0;
  padding: var(--space-4);
  max-width: var(--line-length, 65ch);
  border: 1px solid var(--status-degraded-accent, #D97706);
  border-radius: var(--radius-md);
  background: var(--status-degraded-bg, rgba(245, 158, 11, 0.08));
  box-shadow: var(--shadow-sm);
  color: var(--color-ink-muted);
  font-size: var(--text-sm);
  line-height: var(--leading-normal);
}
.admin-shell__audit-icon {
  display: inline-flex;
  flex-shrink: 0;
  color: var(--color-warning, #D97706);
}
.admin-shell__nav {
  display: flex;
  flex-direction: column;
  gap: var(--space-6);
  min-width: 0;
}
.admin-shell__nav-group {
  position: relative;
}
.admin-shell__nav-group-label {
  margin: 0 0 var(--space-2);
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
.admin-shell__nav-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: row;
  gap: var(--space-2);
  overflow-x: auto;
  overscroll-behavior-x: contain;
  scrollbar-width: thin;
  -webkit-overflow-scrolling: touch;
}
.admin-shell__nav-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: var(--space-2);
  min-height: var(--touch-target, 44px);
  padding: var(--space-3) var(--space-4);
  border-radius: var(--radius-md);
  font-size: var(--text-sm);
  font-weight: var(--font-medium);
  line-height: var(--leading-normal);
  white-space: nowrap;
  color: var(--color-ink-muted);
  text-decoration: none;
  transition: transform var(--transition-fast);
}
.admin-shell__nav-external {
  flex-shrink: 0;
  opacity: 0.6;
}
.admin-shell__nav-item[aria-current='page'] {
  color: var(--color-ink);
  font-weight: var(--font-bold);
  background: var(--color-surface-sunken, rgba(0, 0, 0, 0.03));
  text-decoration: underline;
  text-decoration-thickness: 1px;
  text-underline-offset: 3px;
}
.admin-shell__nav-item[aria-current='page']::before {
  content: '';
  position: absolute;
  left: var(--space-3);
  right: var(--space-3);
  bottom: 0;
  width: auto;
  height: 2px;
  background: var(--color-primary);
  border-radius: var(--radius-full);
}
.admin-shell__content {
  min-width: 0;
  min-height: 0;
}
@media (min-width: 768px) {
  .admin-shell {
    display: grid;
    grid-template-columns: 220px minmax(0, 1fr);
    column-gap: var(--space-8);
    row-gap: var(--space-6);
    align-content: start;
    padding-inline: var(--space-6);
  }
  .admin-shell__header,
  .admin-shell__audit,
  .admin-shell__breadcrumbs {
    grid-column: 1 / -1;
  }
  .admin-shell__nav {
    grid-column: 1;
    grid-row: 4;
    position: sticky;
    top: var(--space-4);
    align-self: start;
  }
  .admin-shell__content {
    grid-column: 2;
    grid-row: 4;
  }
  .admin-shell__nav-group-label {
    position: static;
    width: auto;
    height: auto;
    overflow: visible;
    clip-path: none;
    padding-inline: var(--space-4);
    font-size: var(--text-xs);
    font-weight: var(--font-semibold);
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: var(--color-ink-muted);
  }
  .admin-shell__nav-list {
    flex-direction: column;
    gap: var(--space-2);
    overflow-x: visible;
  }
  .admin-shell__nav-item:hover {
    background: var(--color-surface-hover, rgba(0, 0, 0, 0.04));
    transform: translateX(2px);
  }
  .admin-shell__nav-item[aria-current='page']::before {
    left: 0;
    right: auto;
    top: var(--space-2);
    bottom: var(--space-2);
    width: 2px;
    height: auto;
  }
}
@media (min-width: 1024px) {
  .admin-shell {
    padding-inline: var(--space-8);
  }
}
@media (prefers-reduced-motion: reduce) {
  .admin-shell__nav-item {
    transition: none;
  }
}
@media print {
  .admin-shell__breadcrumbs,
  .admin-shell__audit,
  .admin-shell__nav,
  .admin-shell__back {
    display: none;
  }
}
`;

/** Role-gated section shell with grouped sub-navigation, breadcrumbs and the admin outlet. */
export default function AdminLayout(): JSX.Element {
  const location = useLocation();
  const crumbs = useMemo(() => buildAdminCrumbs(location.pathname), [location.pathname]);

  return (
    <RequireRole roles={['admin']}>
      <section aria-labelledby="admin-heading" className="admin-shell">
        <style>{ADMIN_LAYOUT_CSS}</style>

        <header className="admin-shell__header">
          <Link aria-label="Exit administration console" className="admin-shell__back" to="/dashboard">
            <svg
              aria-hidden="true"
              fill="none"
              focusable="false"
              height="16"
              stroke="currentColor"
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth="2"
              viewBox="0 0 24 24"
              width="16"
            >
              <path d="M15 18l-6-6 6-6" />
            </svg>
            Back to reports
          </Link>
          <h1 className="admin-shell__title" id="admin-heading">
            Administration
          </h1>
        </header>

        <p className="admin-shell__audit" role="note">
          <span aria-hidden="true" className="admin-shell__audit-icon">
            <svg
              aria-hidden="true"
              fill="none"
              focusable="false"
              height="20"
              stroke="currentColor"
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth="2"
              viewBox="0 0 24 24"
              width="20"
            >
              <path d="M12 3l7 3v6c0 4.4-2.9 7.4-7 9-4.1-1.6-7-4.6-7-9V6l7-3z" />
            </svg>
          </span>
          All administrative changes are versioned and recorded in the immutable audit log.
        </p>

        <div className="admin-shell__breadcrumbs">
          <Breadcrumbs items={crumbs} />
        </div>

        <nav aria-label="Administrative navigation" className="admin-shell__nav">
          {ADMIN_NAV_SECTIONS.map((section) => (
            <div className="admin-shell__nav-group" key={section.group}>
              <h2 className="admin-shell__nav-group-label">
                {ADMIN_NAV_SECTION_LABELS[section.group]}
              </h2>
              <ul className="admin-shell__nav-list">
                {section.items.map((item) => (
                  <li key={item.to}>
                    <NavLink className="admin-shell__nav-item" to={item.to}>
                      {item.label}
                      {item.group === 'library' ? (
                        <svg
                          aria-hidden="true"
                          className="admin-shell__nav-external"
                          fill="none"
                          focusable="false"
                          height="12"
                          stroke="currentColor"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          strokeWidth="2"
                          viewBox="0 0 24 24"
                          width="12"
                        >
                          <path d="M7 17L17 7" />
                          <path d="M9 7h8v8" />
                        </svg>
                      ) : null}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        {/* Plain div, not <main>: child admin pages render their own <main>. No aria-busy
            either — this shell performs no fetch and the lazy chunk is already covered by the
            router's Suspense boundary, so a busy flag here would misreport state. */}
        <div className="admin-shell__content">
          <Outlet />
        </div>
      </section>
    </RequireRole>
  );
}
