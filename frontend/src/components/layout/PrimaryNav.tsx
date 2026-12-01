/**
 * Primary navigation organism (Tech Spec §6.2/§6.3): desktop icon rail /
 * mobile disclosure menu, filtered per session so each persona sees only the
 * modules it can open.
 *
 * @security UI GATING ONLY — NOT AN AUTHORIZATION CONTROL (OWASP A01). Item
 * visibility runs through `useHasPermission` from RequireRole.tsx, so the nav
 * and the route guards evaluate the identical claim→permission check and cannot
 * drift into "link that 403s" or "hidden route the user may open". Backend
 * re-validation stays authoritative; a direct URL entry lands on RequireRole.
 * NAV_ITEMS is a frozen compile-time constant, never derived from runtime data
 * — it is an information surface (JWTs are signed, not encrypted), so only
 * non-secret route/label pairs may ever be added to it. Routes are static
 * literals never built from user context (CWE-601); all text flows through JSX
 * children (CWE-79); no dangerouslySetInnerHTML, innerHTML, eval or dynamic
 * import() exists in this tree.
 */

import { useEffect, useRef, useState } from 'react';
import type { KeyboardEvent, ReactElement, SVGProps } from 'react';
import { NavLink, useLocation } from 'react-router-dom';

import { useHasPermission } from '../../auth/RequireRole';
import type { Action, Resource } from '../../auth/permissions';

const MENU_LIST_ID = 'primary-nav-list';

// Miller's/Hick's ceiling for the static table below.
const MAX_NAV_ITEMS = 7;

const ICON_PROPS: SVGProps<SVGSVGElement> = {
  'aria-hidden': true,
  focusable: false,
  width: 16,
  height: 16,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 2,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
};

// Icons are module-local components (never icon strings or raw HTML), so the
// icon field can never become a markup-injection vector, and no icon package
// dependency is added for seven glyphs.
function IconGenerate(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <rect height="16" rx="3" width="16" x="4" y="4" />
      <path d="M12 9v6M9 12h6" />
    </svg>
  );
}

function IconHistory(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <circle cx="12" cy="12" r="8" />
      <path d="M12 8v4l3 2" />
    </svg>
  );
}

function IconTemplates(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <rect height="16" rx="2" width="16" x="4" y="4" />
      <path d="M9.5 4v16" />
    </svg>
  );
}

function IconApprovals(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <circle cx="12" cy="12" r="8" />
      <path d="M8.5 12.5 11 15l4.5-5.5" />
    </svg>
  );
}

function IconDashboard(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <path d="M5 19A9 9 0 1 1 19 19" />
      <path d="m14.5 10-3 3.5" />
      <circle cx="12" cy="14.5" fill="currentColor" r="1.2" stroke="none" />
    </svg>
  );
}

function IconAudit(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <path d="M6 3h8l4 4v14H6z" />
      <circle cx="13" cy="13" r="3.5" />
      <path d="m16 16 3 3" />
    </svg>
  );
}

function IconAdmin(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} {...props}>
      <circle cx="8" cy="8" r="4" />
      <path d="m11 11 8 8M16.5 16.5 15 18" />
    </svg>
  );
}

function IconMenu(props: SVGProps<SVGSVGElement>): ReactElement {
  return (
    <svg {...ICON_PROPS} width={20} height={20} {...props}>
      <path d="M4 6h16M4 12h16M4 18h16" />
    </svg>
  );
}

const ICONS = {
  generate: IconGenerate,
  history: IconHistory,
  templates: IconTemplates,
  approvals: IconApprovals,
  dashboard: IconDashboard,
  audit: IconAudit,
  admin: IconAdmin,
} as const;

export interface NavItem {
  /** Static route path — a literal here, never built from user context. */
  readonly to: string;
  /**
   * UI-gating capability, evaluated through the same `useHasPermission`/
   * `can()` check the route guards share. A capability rather than a raw role
   * list: it cannot drift from what RequireRole actually enforces (Security
   * requirement #4). It is a display hint, not an authorization grant.
   */
  readonly action: Action;
  readonly resource: Resource;
  readonly icon: keyof typeof ICONS;
}

/**
 * Canonical item table: fixed order, frozen, ≤7 entries (Miller/Hick). Also
 * consumed by Breadcrumbs' route-label fallback so labels cannot drift.
 */
export const NAV_ITEMS: readonly NavItem[] = Object.freeze([
  Object.freeze({ to: '/generate', label: 'Generate reports', action: 'generate', resource: 'report', icon: 'generate' }),
  Object.freeze({ to: '/history', label: 'Report history', action: 'view', resource: 'report', icon: 'history' }),
  Object.freeze({ to: '/templates', label: 'Templates', action: 'manage_config', resource: 'template', icon: 'templates' }),
  Object.freeze({ to: '/approval', label: 'Approvals', action: 'approve', resource: 'report', icon: 'approvals' }),
  // Viewer-only landing surfaces: the mirror's `view:report` is the closest
  // faithful capability (no permission key encodes viewer∪approver∪admin).
  Object.freeze({ to: '/dashboard', label: 'Dashboard', action: 'view', resource: 'report', icon: 'dashboard' }),
  Object.freeze({ to: '/audit', label: 'Audit log', action: 'view_audit', resource: 'audit_log', icon: 'audit' }),
  Object.freeze({ to: '/admin', label: 'Admin', action: 'manage_users', resource: 'user', icon: 'admin' }),
]);

if (NAV_ITEMS.length > MAX_NAV_ITEMS) {
  throw new Error(`NAV_ITEMS exceeds ${MAX_NAV_ITEMS} — violates the Miller's Law constraint`);
}

// Capability key per table entry; consumed as a lookup (not a hook call)
// inside the render list so the filter stays a single synchronous pass.
function capabilityKey(item: NavItem): string {
  return `${item.action}:${item.resource}`;
}

// Co-located like RequireRole/SkeletonScreen's sheets. The rail expansion
// animates `width` on the nav box itself — labels are position:absolute until
// the expanded state, so nothing reflows inside the collapsed 64px column and
// the nav stays a fixed-width grid track to the app shell (CLS-safe).
const PRIMARY_NAV_CSS = `
.layout-primary-nav {
  background: var(--color-surface, #FFFFFF);
  border-right: 1px solid var(--color-border, #E2E8F0);
  box-sizing: border-box;
  overflow: hidden;
  position: relative;
  transition: width var(--transition-fast, 150ms) ease-in;
  width: 100%;
}

.layout-primary-nav__sr-only {
  clip-path: inset(50%);
  height: 1px;
  overflow: hidden;
  position: absolute;
  width: 1px;
}

.layout-primary-nav__toggle {
  align-items: center;
  background: transparent;
  border: 0;
  border-radius: var(--radius-md, 8px);
  color: var(--color-ink, #111827);
  cursor: pointer;
  display: inline-flex;
  font-family: inherit;
  font-size: var(--text-base, 16px);
  font-weight: var(--font-medium, 500);
  gap: var(--space-2, 8px);
  justify-content: center;
  margin: var(--space-2, 8px);
  min-height: 44px;
  min-width: 44px;
  padding: var(--space-2, 8px) var(--space-3, 12px);
  transition: background-color var(--transition-fast, 150ms) ease-out;
}

.layout-primary-nav__toggle:hover {
  background-color: var(--color-surface-hover, #F3F4F6);
}

.layout-primary-nav__toggle:focus-visible {
  outline: 2px solid var(--color-primary, #1D4ED8);
  outline-offset: 2px;
}

.layout-primary-nav__toggle-icon {
  color: var(--color-ink-muted, #4B5563);
  display: inline-flex;
}

.layout-primary-nav__toggle--open .layout-primary-nav__toggle-icon {
  transform: rotate(90deg);
}

.layout-primary-nav__list {
  display: none;
  list-style: none;
  margin: 0;
  padding: 0;
}

.layout-primary-nav__list--open {
  background: var(--color-surface, #FFFFFF);
  border-radius: var(--radius-lg, 12px);
  box-shadow: var(--shadow-lg, 0 10px 15px -3px rgba(0,0,0,0.1));
  display: block;
  margin: 0 var(--space-2, 8px) var(--space-2, 8px);
  max-height: 400px;
  overflow: hidden auto;
  padding: var(--space-1, 4px) 0;
}

.layout-primary-nav__link {
  align-items: center;
  border-left: 3px solid transparent;
  border-radius: 0 var(--radius-md, 8px) var(--radius-md, 8px) 0;
  box-sizing: border-box;
  color: var(--color-ink-muted, #4B5563);
  display: flex;
  font-family: var(--font-sans, inherit);
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-normal, 400);
  gap: var(--space-3, 12px);
  line-height: var(--leading-tight, 1.25);
  min-height: 48px;
  min-width: 44px;
  padding: var(--space-2, 8px) var(--space-4, 16px);
  text-decoration: none;
  transition: background-color var(--transition-fast, 150ms) ease-out;
}

.layout-primary-nav__link:hover {
  background-color: var(--color-surface-hover, #F3F4F6);
}

.layout-primary-nav__link:focus-visible {
  outline: 2px solid var(--color-primary, #1D4ED8);
  outline-offset: 2px;
  z-index: 1;
}

.layout-primary-nav__link--active,
.layout-primary-nav__link[aria-current='page'] {
  background-color: var(--color-primary-subtle, rgba(29, 78, 216, 0.08));
  border-left-color: var(--color-primary, #1D4ED8);
  color: var(--color-primary, #1D4ED8);
  font-weight: var(--font-semibold, 600);
}

.layout-primary-nav__link--active:hover,
.layout-primary-nav__link[aria-current='page']:hover {
  background-color: var(--color-primary-subtle-hover, rgba(29, 78, 216, 0.12));
}

.layout-primary-nav__icon {
  color: inherit;
  flex-shrink: 0;
}

.layout-primary-nav__item--skeleton {
  min-height: 48px;
  padding: var(--space-2, 8px) var(--space-4, 16px);
}

.layout-primary-nav__skeleton {
  animation: layout-primary-nav-shimmer 1.4s ease-in-out infinite;
  border-radius: var(--radius-sm, 4px);
  height: 16px;
  width: 55%;
}

@keyframes layout-primary-nav-shimmer {
  0%, 100% { opacity: 0.5; }
  50% { opacity: 1; }
}

@media (min-width: 768px) {
  .layout-primary-nav {
    width: 64px;
  }

  .layout-primary-nav__toggle {
    display: none;
  }

  .layout-primary-nav__list {
    display: block;
  }

  .layout-primary-nav__list--open {
    box-shadow: none;
    margin: 0;
    max-height: none;
    overflow: visible;
    padding: var(--space-2, 8px) 0;
  }

  .layout-primary-nav__link {
    color: var(--color-ink-muted, #4B5563);
  }

  .layout-primary-nav__label {
    clip-path: inset(50%);
    height: 1px;
    overflow: hidden;
    position: absolute;
    white-space: nowrap;
    width: 1px;
  }
}

@media (min-width: 1024px) and (pointer: fine) {
  .layout-primary-nav {
    transition: width var(--transition-base, 200ms) ease-out;
    width: 64px;
  }

  .layout-primary-nav:hover,
  .layout-primary-nav:focus-within {
    width: 240px;
  }

  .layout-primary-nav:hover .layout-primary-nav__label,
  .layout-primary-nav:focus-within .layout-primary-nav__label {
    clip-path: none;
    height: auto;
    overflow: visible;
    position: static;
    text-overflow: ellipsis;
    white-space: nowrap;
    width: auto;
  }
}

@media (prefers-reduced-motion: reduce) {
  .layout-primary-nav,
  .layout-primary-nav__link,
  .layout-primary-nav__toggle,
  .layout-primary-nav__toggle-icon {
    transition: none;
  }

  .layout-primary-nav__skeleton {
    animation: none;
  }
}
`;

/**
 * Role-filtered primary navigation. Desktop (≥768px): 64px icon rail that
 * expands to 240px on hover/focus-within, labels visually-hidden-but-present
 * so screen-reader naming matches the expanded view. Mobile (<768px): a WAI
 * disclosure (toggle + accordion list); Escape closes and returns focus to the
 * trigger; a route change auto-closes. Rendering is synchronous — no
 * flash-of-permitted-content, no async filtering flicker.
 */
export function PrimaryNav(): ReactElement {
  const [isOpen, setIsOpen] = useState<boolean>(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const location = useLocation();

  // Top-level, unconditional hook calls (constant hook count); visibility is
  // then a plain synchronous lookup — never a useState/useEffect derivation,
  // which would flash permitted items for one render.
  const capabilities: ReadonlyMap<string, boolean> = new Map([
    ['generate:report', useHasPermission('generate', 'report')],
    ['view:report', useHasPermission('view', 'report')],
    ['manage_config:template', useHasPermission('manage_config', 'template')],
    ['approve:report', useHasPermission('approve', 'report')],
    ['view_audit:audit_log', useHasPermission('view_audit', 'audit_log')],
    ['manage_users:user', useHasPermission('manage_users', 'user')],
  ]);

  const visibleItems = NAV_ITEMS.filter((item) => capabilities.get(capabilityKey(item)) === true);
  // An empty table means the session is still booting (can([]) is fail-closed),
  // not a real empty state — the mirror guarantees `view:report` for every
  // canonical role. Reserve the item height so boot→resolved is a zero-shift
  // swap and announce the transient state instead of showing a blank nav.
  const isBootPending = visibleItems.length === 0;

  useEffect(() => {
    setIsOpen(false);
  }, [location.pathname]);

  const handleKeyDown = (event: KeyboardEvent<HTMLElement>): void => {
    if (event.key === 'Escape' && isOpen) {
      event.preventDefault();
      setIsOpen(false);
      // Typed ref focus — no document.querySelector with a runtime selector.
      triggerRef.current?.focus();
    }
  };

  return (
    <nav
      aria-label="Primary navigation"
      aria-busy={isBootPending}
      className="layout-primary-nav"
      onKeyDown={handleKeyDown}
    >
      <style>{PRIMARY_NAV_CSS}</style>
      <button
        aria-controls={MENU_LIST_ID}
        aria-expanded={isOpen}
        className={`layout-primary-nav__toggle${isOpen ? ' layout-primary-nav__toggle--open' : ''}`}
        onClick={() => setIsOpen((open) => !open)}
        ref={triggerRef}
        type="button"
      >
        <span aria-hidden="true" className="layout-primary-nav__toggle-icon">
          <IconMenu />
        </span>
        Menu
        <span className="layout-primary-nav__sr-only">— navigate between report modules</span>
      </button>
      <ul
        aria-busy={isBootPending || undefined}
        className={`layout-primary-nav__list${isOpen ? ' layout-primary-nav__list--open' : ''}`}
        id={MENU_LIST_ID}
        role="list"
      >
        {isBootPending
          ? Array.from({ length: MAX_NAV_ITEMS }, (_, index) => (
              <li aria-hidden="true" className="layout-primary-nav__item--skeleton" key={`nav-skeleton-${index}`}>
                <span className="layout-primary-nav__skeleton" style={{ opacity: 1 - index * 0.1 }} />
              </li>
            ))
          : null}
        {visibleItems.map((item) => {
          const ItemIcon = ICONS[item.icon];
          return (
            <li className="layout-primary-nav__item" key={item.to}>
              {/* NavLink sets aria-current="page" (exactly one item) and, with
                  default descendant matching, keeps a parent item active on
                  sub-routes like /generate/confirmation. */}
              <NavLink
                className={({ isActive }) =>
                  `layout-primary-nav__link${isActive ? ' layout-primary-nav__link--active' : ''}`
                }
                to={item.to}
              >
                <span aria-hidden="true" className="layout-primary-nav__icon">
                  <ItemIcon />
                </span>
                <span className="layout-primary-nav__label">{item.label}</span>
              </NavLink>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export default PrimaryNav;
