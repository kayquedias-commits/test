/**
 * Application shell — the single presentation frame for every authenticated
 * route (Tech Spec §6.2): skip link, semantic header (identity, breadcrumbs,
 * notifications, identity menu), the role-filtered primary nav column, the
 * `<main>` canvas and an optional metadata aside. Each landmark is emitted
 * exactly once per page and the nav column's rail behaviour stays owned by
 * PrimaryNav, so every persona page inherits one identical structure
 * (Jakob's Law, Nielsen #4).
 *
 * @security `title` is untrusted display data (it can originate from a report
 * label or an admin-configured page name) and is sanitized before it reaches
 * the `document.title` sink — control characters, URI schemes, HTML-significant
 * characters and monetary amounts are removed and the result is codepoint-capped
 * (CWE-79 DOM sink; §6.10 forbids financial figures in titles/history). React
 * does NOT escape `document.title` writes the way it escapes JSX text.
 * `children`, `aside` and `breadcrumbItems` are passed through untouched so
 * React's JSX escaping stays the only render path — no `dangerouslySetInnerHTML`,
 * `innerHTML`, `eval` or `new Function` exists in this tree, and no URL is built
 * from a display string. The skip link's `href` is a hardcoded fragment literal,
 * so no `javascript:`/`data:` target is reachable, and no `<form>` wraps the
 * header cluster: logout stays a CSRF-safe button+Bearer flow (§6.10).
 * The shell is deliberately role-agnostic — route guards in RequireRole own
 * authorization, so rendering here can neither grant nor revoke access (A01).
 */

import { useEffect, useRef } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { Link } from 'react-router-dom';

import type { Crumb } from './Breadcrumbs';
import Breadcrumbs from './Breadcrumbs';
import PrimaryNav from './PrimaryNav';
import UserMenu from './UserMenu';
import NotificationBell from '../../features/notifications/NotificationBell';

const PRODUCT_NAME = 'Financial Reports';
const TITLE_SEPARATOR = ' — ';

/** Single source for both the element id and the skip-link fragment. */
const MAIN_CONTENT_ID = 'main-content';

/** Literal, never prop-derived: keeps a `javascript:` target unreachable. */
const SKIP_LINK_HREF = `#${MAIN_CONTENT_ID}`;

const SKIP_LINK_LABEL = 'Skip to main content';

/** Screen-reader/extension consumers choke on unbounded strings. */
const MAX_TITLE_CHARS = 100;

const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;
const SCHEME_RE = /(?:javascript|data|vbscript|file)\s*:/gi;
const MARKUP_RE = /[<>"'&]/g;
const WHITESPACE_RE = /\s+/g;

/** `$1,234.56`, `1,234.56`, `$56` — grouped or currency-prefixed amounts only,
    so period labels like "Q3 2024" survive. */
const AMOUNT_RE = /(?:\$\s*)?\d{1,3}(?:,\d{3})+(?:\.\d{1,4})?|\$\s*\d+(?:\.\d{1,4})?/g;

const APP_SHELL_CSS = `
.layout-app-shell {
  --shell-header-height: 56px;
  --shell-nav-rail: 64px;
  --shell-aside-width: 320px;

  display: grid;
  grid-template-areas:
    "header"
    "nav"
    "main"
    "aside";
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: minmax(var(--shell-header-height), auto) auto 1fr auto;
  min-height: 100vh;
  min-height: 100dvh;
}

/* Clip instead of a negative offset: a 1px clipped box is focusable without
   ever creating an off-screen scroll region, and it is a no-arg tab stop that
   becomes fully visible the instant it receives focus. */
.layout-app-shell__skip-link {
  background: var(--color-primary, #1D4ED8);
  border-radius: var(--radius-md, 8px);
  clip-path: inset(100%);
  color: var(--color-primary-contrast, #FFFFFF);
  font-family: var(--font-sans, inherit);
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-semibold, 600);
  height: 1px;
  left: 0;
  line-height: var(--leading-tight, 1.25);
  overflow: hidden;
  position: fixed;
  text-decoration: none;
  top: 0;
  width: 1px;
  z-index: var(--z-live, 900);
}

.layout-app-shell__skip-link:focus {
  box-shadow: var(--shadow-lg, 0 10px 15px -3px rgba(0, 0, 0, 0.1));
  clip-path: none;
  height: auto;
  left: var(--space-2, 8px);
  min-height: var(--touch-target, 44px);
  outline: 2px solid var(--color-primary-contrast, #FFFFFF);
  outline-offset: -4px;
  padding: var(--space-3, 12px) var(--space-4, 16px);
  top: var(--space-2, 8px);
  width: auto;
}

.layout-app-shell__header {
  align-items: center;
  background: var(--color-surface, #FFFFFF);
  border-bottom: 1px solid var(--color-border, #D1D5DB);
  box-shadow: var(--shadow-sm, 0 1px 2px rgba(0, 0, 0, 0.05));
  box-sizing: border-box;
  display: grid;
  gap: var(--space-1, 4px) var(--space-4, 16px);
  grid-area: header;
  grid-template-areas:
    "brand actions"
    "trail trail";
  grid-template-columns: minmax(0, 1fr) auto;
  min-height: var(--shell-header-height, 56px);
  padding: var(--space-1, 4px) var(--space-4, 16px);
  position: sticky;
  top: 0;
  z-index: var(--z-sticky-header, 110);
}

.layout-app-shell__brand {
  align-items: center;
  box-sizing: border-box;
  color: var(--color-primary, #1D4ED8);
  display: inline-flex;
  font-family: var(--font-sans, inherit);
  font-size: var(--text-lg, 18px);
  font-weight: var(--font-bold, 700);
  grid-area: brand;
  line-height: var(--leading-tight, 1.25);
  min-height: var(--touch-target, 44px);
  min-width: var(--touch-target, 44px);
  overflow: hidden;
  padding: var(--space-1, 4px) var(--space-2, 8px);
  text-decoration: none;
  text-overflow: ellipsis;
  transition: color var(--transition-fast, 150ms ease-out);
  white-space: nowrap;
}

.layout-app-shell__brand:hover {
  color: var(--color-primary-hover, #1E40AF);
}

.layout-app-shell__brand:active {
  color: var(--color-primary-active, #1E3A8A);
}

.layout-app-shell__brand:focus-visible {
  outline: 2px solid var(--color-primary, #1D4ED8);
  outline-offset: 2px;
}

.layout-app-shell__trail {
  grid-area: trail;
  min-width: 0;
  overflow: hidden;
}

/* Poll-driven badge repaints stay inside this box (UX gap #6, INP budget).
   `layout` containment makes the box a containing block, but each menu already
   owns `position: relative`, so neither popover is re-anchored by it. */
.layout-app-shell__actions {
  align-items: center;
  contain: layout style;
  display: flex;
  flex-shrink: 0;
  gap: var(--space-2, 8px);
  grid-area: actions;
  justify-self: end;
}

/* Fixed-width grid track at every desktop breakpoint: PrimaryNav paints its own
   64px -> 240px expansion over the canvas, so the main track never reflows and
   the rail animation cannot contribute to CLS. `layout style` (never `paint`)
   isolates the repaint without clipping that expansion. */
.layout-app-shell__nav-column {
  contain: layout style;
  grid-area: nav;
  min-width: 0;
  position: relative;
  z-index: var(--z-nav, 100);
}

.layout-app-shell__main {
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  grid-area: main;
  min-height: 400px;
  padding: var(--space-4, 16px);
}

/* Reaches focus only from the skip link (tabIndex -1 is not a tab stop), so the
   ring is shown on plain :focus — no outline is ever removed without the
   replacement above already being the visible state. */
.layout-app-shell__main:focus {
  outline: 2px solid var(--color-primary, #1D4ED8);
  outline-offset: -2px;
}

.layout-app-shell__content {
  margin-inline: auto;
  max-width: var(--content-max-width, 1280px);
  width: 100%;
}

.layout-app-shell__aside {
  background: var(--color-surface-sunken, #F3F4F6);
  border-top: 1px solid var(--color-border, #D1D5DB);
  box-sizing: border-box;
  grid-area: aside;
  min-width: 0;
  padding: var(--space-4, 16px);
}

@media (min-width: 768px) {
  .layout-app-shell {
    grid-template-areas:
      "header header"
      "nav    main"
      "nav    aside";
    grid-template-columns: var(--shell-nav-rail, 64px) minmax(0, 1fr);
    grid-template-rows: minmax(var(--shell-header-height, 56px), auto) 1fr auto;
  }

  .layout-app-shell__header {
    grid-template-areas: "brand trail actions";
    grid-template-columns: auto minmax(0, 1fr) auto;
    padding: var(--space-1, 4px) var(--space-6, 24px);
  }

  .layout-app-shell__nav-column {
    height: calc(100vh - var(--shell-header-height, 56px));
    height: calc(100dvh - var(--shell-header-height, 56px));
    position: sticky;
    top: var(--shell-header-height, 56px);
  }

  .layout-app-shell__main {
    padding: var(--space-6, 24px);
  }
}

@media (min-width: 1024px) {
  .layout-app-shell {
    grid-template-areas:
      "header header header"
      "nav    main    aside";
    grid-template-columns: var(--shell-nav-rail, 64px) minmax(0, 1fr) var(--shell-aside-width, 320px);
    grid-template-rows: minmax(var(--shell-header-height, 56px), auto) 1fr;
  }

  .layout-app-shell__aside {
    border-left: 1px solid var(--color-border, #D1D5DB);
    border-top: none;
  }

  .layout-app-shell__main {
    padding: var(--space-8, 32px);
  }
}

/* Without an aside the third track is dropped rather than left as an empty
   gutter — a dead 320px column would break figure/ground (Nielsen #8). */
@media (min-width: 1024px) {
  .layout-app-shell--no-aside {
    grid-template-areas:
      "header header"
      "nav    main";
    grid-template-columns: var(--shell-nav-rail, 64px) minmax(0, 1fr);
  }
}

@media (prefers-reduced-motion: reduce) {
  .layout-app-shell__brand {
    transition: none;
  }
}
`;

/**
 * Hardens a page name for the `document.title` sink: control characters and URI
 * schemes removed, monetary amounts stripped (§6.10), HTML-significant
 * characters dropped, whitespace collapsed, then capped by codepoint.
 */
function normalizeTitle(raw: string): string {
  let value = raw.replace(CONTROL_CHARS_RE, ' ').replace(SCHEME_RE, '');

  // Defense-in-depth against title-bar spoofing only; callers must still never
  // pass a figure here, and the amount guard is not the primary control.
  if (value.search(AMOUNT_RE) !== -1) {
    console.warn('[AppShell] financial value omitted from the page title');
    value = value.replace(AMOUNT_RE, ' ');
  }

  const flattened = value.replace(MARKUP_RE, '').replace(WHITESPACE_RE, ' ').trim();
  return Array.from(flattened).slice(0, MAX_TITLE_CHARS).join('');
}

/** Composes the browser-tab title; a missing page name yields the bare product. */
function titleFor(title?: string): string {
  const page = normalizeTitle(title ?? '');
  return page === '' ? PRODUCT_NAME : `${page}${TITLE_SEPARATOR}${PRODUCT_NAME}`;
}

export interface AppShellProps {
  /** The page's own content; rendered untouched inside the `<main>` canvas. */
  children: ReactNode;
  /** Right-hand metadata panel (viewer/approval pages). Absent ⇒ no `<aside>` element at all. */
  aside?: ReactNode;
  /** Explicit crumb trail; omitted ⇒ Breadcrumbs derives one from the route. */
  breadcrumbItems?: Crumb[];
  /** Route or report-type label only — never a financial figure (§6.10). */
  title?: string;
  /** Child-driven loading contract: surfaces `aria-busy` on `<main>`. */
  isBusy?: boolean;
}

/**
 * The three-region authenticated page frame. Mobile: one column, content-first
 * reading order. Tablet (≥768px): fixed nav column + canvas, aside stacked under
 * the content. Desktop (≥1024px): nav rail | canvas | 320px aside. Renders
 * synchronously — the shell itself owns no data fetching or loading state.
 */
export function AppShell({
  aside,
  breadcrumbItems,
  children,
  isBusy,
  title,
}: AppShellProps): ReactElement {
  const mainRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    document.title = titleFor(title);
    // A shell unmounting under a fast route change must not leave its title
    // behind as the new page's tab label.
    return () => {
      document.title = PRODUCT_NAME;
    };
  }, [title]);

  // The fragment navigation also runs without JS, so focus is set here as well
  // rather than by cancelling the default.
  const focusMain = (): void => {
    mainRef.current?.focus();
  };

  const hasAside = aside !== undefined && aside !== null;

  return (
    <div className={`layout-app-shell${hasAside ? '' : ' layout-app-shell--no-aside'}`}>
      <style>{APP_SHELL_CSS}</style>
      <a className="layout-app-shell__skip-link" href={SKIP_LINK_HREF} onClick={focusMain}>
        {SKIP_LINK_LABEL}
      </a>

      <header className="layout-app-shell__header">
        {/* The role home is resolved by the router's `/` redirect, which keeps
            this frame free of any role inspection (A01). */}
        <Link className="layout-app-shell__brand" to="/">
          {PRODUCT_NAME}
        </Link>
        <div className="layout-app-shell__trail">
          <Breadcrumbs fallbackFromRoute items={breadcrumbItems} />
        </div>
        <div className="layout-app-shell__actions">
          <NotificationBell />
          <UserMenu />
        </div>
      </header>

      <div className="layout-app-shell__nav-column">
        <PrimaryNav />
      </div>

      <main
        id={MAIN_CONTENT_ID}
        className="layout-app-shell__main"
        ref={mainRef}
        tabIndex={-1}
        aria-busy={isBusy || undefined}
      >
        <div className="layout-app-shell__content">{children}</div>
      </main>

      {hasAside && (
        <aside aria-label="Report metadata and annotations" className="layout-app-shell__aside">
          {aside}
        </aside>
      )}
    </div>
  );
}

export default AppShell;
