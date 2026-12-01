import { Link, useLocation } from 'react-router-dom';

export interface Crumb {
  label: string;
  to?: string;
}

interface BreadcrumbsProps {
  items?: Crumb[];
  fallbackFromRoute?: boolean;
}

interface InternalCrumb extends Crumb {
  title?: string;
}

// Static label table: segment slug -> human label. Only string literals;
// never derived from API payloads so no financial text reaches chrome.
const SEGMENT_LABELS: Record<string, string> = {
  reports: 'Reports',
  report: 'Report',
  admin: 'Admin',
  users: 'Users',
  user: 'User',
  approval: 'Approval',
  templates: 'Templates',
  template: 'Template',
  audit: 'Audit',
  dashboard: 'Dashboard',
};

const TRUNCATE_LABEL_LENGTH = 24;

// Same-origin absolute path only: leading "/" but never "//" (protocol-relative),
// and a restricted charset so javascript:/data:/blob: and dot-segments can't reach href.
const SAFE_PATH_RE = /^\/(?!\/)[A-Za-z0-9_\-/]*$/;

function sanitizeSegment(raw: string): string {
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    // Malformed percent-encoding: keep raw and strip via allowlist below.
  }
  return decoded.replace(/[^A-Za-z0-9_-]/g, '');
}

function truncateCodepoints(value: string, max = 8): string {
  return Array.from(value)
    .slice(0, max)
    .join('');
}

function isOpaqueId(segment: string): boolean {
  return (
    /^[A-Za-z0-9_-]+$/.test(segment) &&
    segment.length >= 8 &&
    /[0-9]/.test(segment)
  );
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

/** Maps a pathname into a Home-rooted crumb trail using the static label table. */
function deriveCrumbs(pathname: string): InternalCrumb[] {
  const crumbs: InternalCrumb[] = [{ label: 'Home', to: '/' }];
  const segments = pathname.replace(/\/+$/, '').split('/').filter(Boolean);

  let previousSlug = '';
  let path = '';
  for (const rawSegment of segments) {
    const segment = sanitizeSegment(rawSegment);
    if (!segment) continue;
    path += `/${segment}`;

    const knownLabel = SEGMENT_LABELS[segment];
    const previousLabel = SEGMENT_LABELS[previousSlug];
    if (knownLabel) {
      crumbs.push({ label: knownLabel, to: path });
    } else if (previousLabel && isOpaqueId(segment)) {
      const shortId = truncateCodepoints(segment);
      crumbs.push({
        label: `${previousLabel} ${shortId}`,
        to: path,
        title: segment,
      });
    } else {
      const label = capitalize(segment);
      crumbs.push({
        label,
        to: path,
        title: label.length > TRUNCATE_LABEL_LENGTH ? label : undefined,
      });
    }
    previousSlug = segment;
  }

  // The final crumb is the current location: never a self-referential link.
  delete crumbs[crumbs.length - 1].to;
  return crumbs;
}

/**
 * Breadcrumb trail for the AppShell header. Renders the WAI-ARIA breadcrumb
 * pattern; uses explicit items or derives them from the current route.
 */
export default function Breadcrumbs({
  items,
  fallbackFromRoute = false,
}: BreadcrumbsProps) {
  const location = useLocation();

  const resolved: InternalCrumb[] = items?.length
    ? items
    : fallbackFromRoute
      ? deriveCrumbs(location.pathname)
      : [];

  if (!resolved.length) return null;

  return (
    <nav aria-label="Breadcrumb" className="layout-breadcrumbs">
      <ol className="layout-breadcrumbs__list">
        {resolved.map((crumb, index) => {
          const isLast = index === resolved.length - 1;
          const safeTo =
            !isLast && crumb.to && SAFE_PATH_RE.test(crumb.to)
              ? crumb.to
              : undefined;
          const titleAttr =
            crumb.title ??
            (crumb.label.length > TRUNCATE_LABEL_LENGTH ? crumb.label : undefined);

          return (
            <li
              key={`${crumb.to ?? crumb.label}-${index}`}
              className="layout-breadcrumbs__item"
            >
              {safeTo ? (
                <Link to={safeTo} className="layout-breadcrumbs__link" title={titleAttr}>
                  {crumb.label}
                </Link>
              ) : (
                <span
                  className={
                    isLast
                      ? 'layout-breadcrumbs__current'
                      : 'layout-breadcrumbs__text'
                  }
                  aria-current={isLast ? 'page' : undefined}
                  title={titleAttr}
                >
                  {crumb.label}
                </span>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
