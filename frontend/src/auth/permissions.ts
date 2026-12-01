/*
 * ⚠️ NOT AN AUTHORIZATION CONTROL.
 * This module mirrors the server's role→permission matrix for UI rendering only:
 * it decides which affordances (nav items, CTAs, panels) are rendered. The
 * backend (Tech Spec §5.2) re-validates every request server-side and ignores
 * any client-supplied role flags. Removing a permission here does NOT revoke
 * server access; adding one here does NOT grant it. Never use `can()` to
 * authorize an API call or gate data rendering in place of the Bearer-token
 * check — the server is the sole authority.
 *
 * ADDITIVE MODEL: each role's set is a strict superset of the tier below it
 * (viewer ⊂ generator ⊂ approver ⊂ admin). To change a capability, edit the
 * tier where it is first introduced; never "fix" a downstream superset by
 * deleting entries from it — that breaks the union semantics `can()` relies on.
 *
 * DRIFT: this table must stay identical to the backend `role_permissions`
 * seeding. The companion unit test asserts this table's shape-hash against a
 * backend fixture; run it on every PR touching this file. The admin
 * ConfigurationPage renders the *server's* matrix as the source of truth —
 * this file only gates chrome/navigation.
 *
 * Keys are strictly `action:resource` literals — no wildcard ('*') entries.
 * The exposed sets omit mutation methods entirely (add/delete/clear throw
 * TypeError: not a function). Everything is built from spread/literal syntax —
 * no eval, new Function, or Proxy — keeping the module compatible with strict
 * CSP (`script-src 'self'`). Tampering via DevTools remains possible in
 * principle; server re-validation, not this module, is the real control.
 */

import type { Role } from '../types/auth';

// Single vocabulary for all UI gating. Deliberately distinct from the
// API-facing Action/Resource unions in types/auth.ts: consumers that gate
// chrome must import these, not the auth.ts ones.
export type Action =
  | 'view'
  | 'generate'
  | 'approve'
  | 'reject'
  | 'annotate'
  | 'export'
  | 'manage_users'
  | 'manage_config'
  | 'view_audit'
  | 'export_audit'
  | 'view_health'
  | 'schedule';

export type Resource =
  | 'report'
  | 'template'
  | 'user'
  | 'audit_log'
  | 'configuration'
  | 'data_source'
  | 'fiscal_calendar';

type PermissionKey = `${Action}:${Resource}`;

// Object.freeze(new Set(...)) does not block .add/.delete/.clear — Set storage
// lives in internal slots, not properties — so the gate exposes only the read
// members: mutation methods are structurally absent, not merely inert.
function readOnlySet(entries: readonly string[]): ReadonlySet<string> {
  const backing = new Set(entries);
  return Object.freeze({
    has: (key: string): boolean => backing.has(key),
    forEach: (callback: (value: string) => void): void => {
      backing.forEach((value) => callback(value));
    },
    entries: (): IterableIterator<[string, string]> => backing.entries(),
    keys: (): IterableIterator<string> => backing.keys(),
    values: (): IterableIterator<string> => backing.values(),
    get size(): number {
      return backing.size;
    },
    [Symbol.iterator]: (): IterableIterator<string> => backing[Symbol.iterator](),
  });
}

// Canonical table — binding contract with backend `role_permissions` seeding.
// Each tier is written as the previous tier plus its own additive grants.
const VIEWER_KEYS: readonly PermissionKey[] = ['view:report', 'export:report'];

const GENERATOR_KEYS: readonly PermissionKey[] = [
  ...VIEWER_KEYS,
  'generate:report',
  'annotate:report',
  'view:template',
  // Read-only configuration baseline (precision defaults) for Analysts and above.
  'view:configuration',
];

const APPROVER_KEYS: readonly PermissionKey[] = [
  ...GENERATOR_KEYS,
  'approve:report',
  'reject:report',
  'view:audit_log',
  'export:audit_log',
  'manage_config:template',
  'view:data_source',
];

const ADMIN_KEYS: readonly PermissionKey[] = [
  ...APPROVER_KEYS,
  'manage_users:user',
  'manage_config:configuration',
  'manage_config:fiscal_calendar',
  'manage_config:data_source',
  'view_health:data_source',
];

export const ROLE_PERMISSIONS: Record<Role, ReadonlySet<string>> = Object.freeze({
  viewer: readOnlySet(VIEWER_KEYS),
  generator: readOnlySet(GENERATOR_KEYS),
  approver: readOnlySet(APPROVER_KEYS),
  admin: readOnlySet(ADMIN_KEYS),
});

/**
 * Client-side UI gate only: union of the given roles' permission sets.
 * Fail-closed — returns false for empty/malformed role lists, role strings the
 * table doesn't know, and any unlisted action/resource combination. Never
 * authorizes execution; the server re-checks every call.
 */
export function can(roles: Role[], action: Action, resource: Resource): boolean {
  if (!Array.isArray(roles) || roles.length === 0) {
    return false;
  }
  const key: string = `${action}:${resource}`;
  // Optional chaining keeps an unrecognized role (backend enum added ahead of
  // this mirror) contributing zero permissions instead of crashing the render.
  return roles.some((role) => ROLE_PERMISSIONS[role]?.has(key) ?? false);
}

// Human-readable identity shown in nav chrome, UserMenu, ForbiddenPage copy,
// and SoD warning text. Professional titles only — never technical identifiers.
export const ROLE_LABELS: Record<Role, string> = Object.freeze({
  viewer: 'Executive Viewer',
  generator: 'Financial Analyst',
  approver: 'Controller / Approver',
  admin: 'Administrator',
});

// Advisory pre-warning for RoleAssignmentMatrix only: the server rejects SoD
// violations authoritatively (POST /users/{id}/roles → 403 SOD_VIOLATION); the
// client must never block the API call based on this list.
export const SOD_CONFLICTS: ReadonlyArray<readonly [Role, Role]> = Object.freeze([
  Object.freeze(['generator', 'approver'] as const),
  Object.freeze(['approver', 'admin'] as const),
  Object.freeze(['generator', 'admin'] as const),
]);
