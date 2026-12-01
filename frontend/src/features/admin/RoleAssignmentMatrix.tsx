import { useEffect, useMemo, useState } from 'react';
import type { ChangeEvent, CSSProperties, KeyboardEvent, ReactElement } from 'react';

import { Button } from '../../components/ui/Button';
import { toastBus } from '../../components/ui/Toast';
import { ApiError, StepUpInProgressError, useMfaStepUp } from '../../auth/useMfaStepUp';
import { can, ROLE_LABELS, SOD_CONFLICTS } from '../../auth/permissions';
import type { Action, Resource } from '../../auth/permissions';
import type { Role } from '../../types/auth';

/**
 * Controlled role-assignment matrix for a single user (UsersPage molecule).
 *
 * The parent owns persistence: this component only emits additive `Role[]`
 * deltas through `onChange` and hands the freshly minted step-up token straight
 * to `onSave`. `permissions.ts` and `detectSodConflicts` are UI mirrors — the
 * backend re-validates authorization and segregation of duties on every save.
 */
export interface RoleAssignmentMatrixProps {
  userId: string;
  roles: Role[];
  onChange(next: Role[]): void;
  onSave(stepUpToken: string): Promise<void>;
}

const ROLE_ORDER: readonly Role[] = ['viewer', 'generator', 'approver', 'admin'];
const VALID_ROLES: ReadonlySet<string> = new Set<string>(ROLE_ORDER);

// Upstream text can carry control chars or be huge; cap and strip before it
// reaches a toast description or an accessible name (CWE-79 / SR corruption).
const MAX_COPY_LENGTH = 280;

const GENERIC_FAILURE_DETAIL =
  'The change was not saved. Your selection is preserved — try again in a moment, or contact IT Support if this persists.';

interface CapabilityCheck {
  action: Action;
  resource: Resource;
  text: string;
}

// Canonical short capability list. Keys must exist in the permissions mirror;
// an unlisted key silently renders as "not granted", so keep them in sync there.
const CAPABILITY_CHECKS: readonly CapabilityCheck[] = Object.freeze([
  Object.freeze({ action: 'view', resource: 'report', text: 'View' }),
  Object.freeze({ action: 'generate', resource: 'report', text: 'Generate' }),
  Object.freeze({ action: 'approve', resource: 'report', text: 'Approve' }),
  Object.freeze({ action: 'export', resource: 'report', text: 'Export' }),
  Object.freeze({ action: 'view', resource: 'audit_log', text: 'Read audit logs' }),
  Object.freeze({ action: 'manage_users', resource: 'user', text: 'Manage users' }),
]);

const SR_ONLY: CSSProperties = {
  clipPath: 'inset(50%)',
  height: 1,
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: 1,
};

function safeText(value: unknown): string {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, MAX_COPY_LENGTH);
}

/** Coerce any role list to a sorted, de-duplicated, implicitly-additive set. */
export function normalizeRoles(next: readonly string[]): Role[] {
  const known = next.filter((role): role is Role => VALID_ROLES.has(role));
  const unique = new Set<Role>(known);
  // Viewer is the additive floor: any assignment without it still grants read.
  if (unique.size > 0 && [...unique].some((role) => role !== 'viewer')) {
    unique.add('viewer');
  }
  return ROLE_ORDER.filter((role) => unique.has(role));
}

function describeSodPair(pair: readonly [Role, Role]): string {
  return `${ROLE_LABELS[pair[0]]} + ${ROLE_LABELS[pair[1]]} together may violate segregation of duties: one account could generate, approve and change audit records.`;
}

/**
 * Advisory pre-warning mirroring the server rule; empty array when clean.
 *
 * SYNC: mirrors the backend SoD rule (Tech Spec §5.2 — POST /users/{id}/roles
 * answers 403 SOD_VIOLATION). Change both sides together; the server is the
 * only enforcer and this function must never suppress the request. Strings are
 * compile-time constants built from ROLE_LABELS/SOD_CONFLICTS only — never feed
 * API or error payloads in here (keeps the warning panel injection-free).
 */
export function detectSodConflicts(roles: Role[]): string[] {
  const assigned = new Set(normalizeRoles(roles));
  return SOD_CONFLICTS.filter(([left, right]) => assigned.has(left) && assigned.has(right)).map(
    describeSodPair,
  );
}

function capabilitySummary(role: Role): string {
  const granted = CAPABILITY_CHECKS.filter((check) => can([role], check.action, check.resource)).map(
    (check) => check.text,
  );
  return granted.length > 0 ? granted.join(' · ') : 'No additional capabilities';
}

interface ErrorCopy {
  title: string;
  detail: string;
}

/**
 * Map a thrown value to render-safe toast copy. `ApiError.userMessage` is the
 * only field the auth seam marks as safe to display; no token material or raw
 * error detail is ever interpolated here.
 */
function describeError(err: unknown): ErrorCopy {
  if (err instanceof ApiError) {
    const detail = safeText(err.userMessage);
    return { title: 'Role assignment failed', detail: detail.length > 0 ? detail : GENERIC_FAILURE_DETAIL };
  }
  return { title: 'Role assignment failed', detail: GENERIC_FAILURE_DETAIL };
}

const SECTION_STYLE: CSSProperties = {
  alignSelf: 'flex-start',
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  maxWidth: '680px',
  padding: 'var(--space-6, 24px)',
  width: '100%',
};

const TABLE_STYLE: CSSProperties = {
  borderCollapse: 'collapse',
  tableLayout: 'auto',
  width: '100%',
};

const HEAD_CELL_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border, #D1D5DB)',
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  textAlign: 'left',
};

const ROW_STYLE: CSSProperties = {
  borderTop: '1px solid var(--color-border-light, #E5E7EB)',
};

const CELL_STYLE: CSSProperties = {
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  verticalAlign: 'middle',
};

const HIT_AREA_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'inline-flex',
  height: 'var(--touch-target, 44px)',
  justifyContent: 'center',
  width: 'var(--touch-target, 44px)',
};

const CHECKBOX_STYLE: CSSProperties = {
  accentColor: 'var(--color-primary, #2563EB)',
  cursor: 'pointer',
  height: 20,
  margin: 0,
  width: 20,
};

const CHECKBOX_DISABLED_STYLE: CSSProperties = {
  ...CHECKBOX_STYLE,
  cursor: 'not-allowed',
};

const ROLE_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  cursor: 'pointer',
  display: 'block',
  fontSize: 'var(--text-base, 16px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-tight, 1.25)',
};

const ROLE_LABEL_DISABLED_STYLE: CSSProperties = {
  ...ROLE_LABEL_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
  cursor: 'not-allowed',
};

const CAPABILITY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-normal, 400)',
  lineHeight: 'var(--leading-normal, 1.5)',
  maxWidth: '65ch',
};

const NOTE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  display: 'block',
  fontSize: 'var(--text-xs, 12px)',
  fontStyle: 'italic',
  lineHeight: 'var(--leading-normal, 1.5)',
};

const ALERT_STYLE: CSSProperties = {
  background: 'var(--color-warning-bg, #FFFBEB)',
  border: '1px solid var(--color-warning-border, rgba(180, 83, 9, 0.35))',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-warning-text, #92400E)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-4, 16px)',
};

const ACKNOWLEDGE_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  gap: 'var(--space-3, 12px)',
  minHeight: 'var(--touch-target, 44px)',
};

const BODY_COPY_STYLE: CSSProperties = {
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
};

const MUTED_COPY_STYLE: CSSProperties = {
  ...BODY_COPY_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
};

/**
 * Renders the four canonical roles as checkable rows, warns early about
 * segregation-of-duties combinations, and requires MFA step-up before the
 * parent's privileged save runs. The `userId` prop is a parent-owned lookup key
 * and is deliberately never rendered as DOM text.
 */
export default function RoleAssignmentMatrix({
  roles,
  onChange,
  onSave,
}: RoleAssignmentMatrixProps): ReactElement {
  const { requireStepUp, isChallenging } = useMfaStepUp();
  const [acknowledged, setAcknowledged] = useState(false);
  const [isSaving, setIsSaving] = useState(false);

  const selected = useMemo(() => normalizeRoles(roles), [roles]);
  const conflicts = useMemo(() => detectSodConflicts(roles), [roles]);
  const conflictSignature = conflicts.join('\n');

  useEffect(() => {
    setAcknowledged(false);
  }, [conflictSignature]);

  const busy = isChallenging || isSaving;
  const hasUnacknowledgedConflict = conflicts.length > 0 && !acknowledged;
  const viewerImplicit = selected.some((role) => role !== 'viewer');
  const noRolesAssigned = selected.length === 0;

  const handleToggle = (role: Role) => (event: ChangeEvent<HTMLInputElement>): void => {
    const next = event.target.checked
      ? normalizeRoles([...roles, role])
      : normalizeRoles(roles.filter((candidate) => candidate !== role));
    onChange(next);
  };

  const handleCancelChallenge = (): void => {
    useMfaStepUp.cancelPending();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLElement>): void => {
    if (event.key === 'Escape' && isChallenging) {
      event.preventDefault();
      handleCancelChallenge();
    }
  };

  const handleSave = async (): Promise<void> => {
    if (busy) {
      return;
    }
    // Flipped before the first await so the button paints its spinner < 100ms.
    setIsSaving(true);
    try {
      let stepUpToken: string = await requireStepUp('Change role assignments');
      try {
        // Function-scoped only: never stored, cached, logged, or rendered.
        await onSave(stepUpToken);
      } finally {
        stepUpToken = '';
      }
      toastBus.push({
        tone: 'success',
        title: 'Roles updated',
        description: 'The change was audit-logged.',
      });
    } catch (err) {
      if (err instanceof StepUpInProgressError) {
        // Never auto-retry: the first challenge is still live.
        toastBus.push({
          tone: 'info',
          title: 'Security check already running',
          description: 'Complete or cancel the verification in progress, then try again.',
        });
      } else if (err instanceof ApiError) {
        const { title, detail } = describeError(err);
        toastBus.push({ tone: 'error', title, description: detail });
      } else {
        // IdP challenge dismissed / session lapsed: no token, no mutation.
        toastBus.push({
          tone: 'info',
          title: 'Verification cancelled',
          description: 'No changes were saved. Your selection is still here.',
        });
      }
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <section
      aria-busy={busy}
      aria-label="Role assignments"
      onKeyDown={handleKeyDown}
      style={SECTION_STYLE}
    >
      <h3
        style={{
          color: 'var(--color-ink, #1F2937)',
          fontSize: 'var(--text-lg, 18px)',
          fontWeight: 'var(--font-semibold, 600)',
          lineHeight: 'var(--leading-tight, 1.25)',
          margin: 0,
        }}
      >
        Role assignments
      </h3>

      {busy ? (
        <p role="status" style={MUTED_COPY_STYLE}>
          Verifying your identity. Complete the security check in the browser window.
        </p>
      ) : null}

      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: 'var(--space-4, 16px)',
          opacity: busy ? 0.85 : 1,
          transition: 'opacity var(--transition-base, 200ms ease-out)',
        }}
      >
        <table style={TABLE_STYLE}>
          <caption style={SR_ONLY}>
            Assign roles to control this user&apos;s access capabilities. Capabilities shown are a
            preview; backend validation is final.
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ ...HEAD_CELL_STYLE, width: 'var(--touch-target, 44px)' }}>
                <span style={SR_ONLY}>Assign</span>
                <span aria-hidden="true">
                  <svg
                    aria-hidden="true"
                    focusable="false"
                    height={16}
                    viewBox="0 0 20 20"
                    width={16}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={1.75}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <rect x="3.5" y="3.5" width="13" height="13" rx="2.5" />
                    <path d="M7 10.2 9.2 12.4 13.2 7.8" />
                  </svg>
                </span>
              </th>
              <th scope="col" style={HEAD_CELL_STYLE}>
                Role
              </th>
              <th scope="col" style={HEAD_CELL_STYLE}>
                Capabilities
              </th>
            </tr>
          </thead>
          <tbody>
            {ROLE_ORDER.map((role) => {
              const isViewer = role === 'viewer';
              const lockedByImplicit = isViewer && viewerImplicit;
              const disabled = busy || lockedByImplicit;
              const checked = isViewer
                ? selected.includes('viewer') || viewerImplicit
                : selected.includes(role);
              const describedBy = isViewer ? `cap-${role} viewer-note` : `cap-${role}`;

              return (
                <tr key={role} style={ROW_STYLE}>
                  <td style={{ ...CELL_STYLE, width: 'var(--touch-target, 44px)' }}>
                    <span style={HIT_AREA_STYLE}>
                      <input
                        id={`role-${role}`}
                        type="checkbox"
                        checked={checked}
                        disabled={disabled}
                        aria-describedby={describedBy}
                        onChange={handleToggle(role)}
                        style={disabled ? CHECKBOX_DISABLED_STYLE : CHECKBOX_STYLE}
                      />
                    </span>
                  </td>
                  <th scope="row" style={{ ...CELL_STYLE, textAlign: 'left' }}>
                    <label
                      htmlFor={`role-${role}`}
                      style={disabled ? ROLE_LABEL_DISABLED_STYLE : ROLE_LABEL_STYLE}
                    >
                      {ROLE_LABELS[role]}
                      {isViewer ? (
                        <span id="viewer-note" style={NOTE_STYLE}>
                          Included automatically with any other role.
                        </span>
                      ) : null}
                    </label>
                  </th>
                  <td id={`cap-${role}`} style={{ ...CELL_STYLE, ...CAPABILITY_STYLE }}>
                    {capabilitySummary(role)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>

        {noRolesAssigned ? (
          <p style={MUTED_COPY_STYLE}>
            No role currently assigned. This user will not see any financial data until a role is
            assigned.
          </p>
        ) : null}

        {conflicts.length > 0 ? (
          <div aria-live="assertive" role="alert" style={ALERT_STYLE}>
            <div style={{ alignItems: 'flex-start', display: 'flex', gap: 'var(--space-3, 12px)' }}>
              <svg
                aria-hidden="true"
                focusable="false"
                height={20}
                viewBox="0 0 20 20"
                width={20}
                fill="none"
                stroke="currentColor"
                strokeWidth={1.75}
                strokeLinecap="round"
                strokeLinejoin="round"
                style={{ flexShrink: 0 }}
              >
                <path d="M10 3 18 16.5H2Z" />
                <path d="M10 8v4" />
                <path d="M10 14.5h.01" />
              </svg>
              <p style={{ ...BODY_COPY_STYLE, fontWeight: 'var(--font-medium, 500)' }}>
                Segregation-of-duties conflict detected
              </p>
            </div>

            <ul
              style={{
                fontSize: 'var(--text-sm, 14px)',
                lineHeight: 'var(--leading-normal, 1.5)',
                margin: 0,
                paddingLeft: 'var(--space-6, 24px)',
              }}
            >
              {conflicts.map((conflict) => (
                <li key={conflict}>{conflict}</li>
              ))}
            </ul>

            <p style={BODY_COPY_STYLE}>
              This is an early preview only — backend validation is final. Contact your Compliance
              Officer if this combination is required.
            </p>

            <div style={ACKNOWLEDGE_ROW_STYLE}>
              <input
                id="sod-acknowledge"
                type="checkbox"
                checked={acknowledged}
                disabled={busy}
                aria-describedby="sod-ack-desc"
                onChange={(event: ChangeEvent<HTMLInputElement>) => setAcknowledged(event.target.checked)}
                style={busy ? CHECKBOX_DISABLED_STYLE : CHECKBOX_STYLE}
              />
              <label
                htmlFor="sod-acknowledge"
                style={{
                  color: 'var(--color-ink, #1F2937)',
                  cursor: busy ? 'not-allowed' : 'pointer',
                  fontSize: 'var(--text-sm, 14px)',
                  fontWeight: 'var(--font-medium, 500)',
                  lineHeight: 'var(--leading-normal, 1.5)',
                }}
              >
                I understand — submit for backend validation anyway
              </label>
            </div>

            <span id="sod-ack-desc" style={BODY_COPY_STYLE}>
              The server still decides; this checkbox only confirms you saw the warning.
            </span>
          </div>
        ) : null}
      </div>

      <div
        style={{
          alignItems: 'center',
          display: 'flex',
          flexWrap: 'wrap',
          gap: 'var(--space-3, 12px)',
        }}
      >
        <Button
          variant="primary"
          size="md"
          loading={busy}
          disabled={hasUnacknowledgedConflict}
          onClick={handleSave}
          aria-describedby={hasUnacknowledgedConflict ? 'role-save-hint' : undefined}
          style={{ minWidth: 200 }}
        >
          {isChallenging ? 'Verifying identity…' : 'Save role assignments'}
        </Button>
        {isChallenging ? (
          <Button variant="secondary" size="md" onClick={handleCancelChallenge}>
            Cancel verification
          </Button>
        ) : null}
      </div>

      {hasUnacknowledgedConflict ? (
        <p id="role-save-hint" style={MUTED_COPY_STYLE}>
          Save is unavailable until you acknowledge the segregation-of-duties warning above.
        </p>
      ) : null}
    </section>
  );
}
