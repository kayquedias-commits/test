export type Role = 'viewer' | 'generator' | 'approver' | 'admin';

export type Action =
  | 'view_report' | 'generate_report' | 'annotate_report' | 'approve_report' | 'reject_report'
  | 'export_report' | 'view_history' | 'manage_templates' | 'schedule_templates'
  | 'manage_users' | 'assign_roles' | 'manage_data_restrictions' | 'manage_configuration'
  | 'view_audit_logs' | 'export_audit_trail' | 'view_health';

export type Resource = 'report' | 'template' | 'user' | 'audit_log' | 'configuration' | 'fiscal_calendar' | 'data_source' | 'health';

export interface DataRestriction {
  jurisdiction?: string | null;
  entity_ids?: string[] | null;
  account_ids?: string[] | null;
  department_ids?: string[] | null;
}

export interface AuthPrincipal {
  sub: string;
  name?: string;
  email?: string;
  // Additive roles decoded from JWT `roles` claim — UI-shaping only; backend is authoritative.
  roles: Role[];
  jurisdiction?: string | null;
  data_restrictions?: DataRestriction | null;
  mfa_acr?: string | null; // current session auth context; null unless step-up performed
}

// Opaque, single-use, short-lived; branded so leaking a raw string is a compile-time error.
export type StepUpToken = string & { readonly __brand: 'StepUpToken' };

export interface RoleAssignmentRequest { userId: string; roles: Role[]; stepUpToken: StepUpToken; }
export interface PermissionCheck { action: Action; resource: Resource; }
