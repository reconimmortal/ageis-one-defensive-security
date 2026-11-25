export type PlaybookLifecycleState = 'DRAFT' | 'VALIDATING' | 'PUBLISHED' | 'DISABLED' | 'RETIRED';

export type RunStatus =
  | 'DRY_RUN_READY'
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'EXECUTING'
  | 'SUCCEEDED'
  | 'PARTIAL_SUCCESS'
  | 'FAILED'
  | 'CANCELLED'
  | 'TIMED_OUT_UNKNOWN'
  | 'INTERRUPTED_REQUIRES_REVIEW';

export type ApprovalStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'CANCELLED'
  | 'CONSUMED'
  | 'REVOKED';

export interface PlaybookStep {
  step_id: string;
  name: string;
  action_type: string;
  parameters: Record<string, unknown>;
  requires_approval: boolean;
  is_mutating: boolean;
  timeout_seconds: number;
  description?: string;
}

export interface PlaybookDefinition {
  playbook_id: string;
  tenant_id: string;
  name: string;
  description?: string;
  version: number;
  lifecycle_state: PlaybookLifecycleState;
  steps: PlaybookStep[];
  trigger_domain: string;
  is_system_template: boolean;
  template_id?: string;
}

export interface PlannedStep {
  step_id: string;
  name: string;
  action_type: string;
  is_mutating: boolean;
  requires_approval: boolean;
  parameters_preview: Record<string, unknown>;
  epistemic_category: string;
  estimated_blast_radius?: string;
}

export interface DryRunPreview {
  run_id: string;
  tenant_id: string;
  playbook_id: string;
  playbook_version: number;
  trigger_id: string;
  planned_steps: PlannedStep[];
  plan_digest: string;
  is_simulated: boolean;
  execution_mode: string;
  epistemic_category: string;
  blast_radius_summary?: string;
  rbac_feasibility_notes: string[];
  created_at: string;
}

export interface ApprovalRecord {
  approval_id: string;
  tenant_id: string;
  run_id: string;
  plan_digest: string;
  evidence_digest: string;
  target_scope_summary?: string;
  requested_by: string;
  requested_at: string;
  approver_email?: string;
  decided_at?: string;
  decision_reason?: string;
  status: ApprovalStatus;
  expires_at?: string;
}

export interface ExecutionRun {
  run_id: string;
  tenant_id: string;
  playbook_id: string;
  playbook_version: number;
  trigger_id: string;
  approval_id?: string;
  plan_digest: string;
  status: RunStatus;
  is_dry_run: boolean;
  execution_mode: string;
  initiated_by?: string;
  started_at?: string;
  completed_at?: string;
  created_at: string;
}

export interface ConnectorRegistration {
  connector_id: string;
  tenant_id: string;
  name: string;
  domain: string;
  auth_mode: string;
  base_url?: string;
  is_active: boolean;
  is_stub: boolean;
  health_status: string;
  circuit_breaker_open: boolean;
  consecutive_failures: number;
}

export interface DashboardSummary {
  tenant_id: string;
  playbooks_count: number;
  runs_count: number;
  pending_approvals_count: number;
  outcomes_count: number;
  active_runs_count: number;
}
