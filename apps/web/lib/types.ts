// Mirrors the FastAPI response models (services/api/redteam/api/schemas.py).
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface UserOut { id: string; email: string; full_name: string; mfa_enabled: boolean }
export interface Membership { org_id: string; org_name: string; role: string; permissions: string[] }
export interface Me { user: UserOut; memberships: Membership[]; mfa_pending: boolean }

export interface Project { id: string; name: string; description: string; environment: string; created_at: string }
export interface Asset {
  id: string; project_id: string; asset_type: string; name: string; identifier: string; criticality: string;
  verification_status: string; verified_at: string | null; integration_id: string | null;
  attributes: Record<string, unknown>; created_at: string;
}
export interface Verification {
  id: string; asset_id: string; method: string; hostname: string; status: string; attempts: number;
  failure_reason: string; verified_at: string | null; document_reference: string; instructions: Record<string, string>;
}
export interface ScopePolicy {
  id: string; project_id: string; name: string; environment: string; asset_ids: string[]; allowed_hosts: string[];
  allowed_ports: number[]; allowed_path_prefixes: string[]; excluded_paths: string[]; allowed_categories: string[];
  max_requests_per_second: number; max_concurrency: number; max_requests_total: number;
  allow_private_network: boolean; private_cidrs: string[]; valid_days: number; created_at: string;
}
export interface AuthorizationRec {
  id: string; project_id: string; scope_policy_id: string; responsible_user_id: string; statement: string;
  scope_snapshot: Record<string, unknown>; record_hash: string; created_at: string; valid_from: string;
  expires_at: string; revoked_at: string | null;
}
export interface Identity {
  id: string; project_id: string; name: string; role_label: string; auth_type: string; header_name: string;
  expires_at: string | null; active: boolean; credential_fingerprint: string; created_at: string;
}
export interface Integration {
  id: string; kind: string; name: string; config: Record<string, unknown>; status: string;
  last_health_check_at: string | null; last_health_detail: string; has_credential: boolean; created_at: string;
}
export interface Canary {
  id: string; asset_id: string; name: string; kind: string; marker: string; resource_url: string;
  read_url_template: string; owner_identity_id: string; expected_access: Record<string, string>; status: string;
  last_result: Record<string, unknown>; cleaned_up_at: string | null; created_at: string;
}
export interface Assessment {
  id: string; project_id: string; authorization_id: string; name: string; objective: string; status: string;
  categories: string[]; identity_ids: string[]; retest_of_id: string | null; request_count: number;
  started_at: string | null; completed_at: string | null; status_detail: string; created_at: string;
}
export interface Task {
  id: string; agent: string; tool: string; category: string; mode: string; asset_id: string | null; target: string;
  priority: number; rationale: string; status: string; requires_approval: boolean;
  policy_decision: { reasons?: string[]; [k: string]: unknown }; result_summary?: Record<string, unknown>;
  started_at?: string | null; finished_at?: string | null;
}
export interface Approval {
  id: string; assessment_id: string; agent_task_id: string; requested_by_agent: string; reason: string;
  status: string; decided_by: string | null; decided_at: string | null; comment: string; created_at: string;
}
export interface CoverageRow {
  category: string; label: string; status: "tested_findings" | "tested_passed" | "partially_tested" | "not_tested";
  tested: boolean; tasks: number; succeeded: number; findings: number; reasons: string[]; checks_passed: number;
}
export interface AssessmentDetail {
  assessment: Assessment; tasks: Task[]; approvals: Approval[];
  agent_run: null | {
    id: string; status: string; phase: string; llm_provider: string; plan_rationale: string;
    coverage: CoverageRow[]; started_at: string; finished_at: string | null;
    summary: null | { source: string; summary: string; key_risks?: string[]; stats?: Record<string, number>;
      ai_narrative?: { provider: string; summary: string; key_risks: string[]; notice: string } };
  };
}
export interface ActivityEntry {
  id: number; at: string; actor_type: string; actor: string; action: string; resource_type: string;
  resource_id: string; details: Record<string, unknown>;
}
export interface Finding {
  id: string; project_id: string; assessment_id: string; last_assessment_id: string; asset_id: string | null;
  type_key: string; title: string; category: string; description: string; endpoint: string; component: string;
  cwe: string; references: string[]; severity: Severity; cvss_vector: string; cvss_score: number;
  business_impact: string; risk_score: number; confidence: string; verification: string;
  exposure_class: string | null; status: string; testing_identity: string; expected_permission: string;
  observed_permission: string; reproduction: string[]; remediation: string; tool_name: string; tool_version: string;
  occurrences: number; affected_endpoints: string[]; first_seen: string; last_seen: string; retest_result: string;
  history: { at: string; event: string; by?: string; comment?: string }[];
}
export interface Evidence {
  id: string; finding_id: string | null; assessment_id: string; kind: string; sha256: string; size_bytes: number;
  content_type: string; redacted: boolean; preview: Record<string, unknown>; tool_name: string; tool_version: string;
  created_at: string;
}
export interface Remediation {
  id: string; finding_id: string; title: string; description: string; root_cause: string; status: string;
  assignee_id: string | null; due_date: string | null; created_at: string;
}
export interface Report {
  id: string; assessment_id: string; format: string; status: string; sha256: string; size_bytes: number;
  created_at: string;
}
export interface Monitoring {
  id: string; project_id: string; authorization_id: string; name: string; categories: string[];
  interval_hours: number; next_run_at: string; last_assessment_id: string | null; enabled: boolean;
}
export interface Category {
  key: string; label: string; mode: "passive" | "safe_active" | "intrusive"; target_types: string[];
  description: string; references: string[]; requires_identity: boolean;
}
export interface Tool {
  name: string; display_name: string; categories: string[]; target_types: string[]; modes: string[];
  timeout_seconds: number; limits: Record<string, number>; builtin: boolean; output_format: string;
  documentation: string; install_hint: string;
  health: { available: boolean; version: string; detail: string; status: string };
}
export interface Agent { key: string; name: string; description: string; categories: string[] }
export interface AgentRun {
  id: string; assessment_id: string; status: string; phase: string; llm_provider: string;
  tasks_by_agent: Record<string, number>; started_at: string; finished_at: string | null;
}
export interface Dashboard {
  counts: Record<string, number>; severity: Partial<Record<Severity, number>>; verification: Record<string, number>;
  by_category: Record<string, number>; trend: ({ date: string } & Partial<Record<Severity, number>>)[];
  top_risks: { id: string; title: string; severity: Severity; risk_score: number; verification: string }[];
  recent_assessments: { id: string; name: string; status: string; created_at: string; request_count: number }[];
}
export interface AuditEntry {
  id: number; seq: number; at: string; actor_type: string; actor: string; action: string; resource_type: string;
  resource_id: string; ip: string; details: Record<string, unknown>; hash: string;
}
export interface SurfaceItem {
  id: string; asset_id: string; kind: string; method: string; location: string; details: Record<string, unknown>;
  first_seen: string; last_seen: string;
}
export interface GraphNode {
  id: string; type: "source" | "asset" | "finding" | "impact"; label: string; severity?: Severity;
  verification?: string; finding_id?: string; criticality?: string; asset_type?: string; routes?: number;
  api_operations?: number;
}
export interface Notification { id: string; kind: string; title: string; body: string; link: string; read: boolean; created_at: string }
export interface Member { user_id: string; email: string; full_name: string; role: string; mfa_enabled: boolean }
