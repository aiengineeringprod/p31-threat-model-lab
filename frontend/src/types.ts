export type Severity = "low" | "medium" | "high" | "critical";
export type Status = "covered" | "partial" | "open";

export interface ApiErrorBody {
  error: { code: string; message: string };
  request_id: string;
}

export interface Zone { x: number; y: number; w: number; h: number }
export interface Asset { id: string; name: string; classification: string; description: string }
export interface Boundary { id: string; name: string; description: string; zone: Zone; trust: string }
export interface Component { id: string; name: string; kind: string; boundary: string; x: number; y: number }
export interface Flow { id: string; from: string; to: string; label: string; crosses: string[]; data: string }
export interface ResidualRisk { id: string; title: string; threat_ids: string[]; rationale: string; owner_role: string; review_by: string; human_path: string }

export interface ModelView {
  model_id: string;
  model_name: string;
  model_version: string;
  digest: string;
  assets: Asset[];
  boundaries: Boundary[];
  components: Component[];
  flows: Flow[];
  residual_risks: ResidualRisk[];
  threat_count: number;
}

export interface ThreatSummary {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  owasp_llm: string[];
  mitigation_count: number;
  components: string[];
  boundaries: string[];
  flows: string[];
}

export interface Mitigation { id: string; control: string; test_ref: string }
export interface ThreatDetail extends ThreatSummary {
  assets: string[];
  flows: string[];
  scenario: string;
  mitigations: Mitigation[];
}

export interface Finding { code: string; severity: "error" | "warning"; subject: string; message: string }
export interface ValidationView {
  model_id: string;
  model_version: string;
  digest: string;
  valid: boolean;
  error_count: number;
  warning_count: number;
  test_refs_checked: boolean;
  findings: Finding[];
}

export interface StrideRow {
  id: string;
  name: string;
  question: string;
  threats: number;
  mitigations: number;
  severities: Record<Severity, number>;
}
export interface OwaspRow { id: string; title: string; threat_ids: string[] }
export interface CoverageView {
  total_threats: number;
  total_mitigations: number;
  stride: StrideRow[];
  owasp: OwaspRow[];
  gaps: string[];
}

export interface DesignSummary { id: string; name: string; description: string }

export interface ThreatStatus {
  threat_id: string;
  title: string;
  category: string;
  severity: Severity;
  status: Status;
  mitigations_claimed: number;
  mitigations_total: number;
}
export interface AssessmentFinding { code: string; severity: string; subject: string; message: string }
export interface AssessmentView {
  id: string;
  design_name: string;
  verdict: "ready" | "needs_work";
  threat_status: ThreatStatus[];
  findings: AssessmentFinding[];
  stride_summary: { category: string; covered: number; partial: number; open: number }[];
  residual_risk_ids: string[];
  policy_version: string;
  request_id: string;
  created_at: string;
  idempotent_replay?: boolean;
}

export interface DraftThreat { id: string; title: string; category: string; severity: Severity; owasp_llm: string[] }
export interface DraftView {
  accepted: DraftThreat[];
  rejected: { title: string; reasons: string[] }[];
  drafter: string;
  source_excerpt: string;
  request_id: string;
}

export interface AuditRow {
  id: number;
  action: string;
  resource: string;
  outcome: string;
  caller_id: string;
  policy_version: string;
  request_id: string;
  created_at: string;
}

export interface Identity { id: string; label: string; tenant_id: string; caller_id: string; role: string }
export interface Session { apiKey: string; tenantId: string; callerId: string; role: string }
