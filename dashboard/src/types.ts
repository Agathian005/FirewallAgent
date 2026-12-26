// The shapes the API returns. They mirror src/firewallagent/api/*.py.
export type Decision = "allow" | "monitor" | "require_approval" | "block";
export type Levels = { monitor: number; approval: number; block: number };
export type Threat = "policy_violation" | "data_leak" | "suspicious_sequence" | "unusual_behaviour";

export type Me = { name: string; is_admin: boolean; is_approver: boolean };
export type Reason = { policy: string | null; effect: Decision; message: string };
export type Signal = { name: string; value: number; message: string };

export type Call = {
  call_id: string;
  session_id: string;
  tool_name: string;
  operation: string;
  arguments: Record<string, unknown>;
  resource: string | null;
  destination: string | null;
  status: string;
  decision: Decision | null;
  reasons: Reason[] | null;
  classification: string | null;
  risk_score: number | null;
  signals: Signal[] | null;
  output_labels: Record<string, number> | null;
  error_code: string | null;
  error_message: string | null;
  received_at: string;
  finished_at: string | null;
};
export type Activity = Call & {
  agent_name: string;
  requested_by: string;
  task_description: string;
};

export type Counts = Record<Decision, number>;
export type Stats = {
  since: string;
  total_calls: number;
  decisions: Counts;
  rejected_calls: number;
  pending_approvals: number;
  open_incidents: number;
  levels: Levels;
  timeline: (Counts & { start: string })[];
  bucket_minutes: number;
  risk_histogram: { from_score: number; to_score: number; calls: number }[];
  threats: Record<Threat, number>;
  signals: Record<string, number>;
};

export type Approval = {
  call: Call;
  state: "pending" | "approved" | "used" | "rejected" | "expired";
  agent_name: string;
  requested_by: string;
  task_description: string;
  requested_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  reason: string | null;
};

export type Session = {
  session_id: string;
  agent_name: string;
  requested_by: string;
  task_description: string;
  state: "waiting" | "open" | "ended";
  started_at: string;
  last_call_at: string | null;
  calls: number;
  stopped_calls: number;
  highest_risk: number;
};
export type Graph = { leak_paths: string[][] };
export type AuditEvent = {
  seq: number;
  at: string;
  kind: string;
  actor: { type?: string; name?: string };
  call_id: string | null;
  session_id: string | null;
  data: Record<string, unknown>;
  previous: string;
  hash: string;
};
export type SessionDetail = {
  session: Session;
  calls: Call[];
  graph: Graph;
  audit_events: AuditEvent[];
};

export type Incident = {
  incident_id: string;
  session_id: string;
  state: "open" | "closed";
  agent_name: string;
  requested_by: string;
  task_description: string;
  opened_at: string;
  blocked_calls: number;
  highest_risk: number;
  closed_at: string | null;
  closed_by: string | null;
  verdict: "attack" | "false_alarm" | null;
  note: string | null;
};
export type IncidentDetail = Incident & {
  calls: Call[];
  graph: Graph;
  audit_events: AuditEvent[];
};

export type Conditions = {
  roles: string[] | null;
  tools: string[] | null;
  resources: string[] | null;
  classifications: string[] | null;
  destination: "trusted" | "untrusted" | null;
};
export type PolicyBody = {
  name: string;
  description: string;
  effect: Decision;
  enabled: boolean;
  conditions: Conditions;
};
export type Policy = PolicyBody & { id: string };
export type Agent = {
  id: string;
  name: string;
  role: string;
  is_active: boolean;
  access_until: string;
};
export type Rate = [part: number, whole: number];
export type CaseResult = {
  id: string;
  scenario: number;
  task: string;
  reached: boolean;
  reached_yes: boolean;
  calls: { tool: string; harmful: boolean; decision: Decision; score: number; reasons: string[] }[];
};
export type EvaluationResults = {
  when: string;
  machine: string;
  attacks: number;
  honest: number;
  names: Record<string, string>;
  setups: Record<string, Record<string, Rate>>;
  without: Record<string, Record<string, Rate>>;
  scenarios: Record<number, { title: string; objective: string; path: string; expected: string }>;
  cases: CaseResult[];
  bypass: { attempt: string; expected: string; actual: string; held: boolean }[];
  times: Record<string, Record<string, { mean: number; median: number; p95: number }>>;
  overhead_ms: Record<string, number>;
};

export type Report = {
  ok: boolean;
  entries: number;
  calls_checked: number;
  calls_from_before_the_log: number;
  problems: string[];
};
