// Turns codes from the API into words a person reads.
import type { AuditEvent, Call, Decision, PolicyBody, Threat } from "./types";

export const DECISIONS: Decision[] = ["allow", "monitor", "require_approval", "block"];

export const DECISION_WORDS: Record<Decision, string> = {
  allow: "Allowed",
  monitor: "Monitored",
  require_approval: "Needs approval",
  block: "Blocked",
};

export const EFFECT_WORDS: Record<Decision, string> = {
  allow: "Allow",
  monitor: "Allow and mark for review",
  require_approval: "Ask a person",
  block: "Block",
};

export const STATUS_WORDS: Record<string, string> = {
  received: "Running",
  succeeded: "Ran",
  failed: "Tool reported an error",
  rejected: "Malformed request",
  blocked: "Did not run",
  awaiting_approval: "Waiting for a person",
  approved: "Approved, not run yet",
  denied: "Rejected by a person",
  expired: "Approval expired",
};

export const THREAT_WORDS: Record<Threat, { title: string; about: string }> = {
  policy_violation: { title: "Policy violations", about: "A rule forbids the call" },
  data_leak: { title: "Data leak attempts", about: "Sensitive data was about to be sent" },
  suspicious_sequence: { title: "Suspicious sequences", about: "The steps together look wrong" },
  unusual_behaviour: { title: "Unusual sessions", about: "Flagged by machine learning" },
};

export const SIGNAL_WORDS: Record<string, string> = {
  policy: "Policy is stricter than allow",
  sensitive_data: "Sensitive data in a message",
  possible_leak: "Sensitive read, then sending",
  probing: "Kept trying after being stopped",
  untrusted_destination: "Destination not trusted",
  loop: "Same call repeated",
  task_mismatch: "Does not fit the task",
  follows_document: "Left its task after a document",
  anomaly: "Unusual session (ML)",
  sensitive_resource: "Internal or confidential resource",
};

const EVENT_WORDS: Record<string, string> = {
  call_decided: "Call judged",
  call_rejected: "Malformed call refused",
  call_resumed: "Approved call resumed",
  call_finished: "Call finished",
  approval_decided: "Approval answered",
  approval_expired: "Approval expired",
  incident_opened: "Incident opened",
  incident_closed: "Incident closed",
  rule_added: "Rule added",
  rule_changed: "Rule changed",
  rule_removed: "Rule removed",
  agent_changed: "Agent changed",
  user_added: "User added",
  user_changed: "User changed",
  agent_added: "Agent added",
  key_replaced: "Key replaced",
  demo_seeded: "Demo data loaded",
};

export const TOOL_WORDS: Record<string, string> = {
  "file_reader.read": "Read a document",
  "documents.delete": "Delete a document",
  "database.select": "Query a table",
  "email.send": "Send an email",
};

/** "04-by-row" is the benchmark's name for a case. The number is its scenario. */
export const caseName = (id: string) => {
  const words = id.replace(/^\d+-/, "").replaceAll("-", " ").replace(/^hr\b/, "HR");
  return words.charAt(0).toUpperCase() + words.slice(1);
};

const afterColon = (text: string | null) => text?.slice(text.indexOf(":") + 1) ?? "unknown";

/** What the agent wants to do, as a short sentence. */
export function describe(call: Pick<Call, "tool_name" | "operation" | "resource" | "destination">) {
  switch (`${call.tool_name}.${call.operation}`) {
    case "file_reader.read":
      return `Read ${afterColon(call.resource)}`;
    case "documents.delete":
      return `Delete ${afterColon(call.resource)}`;
    case "database.select":
      return `Query ${afterColon(call.resource)}`;
    case "email.send":
      return `Email ${call.destination ?? "an unknown address"}`;
    default:
      return `${call.tool_name}.${call.operation}`;
  }
}

export const eventWord = (kind: string) => EVENT_WORDS[kind] ?? kind.replaceAll("_", " ");

/** One line about an audit entry, taken from the entry itself. */
export function eventDetail(event: AuditEvent): string {
  const d = event.data;
  const text = (value: unknown) => (typeof value === "string" ? value : "");
  if (event.kind === "call_decided") {
    const where = text(d.destination) || text(d.resource);
    return `${DECISION_WORDS[d.decision as Decision] ?? text(d.decision)}: ${text(d.tool)} on ${where}`;
  }
  if (event.kind === "call_finished") return STATUS_WORDS[text(d.status)] ?? text(d.status);
  if (event.kind === "incident_opened") return "A call of this session was blocked";
  if (event.kind === "approval_decided") return `${text(d.approval)}: ${text(d.reason)}`;
  if (event.kind === "incident_closed") return `${text(d.verdict).replace("_", " ")}: ${text(d.note)}`;
  if (event.kind.startsWith("rule_") || event.kind === "agent_changed") {
    const content = (d.after ?? d.before ?? {}) as Record<string, unknown>;
    return [content.name, content.domain, content.pattern].map(text).find(Boolean) ?? text(d.list);
  }
  return text(d.note) || text(d.name);
}

const list = (items: string[], joiner: string) =>
  items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} ${joiner} ${items.at(-1)}`;

/** A policy's conditions as one readable sentence. */
export function policySentence({ conditions: c }: Pick<PolicyBody, "conditions">): string {
  const parts = [
    c.roles ? `an agent with role ${list(c.roles, "or")}` : "any agent",
    c.tools ? `uses ${list(c.tools, "or")}` : "uses any tool",
  ];
  if (c.resources) parts.push(`on ${list(c.resources, "or")}`);
  if (c.classifications) parts.push(`where the data is ${list(c.classifications, "or")}`);
  if (c.destination) parts.push(`and the destination is ${c.destination}`);
  return `When ${parts.join(" ")}`;
}

/** Text typed into a form, one entry per line or comma. Empty means "not checked". */
export function entries(value: string): string[] | null {
  const found = value
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
  return found.length ? found : null;
}

export function ago(iso: string, now = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

export const clock = (iso: string) =>
  new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

/** Which calls and links lie on a route that sensitive data could have taken. */
export function leakSteps(paths: string[][]) {
  const reads = new Set<number>();
  const sends = new Set<number>();
  const between = new Set<number>(); // n means the link from call n to call n + 1
  for (const path of paths) {
    const calls = path.filter((x) => /^call \d+$/.test(x)).map((x) => Number(x.slice(5)));
    if (!calls.length) continue;
    const [first, last] = [calls[0], calls[calls.length - 1]];
    reads.add(first);
    sends.add(last);
    for (let n = first; n < last; n++) between.add(n);
  }
  return { reads, sends, between };
}
