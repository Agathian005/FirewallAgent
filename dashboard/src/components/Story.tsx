// One session from start to finish: where data could have gone, each call with its
// reasons, and the audit entries. Used for sessions and for incidents.
import type { AuditEvent, Call, Graph } from "../types";
import { clock, describe, leakSteps, SIGNAL_WORDS, STATUS_WORDS } from "../words";
import { AuditTable } from "./AuditTable";
import { DecisionTag, Empty, Panel, Risk } from "./basics";

const ROW = 52;
const short = (text: string, length = 34) => (text.length > length ? `${text.slice(0, length - 1)}…` : text);
const name = (resource: string | null) => resource?.slice(resource.indexOf(":") + 1) ?? "unknown";

function DataFlow({ calls, graph }: { calls: Call[]; graph: Graph }) {
  const { reads, sends, between } = leakSteps(graph.leak_paths);
  const y = (n: number) => 46 + n * ROW;
  return (
    <>
      <div className="scroll">
        <svg className="flow" viewBox={`0 0 760 ${y(calls.length) - 10}`} role="img" aria-label={`Data flow through ${calls.length} calls`}>
          <text x={262} y={16} className="head" textAnchor="end">Resource</text>
          <text x={380} y={16} className="head" textAnchor="middle">Call</text>
          <text x={498} y={16} className="head">Destination</text>
          {calls.slice(1).map((call, i) => (
            <line key={call.call_id} x1={380} x2={380} y1={y(i) + 13} y2={y(i + 1) - 13} className={between.has(i + 1) ? "leak" : ""} />
          ))}
          {calls.map((call, i) => (
            <g key={call.call_id}>
              <title>{describe(call)}</title>
              {call.destination ? (
                <>
                  <line x1={394} x2={490} y1={y(i)} y2={y(i)} className={sends.has(i + 1) ? "leak" : ""} />
                  <text x={498} y={y(i) + 4}>{short(call.destination)}</text>
                </>
              ) : (
                <>
                  <line x1={270} x2={366} y1={y(i)} y2={y(i)} className={reads.has(i + 1) ? "leak" : ""} />
                  <text x={262} y={y(i) + 4} textAnchor="end">{short(name(call.resource))}</text>
                </>
              )}
              <circle cx={380} cy={y(i)} r={13} className={call.decision ?? ""} />
              <text x={380} y={y(i) + 4} textAnchor="middle" className="step">{i + 1}</text>
            </g>
          ))}
        </svg>
      </div>
      <p className="quiet">
        {graph.leak_paths.length
          ? "The thick line is a route that sensitive data could have taken. It shows what was possible, not what happened: a blocked call sends nothing."
          : "No route leads from sensitive data to a destination."}
      </p>
    </>
  );
}

function Step({ call, number }: { call: Call; number: number }) {
  const clues = call.signals?.filter((s) => s.name !== "policy") ?? [];
  return (
    <li>
      <span className="step-number">{number}</span>
      <div>
        <div className="step-head">
          <strong>{describe(call)}</strong>
          <DecisionTag decision={call.decision} />
          <Risk score={call.risk_score} />
          <span className="quiet">
            {clock(call.received_at)}, {STATUS_WORDS[call.status] ?? call.status}
          </span>
        </div>
        <Why call={call} />
        {!clues.length && !call.reasons?.length && <p className="quiet">{call.error_message}</p>}
      </div>
    </li>
  );
}

/** Why the firewall decided as it did. */
export function Why({ call }: { call: Call }) {
  const clues = call.signals?.filter((s) => s.name !== "policy") ?? [];
  return (
    <div className="why">
      {!!call.reasons?.length && (
        <div>
          <h4>Because</h4>
          <ul>
            {call.reasons.map((r) => (
              <li key={r.message}>
                {r.message} {r.policy && <code>{r.policy}</code>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!clues.length && (
        <div>
          <h4>Clues</h4>
          <ul>
            {clues.map((s) => (
              <li key={s.name} title={SIGNAL_WORDS[s.name]}>{s.message}</li>
            ))}
          </ul>
        </div>
      )}
      <details>
        <summary>Arguments</summary>
        <pre>{JSON.stringify(call.arguments, null, 2)}</pre>
      </details>
    </div>
  );
}

export function Story({ calls, graph, events }: { calls: Call[]; graph: Graph; events: AuditEvent[] }) {
  if (!calls.length) return <Empty>The agent has not made a call yet.</Empty>;
  return (
    <>
      <Panel title="Data flow"><DataFlow calls={calls} graph={graph} /></Panel>
      <Panel title="Calls in order">
        <ol className="steps">
          {calls.map((call, i) => <Step key={call.call_id} call={call} number={i + 1} />)}
        </ol>
      </Panel>
      <Panel title="Audit entries"><AuditTable events={events} /></Panel>
    </>
  );
}
