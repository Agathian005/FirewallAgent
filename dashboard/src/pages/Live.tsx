import { useState } from "react";
import { Link, useParams } from "react-router";
import { useApi } from "../api";
import { Choice, Empty, ErrorNote, Panel, Risk } from "../components/basics";
import { CallTable } from "../components/CallTable";
import { Story } from "../components/Story";
import type { Activity, Decision, Session, SessionDetail } from "../types";
import { ago, DECISION_WORDS, DECISIONS } from "../words";

const STATE_WORDS = { waiting: "Waiting for a person", open: "Open", ended: "Ended" };

export function Live() {
  const [running, setRunning] = useState(true);
  const [decision, setDecision] = useState<Decision | "all">("all");
  const every = running && 2;
  const filter = decision === "all" ? "" : `&decision=${decision}`;
  const calls = useApi<Activity[]>(`/activity?limit=50${filter}`, every);
  const sessions = useApi<Session[]>("/sessions?limit=6", every);
  return (
    <>
      <header className="top">
        <h1>Live</h1>
        <button className={running ? "live" : ""} aria-pressed={running} onClick={() => setRunning(!running)}>
          {running ? "Updating every 2 s. Pause" : "Paused. Continue"}
        </button>
      </header>
      {(calls.error ?? sessions.error) && <ErrorNote error={(calls.error ?? sessions.error)!} />}
      <Panel title="Latest sessions">
        {sessions.data?.length === 0 && <Empty>No agent has started a session yet.</Empty>}
        <div className="cards">
          {sessions.data?.map((s) => (
            <Link key={s.session_id} to={`/sessions/${s.session_id}`} className={`card ${s.state}`}>
              <span className="state">{STATE_WORDS[s.state]}</span>
              <strong>{s.agent_name}</strong>
              <span className="task">{s.task_description}</span>
              <span className="quiet">
                {s.calls} {s.calls === 1 ? "call" : "calls"}, {s.stopped_calls} stopped, {ago(s.last_call_at ?? s.started_at)}
              </span>
              <Risk score={s.highest_risk} />
            </Link>
          ))}
        </div>
      </Panel>
      <Panel
        title="Calls"
        side={
          <Choice
            label="Decision"
            value={decision}
            options={[["all", "All"], ...DECISIONS.map((k): [Decision, string] => [k, DECISION_WORDS[k]])]}
            onChange={setDecision}
          />
        }
      >
        <div className={calls.isPlaceholderData ? "stale" : ""}>
          {calls.data && <CallTable calls={calls.data} empty="No calls to show." />}
        </div>
      </Panel>
    </>
  );
}

export function SessionPage() {
  const { id } = useParams();
  const detail = useApi<SessionDetail>(`/sessions/${id}/details`, 3);
  if (detail.error) return <ErrorNote error={detail.error} />;
  if (!detail.data) return null;
  const { session, calls, graph, audit_events } = detail.data;
  return (
    <>
      <header className="top"><h1>Session of {session.agent_name}</h1></header>
      <dl className="facts">
        <div><dt>Task</dt><dd>{session.task_description}</dd></div>
        <div><dt>Asked by</dt><dd>{session.requested_by}</dd></div>
        <div><dt>State</dt><dd>{STATE_WORDS[session.state]}</dd></div>
        <div><dt>Highest risk</dt><dd><Risk score={session.highest_risk} /></dd></div>
      </dl>
      <Story calls={calls} graph={graph} events={audit_events} />
    </>
  );
}
