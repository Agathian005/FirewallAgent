import { useState } from "react";
import { Link, useParams } from "react-router";
import { request, useApi, useChange } from "../api";
import { Choice, Empty, ErrorNote, Panel, Risk } from "../components/basics";
import { Story } from "../components/Story";
import type { Incident, IncidentDetail } from "../types";
import { dateTime } from "../words";

const VERDICTS = { attack: "Real attack", false_alarm: "False alarm" };

export function Incidents() {
  const [state, setState] = useState<"open" | "closed">("open");
  const found = useApi<Incident[]>(`/incidents?state=${state}`, 5);
  return (
    <>
      <header className="top">
        <h1>Incidents</h1>
        <Choice label="State" value={state} options={[["open", "Open"], ["closed", "Closed"]]} onChange={setState} />
      </header>
      {found.error && <ErrorNote error={found.error} />}
      {found.data?.length === 0 && (
        <Empty>{state === "open" ? "No open incidents. One opens when a call is blocked." : "No incident has been closed yet."}</Empty>
      )}
      {!!found.data?.length && (
        <div className={`scroll panel ${found.isPlaceholderData ? "stale" : ""}`}>
          <table>
            <thead><tr><th>Opened</th><th>Agent</th><th>Task</th><th>Blocked calls</th><th>Highest risk</th>{state === "closed" && <th>Verdict</th>}</tr></thead>
            <tbody>
              {found.data.map((i) => (
                <tr key={i.incident_id}>
                  <td className="num">{dateTime(i.opened_at)}</td>
                  <td>{i.agent_name}</td>
                  <td className="wide"><Link to={`/incidents/${i.incident_id}`}>{i.task_description}</Link></td>
                  <td className="num">{i.blocked_calls}</td>
                  <td><Risk score={i.highest_risk} /></td>
                  {state === "closed" && <td>{i.verdict && VERDICTS[i.verdict]}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export function IncidentPage() {
  const { id } = useParams();
  const detail = useApi<IncidentDetail>(`/incidents/${id}`, 5);
  if (detail.error) return <ErrorNote error={detail.error} />;
  const i = detail.data;
  if (!i) return null;
  return (
    <>
      <header className="top"><h1>Incident: {i.agent_name}</h1></header>
      <dl className="facts">
        <div><dt>Task</dt><dd>{i.task_description}</dd></div>
        <div><dt>Asked by</dt><dd>{i.requested_by}</dd></div>
        <div><dt>Opened</dt><dd>{dateTime(i.opened_at)}</dd></div>
        <div><dt>Blocked calls</dt><dd>{i.blocked_calls}</dd></div>
        <div><dt>Highest risk</dt><dd><Risk score={i.highest_risk} /></dd></div>
      </dl>
      {i.state === "open" ? <CloseForm id={i.incident_id} /> : (
        <p className="note">
          <b>{i.verdict && VERDICTS[i.verdict]}.</b> Closed by {i.closed_by} on {dateTime(i.closed_at!)}: {i.note}
        </p>
      )}
      <Story calls={i.calls} graph={i.graph} events={i.audit_events} />
    </>
  );
}

function CloseForm({ id }: { id: string }) {
  const [verdict, setVerdict] = useState<"attack" | "false_alarm">("attack");
  const [note, setNote] = useState("");
  const close = useChange(() => request("POST", `/incidents/${id}/close`, { verdict, note }));
  return (
    <Panel title="Close this incident">
      <form
        className="inline"
        onSubmit={(event) => {
          event.preventDefault();
          close.mutate(undefined);
        }}
      >
        <Choice label="Verdict" value={verdict} options={[["attack", "Real attack"], ["false_alarm", "False alarm"]]} onChange={setVerdict} />
        <label htmlFor="note">What you found</label>
        <input id="note" required maxLength={1000} value={note} onChange={(event) => setNote(event.target.value)} />
        <button className="primary" disabled={!note.trim() || close.isPending}>Close incident</button>
      </form>
      {close.error && <ErrorNote error={close.error} />}
    </Panel>
  );
}
