import { useState } from "react";
import { Link } from "react-router";
import { request, useApi, useChange } from "../api";
import { useMe } from "../App";
import { Empty, ErrorNote, Panel, Risk } from "../components/basics";
import { Why } from "../components/Story";
import type { Approval } from "../types";
import { ago, clock, dateTime, describe } from "../words";

const STATE_WORDS = {
  pending: "Waiting",
  approved: "Approved, not run yet",
  used: "Approved and run",
  rejected: "Rejected",
  expired: "Expired",
};

function Request({ approval }: { approval: Approval }) {
  const me = useMe();
  const [reason, setReason] = useState("");
  const { call } = approval;
  const answer = useChange((approve: boolean) =>
    request("POST", `/approvals/${call.call_id}/decision`, { approve, reason }),
  );
  return (
    <article className="request">
      <header>
        <div>
          <h3>{describe(call)}</h3>
          <p>
            <b>{approval.agent_name}</b> asked {ago(approval.requested_at)}, for the task{" "}
            <q>{approval.task_description}</q> from {approval.requested_by}.{" "}
            <Link to={`/sessions/${call.session_id}`}>See the whole session</Link>
          </p>
        </div>
        <Risk score={call.risk_score} />
      </header>
      <Why call={call} />
      {me.is_approver ? (
        <form onSubmit={(event) => event.preventDefault()}>
          <label htmlFor={`reason-${call.call_id}`}>Your reason, kept in the audit log</label>
          <input
            id={`reason-${call.call_id}`}
            maxLength={1000}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
          <div className="actions">
            <button type="button" className="primary" disabled={!reason.trim() || answer.isPending} onClick={() => answer.mutate(true)}>
              Approve
            </button>
            <button type="button" className="danger" disabled={!reason.trim() || answer.isPending} onClick={() => answer.mutate(false)}>
              Reject
            </button>
            <span className="quiet">Expires at {clock(approval.expires_at)}</span>
          </div>
          {answer.error && <ErrorNote error={answer.error} />}
        </form>
      ) : (
        <p className="note">Only an approver can answer. You are signed in as an administrator.</p>
      )}
    </article>
  );
}

export function Approvals() {
  const all = useApi<Approval[]>("/approvals?state=any&limit=60", 2);
  const waiting = all.data?.filter((a) => a.state === "pending") ?? [];
  const answered = all.data?.filter((a) => a.state !== "pending") ?? [];
  return (
    <>
      <header className="top"><h1>Approvals</h1></header>
      {all.error && <ErrorNote error={all.error} />}
      {all.data && !waiting.length && <Empty>Nothing is waiting for a person right now.</Empty>}
      {waiting.map((approval) => <Request key={approval.call.call_id} approval={approval} />)}
      <Panel title="Answered">
        {!answered.length ? <Empty>No request has been answered yet.</Empty> : (
          <div className="scroll">
            <table>
              <thead><tr><th>Asked</th><th>Agent</th><th>Wanted to</th><th>Answer</th><th>By</th><th>Reason</th></tr></thead>
              <tbody>
                {answered.map((a) => (
                  <tr key={a.call.call_id}>
                    <td className="num">{dateTime(a.requested_at)}</td>
                    <td>{a.agent_name}</td>
                    <td className="wide"><Link to={`/sessions/${a.call.session_id}`}>{describe(a.call)}</Link></td>
                    <td>{STATE_WORDS[a.state]}</td>
                    <td>{a.decided_by ?? "Nobody"}</td>
                    <td className="wide">{a.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}
