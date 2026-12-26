import { Link } from "react-router";
import type { Activity } from "../types";
import { clock, dateTime, describe, STATUS_WORDS } from "../words";
import { DecisionTag, Empty, Risk } from "./basics";

export function CallTable({ calls, empty }: { calls: Activity[]; empty: string }) {
  if (!calls.length) return <Empty>{empty}</Empty>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Agent</th>
            <th>Wanted to</th>
            <th>Decision</th>
            <th>Risk</th>
            <th>Outcome</th>
          </tr>
        </thead>
        <tbody>
          {calls.map((call) => (
            <tr key={call.call_id}>
              <td className="num" title={dateTime(call.received_at)}>{clock(call.received_at)}</td>
              <td>{call.agent_name}</td>
              <td className="wide">
                <Link to={`/sessions/${call.session_id}`}>{describe(call)}</Link>
              </td>
              <td><DecisionTag decision={call.decision} /></td>
              <td><Risk score={call.risk_score} /></td>
              <td>{STATUS_WORDS[call.status] ?? call.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
