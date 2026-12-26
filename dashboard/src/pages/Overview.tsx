import { useState } from "react";
import { Link } from "react-router";
import { useApi } from "../api";
import { Choice, DecisionIcon, ErrorNote, Panel, PERIODS } from "../components/basics";
import { CallTable } from "../components/CallTable";
import { DecisionsOverTime, RiskDistribution } from "../components/charts";
import type { Activity, Stats } from "../types";
import { DECISION_WORDS, DECISIONS, THREAT_WORDS } from "../words";

export function Overview() {
  const [hours, setHours] = useState(24);
  const stats = useApi<Stats>(`/stats?hours=${hours}`, 5);
  const calls = useApi<Activity[]>("/activity?limit=8", 5);
  const s = stats.data;
  return (
    <>
      <header className="top">
        <h1>Overview</h1>
        <Choice label="Period" value={hours} options={PERIODS} onChange={setHours} />
      </header>
      {stats.error && <ErrorNote error={stats.error} />}
      {s && (
        <div className={stats.isPlaceholderData ? "stale" : ""}>
          {(s.pending_approvals > 0 || s.open_incidents > 0) && (
            <div className="todo">
              {s.pending_approvals > 0 && (
                <Link to="/approvals"><b>{s.pending_approvals}</b> {s.pending_approvals === 1 ? "call is" : "calls are"} waiting for approval</Link>
              )}
              {s.open_incidents > 0 && (
                <Link to="/incidents"><b>{s.open_incidents}</b> open {s.open_incidents === 1 ? "incident" : "incidents"} to look into</Link>
              )}
            </div>
          )}
          <dl className="tiles">
            <div><dt>Tool calls</dt><dd>{s.total_calls.toLocaleString()}</dd></div>
            {DECISIONS.map((k) => (
              <div key={k}>
                <dt><DecisionIcon decision={k} /> {DECISION_WORDS[k]}</dt>
                <dd>{s.decisions[k].toLocaleString()}</dd>
              </div>
            ))}
            <div><dt>Malformed</dt><dd>{s.rejected_calls.toLocaleString()}</dd></div>
          </dl>
          <div className="two">
            <Panel title="Decisions over time"><DecisionsOverTime stats={s} /></Panel>
            <Panel title="Risk scores"><RiskDistribution stats={s} /></Panel>
          </div>
          <Panel title="Threat alerts" side={<Link to="/threats">All threats</Link>}>
            <dl className="threats">
              {Object.entries(s.threats).map(([kind, count]) => (
                <div key={kind}>
                  <dd>{count}</dd>
                  <dt>
                    {THREAT_WORDS[kind as keyof Stats["threats"]].title}
                    <span>{THREAT_WORDS[kind as keyof Stats["threats"]].about}</span>
                  </dt>
                </div>
              ))}
            </dl>
          </Panel>
        </div>
      )}
      <Panel title="Latest calls" side={<Link to="/live">Watch live</Link>}>
        {calls.data && <CallTable calls={calls.data} empty="No agent has made a call yet. Run the demo to see some." />}
      </Panel>
    </>
  );
}
