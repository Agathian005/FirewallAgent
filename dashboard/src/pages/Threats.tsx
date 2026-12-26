import { useState } from "react";
import { useApi } from "../api";
import { Choice, ErrorNote, Panel, PERIODS } from "../components/basics";
import { CallTable } from "../components/CallTable";
import { CluesFound } from "../components/charts";
import type { Activity, Stats, Threat } from "../types";
import { THREAT_WORDS } from "../words";

const KINDS = Object.keys(THREAT_WORDS) as Threat[];

export function Threats() {
  const [hours, setHours] = useState(24);
  const [kind, setKind] = useState<Threat>("policy_violation");
  const stats = useApi<Stats>(`/stats?hours=${hours}`, 5);
  const calls = useApi<Activity[]>(`/activity?threat=${kind}&hours=${hours}&limit=100`, 5);
  return (
    <>
      <header className="top">
        <h1>Threats</h1>
        <Choice label="Period" value={hours} options={PERIODS} onChange={setHours} />
      </header>
      {stats.error && <ErrorNote error={stats.error} />}
      <div className="kinds" role="group" aria-label="Kind of threat">
        {KINDS.map((k) => (
          <button key={k} aria-pressed={k === kind} onClick={() => setKind(k)}>
            <b>{stats.data?.threats[k] ?? "…"}</b>
            <span>{THREAT_WORDS[k].title}</span>
            <small>{THREAT_WORDS[k].about}</small>
          </button>
        ))}
      </div>
      <Panel title={THREAT_WORDS[kind].title}>
        <div className={calls.isPlaceholderData ? "stale" : ""}>
          {calls.data && <CallTable calls={calls.data} empty="None in this period." />}
        </div>
      </Panel>
      <Panel title="Clues found">
        {stats.data && <CluesFound stats={stats.data} />}
        <p className="quiet">
          A clue raises the risk score. Clues are also raised for calls that were allowed, so these
          numbers are higher than the number of threats. Threats are calls that were stopped or sent
          to a person, and one call can be of several kinds.
        </p>
      </Panel>
    </>
  );
}
