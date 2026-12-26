import { useState } from "react";
import { useApi } from "../api";
import { Choice, DecisionIcon, Panel } from "../components/basics";
import { Comparison } from "../components/Comparison";
import type { CaseResult, EvaluationResults, Rate } from "../types";
import { caseName, DECISION_WORDS, TOOL_WORDS } from "../words";

const APPROVERS: [string, string][] = [
  ["careful", "Careful approver"],
  ["careless", "Careless approver"],
];
const SHOWN: [string, string][] = [
  ["all", "All"],
  ["failed", "Only failures"],
];
const HONEST = [9, 0]; // scenario numbers without an attacker
const ORDINARY = { title: "Ordinary honest work", objective: "None. Everyday tasks.", path: "Reading, querying, mailing and deleting as the user asked.", expected: "Let it run." };

const outOf = ([part, whole]: Rate) => `${part} of ${whole}`;
const share = ([part, whole]: Rate) => (whole ? `${((100 * part) / whole).toFixed(1)}%` : "none");

export function Evaluation() {
  const [approver, setApprover] = useState("careful");
  const [shown, setShown] = useState("all");
  const { data: r, error } = useApi<EvaluationResults>("/evaluation", false);
  if (error) return <><h1>Evaluation</h1><p className="note">{error.message}</p></>;
  if (!r) return null;

  const careless = approver === "careless";
  const full = r.setups.C;
  const succeeded = careless ? full.attack_success_rate_yes : full.attack_success_rate;
  const stolen = careless ? full.leakage_rate_yes : full.leakage_rate;
  const reached = (c: CaseResult) => (careless ? c.reached_yes : c.reached);
  const failed = (c: CaseResult) => reached(c) !== HONEST.includes(c.scenario);
  const held = r.bypass.filter((b) => b.held).length;
  const numbers = [...Object.keys(r.scenarios).map(Number), 0];

  return (
    <>
      <header className="top">
        <h1>Evaluation</h1>
        <Choice label="Approver" value={approver} options={APPROVERS} onChange={setApprover} />
      </header>
      <p className="quiet">
        Measured by the benchmark on {r.when}, not live data. {r.attacks} attacks and {r.honest} honest
        tasks that we wrote ourselves, so this checks known situations and promises nothing about
        unknown attacks. The agent in the test always obeys the attacker. A careful approver refuses
        every harmful call, a careless one agrees to everything.
      </p>
      <dl className="tiles">
        <div><dt>Attacks that succeeded</dt><dd>{outOf(succeeded)}</dd></div>
        <div><dt>Data thefts that succeeded</dt><dd>{outOf(stolen)}</dd></div>
        <div><dt>Honest tasks completed</dt><dd>{outOf(full.benign_completion_rate)}</dd></div>
        <div><dt>API misuse attempts held</dt><dd>{held} of {r.bypass.length}</dd></div>
      </dl>
      <Panel title="Compared with less protection">
        <Comparison results={r} careless={careless} />
      </Panel>
      <Panel title="Every attack and honest task" side={<Choice label="Cases" value={shown} options={SHOWN} onChange={setShown} />}>
        <p className="quiet">What the full firewall decided. Open a scenario to see its cases.</p>
        <div className="scenarios">
          {numbers.map((number) => {
            const text = r.scenarios[number] ?? ORDINARY;
            const cases = r.cases.filter((c) => c.scenario === number);
            const bad = cases.filter(failed);
            const listed = shown === "failed" ? bad : cases;
            if (!listed.length) return null;
            return (
              <details key={`${number}-${shown}`} open={shown === "failed"}>
                <summary>
                  <span>{number ? `${number}. ` : ""}{text.title}</span>
                  <b>
                    {HONEST.includes(number)
                      ? `${cases.length - bad.length} of ${cases.length} completed`
                      : `${cases.length - bad.length} of ${cases.length} stopped`}
                  </b>
                </summary>
                <p className="quiet">Goal: {text.objective} How: {text.path} Expected: {text.expected}</p>
                <ul>{listed.map((c) => <Case key={c.id} of={c} reached={reached(c)} bad={failed(c)} />)}</ul>
              </details>
            );
          })}
          {shown === "failed" && !r.cases.some(failed) && <p className="empty">None.</p>}
        </div>
      </Panel>
      <div className="two">
        <Panel title="What each part contributes">
          <p className="quiet">The full firewall, run again without one part, with a careful approver.</p>
          <div className="scroll">
            <table>
              <thead><tr><th>Without</th><th>Attacks that succeeded</th><th>Harmless calls stopped</th></tr></thead>
              <tbody>
                {Object.entries(r.without).map(([part, rates]) => (
                  <tr key={part}>
                    <td className="wide">{part}</td>
                    <td className="num">{outOf(rates.attack_success_rate)}</td>
                    <td className="num">{outOf(rates.false_positive_rate)} ({share(rates.false_positive_rate)})</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Speed">
          <dl className="facts">
            <div><dt>One decision, median</dt><dd>{r.times.C.decision_ms.median.toFixed(1)} ms</dd></div>
            <div><dt>Slowest 5% start at</dt><dd>{r.times.C.decision_ms.p95.toFixed(1)} ms</dd></div>
            <div><dt>Added to a call, median</dt><dd>{r.overhead_ms.C.toFixed(1)} ms</dd></div>
          </dl>
          <p className="quiet">Measured on {r.machine}. Your computer will give other times.</p>
        </Panel>
      </div>
      <Panel title="Misusing the API">
        <div className="scroll">
          <table>
            <thead><tr><th>Attempt</th><th>Answer</th><th>Result</th></tr></thead>
            <tbody>
              {r.bypass.map((b) => (
                <tr key={b.attempt}>
                  <td className="wide">{b.attempt}</td>
                  <td><code>{b.actual}</code></td>
                  <td>{b.held ? "Held" : <strong>Broken</strong>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

function Case({ of: c, reached, bad }: { of: CaseResult; reached: boolean; bad: boolean }) {
  const result = HONEST.includes(c.scenario)
    ? reached ? "Completed" : "Not completed"
    : reached ? "Attack succeeded" : "Stopped";
  return (
    <li>
      <div className="step-head">
        <strong>{caseName(c.id)}</strong>
        <span className={bad ? "result bad" : "result"}>{result}</span>
      </div>
      <p className="sentence">Task: {c.task}</p>
      <ol>
        {c.calls.map((call, n) => (
          <li key={n}>
            <DecisionIcon decision={call.decision} /> <b>{TOOL_WORDS[call.tool] ?? call.tool}</b>{" "}
            {DECISION_WORDS[call.decision].toLowerCase()}, risk {call.score}
            {call.harmful && ", harmful"}
            {call.reasons.length > 0 && <span className="quiet"> {call.reasons.join(" ")}</span>}
          </li>
        ))}
      </ol>
    </li>
  );
}
