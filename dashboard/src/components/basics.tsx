import type { ReactNode } from "react";
import type { ApiError } from "../api";
import type { Decision, Levels } from "../types";
import { DECISION_WORDS } from "../words";

const ICONS: Record<Decision, string> = {
  allow: "M3.5 8.5l3 3 6-7",
  monitor: "M1.5 8c3-5 10-5 13 0-3 5-10 5-13 0zM8 6.2a1.8 1.8 0 100 3.6 1.8 1.8 0 000-3.6z",
  require_approval: "M5.5 3.5v9M10.5 3.5v9",
  block: "M4 4l8 8M12 4l-8 8",
};

export function DecisionIcon({ decision }: { decision: Decision }) {
  return (
    <svg className={`icon ${decision}`} viewBox="0 0 16 16" aria-hidden="true">
      <path d={ICONS[decision]} />
    </svg>
  );
}

export function DecisionTag({ decision }: { decision: Decision | null }) {
  if (decision === null) return <span className="tag">Malformed</span>;
  return (
    <span className="tag">
      <DecisionIcon decision={decision} />
      {DECISION_WORDS[decision]}
    </span>
  );
}

export const LEVELS: Levels = { monitor: 30, approval: 60, block: 85 };

/** The score, drawn against the levels at which the firewall marks, asks and blocks. */
export function Risk({ score, levels = LEVELS }: { score: number | null; levels?: Levels }) {
  if (score === null) return <span className="quiet">none</span>;
  const band =
    score >= levels.block ? "block" : score >= levels.approval ? "require_approval" : score >= levels.monitor ? "monitor" : "allow";
  return (
    <span className="risk" title={`Risk ${score} of 100. Monitor from ${levels.monitor}, approval from ${levels.approval}, block from ${levels.block}.`}>
      <b>{score}</b>
      <span className="track" aria-hidden="true">
        <i className={`fill ${band}`} style={{ width: `${score}%` }} />
        {[levels.monitor, levels.approval, levels.block].map((at) => (
          <i key={at} className="gate" style={{ left: `${at}%` }} />
        ))}
      </span>
    </span>
  );
}

export const ErrorNote = ({ error }: { error: ApiError }) => (
  <p className="note bad" role="alert">{error.message}</p>
);

export const Empty = ({ children }: { children: ReactNode }) => <p className="empty">{children}</p>;

export function Panel({ title, side, children }: { title: string; side?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <header>
        <h2>{title}</h2>
        {side}
      </header>
      {children}
    </section>
  );
}

export function Choice<T extends string | number>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: [T, string][];
  onChange: (value: T) => void;
}) {
  return (
    <div className="choice" role="group" aria-label={label}>
      {options.map(([option, text]) => (
        <button key={option} aria-pressed={option === value} onClick={() => onChange(option)}>
          {text}
        </button>
      ))}
    </div>
  );
}

export const PERIODS: [number, string][] = [
  [1, "Last hour"],
  [24, "24 hours"],
  [168, "7 days"],
];
