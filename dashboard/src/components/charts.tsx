import {
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  ReferenceLine,
  Tooltip,
  type TooltipContentProps,
  XAxis,
  YAxis,
} from "recharts";
import type { ReactNode } from "react";
import type { Stats } from "../types";
import { DECISION_WORDS, DECISIONS, SIGNAL_WORDS } from "../words";
import { DecisionIcon, Empty } from "./basics";

export const TICK = { fill: "var(--ink-2)", fontSize: 12 };

export const Tip = ({ title, rows }: { title: string; rows: [ReactNode, number | string][] }) => (
  <div className="tip">
    <strong>{title}</strong>
    {rows.map(([name, value], n) => (
      <div key={n}>
        <span>{name}</span>
        <b>{value}</b>
      </div>
    ))}
  </div>
);

export function DataTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <details className="as-table">
      <summary>Show as table</summary>
      <div className="scroll">
        <table>
          <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row[0]}>{row.map((cell, n) => <td key={n} className={n ? "num" : ""}>{cell}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

function bucketLabel(start: string, minutes: number) {
  const time = new Date(start);
  return minutes >= 360
    ? time.toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
    : time.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function DecisionsOverTime({ stats }: { stats: Stats }) {
  const data = stats.timeline.map((point) => ({
    ...point,
    label: bucketLabel(point.start, stats.bucket_minutes),
  }));
  if (!data.some((d) => DECISIONS.some((k) => d[k]))) return <Empty>No calls in this period.</Empty>;
  return (
    <>
      <ul className="legend">
        {DECISIONS.map((k) => (
          <li key={k}><DecisionIcon decision={k} /> {DECISION_WORDS[k]}</li>
        ))}
      </ul>
      <BarChart responsive data={data} style={{ width: "100%", height: 230 }} margin={{ top: 8, right: 4, left: 0, bottom: 0 }} maxBarSize={24} accessibilityLayer>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey="label" tick={TICK} tickLine={false} axisLine={{ stroke: "var(--axis)" }} minTickGap={28} />
        <YAxis allowDecimals={false} tick={TICK} tickLine={false} axisLine={false} width={34} />
        <Tooltip
          isAnimationActive={false}
          cursor={{ fill: "var(--hover)" }}
          content={({ active, payload }: TooltipContentProps) => {
            const point = active ? (payload?.[0]?.payload as (typeof data)[number] | undefined) : undefined;
            if (!point) return null;
            return (
              <Tip
                title={point.label}
                rows={DECISIONS.map((k) => [<><DecisionIcon decision={k} /> {DECISION_WORDS[k]}</>, point[k]])}
              />
            );
          }}
        />
        {DECISIONS.map((k) => (
          <Bar key={k} dataKey={k} stackId="all" fill={`var(--${k})`} stroke="var(--surface)" strokeWidth={2} isAnimationActive={false} />
        ))}
      </BarChart>
      <DataTable
        head={["From", ...DECISIONS.map((k) => DECISION_WORDS[k])]}
        rows={data.filter((d) => DECISIONS.some((k) => d[k])).map((d) => [d.label, ...DECISIONS.map((k) => d[k])])}
      />
    </>
  );
}

export function RiskDistribution({ stats }: { stats: Stats }) {
  const data = stats.risk_histogram.map((b) => ({ ...b, middle: b.from_score + 5 }));
  if (!data.some((b) => b.calls)) return <Empty>No calls in this period.</Empty>;
  const gates: [string, number][] = [
    ["Monitor", stats.levels.monitor],
    ["Approval", stats.levels.approval],
    ["Block", stats.levels.block],
  ];
  return (
    <>
      <BarChart responsive data={data} style={{ width: "100%", height: 252 }} margin={{ top: 24, right: 12, left: 0, bottom: 0 }} accessibilityLayer>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey="middle" type="number" domain={[0, 100]} ticks={[0, 20, 40, 60, 80, 100]} tick={TICK} tickLine={false} axisLine={{ stroke: "var(--axis)" }} />
        <YAxis allowDecimals={false} tick={TICK} tickLine={false} axisLine={false} width={34} />
        <Tooltip
          isAnimationActive={false}
          cursor={false}
          content={({ active, payload }: TooltipContentProps) => {
            const bin = active ? (payload?.[0]?.payload as (typeof data)[number] | undefined) : undefined;
            return bin ? <Tip title={`Risk ${bin.from_score} to ${bin.to_score}`} rows={[["Calls", bin.calls]]} /> : null;
          }}
        />
        <Bar dataKey="calls" fill="var(--series)" barSize={20} radius={[4, 4, 0, 0]} isAnimationActive={false} />
        {gates.map(([name, at]) => (
          <ReferenceLine key={name} x={at} stroke="var(--ink-2)" strokeWidth={1.5} strokeDasharray="6 4" label={{ value: `${name} ${at}`, position: "top", fill: "var(--ink-2)", fontSize: 12 }} />
        ))}
      </BarChart>
      <DataTable head={["Risk score", "Calls"]} rows={data.map((b) => [`${b.from_score} to ${b.to_score}`, b.calls])} />
    </>
  );
}

export function CluesFound({ stats }: { stats: Stats }) {
  const data = Object.entries(stats.signals)
    .filter(([name]) => name !== "policy")
    .map(([name, calls]) => ({ name: SIGNAL_WORDS[name] ?? name, calls }))
    .sort((a, b) => b.calls - a.calls);
  if (!data.length) return <Empty>No clues were raised in this period.</Empty>;
  return (
    <>
      <BarChart responsive layout="vertical" data={data} style={{ width: "100%", height: data.length * 34 + 12 }} margin={{ top: 4, right: 36, left: 0, bottom: 4 }} accessibilityLayer>
        <XAxis type="number" hide allowDecimals={false} />
        <YAxis type="category" dataKey="name" width={232} tick={TICK} tickLine={false} axisLine={false} interval={0} />
        <Tooltip
          isAnimationActive={false}
          cursor={{ fill: "var(--hover)" }}
          content={({ active, payload }: TooltipContentProps) => {
            const row = active ? (payload?.[0]?.payload as (typeof data)[number] | undefined) : undefined;
            return row ? <Tip title={row.name} rows={[["Calls", row.calls]]} /> : null;
          }}
        />
        <Bar dataKey="calls" fill="var(--series)" barSize={14} radius={[0, 4, 4, 0]} isAnimationActive={false}>
          <LabelList dataKey="calls" position="right" fill="var(--ink)" fontSize={12} />
        </Bar>
      </BarChart>
      <DataTable head={["Clue", "Calls"]} rows={data.map((d) => [d.name, d.calls])} />
    </>
  );
}
