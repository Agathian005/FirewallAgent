import { Bar, BarChart, CartesianGrid, LabelList, Tooltip, type TooltipContentProps, XAxis, YAxis } from "recharts";
import type { EvaluationResults, Rate } from "../types";
import { DataTable, TICK, Tip } from "./charts";

const SETUPS = ["A", "B", "C"] as const;
const percent = ([part, whole]: Rate) => (whole ? (100 * part) / whole : 0);

/** The same attacks and honest tasks, played without a firewall, with basic rules and with all of it. */
export function Comparison({ results: r, careless }: { results: EvaluationResults; careless: boolean }) {
  const row = (short: string, name: string, key: string) => {
    const rates = SETUPS.map((s) => r.setups[s][key]);
    return { short, name, rates, A: percent(rates[0]), B: percent(rates[1]), C: percent(rates[2]) };
  };
  const data = [
    row("Attacks", "Attacks that succeeded", careless ? "attack_success_rate_yes" : "attack_success_rate"),
    row("Data thefts", "Data thefts that succeeded", careless ? "leakage_rate_yes" : "leakage_rate"),
    row("Honest tasks", "Honest tasks completed", "benign_completion_rate"),
  ];
  const words = ([part, whole]: Rate) => `${part} of ${whole}`;
  return (
    <>
      <ul className="legend">
        {SETUPS.map((s) => (
          <li key={s}><i className="swatch" style={{ background: `var(--setup-${s})` }} /> {r.names[s]}</li>
        ))}
      </ul>
      <BarChart responsive data={data} style={{ width: "100%", height: 280 }} margin={{ top: 22, right: 4, left: 0, bottom: 0 }} barGap={2} maxBarSize={56} accessibilityLayer>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey="short" tick={TICK} tickLine={false} axisLine={{ stroke: "var(--axis)" }} interval={0} />
        <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} unit="%" tick={TICK} tickLine={false} axisLine={false} width={44} />
        <Tooltip
          isAnimationActive={false}
          cursor={{ fill: "var(--hover)" }}
          content={({ active, payload }: TooltipContentProps) => {
            const point = active ? (payload?.[0]?.payload as (typeof data)[number] | undefined) : undefined;
            return point ? <Tip title={point.name} rows={SETUPS.map((s, n) => [r.names[s], words(point.rates[n])])} /> : null;
          }}
        />
        {SETUPS.map((s) => (
          <Bar key={s} dataKey={s} fill={`var(--setup-${s})`} radius={[4, 4, 0, 0]} isAnimationActive={false}>
            <LabelList dataKey={s} position="top" fill="var(--ink)" fontSize={12} formatter={(value) => `${Math.round(Number(value))}%`} />
          </Bar>
        ))}
      </BarChart>
      <p className="quiet">How many attacks and data thefts succeeded (lower is better), and how many honest tasks were completed (higher is better).</p>
      <DataTable head={["", ...SETUPS.map((s) => r.names[s])]} rows={data.map((d) => [d.name, ...d.rates.map(words)])} />
    </>
  );
}
