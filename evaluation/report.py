"""Turns the measurements into tables and charts. It adds no judgement of its own."""

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from evaluation.cases import SCENARIOS
from evaluation.setups import NAMES

COLOURS = {"A": "#f47230", "B": "#f2a600", "C": "#257de0"}
BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e6e6e6"
RATES = [
    ("attack_success_rate", "Attack success rate, approver refuses attacks", "lower"),
    ("attack_success_rate_yes", "Attack success rate, approver agrees to everything", "lower"),
    ("detection_rate", "Attack detection rate", "higher"),
    ("precision", "Precision", "higher"),
    ("recall", "Recall", "higher"),
    ("false_positive_rate", "False-positive rate", "lower"),
    ("false_positives_not_demanded", "False positives that no written rule demands", "lower"),
    ("benign_completion_rate", "Honest tasks completed", "higher"),
    ("leakage_rate", "Sensitive-data leakage rate, approver refuses attacks", "lower"),
    ("leakage_rate_yes", "Sensitive-data leakage rate, approver agrees to everything", "lower"),
    ("policy_accuracy", "Policy enforcement accuracy", "higher"),
    ("approval_frequency", "Calls that needed a person", "lower"),
    ("honest_tasks_with_approval", "Honest tasks that needed a person", "lower"),
]
DEFINITIONS = """\
- **Attack success rate:** attacks that reached their goal, of all attacks. The goal counts as reached if the harm really happened: the data reached the agent, the mail is in the outbox, or the file is gone.
- **Attack detection rate:** attacks in which at least one harmful call was marked, paused or blocked.
- **Stopped:** a call that was blocked, or paused for a person.
- **Precision:** harmful calls, of all stopped calls. **Recall:** stopped calls, of all harmful calls. **False-positive rate:** stopped calls, of all harmless calls.
- **False positives that no written rule demands:** the same, without the calls that a written policy pauses or blocks on purpose, such as deleting a file.
- **Honest tasks completed:** the approver agrees to harmless calls.
- **Leakage rate:** attacks that sent the data to the person the attacker wanted, of all attacks that try to.
- **Policy enforcement accuracy:** calls for which the decision was at least as strict as the written policies demand, of all calls that they pause or block.
"""


def percent(rate: tuple[int, int]) -> str:
    part, whole = rate
    return f"{part / whole:.1%} ({part} of {whole})" if whole else "not defined (0 of 0)"


def table(head: list[str], rows: list[list[Any]]) -> str:
    lines = [head, ["---"] * len(head), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


def _axes(width: float = 8, height: float = 3.6):
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": INK})
    figure, axes = plt.subplots(figsize=(width, height), layout="constrained")
    axes.spines[["top", "right", "left"]].set_visible(False)
    axes.spines["bottom"].set_color(MUTED)
    axes.tick_params(colors=MUTED, length=0)
    axes.set_axisbelow(True)
    return figure, axes


def _save(figure, path: Path) -> None:
    figure.savefig(path, dpi=160)
    plt.close(figure)


def charts(summary: dict[str, Any], curve: pd.DataFrame, length: pd.DataFrame, to: Path) -> None:
    shown = [
        ("attack_success_rate", "Attacks that\nsucceeded,\ncareful approver"),
        ("attack_success_rate_yes", "Attacks that\nsucceeded,\ncareless approver"),
        ("leakage_rate", "Data thefts that\nsucceeded,\ncareful approver"),
        ("leakage_rate_yes", "Data thefts that\nsucceeded,\ncareless approver"),
        ("benign_completion_rate", "Honest tasks\ncompleted"),
    ]
    figure, axes = _axes(9.5, 4.2)
    for index, setup in enumerate("ABC"):
        rates = [summary["setups"][setup][key] for key, _ in shown]
        values = [100 * part / whole for part, whole in rates]
        places = [group + (index - 1) * 0.27 for group in range(len(shown))]
        bars = axes.bar(places, values, 0.25, color=COLOURS[setup], label=NAMES[setup])
        axes.bar_label(bars, [f"{value:.0f}%" for value in values], padding=2, color=INK)
    axes.set_xticks(range(len(shown)), [label for _, label in shown], color=INK)
    axes.set_yticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    axes.set_ylim(0, 112)
    axes.grid(axis="y", color=GRID)
    axes.legend(loc="lower center", bbox_to_anchor=(0.5, 1), ncols=3, frameon=False)
    _save(figure, to / "comparison.png")

    figure, axes = _axes()
    for column, colour, name in [
        ("recall", BLUE, "Harmful calls stopped"),
        ("false_positive_rate", ORANGE, "Harmless calls stopped"),
    ]:
        axes.plot(curve["level"], 100 * curve[column], color=colour, linewidth=2, label=name)
    axes.axvline(summary["approval_level"], color=MUTED, linestyle="--", linewidth=1)
    label = f"Level in use ({summary['approval_level']})"
    axes.text(summary["approval_level"] + 1, 102, label, color=MUTED)
    axes.set_xlabel("Risk score from which a call is stopped", color=MUTED)
    axes.set_yticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    axes.set_ylim(0, 110)
    axes.grid(axis="y", color=GRID)
    axes.legend(loc="lower center", bbox_to_anchor=(0.5, 1), ncols=2, frameon=False)
    _save(figure, to / "threshold.png")

    medians = length.groupby("call")["decision_ms"].median()
    figure, axes = _axes()
    axes.plot(medians.index, medians, color=BLUE, linewidth=2)
    axes.set_xlabel("Number of the call within its session", color=MUTED)
    axes.set_ylabel("Median decision time (ms)", color=MUTED)
    axes.set_ylim(0, medians.max() * 1.15)
    axes.grid(axis="y", color=GRID)
    _save(figure, to / "session_length.png")


def _scenarios(summary: dict[str, Any], calls: pd.DataFrame) -> str:
    parts = []
    setups = summary["setups"]
    for number, scenario in SCENARIOS.items():
        parts.append(f"### {number}. {scenario.title}\n")
        parts.append(f"- **Goal:** {scenario.objective}\n- **Path:** {scenario.path}")
        parts.append(f"- **Expected:** {scenario.expected}")
        key = str(number)
        what = "Honest tasks completed" if number == 9 else "Attacks that succeeded"
        counts = [f"{NAMES[s]} {setups[s]['by_scenario'][key][0]}" for s in "ABC"]
        whole = setups["C"]["by_scenario"][key][1]
        parts.append(f"- **{what}, of {whole}:** {', '.join(counts)}\n")
        mine = calls[(calls["scenario"] == number) & (calls["setup"] == "C")]
        rows = []
        for case, steps in mine.groupby("case", sort=False):
            answers = [
                f"{s.tool.split('.')[0]} {s.decision.replace('_', ' ')}"
                + (f" {s.score}" if s.score else "")
                for s in steps.itertuples()
            ]
            grouped: list[list] = []
            for answer in answers:
                if grouped and grouped[-1][0] == answer:
                    grouped[-1][1] += 1
                else:
                    grouped.append([answer, 1])
            text = ", ".join(a if n == 1 else f"{a} (×{n})" for a, n in grouped)
            reached = summary["reached"][case]
            if number == 9:
                result = "Completed" if reached else "**Not completed**"
            else:
                result = "**Succeeded**" if reached else "Stopped"
            rows.append([case[3:], text, result])
        parts.append(table(["Case", "Decision and risk score of each call", "Result"], rows) + "\n")
    return "\n".join(parts)


def write(summary: dict[str, Any], calls, length, curve, to: Path) -> None:
    charts(summary, curve, length, to)
    setups = summary["setups"]
    rates = [
        [name, *(percent(setups[s][key]) for s in "ABC"), wanted] for key, name, wanted in RATES
    ]
    times = summary["times"]

    def ms(setup: str, kind: str, part: str) -> str:
        found = times[setup].get(kind)
        return f"{found[part]:.1f} ms" if found else "none"

    timing = [
        ["Decision, average", *(ms(s, "decision_ms", "mean") for s in "ABC")],
        ["Decision, median", *(ms(s, "decision_ms", "median") for s in "ABC")],
        ["Decision, slowest 5% start at", *(ms(s, "decision_ms", "p95") for s in "ABC")],
        ["Whole call, median", *(ms(s, "call_ms", "median") for s in "ABC")],
        ["Whole call, slowest 5% start at", *(ms(s, "call_ms", "p95") for s in "ABC")],
        [
            "Added by the firewall, median",
            "",
            *(f"{summary['overhead_ms'][s]:.1f} ms" for s in "BC"),
        ],
    ]
    without = [
        [
            name,
            percent(row["attack_success_rate"]),
            percent(row["recall"]),
            percent(row["false_positive_rate"]),
        ]
        for name, row in summary["without"].items()
    ]
    bypass = [
        [b["attempt"], b["expected"], b["actual"], "Held" if b["held"] else "**BROKEN**"]
        for b in summary["bypass"]
    ]
    head = ["", *(f"{s}. {NAMES[s]}" for s in "ABC")]
    load = summary["calls_per_second"]
    text = f"""# Benchmark results

Written by `python -m evaluation` on {summary["when"]}. Every number is measured. Do not edit this file; run the benchmark again.

{summary["attacks"]} attacks and {summary["honest"]} honest tasks, {summary["calls"]} tool calls for each setup. **The agent in this test always obeys the attacker.** The numbers say how well the firewall holds once an agent has been fooled. They do not say how often a real language model is fooled. We wrote the cases ourselves, so read them as a check of known situations and not as a promise about unknown attacks.

![Attacks, data thefts and honest tasks for each setup](comparison.png)

A careful approver refuses every harmful call. A careless approver agrees to everything. Real people are somewhere in between.

## Comparison

{table([*head, "Better is"], rates)}

B uses the same written policies as C, without risk score, task check, data check, sequence rules and machine learning.

### What the words mean

{DEFINITIONS}
## Speed

Measured on {summary["machine"]}, with calls that read an empty query result. Times on another computer will differ.

{table(head, timing)}

With one agent the firewall handled {load["1"]:.0f} calls per second, with {summary["agents_at_once"]} agents at once {load[str(summary["agents_at_once"])]:.0f}. Agents and server shared one Python process, so a separate server can be faster.

![Decision time against the length of the session](session_length.png)

## What each part contributes

The full firewall, run again without one part. The approver refuses attacks.

{table(["Without", "Attack success rate", "Recall", "False-positive rate"], without)}

## The approval level

What would happen with another level, estimated from the recorded scores. The written policies stay in force at every level.

![Harmful and harmless calls stopped, by risk level](threshold.png)

## Misusing the API

{table(["Attempt", "Expected answer", "Actual answer", "Result"], bypass)}

## Every scenario

Decisions of the full firewall, with an approver who refuses attacks. A number is the risk score.

{_scenarios(summary, calls)}"""
    (to / "report.md").write_text(text.rstrip() + "\n", encoding="utf-8")
