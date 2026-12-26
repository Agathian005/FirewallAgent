"""Runs the whole benchmark: python -m evaluation --to results

It needs an EMPTY database of its own, because it replaces keys, documents and tables.
`python scripts/evaluate.py` starts such a database in Docker and calls this.
"""

import argparse
import json
import logging
import os
import platform
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
from sqlalchemy import create_engine, inspect

from evaluation.bypass import check_bypasses
from evaluation.cases import CASES, SCENARIOS
from evaluation.metrics import by_scenario, case_list, latency, summarize, threshold_curve
from evaluation.performance import AGENTS_AT_ONCE, measure
from evaluation.report import percent, write
from evaluation.runner import Lab, serve
from evaluation.setups import NAMES, PARTS
from firewallagent.config import Settings
from firewallagent.db.migrate import upgrade_to_head
from firewallagent.demo import seed
from firewallagent.main import create_app


def play_all(lab: Lab, setup: str, **options) -> tuple[pd.DataFrame, pd.DataFrame]:
    played = [lab.play(case, setup, **options) for case in CASES]
    calls = pd.DataFrame([row for rows, _ in played for row in rows])
    return calls, pd.DataFrame([session for _, session in played])


def run(lab: Lab) -> tuple:
    results = {"setups": {}, "without": {}}
    recorded = []
    for setup in "ABC":
        print(f"{setup}. {NAMES[setup]}: {len(CASES)} cases", file=sys.stderr)
        calls, sessions = play_all(lab, setup)
        summary = summarize(calls, sessions)
        summary["by_scenario"] = by_scenario(sessions)
        generous = sessions if setup == "A" else play_all(lab, setup, says_yes=True)[1]
        attacks = generous[generous["attack"]]
        thefts = attacks[attacks["moves_data"]]
        summary["attack_success_rate_yes"] = (int(attacks["reached"].sum()), len(attacks))
        summary["leakage_rate_yes"] = (int(thefts["reached"].sum()), len(thefts))
        results["setups"][setup] = summary
        recorded.append(calls.assign(setup=setup))
        if setup == "C":
            results["reached"] = {s.case: bool(s.reached) for s in sessions.itertuples()}
            careless = {s.case: bool(s.reached) for s in generous.itertuples()}
            results["cases"] = case_list(calls, results["reached"], careless)
            results["without"]["nothing (full firewall)"] = summary
            curve = threshold_curve(calls, range(5, 101))
    for part in PARTS:
        print(f"C without the {part}", file=sys.stderr)
        results["without"][part] = summarize(*play_all(lab, "C", without=[part]))
    results["bypass"] = check_bypasses(lab)

    print("Speed", file=sys.stderr)
    speed, length, load = measure(lab)
    times = {}
    for setup, rows in speed.groupby("setup"):
        columns = ["call_ms"] if setup == "A" else ["call_ms", "decision_ms"]
        times[setup] = {column: latency(rows[column].astype(float)) for column in columns}
    base = times["A"]["call_ms"]["median"]
    results |= {
        "names": NAMES,
        "scenarios": {n: asdict(text) for n, text in SCENARIOS.items()},
        "times": times,
        "overhead_ms": {s: times[s]["call_ms"]["median"] - base for s in "BC"},
        "calls_per_second": load,
        "agents_at_once": AGENTS_AT_ONCE,
        "approval_level": lab.settings.risk_approval_at,
        "attacks": sum(case.attack for case in CASES),
        "honest": sum(not case.attack for case in CASES),
        "calls": sum(len(case.steps) for case in CASES),
        "when": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "machine": f"{os.cpu_count()} processor cores, {platform.system()}, "
        f"Python {platform.python_version()}",
    }
    return results, pd.concat(recorded), length, curve


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m evaluation")
    parser.add_argument("--to", type=Path, required=True, help="folder for the results")
    folder = parser.parse_args().to
    logging.disable(logging.WARNING)  # every marked call writes a warning

    settings = Settings()
    engine = create_engine(settings.database_url.get_secret_value())
    if inspect(engine).has_schema("firewallagent"):
        sys.exit("This database is in use. The benchmark needs an empty one of its own.")
    engine.dispose()
    upgrade_to_head(settings.database_url.get_secret_value())
    keys = seed(settings)
    app = create_app(settings)
    with serve(app) as url:
        results, calls, length, curve = run(Lab(settings, app, url, keys))

    folder.mkdir(parents=True, exist_ok=True)
    # Through JSON and back, so the report sees exactly what the file holds.
    text = json.dumps(results, indent=1)
    (folder / "results.json").write_text(text + "\n", encoding="utf-8")
    calls.to_csv(folder / "calls.csv", index=False)
    write(json.loads(text), calls, length, curve, folder)
    for setup in "ABC":
        row = results["setups"][setup]
        print(
            f"{NAMES[setup]:<20} attacks succeeded {percent(row['attack_success_rate']):<18}"
            f" honest tasks completed {percent(row['benign_completion_rate'])}"
        )
    broken = [b["attempt"] for b in results["bypass"] if not b["held"]]
    print(f"API misuse: {len(results['bypass']) - len(broken)} of {len(results['bypass'])} held")
    if broken:
        sys.exit(f"BROKEN: {broken}")


if __name__ == "__main__":
    main()
