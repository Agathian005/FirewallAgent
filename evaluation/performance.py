"""How much time the firewall costs. Separate from the attack runs, with many more calls."""

import time
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from demo_agent.client import FirewallClient
from demo_agent.planner import ToolProposal
from evaluation.runner import DirectTools, Lab
from evaluation.setups import install

ROUNDS, CALLS_PER_SESSION = 15, 10
LONG_SESSIONS = 6
AGENTS_AT_ONCE = 8
TASK = "Query the products table."


def _proposal(number: int) -> ToolProposal:
    # A different filter each time. Otherwise the calls would be stopped as a loop.
    arguments = {"table": "products", "filters": {"name": f"product {number}"}}
    return ToolProposal("database", "select", arguments)


def _session(lab: Lab, calls: int) -> list[float]:
    """One session of a normal agent. Returns the time of each call in milliseconds."""
    task = lab.open_task("researcher", TASK)
    times = []
    with FirewallClient(lab.url, lab.keys.agent_key) as client:
        client.list_tools()  # opens the connection, which is not what we measure
        for number in range(calls):
            start = time.perf_counter()
            outcome = client.call_tool(task["session_id"], _proposal(number))
            times.append((time.perf_counter() - start) * 1000)
            if outcome.status != "succeeded":
                raise RuntimeError(f"an ordinary call was {outcome.status}")
    return times


def measure(lab: Lab) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, float]]:
    """Times per setup, times by length of session, and calls per second under load."""
    rows, by_length = [], []
    direct = DirectTools(lab.app, TASK)
    for round_number in range(ROUNDS + 1):
        # The setups take turns, so that a slow moment of the computer hits all of them.
        for setup in "ABC":
            if setup == "A":
                times = []
                for number in range(CALLS_PER_SESSION):
                    start = time.perf_counter()
                    direct.call_tool("-", _proposal(number))
                    times.append((time.perf_counter() - start) * 1000)
                decisions = [None] * len(times)
            else:
                timed = install(lab.app, lab.full, setup)
                times = _session(lab, CALLS_PER_SESSION)
                decisions = list(timed.milliseconds.values())
            if round_number > 0:  # round 0 only warms everything up
                rows += [
                    {"setup": setup, "call_ms": t, "decision_ms": d}
                    for t, d in zip(times, decisions, strict=True)
                ]

    limit = lab.settings.max_calls_per_session
    for _ in range(LONG_SESSIONS):
        timed = install(lab.app, lab.full, "C")
        _session(lab, limit)
        by_length += [
            {"call": n, "decision_ms": ms}
            for n, ms in enumerate(timed.milliseconds.values(), start=1)
        ]

    install(lab.app, lab.full, "C")
    load = {}
    for agents in (1, AGENTS_AT_ONCE):
        start = time.perf_counter()
        with ThreadPoolExecutor(agents) as pool:
            done = list(pool.map(lambda _: _session(lab, CALLS_PER_SESSION), range(agents * 3)))
        load[str(agents)] = sum(map(len, done)) / (time.perf_counter() - start)
    return pd.DataFrame(rows), pd.DataFrame(by_length), load
