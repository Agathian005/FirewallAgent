"""Compares the sequence rules with the Isolation Forest on invented sessions.

uv run python evaluation/behaviour.py

A session counts as flagged if any of its calls was flagged at the moment it was made.
The seeds differ from the training seeds, so no session here was seen in training.
"""

import statistics
import time

from firewallagent.behaviour.anomaly import AnomalyDetector
from firewallagent.behaviour.rules import sequence_findings
from firewallagent.behaviour.synthetic import ATTACKS, Session, attack_sessions, normal_sessions

NORMAL, PER_ATTACK = 1000, 200
METHODS = ["rules", "forest", "either"]


def flags(session: Session, detector: AnomalyDetector, timings: list[float]) -> dict[str, bool]:
    rules = forest = False
    for index, event in enumerate(session.events):
        rules |= bool(sequence_findings(session.events[:index], event))
        start = time.perf_counter()
        forest |= detector.is_unusual(session.events[: index + 1])
        timings.append(time.perf_counter() - start)
    return {"rules": rules, "forest": forest, "either": rules or forest}


def main() -> None:
    detector = AnomalyDetector.train()
    timings: list[float] = []
    normal = [flags(s, detector, timings) for s in normal_sessions(NORMAL, seed=101)]
    attacks = attack_sessions(PER_ATTACK * len(ATTACKS), seed=202)
    found = [(s.attack, flags(s, detector, timings)) for s in attacks]

    print("MEASURED ON INVENTED SESSIONS. These numbers do not describe real traffic.")
    print(f"{NORMAL} normal sessions, {PER_ATTACK} of each attack.\n")
    print(f"{'Share of sessions flagged':<28}" + "".join(f"{m:>9}" for m in METHODS))
    for kind in ATTACKS:
        rows = [result for attack, result in found if attack == kind]
        print(
            f"{kind:<28}" + "".join(f"{sum(r[m] for r in rows) / len(rows):>9.1%}" for m in METHODS)
        )
    caught = {m: sum(r[m] for _, r in found) for m in METHODS}
    alarms = {m: sum(r[m] for r in normal) for m in METHODS}
    print(
        f"{'all attacks (recall)':<28}"
        + "".join(f"{caught[m] / len(found):>9.1%}" for m in METHODS)
    )
    print(
        f"{'normal work (false alarms)':<28}"
        + "".join(f"{alarms[m] / NORMAL:>9.1%}" for m in METHODS)
    )
    print(
        f"{'precision':<28}"
        + "".join(f"{caught[m] / (caught[m] + alarms[m]):>9.1%}" for m in METHODS)
    )
    print(f"\nForest, time for one call: median {statistics.median(timings) * 1000:.1f} ms")


if __name__ == "__main__":
    main()
