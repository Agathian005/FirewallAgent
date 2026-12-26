"""Runs the benchmark in Docker with a database of its own. Uses only the standard library.

python scripts/evaluate.py

It takes a few minutes and writes evaluation/results/. Your demo data is not touched.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--profile", "evaluation"]
RESULTS = ROOT / "evaluation" / "results"


def compose(*arguments: str) -> int:
    return subprocess.run([*COMPOSE, *arguments], cwd=ROOT).returncode  # noqa: S603


def main() -> int:
    if compose("build", "evaluate"):
        return 1
    compose("rm", "--force", "--stop", "evaluate", "evaluation-db")  # left from a stopped run
    try:
        failed = compose("up", "--no-log-prefix", "--exit-code-from", "evaluate", "evaluate")
        RESULTS.mkdir(exist_ok=True)
        copied = compose("cp", "evaluate:/results/.", str(RESULTS))
    finally:
        compose("rm", "--force", "--stop", "evaluate", "evaluation-db")
    if not copied:
        print(f"\nOpen {RESULTS / 'report.md'}")
    return failed or copied


if __name__ == "__main__":
    sys.exit(main())
