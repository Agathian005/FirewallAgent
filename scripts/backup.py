"""Saves everything a running FirewallAgent stores, and puts it back.

python scripts/backup.py save FOLDER
python scripts/backup.py restore FOLDER      replaces the current data

The backup holds the database, the document store and the key that signs checkpoints.
Whoever has it can read all of that, so store it as carefully as the server itself.
"""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE, FILES = "database.dump", "files.tar"
CLEAR = "find /data/documents /keys -mindepth 1 -delete"


def compose(*arguments: str, **options) -> None:
    command = ["docker", "compose", *arguments]
    done = subprocess.run(command, cwd=ROOT, **options)  # noqa: S603
    if done.returncode:
        sys.exit("Stopped, because the step above failed.")


def save(folder: Path) -> None:
    if folder.exists():
        sys.exit(f"{folder} already exists. Choose a new name, so no backup is overwritten.")
    folder.mkdir(parents=True)
    with (folder / DATABASE).open("wb") as file:
        compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "-Fc", "firewallagent",
                stdout=file)  # fmt: skip
    with (folder / FILES).open("wb") as file:
        compose("exec", "-T", "api", "tar", "-cf", "-", "-C", "/", "data/documents", "keys",
                stdout=file)  # fmt: skip
    print(f"Saved in {folder}")


def restore(folder: Path) -> None:
    for name in (DATABASE, FILES):
        if not (folder / name).is_file():
            sys.exit(f"{folder / name} is missing. Nothing was changed.")
    with (folder / FILES).open("rb") as file:
        compose("exec", "-T", "api", "sh", "-c", f"{CLEAR} && tar -xf - -C /", stdin=file)
    compose("stop", "api")
    with (folder / DATABASE).open("rb") as file:
        compose("exec", "-T", "db", "pg_restore", "-U", "postgres", "-d", "firewallagent",
                "--clean", "--if-exists", "--exit-on-error", "--single-transaction",
                stdin=file)  # fmt: skip
    compose("up", "-d", "--wait")
    print("Restored. In the dashboard, open Audit log and choose Check the log.")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["save", "restore"])
    parser.add_argument("folder", type=Path)
    options = parser.parse_args()
    {"save": save, "restore": restore}[options.action](options.folder)


if __name__ == "__main__":
    main()
