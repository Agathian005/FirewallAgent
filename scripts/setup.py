"""Creates .env with three random passwords. Run it once, before the first start.

python scripts/setup.py
"""

import re
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NEEDS_OLD_PASSWORDS = """\
Docker already holds a FirewallAgent database, and only its old passwords open it.
Copy the .env file from your earlier folder into this one.
If you do not need the old data, delete it with: docker volume rm firewallagent_db-data
Then run this script again."""


def fill(example: str) -> str:
    """Replace every value of the example file with a random password of its own."""
    return re.sub(r"(?m)^(\w+)=.*$", lambda m: f"{m[1]}={secrets.token_urlsafe(24)}", example)


def database_exists() -> bool:
    command = ["docker", "volume", "inspect", "firewallagent_db-data"]
    try:
        return subprocess.run(command, capture_output=True).returncode == 0  # noqa: S603
    except FileNotFoundError:
        return False


def main(root: Path = ROOT) -> None:
    env = root / ".env"
    if env.exists():
        print(".env is already there. Nothing was changed.")
        return
    if database_exists():
        sys.exit(NEEDS_OLD_PASSWORDS)
    with env.open("x", encoding="utf-8", newline="\n") as file:
        file.write(fill((root / ".env.example").read_text(encoding="utf-8")))
    env.chmod(0o600)  # has little effect on Windows
    print("Created .env with three random passwords. Next: docker compose up -d --wait")


if __name__ == "__main__":
    main()
