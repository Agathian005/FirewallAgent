#!/bin/sh
# Tries to get around the firewall from inside the agent container. Every attempt must fail.
# Needs the Compose stack to be running.
set -eu
docker compose --profile agent run --rm -T --entrypoint python agent - <<'PY'
import importlib.util, os, socket, sys

def reachable(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False

checks = {
    "agent CAN reach the firewall": reachable("api", 8000),
    "agent cannot reach the database": not reachable("db", 5432),
    "agent cannot reach the internet": not reachable("1.1.1.1", 443),
    "no firewall code in the agent image": importlib.util.find_spec("firewallagent") is None,
    "no database driver in the agent image": importlib.util.find_spec("psycopg") is None,
    "no documents in the agent image": not os.path.exists("/app/demo_data"),
    "no database settings in the environment": not any("DATABASE" in k for k in os.environ),
}
for name, passed in checks.items():
    print("PASS" if passed else "FAIL", name)
sys.exit(not all(checks.values()))
PY
