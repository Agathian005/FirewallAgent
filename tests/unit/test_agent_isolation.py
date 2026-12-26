import ast
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "src" / "demo_agent"
FORBIDDEN = {"firewallagent", "sqlalchemy", "psycopg", "smtplib", "subprocess"}


def test_agent_code_never_imports_the_firewall_or_a_database_driver():
    """The agent's only route to a tool is HTTP. This catches a shortcut added by mistake."""
    files = list(AGENT.glob("**/*.py"))
    assert len(files) >= 5
    for file in files:
        for node in ast.walk(ast.parse(file.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] not in FORBIDDEN, f"{file.name} imports {name}"
