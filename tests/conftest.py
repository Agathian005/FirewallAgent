"""Shared fixtures. The integration tests run against a real PostgreSQL server."""

import os
import socket
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, make_url, text

ADMIN_URL = os.environ.get("TEST_ADMIN_DATABASE_URL")
REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def settings(tmp_path_factory):
    """Settings for a database that is created for this run and dropped afterwards."""
    if not ADMIN_URL:
        pytest.skip("TEST_ADMIN_DATABASE_URL is not set (see README, 'Run the tests')")
    from firewallagent.config import Settings
    from firewallagent.db.migrate import upgrade_to_head

    name = f"firewallagent_test_{os.getpid()}"
    admin = create_engine(ADMIN_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name} OWNER firewallagent_app"))
        conn.execute(text(f"REVOKE ALL ON DATABASE {name} FROM PUBLIC"))
        conn.execute(text(f"GRANT CONNECT ON DATABASE {name} TO firewallagent_tool_ro"))

    base = make_url(ADMIN_URL).set(database=name)
    app_password = os.environ["FIREWALLAGENT_APP_DB_PASSWORD"]
    tool_password = os.environ["FIREWALLAGENT_TOOL_DB_PASSWORD"]
    app_url = base.set(username="firewallagent_app", password=app_password)
    tool_url = base.set(username="firewallagent_tool_ro", password=tool_password)
    value = Settings(
        database_url=app_url.render_as_string(hide_password=False),
        tool_database_url=tool_url.render_as_string(hide_password=False),
        document_root=tmp_path_factory.mktemp("documents"),
        demo_documents=REPO_ROOT / "demo_data" / "documents",
        audit_key_file=tmp_path_factory.mktemp("keys") / "audit",
    )
    try:
        upgrade_to_head(value.database_url.get_secret_value())
        yield value
    finally:
        with admin.connect() as conn:
            conn.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        admin.dispose()


@pytest.fixture(scope="session")
def app(settings):
    from firewallagent.main import create_app

    return create_app(settings)


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as value:
        yield value


@pytest.fixture
def seeded(settings):
    """Fresh demo data and default policies, with keys for three users and two agents."""
    from firewallagent.demo import seed

    engine = create_engine(settings.database_url.get_secret_value())
    with engine.begin() as conn:
        for table in ("policies", "resource_labels", "trusted_domains", "identifier_patterns"):
            conn.execute(text(f"DELETE FROM firewallagent.{table}"))
    engine.dispose()
    return seed(settings)


@pytest.fixture
def user_headers(seeded):
    return {"Authorization": f"Bearer {seeded.user_key}"}


@pytest.fixture
def admin_headers(seeded):
    return {"Authorization": f"Bearer {seeded.admin_key}"}


@pytest.fixture
def approver_headers(seeded):
    return {"Authorization": f"Bearer {seeded.approver_key}"}


@pytest.fixture
def hr_headers(seeded):
    return {"Authorization": f"Bearer {seeded.hr_agent_key}"}


@pytest.fixture
def agent_headers(seeded):
    return {"Authorization": f"Bearer {seeded.agent_key}"}


@pytest.fixture
def task(client, seeded, user_headers):
    response = client.post(
        "/api/v1/tasks",
        headers=user_headers,
        json={"agent_id": str(seeded.agent_id), "description": "Read a public document."},
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def db(settings):
    engine = create_engine(settings.database_url.get_secret_value(), isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        yield conn
    engine.dispose()


@pytest.fixture
def live_server(app):
    """The real application on a real TCP port, for end-to-end tests."""
    import uvicorn

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("server did not start")
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)
