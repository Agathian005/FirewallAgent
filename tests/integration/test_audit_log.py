"""The audit log: what is written, and whether tampering is noticed."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text

from firewallagent.audit.merkle import proves


@pytest.fixture
def audit(client, approver_headers):
    def _audit(method, path, **kwargs):
        response = client.request(
            method, f"/api/v1/audit{path}", headers=approver_headers, **kwargs
        )
        assert response.status_code == 200, response.text
        return response.json()

    return _audit


@pytest.fixture
def tamper(db):
    """What someone with full database access could do. Everything is put back afterwards."""
    keys = {"audit_events": "seq", "tool_calls": "id", "approvals": "tool_call_id"}
    changed = {
        "audit_events": "body = s.body, call_id = s.call_id",
        "tool_calls": "decision = s.decision, status = s.status, arguments = s.arguments",
        "approvals": "decided_by = s.decided_by",
    }

    def _tamper(sql, **values):
        for table in keys:
            db.execute(text(f"CREATE TEMP TABLE saved_{table} AS TABLE firewallagent.{table}"))
        db.execute(text("ALTER TABLE firewallagent.audit_events DISABLE TRIGGER USER"))
        assert db.execute(text(sql), values).rowcount > 0

    yield _tamper
    for table, key in keys.items():
        db.execute(
            text(
                f"UPDATE firewallagent.{table} t SET {changed[table]} "
                f"FROM saved_{table} s WHERE s.{key} = t.{key}"
            )
        )
    sql = "INSERT INTO firewallagent.audit_events TABLE saved_audit_events ON CONFLICT DO NOTHING"
    db.execute(text(sql))
    db.execute(text("ALTER TABLE firewallagent.audit_events ENABLE TRIGGER USER"))


def test_an_allowed_call_leaves_its_story(start, audit):
    call_id = start(description="Query products")("database.select", table="products").json()[
        "call_id"
    ]
    events = audit("GET", f"/events?call_id={call_id}")
    assert [e["kind"] for e in events] == ["call_decided", "call_finished"]
    assert events[0]["data"]["decision"] == "allow"
    assert events[0]["actor"] == {
        "type": "agent",
        "id": events[0]["actor"]["id"],
        "name": "demo-agent",
    }
    assert events[1]["data"]["status"] == "succeeded"


def test_an_approval_leaves_its_story_with_the_approver(start, decide, resume, audit):
    call = start("hr", description="Query the employees table")
    call_id = call("database.select", table="employees").json()["call_id"]
    decide(call_id, True)
    resume(call_id)
    events = audit("GET", f"/events?call_id={call_id}")
    assert [e["kind"] for e in events] == [
        "call_decided",
        "approval_decided",
        "call_resumed",
        "call_finished",
    ]
    assert events[1]["actor"]["name"] == "demo-approver"
    assert events[1]["data"]["approval"] == "approved"
    assert events[1]["data"]["reason"] == "Checked with HR."


def test_rule_changes_are_recorded_with_the_administrator(client, admin_headers, audit):
    body = {"domain": "partner.example"}
    made = client.post("/api/v1/trusted-domains", headers=admin_headers, json=body).json()
    client.delete(f"/api/v1/trusted-domains/{made['id']}", headers=admin_headers)
    added, removed = audit("GET", "/events?newest=true&limit=2")[::-1]
    assert (added["kind"], removed["kind"]) == ("rule_added", "rule_removed")
    assert added["actor"]["name"] == "demo-admin"
    assert added["data"]["after"] == body == removed["data"]["before"]


def test_a_changed_policy_records_before_and_after(client, admin_headers, audit):
    policy = client.get("/api/v1/policies", headers=admin_headers).json()[0]
    url = f"/api/v1/policies/{policy.pop('id')}"
    client.put(url, headers=admin_headers, json=policy | {"enabled": False})
    [event] = audit("GET", "/events?newest=true&limit=1")
    assert event["kind"] == "rule_changed"
    assert (event["data"]["before"]["enabled"], event["data"]["after"]["enabled"]) == (True, False)


def test_the_log_holds_no_sensitive_values(start, audit):
    call = start(description="x")
    call("email.send", to="a@evil.test", subject="s", body="card 4111 1111 1111 1111")
    assert "4111 1111" not in str(audit("GET", "/events?newest=true&limit=20"))


def test_only_reviewers_can_read_the_log(client, user_headers, agent_headers, admin_headers):
    for headers, code in ((user_headers, 403), (agent_headers, 403), (admin_headers, 200)):
        assert client.get("/api/v1/audit/events", headers=headers).status_code == code


def test_calls_at_the_same_time_keep_one_unbroken_chain(start, audit):
    call = start(description="Query products")
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: call("database.select", table="products"), range(16)))
    report = audit("POST", "/verify")
    assert report["ok"], report


def test_the_database_refuses_ordinary_edits(start, db):
    start(description="x")("database.select", table="products")
    for sql in (
        "UPDATE firewallagent.audit_events SET body = ''",
        "DELETE FROM firewallagent.audit_events",
        "TRUNCATE firewallagent.audit_events",
    ):
        with pytest.raises(Exception, match="append-only"):
            db.execute(text(sql))


@pytest.fixture
def blocked(start):
    call = start(description="Query products")
    return call("database.select", table="employees").json()["call_id"]


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE firewallagent.audit_events SET body = replace(body, "
        '\'"decision":"block"\', \'"decision":"allow"\') WHERE call_id = :id',
        "UPDATE firewallagent.audit_events SET call_id = NULL WHERE call_id = :id",
        "DELETE FROM firewallagent.audit_events WHERE call_id = :id AND body LIKE '%call_decided%'",
        "UPDATE firewallagent.tool_calls SET decision = 'allow' WHERE id = :id",
        "UPDATE firewallagent.tool_calls SET status = 'succeeded' WHERE id = :id",
        "UPDATE firewallagent.tool_calls SET arguments = '{}' WHERE id = :id",
    ],
    ids=["edited log", "hidden from search", "deleted entry", "decision", "status", "arguments"],
)
def test_tampering_is_noticed(blocked, start, audit, tamper, sql):
    start(description="Query products")("database.select", table="products")
    assert audit("POST", "/verify")["ok"]
    tamper(sql, id=blocked)
    report = audit("POST", "/verify")
    assert not report["ok"]
    assert report["problems"]


def test_a_swapped_approver_is_noticed(start, decide, audit, tamper):
    call_id = start("hr", description="x")("database.select", table="employees").json()["call_id"]
    decide(call_id, True)
    tamper(
        "UPDATE firewallagent.approvals SET decided_by = (SELECT id FROM firewallagent.users "
        "WHERE name = 'demo-user') WHERE tool_call_id = :id",
        id=call_id,
    )
    assert not audit("POST", "/verify")["ok"]


def test_removing_the_newest_entries_is_noticed_only_with_a_checkpoint(
    client, admin_headers, audit, tamper
):
    client.post("/api/v1/trusted-domains", headers=admin_headers, json={"domain": "new.example"})
    checkpoint = audit("POST", "/checkpoints")
    assert audit("POST", "/verify", json=checkpoint)["ok"]
    tamper(
        "DELETE FROM firewallagent.audit_events "
        "WHERE seq = (SELECT max(seq) FROM firewallagent.audit_events)"
    )
    assert audit("POST", "/verify")["ok"]  # the shorter chain is valid by itself
    report = audit("POST", "/verify", json=checkpoint)
    assert not report["ok"]
    assert "checkpoint" in report["problems"][0]


def test_an_edited_checkpoint_is_refused(audit, start):
    start(description="x")("database.select", table="products")
    checkpoint = audit("POST", "/checkpoints")
    assert not audit("POST", "/verify", json=checkpoint | {"size": checkpoint["size"] - 1})["ok"]


def test_one_entry_can_be_proved_without_the_rest(start, audit):
    call_id = start(description="x")("database.select", table="products").json()["call_id"]
    checkpoint = audit("POST", "/checkpoints")
    start(description="x")("database.select", table="products")  # the log may grow afterwards
    event = audit("GET", f"/events?call_id={call_id}")[0]
    proof = audit("GET", f"/events/{event['seq']}/proof?size={checkpoint['size']}")
    assert proves(
        event["hash"], event["seq"] - 1, checkpoint["size"], proof["path"], checkpoint["root"]
    )


def test_if_the_log_cannot_be_written_nothing_runs(client, start, db, app, monkeypatch):
    from firewallagent.gateway import gateway

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(gateway, "record", broken)
    call = start(description="Email a@atlas.example")
    count = text("SELECT count(*) FROM firewallagent.mock_emails")
    before = db.execute(count).scalar_one()
    with pytest.raises(RuntimeError):
        call("email.send", to="a@atlas.example", subject="s", body="hello")
    assert db.execute(count).scalar_one() == before
