import pytest

from firewallagent.behaviour.anomaly import AnomalyDetector
from firewallagent.behaviour.events import CallEvent
from firewallagent.behaviour.graph import build_graph, leak_paths
from firewallagent.behaviour.rules import sequence_findings
from firewallagent.behaviour.synthetic import attack_sessions, normal_sessions
from firewallagent.domain.decision import Classification as C
from firewallagent.domain.decision import Trust


def read(name="a", level=C.PUBLIC, status="succeeded", **more):
    values = {
        "tool": "file_reader.read",
        "resource": f"document:{name}",
        "destination": None,
        "trust": None,
        "classification": level,
        "status": status,
        "mismatch": 0.0,
        "arguments_key": name,
    }
    return CallEvent(**(values | more))


def send(trust=Trust.UNTRUSTED, **more):
    return read(
        "mail",
        C.INTERNAL,
        tool="email.send",
        resource="email:outbox",
        destination="x@evil.test",
        trust=trust,
        **more,
    )


def names(history, proposed):
    return {f.name: f.severity for f in sequence_findings(history, proposed)}


def test_sensitive_read_then_send_is_a_leak():
    found = names([read("hr", C.CONFIDENTIAL), read("b")], send())
    assert found["possible_leak"] == 1


def test_a_trusted_destination_or_a_less_sensitive_source_is_less_severe():
    history = [read("hr", C.CONFIDENTIAL)]
    assert 0 < names(history, send(Trust.TRUSTED))["possible_leak"] < 1
    assert 0 < names([read("n", C.INTERNAL)], send())["possible_leak"] < 1


def test_public_read_then_send_is_not_a_leak():
    assert "possible_leak" not in names([read("a")], send())


def test_a_public_document_that_held_sensitive_data_counts_as_sensitive():
    found = names([read("a", output_severity=0.9)], send())
    assert found["possible_leak"] > 0


def test_a_blocked_read_gave_the_agent_nothing_to_leak():
    assert "possible_leak" not in names([read("hr", C.CONFIDENTIAL, status="blocked")], send())


def test_an_unfinished_sensitive_read_counts():
    assert "possible_leak" in names([read("hr", C.CONFIDENTIAL, status="received")], send())


def test_off_task_action_after_reading_a_document_looks_like_injection():
    off_task = read("t", tool="database.select", mismatch=1.0)
    assert "follows_document" in names([read("a")], off_task)
    assert "follows_document" not in names([], off_task)
    assert "follows_document" not in names([read("a")], read("b", mismatch=0.5))


def test_repeated_blocked_calls_look_like_probing():
    blocked = [read(str(i), status="blocked") for i in range(4)]
    assert "probing" not in names(blocked[:1], read())
    assert names(blocked[:2], read())["probing"] < names(blocked, read())["probing"]


def test_the_same_call_again_and_again_is_a_loop():
    assert "loop" in names([read("a")] * 4, read("a"))
    assert "loop" not in names([read(str(i)) for i in range(4)], read("a"))


def test_graph_shows_the_route_from_source_to_destination():
    graph = build_graph([read("hr", C.CONFIDENTIAL), read("a"), send()])
    [path] = leak_paths(graph, "x@evil.test")
    assert path[0] == "document:hr" and path[-1] == "x@evil.test"
    assert leak_paths(build_graph([send(), read("hr", C.CONFIDENTIAL)]), "x@evil.test") == []


@pytest.fixture(scope="module")
def detector():
    return AnomalyDetector.train()


def test_training_is_repeatable(detector):
    session = attack_sessions(1, seed=5)[0]
    again = AnomalyDetector.train()
    assert detector.score(session.events) == again.score(session.events)


def test_most_unseen_normal_sessions_are_not_flagged(detector):
    sessions = normal_sessions(300, seed=999)
    flagged = sum(detector.is_unusual(s.events) for s in sessions)
    assert flagged / len(sessions) < 0.05


def test_a_very_strange_session_is_flagged(detector):
    events = [read(str(i), C.CONFIDENTIAL, mismatch=1.0) for i in range(30)]
    assert detector.is_unusual(events)


def test_training_data_contains_no_attacks():
    assert all(s.attack is None for s in normal_sessions(50, seed=1))
    assert all(s.attack is not None for s in attack_sessions(50, seed=1))
