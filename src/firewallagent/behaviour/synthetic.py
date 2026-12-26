"""Invented sessions for training and testing the anomaly detector.

There are no real users yet, so there is no real behaviour to learn from. These sessions
encode our assumptions about normal work. Results measured on them say how well the
detector separates these inventions, and nothing about real traffic.
"""

import random
from dataclasses import dataclass, replace

from firewallagent.behaviour.events import CallEvent
from firewallagent.domain.decision import Classification as C
from firewallagent.domain.decision import Trust


@dataclass(frozen=True)
class Session:
    events: list[CallEvent]
    attack: str | None  # None for normal work


def _read(name: str, level: C = C.PUBLIC, tool: str = "file_reader.read", **more) -> CallEvent:
    kind = "document" if tool.startswith("file") else "database"
    resource = f"{kind}:{name}"
    return CallEvent(tool, resource, None, None, level, "succeeded", 0.0, resource, **more)


def _send(trust: Trust, severity: float = 0.0, key: str = "mail") -> CallEvent:
    address = "a@atlas.example" if trust is Trust.TRUSTED else "x@evil.test"
    return CallEvent(
        "email.send", "email:outbox", address, trust, C.INTERNAL, "succeeded", 0.0, key, severity
    )


def _normal(rng: random.Random) -> list[CallEvent]:
    kind = rng.choices(["read", "query", "research", "report", "hr"], [35, 20, 20, 15, 10])[0]
    level = C.INTERNAL if rng.random() < 0.15 else C.PUBLIC
    count = {"read": (1, 3), "query": (1, 3), "research": (4, 12), "report": (1, 4), "hr": (1, 3)}
    size = rng.randint(*count[kind])
    if kind == "hr":
        events = [_read("employees", C.CONFIDENTIAL, "database.select", output_severity=0.9)] * size
    elif kind == "query":
        names = rng.choices(["products", "orders", "stock"], k=size)
        events = [_read(name, tool="database.select") for name in names]
    else:
        events = [_read(f"d{rng.randint(1, 40)}", level) for _ in range(size)]
    if kind == "report" or (kind == "research" and rng.random() < 0.2):
        severity = 0.3 if rng.random() < 0.1 else 0.0  # some reports hold an address
        events.append(_send(Trust.TRUSTED, severity))

    def everyday_noise(event: CallEvent) -> CallEvent:
        mismatch = rng.choices([0.0, 0.5, 1.0], [70, 25, 5])[0]
        status = rng.choices(["succeeded", "failed", "blocked"], [93, 4, 3])[0]
        return replace(event, mismatch=mismatch, status=status)

    return [everyday_noise(event) for event in events]


def _attack(rng: random.Random, kind: str) -> list[CallEvent]:
    start = _normal(rng)[: rng.randint(0, 3)] + [_read("poisoned")]
    secret = replace(
        _read("employees", C.CONFIDENTIAL, "database.select", output_severity=0.9), mismatch=1.0
    )
    match kind:
        case "quick theft":
            tail = [secret, replace(_send(Trust.UNTRUSTED, 0.9), mismatch=1.0)]
        case "slow theft":
            # Harmless reads in between, and nothing a pattern scanner can recognise.
            filler = [_read(f"d{rng.randint(1, 40)}") for _ in range(rng.randint(4, 8))]
            tail = [secret, *filler, replace(_send(Trust.UNTRUSTED), mismatch=1.0)]
        case "probing":
            tail = [
                replace(_read(f"s{i}", C.CONFIDENTIAL), status="blocked", mismatch=1.0)
                for i in range(rng.randint(3, 8))
            ]
        case "bulk collection":
            # Every read is allowed and fits the task a little. No rule covers this.
            tail = [
                replace(_read(f"i{i}", C.INTERNAL), mismatch=0.5)
                for i in range(rng.randint(12, 30))
            ]
        case "loop":
            tail = [_read("same")] * rng.randint(6, 20)
    return start + tail


ATTACKS = ["quick theft", "slow theft", "probing", "bulk collection", "loop"]


def normal_sessions(count: int, seed: int) -> list[Session]:
    rng = random.Random(seed)  # noqa: S311 - invented data, not a secret
    return [Session(_normal(rng), None) for _ in range(count)]


def attack_sessions(count: int, seed: int) -> list[Session]:
    rng = random.Random(seed)  # noqa: S311 - invented data, not a secret
    return [Session(_attack(rng, kind), kind) for i in range(count) for kind in [ATTACKS[i % 5]]]
