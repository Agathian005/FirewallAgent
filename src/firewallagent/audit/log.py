"""Writes the audit log and checks it."""

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from firewallagent.audit.chain import GENESIS, Entry, broken_links, canonical, make_entry, sha256
from firewallagent.audit.merkle import merkle_root
from firewallagent.audit.signer import AuditSigner, Checkpoint
from firewallagent.db.models import Agent, Approval, AuditEvent, ToolCall, User

LOCK = 0x46574141  # any fixed number; PostgreSQL uses it as the name of the lock
MAX_PROBLEMS = 20
FACTS = ["tool", "arguments_sha256", "resource", "destination", "classification", "decision",
         "risk_score", "reasons", "signals"]  # fmt: skip
SYSTEM = {"type": "system", "id": None, "name": "firewallagent"}


def actor(who: User | Agent) -> dict[str, Any]:
    return {"type": type(who).__name__.lower(), "id": str(who.id), "name": who.name}


def record(
    db: Session,
    kind: str,
    who: dict[str, Any],
    data: dict[str, Any],
    call_id: uuid.UUID | None = None,
    session_id: uuid.UUID | None = None,
) -> None:
    """Add one entry, in the same transaction as the change it describes.

    So a change without its entry cannot be saved, and neither can an entry without its
    change. Call this last: from here until the commit, other writers wait for the lock,
    which is what keeps the chain in one line.
    """
    db.flush()
    db.execute(select(func.pg_advisory_xact_lock(LOCK)))
    last = db.execute(
        select(AuditEvent.seq, AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1)
    ).one_or_none()
    seq, previous = (last.seq + 1, last.hash) if last else (1, GENESIS)
    content = {
        "at": datetime.now(UTC).isoformat(),
        "kind": kind,
        "actor": who,
        "call_id": str(call_id) if call_id else None,
        "session_id": str(session_id) if session_id else None,
        "data": data,
    }
    entry = make_entry(seq, previous, content)
    db.add(AuditEvent(**entry._asdict(), call_id=call_id, session_id=session_id))
    db.flush()


def call_facts(row: ToolCall) -> dict[str, Any]:
    """What the log remembers about a call. The arguments go in as a hash of what is stored."""
    return {
        "tool": f"{row.tool_name}.{row.operation}",
        "arguments_sha256": sha256(canonical(row.arguments)),
        "resource": row.resource,
        "destination": row.destination,
        "classification": row.classification,
        "decision": row.decision,
        "risk_score": row.risk_score,
        "reasons": row.reasons,
        "signals": row.signals,
    }


class Report(BaseModel):
    ok: bool
    entries: int
    calls_checked: int
    calls_from_before_the_log: int
    problems: list[str]


def verify(db: Session, signer: AuditSigner, checkpoint: Checkpoint | None = None) -> Report:
    """Check the chain, then compare the call and approval tables with what the log says."""
    entries, facts, status, approvals = [], {}, {}, {}
    problems: list[str] = []
    first_at = None
    for row in db.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
        entries.append(Entry(row.seq, row.body, row.hash))
        try:
            event = json.loads(row.body)
            call_id, data = event["call_id"], event["data"]
            shown = (_text(row.call_id), _text(row.session_id))
            if shown != (call_id, event["session_id"]):
                problems.append(f"Entry {row.seq}: its search fields do not match its text.")
            first_at = first_at or event["at"]
            if event["kind"] in {"call_decided", "call_rejected"}:
                facts[call_id] = {key: data[key] for key in FACTS}
            if call_id and "status" in data:
                status[call_id] = data["status"]
            if call_id and "approval" in data:
                approvals[call_id] = (data["approval"], approvals.get(call_id, (None, None))[1])
            if event["kind"] == "approval_decided":
                approvals[call_id] = (data["approval"], event["actor"]["id"])
        except (ValueError, KeyError, TypeError):
            continue  # its hash is wrong, which broken_links() reports
    problems = [f"Entry {seq}: {text}." for seq, text in broken_links(entries)] + problems

    checked = earlier = 0
    for row in db.scalars(select(ToolCall)):
        key = str(row.id)
        logged = facts.pop(key, None)
        if logged is None:
            if first_at is None or row.received_at < datetime.fromisoformat(first_at):
                earlier += 1
            else:
                problems.append(f"Call {key} is not in the log.")
            continue
        checked += 1
        current = call_facts(row) | {"status": row.status}
        changed = [k for k, v in (logged | {"status": status.get(key)}).items() if current[k] != v]
        if changed:
            problems.append(f"Call {key} was changed after it was logged: {', '.join(changed)}.")
    problems += [f"Call {key} is in the log but was deleted." for key in facts]

    for row in db.scalars(select(Approval)):
        logged = approvals.pop(str(row.tool_call_id), None)
        if logged != (row.state, _text(row.decided_by)):
            problems.append(f"The approval of call {row.tool_call_id} does not match the log.")
    problems += [f"The approval of call {key} was deleted." for key in approvals]

    if checkpoint is not None:
        problems = _check_checkpoint(entries, signer, checkpoint) + problems
    return Report(
        ok=not problems,
        entries=len(entries),
        calls_checked=checked,
        calls_from_before_the_log=earlier,
        problems=problems[:MAX_PROBLEMS],
    )


def _check_checkpoint(
    entries: list[Entry], signer: AuditSigner, checkpoint: Checkpoint
) -> list[str]:
    if not signer.is_genuine(checkpoint):
        return ["The checkpoint was not signed by this firewall, or it was edited."]
    if checkpoint.size > len(entries):
        missing = checkpoint.size - len(entries)
        return [f"The log is {missing} entries shorter than the checkpoint says."]
    if merkle_root([entry.hash for entry in entries[: checkpoint.size]]) != checkpoint.root:
        return ["The log was rewritten after the checkpoint was made."]
    return []


def _text(value: uuid.UUID | None) -> str | None:
    return str(value) if value else None
