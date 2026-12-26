"""The data structures that describe a tool call on its way through the firewall."""

import json
import re
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from firewallagent.policy.engine import AllowedAction

MAX_ARGUMENT_BYTES = 100_000
# A real NUL character as JSON writes it. An even run of backslashes before it means the
# text only talks about "\u0000", which is harmless.
ESCAPED_NUL = re.compile(r"(?<!\\)(?:\\\\)*\\u0000")


class CallStatus(StrEnum):
    RECEIVED = "received"  # recorded, tool not finished yet
    SUCCEEDED = "succeeded"
    FAILED = "failed"  # the tool ran and reported a problem
    REJECTED = "rejected"  # malformed or unknown; the tool never ran
    BLOCKED = "blocked"  # the decision was no; the tool never ran
    AWAITING_APPROVAL = "awaiting_approval"  # paused; the tool has not run
    APPROVED = "approved"  # a person agreed; the agent has not resumed it yet
    DENIED = "denied"  # a person refused; the tool never ran
    EXPIRED = "expired"  # nobody answered in time, or the answer was not used


class ToolCallRequest(BaseModel):
    """What the agent sends. It has no identity fields, because an agent could lie in them."""

    model_config = ConfigDict(extra="forbid")

    session_id: uuid.UUID
    tool_name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    operation: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("arguments")
    @classmethod
    def can_be_recorded(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Refuse what the database could not store: an unrecorded call must never run."""
        try:
            size = len(json.dumps(value, allow_nan=False, ensure_ascii=False).encode())
        except (ValueError, RecursionError):  # NaN, broken text, or extreme nesting
            raise ValueError("arguments must be plain JSON values") from None
        if ESCAPED_NUL.search(json.dumps(value)):
            raise ValueError("arguments must not contain NUL characters")
        if size > MAX_ARGUMENT_BYTES:
            raise ValueError(f"arguments must be at most {MAX_ARGUMENT_BYTES} bytes")
        return value


class CallIdentity(BaseModel):
    """Who is calling and why. The server looks this up; the agent never supplies it."""

    model_config = ConfigDict(frozen=True)

    agent_id: uuid.UUID
    agent_name: str
    agent_role: str
    user_id: uuid.UUID
    session_id: uuid.UUID
    task_id: uuid.UUID
    task_description: str
    allowed_actions: list[AllowedAction] | None


class NormalizedToolCall(BaseModel):
    """The one form of a tool call that later phases will evaluate."""

    model_config = ConfigDict(frozen=True)

    call_id: uuid.UUID
    identity: CallIdentity
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    resource: str
    destination: str | None
    received_at: datetime


class CallError(BaseModel):
    code: str
    message: str


class ToolCallResponse(BaseModel):
    call_id: uuid.UUID
    status: CallStatus
    output: dict[str, Any] | None = None
    error: CallError | None = None
