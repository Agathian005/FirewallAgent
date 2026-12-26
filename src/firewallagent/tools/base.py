"""The contract every protected tool follows.

A call has two stages. prepare() checks the arguments and names the exact resource,
without touching it. execute() does the work. A decision can only be made between the
two, which is where the policy engine goes in Phase 2.
"""

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, ValidationError


class ToolError(Exception):
    """A problem the agent may be told about. The message must not hold secrets."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ToolArguments(BaseModel):
    """Base class for each tool's arguments. Unknown fields and type guesses are refused."""

    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True)
class PreparedCall:
    arguments: dict[str, Any]  # the canonical arguments, which are what will run
    resource: str
    destination: str | None = None


@dataclass(frozen=True)
class ToolContext:
    call_id: uuid.UUID


@dataclass(frozen=True)
class ToolResult:
    output: dict[str, Any]  # goes to the agent
    summary: dict[str, Any]  # goes to the event record, so it holds counts and not content


class Tool(ABC):
    name: ClassVar[str]
    operation: ClassVar[str]
    description: ClassVar[str]
    arguments_model: ClassVar[type[ToolArguments]]

    def prepare(self, arguments: dict[str, Any]) -> PreparedCall:
        try:
            parsed = self.arguments_model.model_validate(arguments)
        except ValidationError as error:
            problems = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in error.errors()
            )
            raise ToolError("invalid_arguments", problems) from None
        return self.canonicalize(parsed)

    @abstractmethod
    def canonicalize(self, arguments: Any) -> PreparedCall:
        """Reduce every spelling of the same request to one form, and name the resource."""

    @abstractmethod
    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        """Do the work. Only the gateway may call this."""
