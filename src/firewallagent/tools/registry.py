"""The fixed list of tools. A tool that is not in here cannot be called."""

from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel

from firewallagent.tools.base import Tool, ToolError


class ToolSpec(BaseModel):
    """What an agent is told about a tool."""

    tool_name: str
    operation: str
    description: str
    parameters: dict[str, Any]


class ToolRegistry:
    def __init__(self, tools: Iterable[Tool]) -> None:
        self._tools: dict[tuple[str, str], Tool] = {}
        for tool in tools:
            key = (tool.name, tool.operation)
            if key in self._tools:
                raise ValueError(f"{tool.name}.{tool.operation} is registered twice")
            self._tools[key] = tool

    def get(self, name: str, operation: str) -> Tool:
        try:
            return self._tools[(name, operation)]
        except KeyError:
            raise ToolError("unknown_tool", "There is no such tool or operation.") from None

    def names(self) -> set[str]:
        """Every tool in the form that policies use, such as database.select."""
        return {f"{name}.{operation}" for name, operation in self._tools}

    def describe(self) -> list[ToolSpec]:
        return [
            ToolSpec(
                tool_name=tool.name,
                operation=tool.operation,
                description=tool.description,
                parameters=tool.arguments_model.model_json_schema(),
            )
            for tool in self._tools.values()
        ]
