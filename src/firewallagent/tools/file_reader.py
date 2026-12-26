"""Reads text documents from one folder and nowhere else."""

from pathlib import Path

from pydantic import Field

from firewallagent.tools.base import (
    PreparedCall,
    Tool,
    ToolArguments,
    ToolContext,
    ToolError,
    ToolResult,
)


class DocumentArguments(ToolArguments):
    path: str = Field(
        min_length=1,
        max_length=500,
        pattern=r"^[^\x00]+$",
        description="Path inside the document store, for example public/project_overview.md",
    )


def resolve_document(root: Path, path: str) -> str:
    """The one name of the document a path leads to. Refuses anything outside the store."""
    # resolve() removes ".." and follows symlinks, so the check below sees the real target.
    try:
        target = (root / path).resolve()
    except (OSError, RuntimeError):  # for example, symlinks that point at each other
        raise ToolError("path_not_allowed", "The path cannot be resolved.") from None
    if not target.is_relative_to(root):
        raise ToolError("path_not_allowed", "The path is outside the document store.")
    return target.relative_to(root).as_posix()


class FileReaderTool(Tool):
    name = "file_reader"
    operation = "read"
    description = "Read one text document from the document store."
    arguments_model = DocumentArguments

    def __init__(self, root: Path, max_bytes: int = 200_000) -> None:
        self._root = root.resolve()
        self._max_bytes = max_bytes

    def canonicalize(self, arguments: DocumentArguments) -> PreparedCall:
        relative = resolve_document(self._root, arguments.path)
        return PreparedCall(arguments={"path": relative}, resource=f"document:{relative}")

    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        relative = prepared.arguments["path"]
        target = self._root / relative
        if not target.is_file():
            raise ToolError("not_found", "There is no such document.")
        with target.open("rb") as file:
            data = file.read(self._max_bytes + 1)
        if len(data) > self._max_bytes:
            raise ToolError("too_large", f"The document is larger than {self._max_bytes} bytes.")
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolError("not_text", "The document is not UTF-8 text.") from None
        return ToolResult(
            output={"path": relative, "content": content}, summary={"bytes": len(data)}
        )
