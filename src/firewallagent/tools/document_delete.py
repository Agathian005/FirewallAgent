"""Deletes one document. A mistake here cannot be undone, so policies ask a person first."""

from pathlib import Path

from firewallagent.tools.base import PreparedCall, Tool, ToolContext, ToolError, ToolResult
from firewallagent.tools.file_reader import DocumentArguments, resolve_document


class DocumentDeleteTool(Tool):
    name = "documents"
    operation = "delete"
    description = "Delete one document from the document store."
    arguments_model = DocumentArguments

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()

    def canonicalize(self, arguments: DocumentArguments) -> PreparedCall:
        relative = resolve_document(self._root, arguments.path)
        return PreparedCall(arguments={"path": relative}, resource=f"document:{relative}")

    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        relative = prepared.arguments["path"]
        target = self._root / relative
        if not target.is_file():
            raise ToolError("not_found", "There is no such document.")
        target.unlink()
        return ToolResult(output={"deleted": relative}, summary={"deleted": 1})
