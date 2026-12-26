import pytest

from firewallagent.tools.base import ToolError
from firewallagent.tools.file_reader import FileReaderTool
from firewallagent.tools.registry import ToolRegistry


def test_finds_a_tool_by_name_and_operation(tmp_path):
    tool = FileReaderTool(tmp_path)
    assert ToolRegistry([tool]).get("file_reader", "read") is tool


@pytest.mark.parametrize("name,operation", [("shell", "run"), ("file_reader", "delete")])
def test_unknown_tool_or_operation_is_refused(tmp_path, name, operation):
    with pytest.raises(ToolError) as error:
        ToolRegistry([FileReaderTool(tmp_path)]).get(name, operation)
    assert error.value.code == "unknown_tool"


def test_two_tools_cannot_share_a_name(tmp_path):
    with pytest.raises(ValueError, match="file_reader.read"):
        ToolRegistry([FileReaderTool(tmp_path), FileReaderTool(tmp_path)])


def test_describe_gives_the_agent_a_json_schema(tmp_path):
    [spec] = ToolRegistry([FileReaderTool(tmp_path)]).describe()
    assert (spec.tool_name, spec.operation) == ("file_reader", "read")
    assert spec.parameters["required"] == ["path"]
