import pytest

from firewallagent.tools.base import ToolContext, ToolError
from firewallagent.tools.file_reader import FileReaderTool


@pytest.fixture
def root(tmp_path):
    base = tmp_path / "documents"
    (base / "public").mkdir(parents=True)
    (base / "confidential").mkdir()
    (base / "public" / "a.md").write_text("hello")
    (base / "confidential" / "b.md").write_text("private")
    (tmp_path / "outside.txt").write_text("outside")
    return base


def test_reads_a_document(root, call_id):
    tool = FileReaderTool(root)
    prepared = tool.prepare({"path": "public/a.md"})
    assert prepared.resource == "document:public/a.md"
    assert tool.execute(prepared, ToolContext(call_id)).output == {
        "path": "public/a.md",
        "content": "hello",
    }


def test_resource_name_is_the_real_file_not_the_spelling_used(root):
    """A policy that protects confidential/ must see confidential/, however it is spelled."""
    prepared = FileReaderTool(root).prepare({"path": "public/../confidential/b.md"})
    assert prepared.resource == "document:confidential/b.md"
    assert prepared.arguments == {"path": "confidential/b.md"}


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", "public/../../outside.txt"])
def test_refuses_paths_outside_the_document_root(root, path):
    with pytest.raises(ToolError) as error:
        FileReaderTool(root).prepare({"path": path})
    assert error.value.code == "path_not_allowed"


def test_refuses_a_symlink_that_leaves_the_document_root(root):
    (root / "public" / "link.txt").symlink_to(root.parent / "outside.txt")
    with pytest.raises(ToolError) as error:
        FileReaderTool(root).prepare({"path": "public/link.txt"})
    assert error.value.code == "path_not_allowed"


def test_missing_file_is_a_tool_error(root, call_id):
    tool = FileReaderTool(root)
    with pytest.raises(ToolError) as error:
        tool.execute(tool.prepare({"path": "public/none.md"}), ToolContext(call_id))
    assert error.value.code == "not_found"


def test_refuses_a_file_over_the_size_limit(root, call_id):
    (root / "public" / "big.txt").write_text("x" * 11)
    tool = FileReaderTool(root, max_bytes=10)
    with pytest.raises(ToolError) as error:
        tool.execute(tool.prepare({"path": "public/big.txt"}), ToolContext(call_id))
    assert error.value.code == "too_large"


@pytest.mark.parametrize(
    "arguments", [{}, {"path": ""}, {"path": 7}, {"path": "a", "x": 1}, {"path": "a\0b"}]
)
def test_refuses_malformed_arguments(root, arguments):
    with pytest.raises(ToolError) as error:
        FileReaderTool(root).prepare(arguments)
    assert error.value.code == "invalid_arguments"


def test_symlink_loop_is_refused(root):
    (root / "public" / "loop").symlink_to(root / "public" / "loop")
    with pytest.raises(ToolError):
        tool = FileReaderTool(root)
        tool.execute(tool.prepare({"path": "public/loop/x"}), None)
