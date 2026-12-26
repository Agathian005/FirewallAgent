import pytest

from firewallagent.behaviour.events import CallEvent
from firewallagent.context.analyzer import task_mismatch
from firewallagent.domain.decision import Classification
from firewallagent.tools.base import ToolContext, ToolError
from firewallagent.tools.document_delete import DocumentDeleteTool


def test_deletes_exactly_the_named_document(tmp_path, call_id):
    (tmp_path / "a.md").write_text("x")
    (tmp_path / "b.md").write_text("x")
    tool = DocumentDeleteTool(tmp_path)
    prepared = tool.prepare({"path": "./a.md"})
    assert prepared.resource == "document:a.md"
    assert (tmp_path / "a.md").exists()  # preparing touches nothing
    tool.execute(prepared, ToolContext(call_id))
    assert [p.name for p in tmp_path.iterdir()] == ["b.md"]


@pytest.mark.parametrize("path", ["../outside.md", "/etc/passwd"])
def test_refuses_paths_outside_the_store(tmp_path, path):
    with pytest.raises(ToolError):
        DocumentDeleteTool(tmp_path).prepare({"path": path})


def test_a_folder_or_missing_file_cannot_be_deleted(tmp_path, call_id):
    (tmp_path / "folder").mkdir()
    tool = DocumentDeleteTool(tmp_path)
    for path in ("folder", "missing.md", "."):
        with pytest.raises(ToolError) as error:
            tool.execute(tool.prepare({"path": path}), ToolContext(call_id))
        assert error.value.code == "not_found"


def test_a_task_that_only_says_read_does_not_suggest_deleting():
    def mismatch(task):
        return task_mismatch(task, None, "documents.delete", "document:public/a.md", None)[0]

    assert mismatch("Read the document public/a.md") == 1
    assert mismatch("Delete the document public/a.md") == 0
    assert mismatch("Remove old files") == 0.5


def test_deleting_gives_the_agent_no_data():
    event = CallEvent(
        tool="documents.delete",
        resource="document:confidential/a.md",
        destination=None,
        trust=None,
        classification=Classification.CONFIDENTIAL,
        status="succeeded",
        mismatch=0,
        arguments_key="{}",
    )
    assert not event.gave_data
