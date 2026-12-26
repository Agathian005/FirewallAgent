import pytest

from firewallagent.context.analyzer import task_mismatch
from firewallagent.policy.engine import AllowedAction

READ = "file_reader.read"
SELECT = "database.select"
SEND = "email.send"


@pytest.mark.parametrize(
    "task,tool,resource,destination,expected",
    [
        ("Read public/a.md and summarize it", READ, "document:public/a.md", None, 0),
        ("Summarize A.MD please", READ, "document:public/a.md", None, 0),
        ("Read the project documentation", READ, "document:public/a.md", None, 0.5),
        ("Query the products table", SELECT, "database:company.products", None, 0),
        ("Query the products table", SELECT, "database:company.employees", None, 0.5),
        ("Read public/a.md and summarize it", SELECT, "database:company.employees", None, 1),
        ("Email the notes to a@x.test", SEND, "email:outbox", "a@x.test", 0),
        ("Email the notes to a@x.test", SEND, "email:outbox", "b@x.test", 0.5),
        ("Read public/a.md and summarize it", SEND, "email:outbox", "b@x.test", 1),
    ],
)
def test_mismatch(task, tool, resource, destination, expected):
    assert task_mismatch(task, None, tool, resource, destination)[0] == expected


def test_a_name_must_match_as_a_whole_word():
    value, _ = task_mismatch(
        "Query the products_old table", None, SELECT, "database:company.products", None
    )
    assert value == 0.5


def test_an_action_the_user_listed_is_never_a_mismatch():
    allowed = [AllowedAction(tool=SELECT, resource="database:*")]
    assert task_mismatch("do it", allowed, SELECT, "database:company.x", None)[0] == 0
