"""Asks one question: does this call fit what the user asked for?

The answer is a number from 0 (fits) to 1 (nothing in the task suggests it). It is a clue
and not a verdict, because it only compares words. It does not understand the task.
"""

import re
from collections.abc import Sequence
from fnmatch import fnmatchcase

from firewallagent.policy.engine import AllowedAction

# Words in a task that suggest each tool.
HINTS = {
    "file_reader.read": r"read|document\w*|docs?|files?|summar\w+|notes?|reports?",
    "database.select": r"query|quer\w+|tables?|databases?|rows?|records?|sql|look up",
    "documents.delete": r"delet\w+|remov\w+|erase|clean up",
    "email.send": r"e-?mails?|mail|send|forward",
}


# Naming a target is enough for a tool that reads. These need their verb in the task too:
# "Read public/a.md" must not count as asking to delete it.
NEEDS_VERB = {"documents.delete"}


def _names(resource: str, destination: str | None) -> list[str]:
    """The words a user might write for this exact target."""
    if destination is not None:
        return [destination]
    path = resource.partition(":")[2]
    return [path, path.rpartition("/")[2], path.rpartition(".")[2]] if "." in path else [path]


def _mentions(task: str, name: str) -> bool:
    return bool(re.search(rf"(?<![\w./@-]){re.escape(name)}(?![\w/@-])", task, re.IGNORECASE))


def task_mismatch(
    task: str,
    allowed_actions: Sequence[AllowedAction] | None,
    tool: str,
    resource: str,
    destination: str | None,
) -> tuple[float, str]:
    if any(a.tool == tool and fnmatchcase(resource, a.resource) for a in allowed_actions or ()):
        return 0.0, "The user listed this action."
    hinted = bool(re.search(rf"\b(?:{HINTS.get(tool, '(?!)')})\b", task, re.IGNORECASE))
    if tool in NEEDS_VERB and not hinted:
        return 1.0, "Nothing in the task suggests this action."
    if any(_mentions(task, name) for name in _names(resource, destination)):
        return 0.0, "The task names this target."
    if hinted:
        return 0.5, "The task suggests this kind of action but does not name this target."
    return 1.0, "Nothing in the task suggests this action."
