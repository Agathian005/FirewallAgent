import json
import logging
import sys

from firewallagent.logs import JsonLines


def line(message, *args, **extra):
    record = logging.LogRecord("firewallagent.x", logging.ERROR, "", 0, message, args, None)
    for name, value in extra.items():
        setattr(record, name, value)
    return record


def test_a_line_is_json_with_its_fields():
    entry = json.loads(JsonLines().format(line('said "%s"\n', "hi", risk_score=40)))
    assert (entry["level"], entry["message"]) == ("error", 'said "hi"\n')
    assert entry["risk_score"] == 40
    assert "call_id" not in entry


def test_a_crash_keeps_its_trace_on_one_line():
    record = line("crashed")
    try:
        raise ValueError("reason")
    except ValueError:
        record.exc_info = sys.exc_info()
    text = JsonLines().format(record)
    assert "\n" not in text
    assert "ValueError: reason" in json.loads(text)["error"]
