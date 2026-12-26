"""Writes the server's own log as one JSON object per line, so that programs can search it.

This log is for running the server. What agents did is in the audit log, not here.
"""

import json
import logging
from datetime import UTC, datetime

FIELDS = ("call_id", "resource", "risk_score")  # given as extra={...}


class JsonLines(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "at": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        entry |= {name: getattr(record, name) for name in FIELDS if hasattr(record, name)}
        if record.exc_info:
            entry["error"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def use_json_logs() -> None:
    logger = logging.getLogger("firewallagent")
    if not logger.handlers:  # building a second app must not double every line
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLines())
        logger.addHandler(handler)
