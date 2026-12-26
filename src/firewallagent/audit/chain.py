"""The hash chain. Each entry holds the hash of the one before it.

The hash covers the exact text that is stored, so an entry can be checked with any SHA-256
tool. Changing, removing or moving an entry breaks a link. Someone who can rewrite every
later entry can still build a new valid chain; signed checkpoints (merkle.py, signer.py)
are what catches that.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, NamedTuple

GENESIS = "0" * 64  # what the first entry gives as "previous"


class Entry(NamedTuple):
    seq: int
    body: str
    hash: str


def canonical(value: Any) -> str:
    """One spelling per value: sorted keys, no spare spaces, plain ASCII."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def make_entry(seq: int, previous: str, content: Mapping[str, Any]) -> Entry:
    body = canonical({**content, "seq": seq, "previous": previous})
    return Entry(seq, body, sha256(body))


def broken_links(entries: Iterable[Entry]) -> list[tuple[int, str]]:
    """Walk the chain from the start and say where it does not hold."""
    problems = []
    seq, previous = 0, GENESIS
    for entry in entries:
        if sha256(entry.body) != entry.hash:
            problems.append((entry.seq, "its text does not match its hash"))
        else:
            try:
                inside = json.loads(entry.body)
                link = (inside["seq"], inside["previous"])
            except (ValueError, KeyError, TypeError):
                link = None
            if entry.seq != seq + 1:
                problems.append((entry.seq, f"entry {seq + 1} should come before it"))
            elif link != (entry.seq, previous):
                problems.append((entry.seq, "it does not link to the entry before it"))
        seq, previous = entry.seq, entry.hash
    return problems
