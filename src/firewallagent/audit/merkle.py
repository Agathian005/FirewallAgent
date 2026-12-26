"""A Merkle tree over the log: one short value that stands for every entry.

Built as in RFC 6962 (Certificate Transparency). Leaves and parents are hashed with
different first bytes, so a parent can never be passed off as a leaf. A proof holds one
hash per level, so showing that an entry belongs to a log of a million takes 20 hashes
and reveals none of the other entries.
"""

import hashlib
from collections.abc import Sequence


def _leaf(value: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(value)).digest()


def _parent(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(size: int) -> int:
    """The largest power of two below size: how many leaves go to the left."""
    return 1 << (size - 1).bit_length() - 1


def _root(leaves: Sequence[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    middle = _split(len(leaves))
    return _parent(_root(leaves[:middle]), _root(leaves[middle:]))


def merkle_root(hashes: Sequence[str]) -> str:
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    return _root([_leaf(value) for value in hashes]).hex()


def inclusion_proof(hashes: Sequence[str], index: int) -> list[str]:
    """The neighbours needed to climb from one leaf to the root, lowest first."""
    leaves, path = [_leaf(value) for value in hashes], []
    while len(leaves) > 1:
        middle = _split(len(leaves))
        if index < middle:
            leaves, other = leaves[:middle], leaves[middle:]
        else:
            leaves, other, index = leaves[middle:], leaves[:middle], index - middle
        path.append(_root(other).hex())
    return path[::-1]


def proves(value: str, index: int, size: int, path: Sequence[str], root: str) -> bool:
    """Check a proof. Needs only the entry's hash and a checkpoint, not the log."""
    if not 0 <= index < size:
        return False
    turns = []  # from the root down: does our leaf sit on the left?
    while size > 1:
        middle = _split(size)
        turns.append(index < middle)
        index, size = (index, middle) if index < middle else (index - middle, size - middle)
    if len(turns) != len(path):
        return False
    node = _leaf(value)
    for on_the_left, other in zip(reversed(turns), path, strict=True):
        neighbour = bytes.fromhex(other)
        node = _parent(node, neighbour) if on_the_left else _parent(neighbour, node)
    return node.hex() == root
