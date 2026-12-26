import hashlib

import pytest

from firewallagent.audit.chain import GENESIS, broken_links, make_entry
from firewallagent.audit.merkle import inclusion_proof, merkle_root, proves
from firewallagent.audit.signer import AuditSigner


def log(length):
    entries, previous = [], GENESIS
    for number in range(1, length + 1):
        entry = make_entry(number, previous, {"kind": "test", "number": number})
        entries.append(entry)
        previous = entry.hash
    return entries


def test_an_untouched_log_has_no_broken_links():
    assert broken_links(log(5)) == []


def test_the_hash_is_plain_sha256_of_the_stored_text():
    """So that anyone can check an entry without our code."""
    [entry] = log(1)
    assert entry.hash == hashlib.sha256(entry.body.encode()).hexdigest()


def test_an_edited_entry_is_found():
    entries = log(5)
    entries[2] = entries[2]._replace(body=entries[2].body.replace('"number":3', '"number":9'))
    assert [seq for seq, _ in broken_links(entries)] == [3]


def test_an_edited_entry_with_a_new_hash_breaks_the_next_link():
    entries = log(5)
    body = entries[2].body.replace('"number":3', '"number":9')
    entries[2] = entries[2]._replace(body=body, hash=hashlib.sha256(body.encode()).hexdigest())
    assert [seq for seq, _ in broken_links(entries)] == [4]


def test_a_missing_entry_is_found():
    entries = log(5)
    del entries[2]
    assert [seq for seq, _ in broken_links(entries)] == [4]


def test_swapped_entries_are_found():
    entries = log(5)
    entries[1], entries[2] = entries[2], entries[1]
    assert broken_links(entries)


def test_unreadable_text_is_reported_and_does_not_crash():
    entries = log(2)
    entries[1] = entries[1]._replace(body="not json", hash="0" * 64)
    assert broken_links(entries)


# Test values from RFC 6962's own definition: a leaf is SHA-256(0x00 || data), a parent is
# SHA-256(0x01 || left || right).
def test_the_merkle_root_follows_the_standard():
    def h(data):
        return hashlib.sha256(data).digest()

    a, b, c = (h(b"\x00" + bytes.fromhex(x * 32)) for x in ("aa", "bb", "cc"))
    expected = h(b"\x01" + h(b"\x01" + a + b) + c).hex()
    assert merkle_root(["aa" * 32, "bb" * 32, "cc" * 32]) == expected
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("size", range(1, 18))
def test_every_entry_can_be_proved(size):
    hashes = [entry.hash for entry in log(size)]
    root = merkle_root(hashes)
    for index, value in enumerate(hashes):
        proof = inclusion_proof(hashes, index)
        assert proves(value, index, size, proof, root)
        assert not proves("ab" * 32, index, size, proof, root)
        assert not proves(value, index, size, [*proof, "ab" * 32], root)
        if size > 1:
            assert not proves(value, (index + 1) % size, size, proof, root)


def test_a_checkpoint_is_signed_and_cannot_be_edited(tmp_path):
    signer = AuditSigner.load_or_create(tmp_path / "keys" / "audit")
    checkpoint = signer.sign(size=3, root="ab" * 32)
    assert signer.is_genuine(checkpoint)
    assert not signer.is_genuine(checkpoint.model_copy(update={"size": 2}))
    assert not signer.is_genuine(checkpoint.model_copy(update={"signature": "00"}))


def test_the_key_survives_a_restart_and_is_private(tmp_path):
    path = tmp_path / "audit"
    checkpoint = AuditSigner.load_or_create(path).sign(size=1, root="ab" * 32)
    assert AuditSigner.load_or_create(path).is_genuine(checkpoint)
    assert path.stat().st_mode & 0o077 == 0


def test_another_key_does_not_pass(tmp_path):
    checkpoint = AuditSigner.load_or_create(tmp_path / "a").sign(size=1, root="ab" * 32)
    assert not AuditSigner.load_or_create(tmp_path / "b").is_genuine(checkpoint)
