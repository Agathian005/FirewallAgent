"""Signs checkpoints with a private key that is kept in a file, outside the database.

A checkpoint says "the log had this many entries and this Merkle root". Someone who can
change the database but does not have the key cannot make one for a rewritten log.
"""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field

from firewallagent.audit.chain import canonical


class Checkpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    size: int = Field(ge=0)
    root: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_at: str = Field(max_length=40)
    public_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")

    def signed_bytes(self) -> bytes:
        content = canonical(self.model_dump(exclude={"signature"}))
        # The first line keeps this signature from being valid for any other purpose.
        return f"firewallagent checkpoint v1\n{content}".encode()


class AuditSigner:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self.public_key = key.public_key().public_bytes_raw().hex()

    @classmethod
    def load_or_create(cls, path: Path) -> Self:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # O_EXCL: never overwrite an existing key. 0600: only this user may read it.
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return cls(Ed25519PrivateKey.from_private_bytes(path.read_bytes()))
        key = Ed25519PrivateKey.generate()
        with os.fdopen(descriptor, "wb") as file:
            file.write(key.private_bytes_raw())
        return cls(key)

    def sign(self, size: int, root: str) -> Checkpoint:
        unsigned = Checkpoint(
            size=size,
            root=root,
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
            public_key=self.public_key,
            signature="0" * 128,
        )
        signature = self._key.sign(unsigned.signed_bytes()).hex()
        return unsigned.model_copy(update={"signature": signature})

    def is_genuine(self, checkpoint: Checkpoint) -> bool:
        """Always checks with our own key. The key named in the checkpoint proves nothing."""
        try:
            self._key.public_key().verify(
                bytes.fromhex(checkpoint.signature), checkpoint.signed_bytes()
            )
        except InvalidSignature:
            return False
        return True
