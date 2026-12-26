"""API keys. Only a SHA-256 hash of each key is stored.

A slow password hash such as Argon2 protects short, guessable passwords. These keys hold
256 random bits, so they cannot be guessed, and a fast hash is enough.
"""

import hashlib
import secrets


def new_key(kind: str) -> str:
    return f"fwa_{kind}_{secrets.token_urlsafe(32)}"


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()
