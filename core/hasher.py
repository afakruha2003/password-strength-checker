"""Password hashing helpers (supporting mechanism for the strength checker).

Uses only the standard library: ``hashlib.pbkdf2_hmac`` (PBKDF2-HMAC-SHA256),
``secrets`` for the random salt and ``hmac.compare_digest`` for a
constant-time comparison. No cryptographic algorithm is written from scratch.

Nothing here stores or returns the password itself; only the salt and the
resulting hash are produced.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

ALGORITHM = "sha256"
ITERATIONS = 600_000      # slows down guessing attacks (OWASP-style guidance)
SALT_BYTES = 16           # 128-bit random salt
HASH_BYTES = 32           # 256-bit output


@dataclass(frozen=True)
class HashResult:
    """Salt, iteration count and hash (all hex/int); contains no password."""
    salt_hex: str
    iterations: int
    hash_hex: str


def generate_salt() -> bytes:
    """Return a new cryptographically secure random salt."""
    return secrets.token_bytes(SALT_BYTES)


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = ITERATIONS) -> HashResult:
    """Hash ``password`` with PBKDF2-HMAC-SHA256 and a (random) salt."""
    if not isinstance(password, str) or password == "":
        raise ValueError("Password must be a non-empty string.")
    if salt is None:
        salt = generate_salt()
    digest = hashlib.pbkdf2_hmac(
        ALGORITHM, password.encode("utf-8"), salt, iterations, dklen=HASH_BYTES)
    return HashResult(salt.hex(), iterations, digest.hex())


def verify_password(password: str, stored: HashResult) -> bool:
    """Return True if ``password`` matches ``stored`` (constant-time compare)."""
    if not isinstance(password, str) or password == "":
        return False
    candidate = hash_password(
        password, bytes.fromhex(stored.salt_hex), stored.iterations)
    return hmac.compare_digest(candidate.hash_hex, stored.hash_hex)


def plain_sha256(password: str) -> str:
    """Unsalted single SHA-256 (for the comparison demo only; NOT for storage)."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()
