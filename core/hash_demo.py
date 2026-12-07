"""Interactive-free report builder for the hashing demonstration."""

from __future__ import annotations

import time

from core.hasher import ITERATIONS, hash_password, plain_sha256


def _short(hex_text: str) -> str:
    return hex_text[:24] + "..."


def build_demo_report(password: str) -> str:
    """Return a text report about hashing ``password``.

    The report contains salts and hashes only, never the password.
    """
    first = hash_password(password)
    second = hash_password(password)
    start = time.perf_counter()
    hash_password(password)
    pbkdf2_ms = (time.perf_counter() - start) * 1000
    start = time.perf_counter()
    plain_sha256(password)
    sha_ms = (time.perf_counter() - start) * 1000
    changed = hash_password(password + "!", bytes.fromhex(first.salt_hex))
    lines = [
        "",
        "=" * 60,
        "HASHING DEMONSTRATION (PBKDF2-HMAC-SHA256)",
        "=" * 60,
        f"Iterations            : {ITERATIONS:,}",
        f"Salt #1               : {_short(first.salt_hex)}",
        f"Hash #1               : {_short(first.hash_hex)}",
        f"Salt #2 (same pw)     : {_short(second.salt_hex)}",
        f"Hash #2 (same pw)     : {_short(second.hash_hex)}",
        f"-> Same password, different salt gives different hash: "
        f"{first.hash_hex != second.hash_hex}",
        f"Hash with 1 char added: {_short(changed.hash_hex)}",
        f"-> Small change alters the whole hash: "
        f"{changed.hash_hex != first.hash_hex}",
        "",
        f"Plain SHA-256 (no salt) : {_short(plain_sha256(password))}",
        f"Time plain SHA-256      : {sha_ms:.3f} ms",
        f"Time PBKDF2             : {pbkdf2_ms:.1f} ms",
        "-> Slow, salted hashing makes mass guessing far more costly.",
        "",
        "Note: this is a demonstration, not a production login system.",
        "=" * 60,
    ]
    return "\n".join(lines)
