"""Local common-password list and predictable-pattern detection.

The list below is ILLUSTRATIVE and NOT exhaustive. It contains well-known
weak examples only (no real user passwords, nothing downloaded). To extend it,
simply add more lowercase strings to ``COMMON_PASSWORDS``.
"""

from __future__ import annotations

import re
import string

COMMON_PASSWORDS: frozenset[str] = frozenset({
    # Numeric sequences / repeats
    "123456", "1234567", "12345678", "123456789", "1234567890", "12345",
    "1234", "111111", "000000", "654321", "121212", "123123", "112233",
    "123321", "7777777", "666666", "987654321",
    # Keyboard patterns
    "qwerty", "qwerty123", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbnm",
    "qazwsx", "zaq12wsx", "1q2w3e4r", "1qaz2wsx",
    # Classic weak words
    "password", "pass", "passw0rd", "pass123", "password1", "password123",
    "abc123", "abc12345", "admin", "admin123", "administrator", "root",
    "toor", "guest", "test", "test123", "user", "login", "welcome",
    "welcome1", "letmein", "changeme", "default", "secret", "master",
    "iloveyou", "loveme", "monkey", "dragon", "football", "baseball",
    "sunshine", "princess", "shadow", "superman", "batman", "trustno1",
    "whatever", "freedom", "hello", "hello123", "flower", "mustang",
    "access", "computer", "internet", "starwars", "summer", "winter",
    # A few common Turkish examples
    "sifre", "parola", "turkiye", "istanbul", "ankara", "ataturk",
    "galatasaray", "fenerbahce", "besiktas", "trabzonspor",
})

# Keyboard rows used to detect patterns such as "qwer" or "4321".
KEYBOARD_ROWS: tuple[str, ...] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qazwsxedc",
)

KEYBOARD_PATTERN_MIN_LENGTH = 4

_TRAILING_CHARS = string.digits + string.punctuation

# "Leet speak" substitutions (p@ssw0rd -> password). '1' can mean i or l.
_IDENTITY = str.maketrans({})
_LEET_I = str.maketrans({"@": "a", "4": "a", "3": "e", "0": "o", "1": "i",
                         "!": "i", "$": "s", "5": "s", "7": "t"})
_LEET_L = str.maketrans({"@": "a", "4": "a", "3": "e", "0": "o", "1": "l",
                         "!": "i", "$": "s", "5": "s", "7": "t"})
_TABLES = (_IDENTITY, _LEET_I, _LEET_L)

# A letters-only word followed by a year, with an optional final symbol.
_WORD_YEAR = re.compile(r"^[^\W\d_]+(?:19|20)\d{2}[^\w\s]?$")


def is_common_password(password: str) -> bool:
    """Return True if the password matches or closely resembles a common one.

    The check works on lowercase copies of the password (the original is never
    modified). It also tries simple "leet speak" substitutions and ignores
    digits/symbols added to the end, so ``Password123!`` and ``p@ssw0rd`` are
    both detected.
    """
    lowered = password.lower()
    stripped = lowered.rstrip(_TRAILING_CHARS)
    for text, minimum_length in ((lowered, 1), (stripped, 4)):
        if len(text) < minimum_length:
            continue
        for table in _TABLES:
            if text.translate(table) in COMMON_PASSWORDS:
                return True
    return False


def has_keyboard_pattern(password: str,
                         min_length: int = KEYBOARD_PATTERN_MIN_LENGTH) -> bool:
    """Return True if the password contains a keyboard-row run (either direction)."""
    lowered = password.lower()
    for row in KEYBOARD_ROWS:
        for start in range(len(row) - min_length + 1):
            chunk = row[start:start + min_length]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def is_repeated_block(password: str) -> bool:
    """Return True if the whole password is one block repeated (abab, aaaa, 123123)."""
    lowered = password.lower()
    length = len(lowered)
    if length < 4:
        return False
    for size in range(1, length // 2 + 1):
        if length % size == 0 and lowered[:size] * (length // size) == lowered:
            return True
    return False


def find_predictable_pattern(password: str) -> str | None:
    """Return a short description of a predictable pattern, or None if none found."""
    if is_repeated_block(password):
        return "repeated block of characters"
    if has_keyboard_pattern(password):
        return "keyboard pattern"
    if _WORD_YEAR.match(password):
        return "word followed by a year"
    return None
