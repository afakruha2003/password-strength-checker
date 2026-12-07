"""Password analysis engine.

This module is independent of the terminal interface. It inspects a password
and returns a structured ``AnalysisResult``. The result deliberately does NOT
contain the password itself, so it is safe to print, log, or pass around.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import groupby

from core.common_passwords import find_predictable_pattern, is_common_password

MIN_LENGTH = 12
REPEAT_LIMIT = 3          # a run of 3+ identical characters fails the rule
SEQUENCE_MIN_LENGTH = 3   # abc, 123, cba, 321 ...


@dataclass(frozen=True)
class RuleResult:
    """Outcome of a single security rule."""

    key: str
    name: str
    passed: bool
    explanation: str
    relevance: str


@dataclass(frozen=True)
class AnalysisResult:
    """Structured analysis of one password (contains no password text)."""

    length: int
    uppercase_count: int
    lowercase_count: int
    digit_count: int
    special_count: int
    whitespace_count: int
    unique_chars: int
    max_repeat_run: int
    has_edge_whitespace: bool
    has_sequence: bool
    is_common: bool
    predictable_pattern: str | None
    rules: tuple[RuleResult, ...]

    @property
    def category_count(self) -> int:
        """How many of the four character categories are present."""
        return sum(count > 0 for count in (self.uppercase_count,
                                           self.lowercase_count,
                                           self.digit_count,
                                           self.special_count))

    @property
    def unique_ratio(self) -> float:
        """Share of characters that are distinct (0.0 for an empty password)."""
        return self.unique_chars / self.length if self.length else 0.0

    @property
    def failed_rules(self) -> tuple[RuleResult, ...]:
        """All rules that did not pass."""
        return tuple(rule for rule in self.rules if not rule.passed)

    def get_rule(self, key: str) -> RuleResult:
        """Return the rule with the given key (raises KeyError if unknown)."""
        for rule in self.rules:
            if rule.key == key:
                return rule
        raise KeyError(key)


def longest_repeat_run(password: str) -> int:
    """Length of the longest run of one identical character."""
    return max((sum(1 for _ in group) for _, group in groupby(password)),
               default=0)


def has_sequential_pattern(password: str,
                           min_length: int = SEQUENCE_MIN_LENGTH) -> bool:
    """Detect ascending/descending runs of letters or digits (abc, 321, ...)."""
    text = password.lower()
    run = 1
    direction = 0
    for previous, current in zip(text, text[1:]):
        step = ord(current) - ord(previous)
        both_ascii_alnum = (previous.isascii() and current.isascii()
                            and previous.isalnum() and current.isalnum())
        if step in (1, -1) and both_ascii_alnum:
            if step == direction:
                run += 1
            else:
                run = 2
                direction = step
        else:
            run = 1
            direction = 0
        if run >= min_length:
            return True
    return False


def _build_rules(length: int, counts: dict[str, int], has_edge_whitespace: bool,
                 max_run: int, has_sequence: bool, is_common: bool,
                 pattern: str | None) -> tuple[RuleResult, ...]:
    """Create the ten rule results from the measured characteristics."""

    def rule(key: str, name: str, passed: bool, ok: str, bad: str,
             relevance: str) -> RuleResult:
        return RuleResult(key, name, passed, ok if passed else bad, relevance)

    return (
        rule("length", "Minimum length requirement", length >= MIN_LENGTH,
             f"Length is {length} characters (minimum {MIN_LENGTH}).",
             f"Length is {length} characters; at least {MIN_LENGTH} are recommended.",
             "Length is the biggest factor against brute-force attacks: every "
             "extra character multiplies the number of guesses required."),
        rule("uppercase", "Uppercase letters", counts["upper"] > 0,
             f"Contains {counts['upper']} uppercase letter(s).",
             "No uppercase letters found.",
             "Mixing letter cases enlarges the set of possible characters per position."),
        rule("lowercase", "Lowercase letters", counts["lower"] > 0,
             f"Contains {counts['lower']} lowercase letter(s).",
             "No lowercase letters found.",
             "Mixing letter cases enlarges the set of possible characters per position."),
        rule("digits", "Numbers", counts["digit"] > 0,
             f"Contains {counts['digit']} digit(s).",
             "No digits found.",
             "Digits add more possible characters per position."),
        rule("special", "Special characters", counts["special"] > 0,
             f"Contains {counts['special']} special character(s).",
             "No special characters found.",
             "Symbols widen the character set and help avoid plain dictionary words."),
        rule("whitespace", "No leading/trailing whitespace",
             not has_edge_whitespace,
             "No whitespace at the start or end (spaces inside a passphrase are fine).",
             "Whitespace found at the start or end of the password.",
             "Spaces at the ends are easy to mistype or lose when copying and pasting."),
        rule("repeated", "No repeated characters", max_run < REPEAT_LIMIT,
             f"Longest run of the same character is {max_run}.",
             f"Same character repeated {max_run} times in a row.",
             "Repeated characters add length without adding unpredictability."),
        rule("sequential", "No sequential patterns", not has_sequence,
             "No simple sequences such as abc or 123 found.",
             "Contains a simple sequence such as abc, 123, or 321.",
             "Attackers try ascending/descending sequences very early."),
        rule("common", "Not a common password", not is_common,
             "Not found in the local common-password list.",
             "Matches or closely resembles a very common password.",
             "Dictionary attacks try common passwords (and small variations) first."),
        rule("predictable", "No predictable pattern", pattern is None,
             "No keyboard, repeated-block, or word-plus-year pattern detected.",
             f"Predictable pattern detected: {pattern}.",
             "Predictable structures are guessed far faster than random text."),
    )


def analyze_password(password: str) -> AnalysisResult:
    """Analyze a password and return structured, password-free results.

    The password is never modified, printed, stored, or logged.
    Raises TypeError (with a generic message) if the input is not text.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be provided as text.")

    counts = {
        "upper": sum(ch.isupper() for ch in password),
        "lower": sum(ch.islower() for ch in password),
        "digit": sum(ch.isdigit() for ch in password),
        "special": sum((not ch.isalnum()) and (not ch.isspace()) for ch in password),
        "space": sum(ch.isspace() for ch in password),
    }
    length = len(password)
    has_edge_whitespace = length > 0 and password != password.strip()
    max_run = longest_repeat_run(password)
    has_sequence = has_sequential_pattern(password)
    is_common = is_common_password(password)
    pattern = find_predictable_pattern(password)

    rules = _build_rules(length, counts, has_edge_whitespace, max_run,
                         has_sequence, is_common, pattern)
    return AnalysisResult(
        length=length,
        uppercase_count=counts["upper"],
        lowercase_count=counts["lower"],
        digit_count=counts["digit"],
        special_count=counts["special"],
        whitespace_count=counts["space"],
        unique_chars=len(set(password)),
        max_repeat_run=max_run,
        has_edge_whitespace=has_edge_whitespace,
        has_sequence=has_sequence,
        is_common=is_common,
        predictable_pattern=pattern,
        rules=rules,
    )
