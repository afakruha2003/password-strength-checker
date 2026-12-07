"""Tests for core/analyzer.py and core/common_passwords.py (TC-01 ... TC-12, TC-14, TC-15)."""

import pytest

from core.analyzer import (
    MIN_LENGTH,
    analyze_password,
    has_sequential_pattern,
    longest_repeat_run,
)
from core.common_passwords import (
    COMMON_PASSWORDS,
    find_predictable_pattern,
    is_common_password,
)

STRONG = "Tr!mble-Quartz-87-Lantern"


def passed(result, key):
    return result.get_rule(key).passed


def test_tc01_empty_password_is_handled():
    """TC-01: empty input is analyzed without crashing and fails the basic rules."""
    result = analyze_password("")
    assert result.length == 0
    assert result.unique_ratio == 0.0
    for key in ("length", "uppercase", "lowercase", "digits", "special"):
        assert not passed(result, key)


def test_tc02_very_short_password_fails_length_only_for_length():
    """TC-02: a short password fails the length rule even with all character types."""
    result = analyze_password("Ab1!")
    assert result.length == 4
    assert not passed(result, "length")
    for key in ("uppercase", "lowercase", "digits", "special"):
        assert passed(result, key)


def test_tc03_long_password_passes_length_rule():
    """TC-03: a long, varied password passes every rule."""
    result = analyze_password(STRONG)
    assert result.length >= MIN_LENGTH
    assert result.failed_rules == ()


def test_tc16_extremely_long_input_does_not_crash():
    """TC-16: the analyzer copes with a very long string (10,000 characters)."""
    result = analyze_password("Aa1!xY" * 1666 + "Qz7#")
    assert result.length == 6 * 1666 + 4
    assert passed(result, "length")


def test_tc04_uppercase_detection():
    """TC-04: uppercase letters are counted and the rule reacts."""
    assert passed(analyze_password("ABc"), "uppercase")
    assert analyze_password("ABc").uppercase_count == 2
    assert not passed(analyze_password("abc"), "uppercase")


def test_tc05_lowercase_detection():
    """TC-05: lowercase letters are counted and the rule reacts."""
    assert passed(analyze_password("ABc"), "lowercase")
    assert not passed(analyze_password("ABC"), "lowercase")


def test_tc06_digit_detection():
    """TC-06: digits are counted and the rule reacts."""
    assert analyze_password("a1b22").digit_count == 3
    assert not passed(analyze_password("abc"), "digits")


def test_tc07_special_character_detection():
    """TC-07: special characters are counted; letters, digits, and spaces are not."""
    result = analyze_password("a1 !?")
    assert result.special_count == 2
    assert passed(result, "special")
    assert not passed(analyze_password("abc 123"), "special")


@pytest.mark.parametrize("candidate", [
    "password", "123456", "Password123!", "p@ssw0rd", "QWERTY", "letmein!",
    "Admin2",
])
def test_tc08_common_passwords_are_detected(candidate):
    """TC-08: common passwords and simple variations are detected."""
    assert is_common_password(candidate)
    assert analyze_password(candidate).is_common
    assert not passed(analyze_password(candidate), "common")


def test_tc08_uncommon_password_is_not_flagged():
    """TC-08: a unique passphrase is not reported as common."""
    assert not is_common_password(STRONG)
    assert not is_common_password("")


def test_common_password_list_is_lowercase_and_extendable():
    """The list is a plain lowercase set, easy to extend."""
    assert all(item == item.lower() for item in COMMON_PASSWORDS)
    assert len(COMMON_PASSWORDS) >= 50


@pytest.mark.parametrize("candidate, expected_run", [
    ("aaaaaaaa", 8), ("abbbc", 3), ("aabbcc", 2), ("abc", 1), ("", 0),
])
def test_tc09_repeated_character_runs(candidate, expected_run):
    """TC-09: the longest run of identical characters is measured correctly."""
    assert longest_repeat_run(candidate) == expected_run


def test_tc09_repeated_rule_threshold():
    """TC-09: three identical characters in a row fail the repeated rule; two pass."""
    assert not passed(analyze_password("xyaaab"), "repeated")
    assert passed(analyze_password("xyaabb"), "repeated")


@pytest.mark.parametrize("candidate", [
    "abc", "xyz", "123456", "9876", "CBA", "ab1234cd",
])
def test_tc10_sequences_are_detected(candidate):
    """TC-10: ascending and descending letter/digit sequences are detected."""
    assert has_sequential_pattern(candidate)


@pytest.mark.parametrize("candidate", ["acegik", "a1b2c3", "ab", "13579", "z9!"])
def test_tc10_non_sequences_are_not_flagged(candidate):
    """TC-10: non-consecutive characters are not flagged."""
    assert not has_sequential_pattern(candidate)


@pytest.mark.parametrize("candidate, expected", [
    ("abcabcabc", "repeated block"),
    ("aaaaaaaa", "repeated block"),
    ("my-qwerty-x", "keyboard"),
    ("Summer2024!", "year"),
])
def test_predictable_patterns_are_detected(candidate, expected):
    """Predictable structures are described in the result."""
    description = find_predictable_pattern(candidate)
    assert description is not None and expected in description


def test_no_predictable_pattern_in_random_text():
    assert find_predictable_pattern("xk9#Lm2!") is None


def test_tc14_unicode_input_is_supported():
    """TC-14: Unicode letters and emoji are counted without errors."""
    result = analyze_password("Pässwörd-密码-😀")
    assert result.length == len("Pässwörd-密码-😀")
    assert result.uppercase_count == 1
    assert result.lowercase_count == 7
    assert result.special_count == 3  # two hyphens and the emoji


def test_tc15_whitespace_is_analyzed_and_not_removed():
    """TC-15: spaces count toward length; the password is not silently trimmed."""
    padded = analyze_password(" Abc ")
    assert padded.length == 5
    assert padded.has_edge_whitespace
    assert not passed(padded, "whitespace")

    phrase = analyze_password("two words here")
    assert phrase.whitespace_count == 2
    assert passed(phrase, "whitespace")

    assert not passed(analyze_password("   "), "whitespace")


def test_rule_results_are_structured():
    """Every rule has a unique key, a name, an explanation, and security relevance."""
    result = analyze_password("abc")
    assert len(result.rules) == 10
    assert len({rule.key for rule in result.rules}) == 10
    for rule in result.rules:
        assert rule.name and rule.explanation and rule.relevance
        assert isinstance(rule.passed, bool)


def test_non_text_input_raises_generic_type_error():
    with pytest.raises(TypeError) as excinfo:
        analyze_password(12345)  # type: ignore[arg-type]
    assert "12345" not in str(excinfo.value)


def test_unknown_rule_key_raises_key_error():
    with pytest.raises(KeyError):
        analyze_password("abc").get_rule("does-not-exist")
