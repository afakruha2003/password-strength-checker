"""Tests for core/suggestions.py (TC-13)."""

from core.analyzer import analyze_password
from core.suggestions import generate_suggestions, generate_warnings

STRONG = "Tr!mble-Quartz-87-Lantern"


def suggestions_for(password):
    return generate_suggestions(analyze_password(password))


def test_tc13_no_suggestions_for_strong_password():
    """TC-13: nothing to suggest when every rule passes."""
    analysis = analyze_password(STRONG)
    assert generate_suggestions(analysis) == []
    assert generate_warnings(analysis) == []


def test_tc13_only_failed_rules_produce_suggestions():
    """TC-13: a lowercase-only password gets no 'add lowercase' advice."""
    text = " ".join(suggestions_for("justlowercase")).lower()
    assert "uppercase" in text
    assert "numbers" in text
    assert "special" in text
    assert "include lowercase" not in text


def test_tc13_uppercase_suggestion_hidden_when_rule_passes():
    text = " ".join(suggestions_for("Justlowercase")).lower()
    assert "add uppercase" not in text


def test_length_suggestion_states_how_many_characters_are_missing():
    text = " ".join(suggestions_for("Ab1!"))
    assert "at least 8 more" in text


def test_common_password_suggestion():
    text = " ".join(suggestions_for("password")).lower()
    assert "common" in text


def test_predictable_suggestion_names_the_pattern():
    text = " ".join(suggestions_for("Summer2024!")).lower()
    assert "word followed by a year" in text


def test_sequence_and_repeat_suggestions():
    text = " ".join(suggestions_for("xxx-abc-Q9#wLmZp")).lower()
    assert "sequences" in text
    assert "repeating" in text


def test_one_suggestion_per_failed_rule():
    analysis = analyze_password("abc")
    assert len(generate_suggestions(analysis)) == len(analysis.failed_rules)


def test_warnings_match_failed_rule_explanations():
    analysis = analyze_password("abc")
    assert generate_warnings(analysis) == [r.explanation for r in analysis.failed_rules]
