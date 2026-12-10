"""Tests for core/scorer.py (TC-11, TC-12)."""

import pytest

from core.analyzer import analyze_password
from core.scorer import calculate_score, get_strength_category


def score_of(password):
    return calculate_score(analyze_password(password))


@pytest.mark.parametrize("score, category", [
    (0, "Very Weak"), (24, "Very Weak"),
    (25, "Weak"), (49, "Weak"),
    (50, "Medium"), (69, "Medium"),
    (70, "Strong"), (84, "Strong"),
    (85, "Very Strong"), (100, "Very Strong"),
])
def test_tc12_strength_category_boundaries(score, category):
    """TC-12: every band boundary maps to the documented category."""
    assert get_strength_category(score) == category


@pytest.mark.parametrize("bad_score", [-1, 101, 1000])
def test_category_rejects_out_of_range_scores(bad_score):
    with pytest.raises(ValueError):
        get_strength_category(bad_score)


@pytest.mark.parametrize("bad_score", ["50", 50.5, None, True])
def test_category_rejects_non_integer_scores(bad_score):
    with pytest.raises(TypeError):
        get_strength_category(bad_score)


def test_tc11_exact_score_for_known_password():
    """TC-11: 16 unique characters, 4 categories -> 40 + 30 + 20 = 90 (Very Strong)."""
    result = score_of("k9#Vx2!mQ7@pLz4$")
    assert result.score == 90
    assert result.category == "Very Strong"


def test_tc11_penalties_for_repeated_and_predictable_text():
    """TC-11: 'aaaaaaaa' -> 20 + 8 + 3 - 15 - 15 = 1."""
    result = score_of("aaaaaaaa")
    assert result.score == 1
    labels = [item.label for item in result.breakdown]
    assert "Penalty: repeated characters" in labels
    assert "Penalty: predictable pattern" in labels


def test_weak_example():
    assert score_of("abcdefgh").category == "Weak"


@pytest.mark.parametrize("password", ["Tr0ub4dor&", "Tr0ub4dor&3"])
def test_password_below_recommended_length_cannot_exceed_medium(password):
    result = score_of(password)
    assert result.score == 69
    assert result.category == "Medium"


def test_password_at_recommended_length_can_be_strong():
    result = score_of("Tr0ub4dor&3!")
    assert result.category == "Strong"


def test_short_password_with_all_character_types_is_capped():
    """Different character types alone must not make a short password strong."""
    result = score_of("Zq7!mR")
    assert result.score <= 24
    assert result.category == "Very Weak"


def test_nine_character_password_cannot_exceed_weak():
    result = score_of("Zq7!mRt2k")
    assert result.score <= 49


def test_common_password_gets_significant_penalty_and_cap():
    result = score_of("Password1!")
    assert result.score <= 20
    assert result.category == "Very Weak"
    assert any(item.label == "Penalty: common password" for item in result.breakdown)


def test_longer_password_scores_higher_than_short_one():
    assert score_of("Tr!mble-Quartz-87-Lantern").score > score_of("Tr!mble-9").score


@pytest.mark.parametrize("password", [
    "", "a", "123456", "password", "aaaaaaaaaaaaaaaaaaaaaaaaa", "Qz7#" * 40,
    "Pässwörd-密码-😀", "   ", "k9#Vx2!mQ7@pLz4$",
])
def test_score_is_always_between_0_and_100_and_breakdown_adds_up(password):
    result = score_of(password)
    assert 0 <= result.score <= 100
    assert sum(item.points for item in result.breakdown) == result.score
    assert result.category == get_strength_category(result.score)
