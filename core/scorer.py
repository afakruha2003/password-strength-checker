"""Transparent 0-100 password strength scoring.

SCORING FORMULA (all values are heuristics, not cryptographic measurements)

  Length points      2.5 per character, counted up to 20 characters  (max 50)
  Diversity points   7.5 per character category present: uppercase,
                     lowercase, digit, special                        (max 30)
  Uniqueness points  20 * (distinct characters / total characters)    (max 20)

  Penalties          common password -50, sequential pattern -15,
                     repeated characters -15, predictable pattern -15

  Caps               shorter than 8 characters  -> score at most 24 (Very Weak)
                     shorter than 10 characters -> score at most 49 (Weak)
                     below the recommended length -> score at most 69 (Medium)
                     common password            -> score at most 20 (Very Weak)

The final score is limited to the range 0-100. A high score does NOT guarantee
that a password is secure.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.analyzer import MIN_LENGTH, AnalysisResult

POINTS_PER_CHARACTER = 2.5
MAX_COUNTED_CHARACTERS = 20
POINTS_PER_CATEGORY = 7.5
MAX_UNIQUENESS_POINTS = 20

PENALTY_COMMON = 50
PENALTY_SEQUENCE = 15
PENALTY_REPEATED = 15
PENALTY_PREDICTABLE = 15

CAP_UNDER_8 = 24
CAP_UNDER_10 = 49
CAP_BELOW_MIN_LENGTH = 69
CAP_COMMON = 20

# (highest score in the band, category name)
STRENGTH_LEVELS: tuple[tuple[int, str], ...] = (
    (24, "Very Weak"),
    (49, "Weak"),
    (69, "Medium"),
    (84, "Strong"),
    (100, "Very Strong"),
)


@dataclass(frozen=True)
class ScoreItem:
    """One line of the score breakdown."""

    label: str
    points: int


@dataclass(frozen=True)
class ScoreResult:
    """Final score, category, and the breakdown that produced it."""

    score: int
    category: str
    breakdown: tuple[ScoreItem, ...]


def _round_half_up(value: float) -> int:
    return int(value + 0.5)


def get_strength_category(score: int) -> str:
    """Map a 0-100 score to its strength category."""
    if isinstance(score, bool) or not isinstance(score, int):
        raise TypeError("Score must be an integer.")
    if not 0 <= score <= 100:
        raise ValueError("Score must be between 0 and 100.")
    for upper_bound, name in STRENGTH_LEVELS:
        if score <= upper_bound:
            return name
    raise ValueError("Score must be between 0 and 100.")  # pragma: no cover


def calculate_score(analysis: AnalysisResult) -> ScoreResult:
    """Calculate the strength score from an ``AnalysisResult``."""
    items: list[ScoreItem] = [
        ScoreItem("Length",
                  _round_half_up(min(analysis.length, MAX_COUNTED_CHARACTERS)
                                 * POINTS_PER_CHARACTER)),
        ScoreItem("Character diversity",
                  _round_half_up(analysis.category_count * POINTS_PER_CATEGORY)),
        ScoreItem("Character uniqueness",
                  _round_half_up(MAX_UNIQUENESS_POINTS * analysis.unique_ratio)),
    ]
    if analysis.is_common:
        items.append(ScoreItem("Penalty: common password", -PENALTY_COMMON))
    if analysis.has_sequence:
        items.append(ScoreItem("Penalty: sequential pattern", -PENALTY_SEQUENCE))
    if analysis.max_repeat_run >= 3:
        items.append(ScoreItem("Penalty: repeated characters", -PENALTY_REPEATED))
    if analysis.predictable_pattern is not None:
        items.append(ScoreItem("Penalty: predictable pattern", -PENALTY_PREDICTABLE))

    total = sum(item.points for item in items)

    cap: int | None = None
    reason = ""
    if analysis.length < 8:
        cap, reason = CAP_UNDER_8, "Cap: shorter than 8 characters"
    elif analysis.length < 10:
        cap, reason = CAP_UNDER_10, "Cap: shorter than 10 characters"
    elif analysis.length < MIN_LENGTH:
        cap = CAP_BELOW_MIN_LENGTH
        reason = f"Cap: shorter than {MIN_LENGTH} characters"
    if analysis.is_common and (cap is None or CAP_COMMON < cap):
        cap, reason = CAP_COMMON, "Cap: common password"
    if cap is not None and total > cap:
        items.append(ScoreItem(reason, cap - total))
        total = cap

    if total < 0:
        items.append(ScoreItem("Minimum score is 0", -total))
        total = 0

    return ScoreResult(total, get_strength_category(total), tuple(items))
