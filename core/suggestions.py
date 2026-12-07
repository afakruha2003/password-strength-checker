"""Contextual improvement suggestions and warnings.

Only rules that FAILED produce output; rules that already pass are ignored.
"""

from __future__ import annotations

from core.analyzer import MIN_LENGTH, AnalysisResult

_SUGGESTION_TEXT: dict[str, str] = {
    "uppercase": "Add uppercase letters (A-Z) to increase character diversity.",
    "lowercase": "Include lowercase letters (a-z) to increase character diversity.",
    "digits": "Add numbers (0-9), ideally not only at the end.",
    "special": ("Include special characters (for example ! ? # % &) "
                "to improve character diversity."),
    "whitespace": ("Remove spaces at the start and end of the password "
                   "(spaces inside a passphrase are fine)."),
    "repeated": "Avoid repeating the same character three or more times in a row.",
    "sequential": "Avoid simple sequences such as abc, 123, or 321.",
    "common": "Avoid common passwords and small variations of them; choose something unique.",
}


def generate_suggestions(analysis: AnalysisResult) -> list[str]:
    """Return one specific suggestion for every failed rule."""
    suggestions: list[str] = []
    for rule in analysis.failed_rules:
        if rule.key == "length":
            missing = MIN_LENGTH - analysis.length
            suggestions.append(
                f"Increase the length by at least {missing} more character(s) "
                f"(aim for {MIN_LENGTH}+); a passphrase of several unrelated "
                "words works well.")
        elif rule.key == "predictable":
            suggestions.append(
                "Avoid predictable patterns "
                f"({analysis.predictable_pattern}); use unrelated words or random characters.")
        elif rule.key in _SUGGESTION_TEXT:
            suggestions.append(_SUGGESTION_TEXT[rule.key])
    return suggestions


def generate_warnings(analysis: AnalysisResult) -> list[str]:
    """Return the explanation of every failed rule as a security warning."""
    return [rule.explanation for rule in analysis.failed_rules]
