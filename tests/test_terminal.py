"""Tests for utils/terminal.py formatting."""

import io

from core.analyzer import analyze_password
from core.scorer import calculate_score
from core.suggestions import generate_suggestions, generate_warnings
from utils import terminal

SECRET = "Zx9#Unique-Marker_Q7"


def report(password, use_color=False):
    analysis = analyze_password(password)
    score = calculate_score(analysis)
    return terminal.format_results(analysis, score, generate_warnings(analysis),
                                   generate_suggestions(analysis), use_color)


def test_results_contain_required_sections_and_no_ansi_without_color():
    text = report("abc", use_color=False)
    for heading in ("ANALYSIS RESULTS", "Password Strength:", "Strength Score:",
                    "PASSWORD RULES", "SECURITY WARNINGS", "SUGGESTIONS"):
        assert heading in text
    assert "[PASS]" in text and "[FAIL]" in text
    assert "\033[" not in text


def test_results_use_ansi_colors_when_enabled():
    assert "\033[" in report("abc", use_color=True)


def test_strong_password_report_has_no_failures():
    text = report("Tr!mble-Quartz-87-Lantern")
    assert "[FAIL]" not in text
    assert "VERY STRONG" in text
    assert "No warnings" in text


def test_tc18_report_does_not_contain_the_password():
    """TC-18: the formatted report never includes the analyzed password."""
    assert SECRET not in report(SECRET)


def test_every_strength_category_has_a_color():
    for name in ("Very Weak", "Weak", "Medium", "Strong", "Very Strong"):
        assert name in terminal.STRENGTH_COLORS


def test_colorize_disabled_returns_plain_text():
    assert terminal.colorize("hi", "red", enabled=False) == "hi"
    assert terminal.colorize("hi", "unknown-color", enabled=True) == "hi"


def test_supports_color_false_for_no_color_and_non_tty(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert not terminal.supports_color(io.StringIO())
    monkeypatch.delenv("NO_COLOR")
    assert not terminal.supports_color(io.StringIO())  # StringIO is not a tty


def test_menu_and_about_contents():
    menu = terminal.format_main_menu()
    for item in ("1. Check Password Strength and Run Hashing Demo",
                 "2. Password Security Guide",
                 "3. About the Project", "4. Exit"):
        assert item in menu
    assert "Hashing Demonstration" not in menu
    about = terminal.format_about()
    assert "Software Security and Cryptography" in about
    for member in (
        "Member 1: Ruha Kabbani - rule-based password analysis and scoring",
        "Member 2: Sara Ibrahem - console interface and application flow",
        "Member 3: Yagmur Eksi - input validation, suggestions, and hashing demo",
    ):
        assert member in about


def test_guide_explains_hashing_difference():
    guide = terminal.format_guide()
    assert "Argon2id" in guide and "bcrypt" in guide
    assert "Option 1 evaluates password strength" in guide
    assert "hashing demonstration on the same" in guide
    assert "PBKDF2-HMAC-SHA256" in guide


def test_output_is_plain_ascii():
    for text in (terminal.format_main_menu(), terminal.format_guide(),
                 terminal.format_about(), report("abc"),
                 terminal.format_privacy_notice()):
        assert text.isascii()
