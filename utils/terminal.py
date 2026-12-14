"""Terminal presentation helpers (menus, headings, results, optional colors).

Every ``format_*`` function returns a string, so output can be tested without
a real terminal. Output is plain ASCII so it works on any console encoding.
Results are built from ``AnalysisResult``/``ScoreResult`` objects, which never
contain the password, so the password cannot appear in the output.
"""

from __future__ import annotations

import os
import sys

from core.analyzer import AnalysisResult
from core.scorer import ScoreResult

WIDTH = 52
RESET = "\033[0m"
COLOR_CODES = {
    "red": "\033[91m",
    "orange": "\033[38;5;208m",
    "yellow": "\033[93m",
    "green": "\033[32m",
    "bright_green": "\033[92m",
    "bold": "\033[1m",
}
STRENGTH_COLORS = {
    "Very Weak": "red",
    "Weak": "orange",
    "Medium": "yellow",
    "Strong": "green",
    "Very Strong": "bright_green",
}

PROJECT_TITLE = "Password Strength Checker"
COURSE_NAME = "Software Security and Cryptography"
SCORE_DISCLAIMER = ("Note: the score is a heuristic estimate. It does not "
                    "guarantee that a password is secure.")


def supports_color(stream=None) -> bool:
    """True if ANSI colors can reasonably be used on the given stream."""
    stream = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        return bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON")
                    or os.environ.get("TERM_PROGRAM"))
    return True


def colorize(text: str, color: str, enabled: bool | None = None) -> str:
    """Wrap text in an ANSI color if colors are enabled, else return it unchanged."""
    use_color = supports_color() if enabled is None else enabled
    if not use_color or color not in COLOR_CODES:
        return text
    return f"{COLOR_CODES[color]}{text}{RESET}"


def separator(char: str = "-") -> str:
    return char * WIDTH


def banner(title: str) -> str:
    """A title framed by '=' lines."""
    return "\n".join([separator("="), title.center(WIDTH).rstrip(), separator("=")])


def section(title: str) -> str:
    """A section heading framed by '-' lines."""
    return "\n".join([separator("-"), title, separator("-")])


def format_main_menu() -> str:
    return "\n".join([
        "",
        banner(PROJECT_TITLE.upper()),
        "",
        f"Welcome to {PROJECT_TITLE}!",
        "",
        "1. Check Password Strength and Run Hashing Demo",
        "2. Password Security Guide",
        "3. About the Project",
        "4. Exit",
        "",
        separator("="),
    ])


def format_privacy_notice() -> str:
    return "\n".join([
        "",
        section("PRIVACY NOTICE"),
        "Your password is analyzed locally on this computer. It is not",
        "intentionally saved to a file, stored in a database, or sent over",
        "the network, and it is never displayed on screen.",
        "Characters are hidden while you type.",
        separator("-"),
    ])


def format_error(message: str, use_color: bool | None = None) -> str:
    return colorize(f"[ERROR] {message}", "red", use_color)


def format_results(analysis: AnalysisResult, score: ScoreResult,
                   warnings: list[str], suggestions: list[str],
                   use_color: bool | None = None) -> str:
    """Build the full analysis report (never includes the password)."""
    strength_color = STRENGTH_COLORS.get(score.category, "bold")
    strength_text = colorize(score.category.upper(), strength_color, use_color)
    filled = score.score // 5
    bar = "[" + "#" * filled + "-" * (20 - filled) + "]"

    lines = [
        "",
        banner("ANALYSIS RESULTS"),
        "",
        f"Password Strength: {strength_text}",
        "",
        f"Strength Score: {score.score}/100  {bar}",
        "",
        section("PASSWORD CHARACTERISTICS"),
        f"Length:               {analysis.length} characters",
        f"Uppercase letters:    {analysis.uppercase_count}",
        f"Lowercase letters:    {analysis.lowercase_count}",
        f"Numbers:              {analysis.digit_count}",
        f"Special characters:   {analysis.special_count}",
        f"Whitespace:           {analysis.whitespace_count}",
        f"Unique characters:    {analysis.unique_chars}",
        f"Longest repeat run:   {analysis.max_repeat_run}",
        "",
        section("PASSWORD RULES"),
    ]
    for rule in analysis.rules:
        if rule.passed:
            tag = colorize("[PASS]", "green", use_color)
        else:
            tag = colorize("[FAIL]", "red", use_color)
        lines.append(f"{tag} {rule.name}")
        lines.append(f"       {rule.explanation}")

    lines += ["", section("SCORE BREAKDOWN")]
    for item in score.breakdown:
        lines.append(f"{item.label:<34}{item.points:>+4}")
    lines.append(f"{'Final score':<34}{score.score:>4}")

    lines += ["", section("SECURITY WARNINGS")]
    if warnings:
        failed = {rule.explanation: rule for rule in analysis.failed_rules}
        for warning in warnings:
            lines.append(f"- {warning}")
            rule = failed.get(warning)
            if rule is not None:
                lines.append(f"    Why it matters: {rule.relevance}")
    else:
        lines.append("- No warnings. All checked rules passed.")

    lines += ["", section("SUGGESTIONS")]
    if suggestions:
        lines.extend(f"- {text}" for text in suggestions)
    else:
        lines.append("- No specific improvements needed for the checked rules.")
        lines.append("- Use a unique password for every account and a password manager.")

    lines += ["", SCORE_DISCLAIMER, separator("=")]
    return "\n".join(lines)


def format_guide() -> str:
    return "\n".join([
        "",
        banner("PASSWORD SECURITY GUIDE"),
        "",
        section("STRONG PASSWORDS"),
        "A strong password is long, unpredictable, and used for one account",
        "only. A random passphrase of several unrelated words is easy to",
        "remember and hard to guess.",
        "",
        section("PASSWORD LENGTH"),
        "Length matters most. Each extra character multiplies the number of",
        "guesses an attacker needs. This tool recommends 12+ characters.",
        "",
        section("CHARACTER DIVERSITY"),
        "Mixing uppercase, lowercase, numbers, and symbols enlarges the set",
        "of possible characters. It helps, but only when the password is",
        "also long and not a predictable pattern.",
        "",
        section("COMMON PASSWORDS"),
        "Passwords such as '123456' or 'password' appear in every attacker's",
        "first guesses. Small changes like 'Password1!' are tried as well.",
        "",
        section("PASSWORD REUSE"),
        "If one site leaks a reused password, attackers try it on your other",
        "accounts (credential stuffing). Use a different password per account.",
        "",
        section("BRUTE-FORCE ATTACKS"),
        "The attacker tries every possible combination. Longer passwords with",
        "more character types make this take far longer.",
        "",
        section("DICTIONARY ATTACKS"),
        "The attacker tries words, common passwords, and variations (such as",
        "p@ssw0rd). Plain words with small tweaks are weak.",
        "",
        section("PREDICTABLE PATTERNS"),
        "Keyboard runs (qwerty), sequences (abc123), repeats (aaaa), and",
        "word-plus-year (Summer2024) are guessed very early.",
        "",
        section("BEST PRACTICES"),
        "- Use a password manager to create and store unique passwords.",
        "- Turn on two-factor authentication where available.",
        "- Never share passwords or send them by e-mail or chat.",
        "- Change a password if you suspect it has been exposed.",
        "",
        section("STRENGTH CHECKING vs. PASSWORD HASHING"),
        "Option 1 evaluates password strength and gives suggestions.",
        "Afterwards it can run a hashing demonstration on the same",
        "password: salted PBKDF2-HMAC-SHA256 compared with plain SHA-256.",
        "Password storage systems use dedicated algorithms such as Argon2id,",
        "scrypt, or bcrypt.",
        "A strength score estimates how well a password meets the rules.",
        separator("="),
    ])


def format_about() -> str:
    return "\n".join([
        "",
        banner("ABOUT THE PROJECT"),
        "",
        f"Project title:   {PROJECT_TITLE} (Project 8)",
        f"Course:          {COURSE_NAME}",
        "Objective:       Evaluate password strength with transparent rules",
        "                 and give specific suggestions for improvement.",
        "Language:        Python 3.11+ (command-line application)",
        "Technologies:    Python standard library (re, string, getpass,",
        "                 dataclasses), pytest for testing, Git and GitHub",
        "",
        "Team members and presentation roles:",
        "  Member 1: Ruha Kabbani - rule-based password analysis and scoring",
        "  Member 2: Sara Ibrahem - console interface and application flow",
        "  Member 3: Yagmur Eksi - input validation, suggestions, and hashing demo",
        separator("="),
    ])


def format_goodbye() -> str:
    return "\nThank you for using Password Strength Checker. Stay safe!\n"
