"""Password Strength Checker - application entry point.

Run with:  python main.py
"""

from __future__ import annotations

import getpass
import sys

from core.analyzer import AnalysisResult, analyze_password
from core.hash_demo import build_demo_report
from core.scorer import ScoreResult, calculate_score
from core.suggestions import generate_suggestions, generate_warnings
from utils import terminal
from utils.validators import (
    ValidationError,
    validate_menu_choice,
    validate_password,
    validate_yes_no,
)

MENU_OPTIONS = ("1", "2", "3", "4", "5")


def evaluate_password(password: str) -> tuple[AnalysisResult, ScoreResult,list[str], list[str]]:
    """Validate, analyze, score, and generate advice for one password.

    The returned objects contain no password text.
    """
    validate_password(password)
    analysis = analyze_password(password)
    score = calculate_score(analysis)
    return analysis, score, generate_warnings(analysis), generate_suggestions(analysis)


def _read_password() -> str | None:
    """Read a hidden password; return None if input was interrupted."""
    try:
        return getpass.getpass("Enter a password (input is hidden): ")
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _ask_another() -> bool:
    """Ask whether to check another password; repeat until the answer is valid."""
    while True:
        try:
            answer = input("Check another password? (y/n): ")
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        try:
            return validate_yes_no(answer)
        except ValidationError as error:
            print(terminal.format_error(str(error)))


def check_password_flow() -> None:
    """Menu option 1: read, analyze, and report passwords until the user stops."""
    print(terminal.format_privacy_notice())
    while True:
        password = _read_password()
        if password is None:
            return
        try:
            analysis, score, warnings, suggestions = evaluate_password(password)
        except ValidationError as error:
            print(terminal.format_error(str(error)))
        except Exception:  # noqa: BLE001 - message must never expose the password
            print(terminal.format_error(
                "An unexpected error occurred while analyzing the password."))
        else:
            print(terminal.format_results(analysis, score, warnings, suggestions))
        finally:
            password = ""  # drop our reference to the entered password
        if not _ask_another():
            return


def hashing_demo_flow() -> None:
    """Menu option 4: show how a password would be hashed for storage."""
    password = _read_password()
    if password is None:
        return
    try:
        validate_password(password)
        print(build_demo_report(password))
    except ValidationError as error:
        print(terminal.format_error(str(error)))
    except Exception:  # noqa: BLE001 - never expose the password
        print(terminal.format_error("An unexpected error occurred while hashing."))
    finally:
        password = ""


def run_menu_loop() -> None:
    """Show the main menu until the user chooses Exit."""
    while True:
        print(terminal.format_main_menu())
        try:
            raw_choice = input("Select an option: ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        try:
            choice = validate_menu_choice(raw_choice, MENU_OPTIONS)
        except ValidationError as error:
            print(terminal.format_error(str(error)))
            continue
        if choice == "1":
            check_password_flow()
        elif choice == "2":
            print(terminal.format_guide())
        elif choice == "3":
            print(terminal.format_about())
        elif choice == "4":
            hashing_demo_flow()
        else:
            break
    print(terminal.format_goodbye())


def main() -> int:
    """Program entry point; returns the process exit code."""
    run_menu_loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
