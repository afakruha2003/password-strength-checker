"""Input validation helpers.

Error messages never include the password that was entered.
"""

from __future__ import annotations

from collections.abc import Iterable

MAX_PASSWORD_LENGTH = 128


class ValidationError(ValueError):
    """Raised when user input is not acceptable. The message is safe to display."""


def validate_password(password: object) -> None:
    """Raise ``ValidationError`` if the password cannot be analyzed.

    The password is checked as-is and is never modified.
    """
    if not isinstance(password, str):
        raise ValidationError("Password input must be text.")
    if not password.strip():
        raise ValidationError(
            "Password cannot be empty. Please enter at least one character.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValidationError(
            f"Password is too long ({len(password)} characters). "
            f"Please enter at most {MAX_PASSWORD_LENGTH} characters.")
    if "\x00" in password:
        raise ValidationError("Password contains an unsupported null character.")


def validate_menu_choice(choice: object, valid_options: Iterable[str]) -> str:
    """Return the cleaned menu choice or raise ``ValidationError``."""
    options = tuple(valid_options)
    if not isinstance(choice, str):
        raise ValidationError("Menu choice must be text.")
    cleaned = choice.strip()
    if cleaned == "":
        raise ValidationError(
            f"No option selected. Please enter one of: {', '.join(options)}.")
    if cleaned not in options:
        raise ValidationError(
            f"Invalid option. Please enter one of: {', '.join(options)}.")
    return cleaned


def validate_yes_no(answer: object) -> bool:
    """Convert a y/n answer to a bool or raise ``ValidationError``."""
    if isinstance(answer, str):
        cleaned = answer.strip().lower()
        if cleaned in ("y", "yes"):
            return True
        if cleaned in ("n", "no"):
            return False
    raise ValidationError("Please answer 'y' (yes) or 'n' (no).")
