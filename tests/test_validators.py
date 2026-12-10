"""Tests for utils/validators.py (TC-16, TC-17)."""

import pytest

from utils.validators import (
    MAX_PASSWORD_LENGTH,
    ValidationError,
    validate_menu_choice,
    validate_password,
    validate_yes_no,
)

SECRET = "S3cr3t-Marker!Q9"


def test_tc01_empty_password_is_rejected_with_clear_message():
    """TC-01: an empty password produces a helpful error."""
    with pytest.raises(ValidationError, match="cannot be empty"):
        validate_password("")


@pytest.mark.parametrize("password", ["   ", " \t "])
def test_tc15_whitespace_only_password_is_rejected(password):
    with pytest.raises(ValidationError, match="cannot be empty"):
        validate_password(password)


def test_password_with_internal_spaces_is_accepted():
    validate_password("river garden")


def test_unicode_and_special_characters_are_accepted():
    validate_password("Pässwörd-密码-😀")
    validate_password("!@#$%^&*()_+")


def test_tc16_length_limit_boundary():
    """TC-16: exactly 128 characters is accepted, 129 is rejected."""
    validate_password("a" * MAX_PASSWORD_LENGTH)
    with pytest.raises(ValidationError, match="too long"):
        validate_password("a" * (MAX_PASSWORD_LENGTH + 1))


def test_tc16_extremely_long_input_is_rejected():
    with pytest.raises(ValidationError):
        validate_password("a" * 1_000_000)


def test_non_text_and_null_character_are_rejected():
    with pytest.raises(ValidationError):
        validate_password(None)
    with pytest.raises(ValidationError):
        validate_password(123456)
    with pytest.raises(ValidationError):
        validate_password("abc\x00def")


def test_tc18_error_messages_never_contain_the_password():
    """TC-18: validation errors must not echo the entered password."""
    too_long = SECRET * 20
    with pytest.raises(ValidationError) as excinfo:
        validate_password(too_long)
    assert "S3cr3t" not in str(excinfo.value)
    with pytest.raises(ValidationError) as excinfo:
        validate_password(SECRET + "\x00")
    assert "S3cr3t" not in str(excinfo.value)


@pytest.mark.parametrize("raw, expected", [("1", "1"), (" 2 ", "2"), ("4\n", "4")])
def test_tc17_valid_menu_choices(raw, expected):
    """TC-17: valid choices are accepted (surrounding whitespace is ignored)."""
    assert validate_menu_choice(raw, ("1", "2", "3", "4")) == expected


@pytest.mark.parametrize("raw", ["5", "0", "abc", "", "   ", "1.0", "12", "-1", "\uff11"])
def test_tc17_invalid_menu_choices_raise(raw):
    """TC-17: invalid menu input gives a meaningful error."""
    with pytest.raises(ValidationError, match="option"):
        validate_menu_choice(raw, ("1", "2", "3", "4"))


def test_menu_choice_must_be_text():
    with pytest.raises(ValidationError):
        validate_menu_choice(None, ("1",))


@pytest.mark.parametrize("answer, expected", [
    ("y", True), ("Y", True), (" yes ", True), ("n", False), ("NO", False),
])
def test_yes_no_valid_answers(answer, expected):
    assert validate_yes_no(answer) is expected


@pytest.mark.parametrize("answer", ["maybe", "", "1", None])
def test_yes_no_invalid_answers(answer):
    with pytest.raises(ValidationError):
        validate_yes_no(answer)
