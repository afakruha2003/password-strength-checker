"""Tests for the hashing layer (PBKDF2-HMAC-SHA256)."""

import pytest
from unittest.mock import patch

import main
from core.hasher import HashResult, hash_password, verify_password

SECRET = "Zx9#Unique-Marker_Q7"
FAST = 1000  # fewer iterations keeps tests quick


def test_same_password_different_salt_gives_different_hash():
    a, b = hash_password(SECRET, iterations=FAST), hash_password(SECRET, iterations=FAST)
    assert a.salt_hex != b.salt_hex and a.hash_hex != b.hash_hex


def test_same_salt_is_deterministic():
    salt = b"0123456789abcdef"
    assert hash_password(SECRET, salt, FAST) == hash_password(SECRET, salt, FAST)


def test_modified_password_changes_hash():
    salt = b"0123456789abcdef"
    assert hash_password(SECRET, salt, FAST).hash_hex != \
        hash_password(SECRET + "x", salt, FAST).hash_hex


def test_verify_correct_and_wrong_password():
    stored = hash_password(SECRET, iterations=FAST)
    assert verify_password(SECRET, stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("", stored)


@pytest.mark.parametrize("bad", ["", None, 123])
def test_invalid_input_rejected(bad):
    with pytest.raises(ValueError):
        hash_password(bad)


def test_result_does_not_contain_password():
    result = hash_password(SECRET, iterations=FAST)
    assert SECRET not in repr(result)
    assert isinstance(result, HashResult)


def test_demo_after_strength_check_never_prints_password(capsys):
    with patch("builtins.input", side_effect=["1", "y", "n", "4"]), \
            patch("getpass.getpass", side_effect=[SECRET]):
        main.main()
    captured = capsys.readouterr()
    assert "HASHING DEMONSTRATION" in captured.out
    assert SECRET not in captured.out + captured.err


def test_demo_is_not_run_for_empty_password(capsys):
    with patch("builtins.input", side_effect=["1", "n", "4"]), \
            patch("getpass.getpass", side_effect=[""]):
        main.main()
    out = capsys.readouterr().out
    assert "[ERROR]" in out
    assert "HASHING DEMONSTRATION" not in out
