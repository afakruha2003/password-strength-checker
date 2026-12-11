"""Integration tests for main.py (mocked hidden input and menu input).

TC-17: invalid menu input; TC-18: password privacy behavior.
"""

import logging
from unittest.mock import patch

import main

SECRET = "Zx9#Unique-Marker_Q7"


def run_app(inputs, passwords=()):
    """Run the app with scripted menu inputs and hidden-password inputs."""
    with patch("builtins.input", side_effect=list(inputs)), \
            patch("getpass.getpass", side_effect=list(passwords)) as hidden:
        code = main.main()
    return code, hidden


def test_exit_option_ends_the_program_gracefully(capsys):
    code, _ = run_app(["4"])
    assert code == 0
    assert "Thank you" in capsys.readouterr().out


def test_tc17_invalid_menu_input_shows_errors_and_continues(capsys):
    """TC-17: bad menu entries show errors, then the menu keeps working."""
    code, _ = run_app(["x", "", "9", "4"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.count("[ERROR]") == 3
    assert "Invalid option" in out and "No option selected" in out


def test_menu_ends_cleanly_on_end_of_input(capsys):
    with patch("builtins.input", side_effect=EOFError):
        assert main.main() == 0
    assert "Thank you" in capsys.readouterr().out


def test_guide_and_about_screens(capsys):
    run_app(["2", "3", "4"])
    out = capsys.readouterr().out
    assert "PASSWORD SECURITY GUIDE" in out
    assert "ABOUT THE PROJECT" in out


def test_check_password_uses_hidden_input_and_shows_results(capsys):
    _, hidden = run_app(["1", "n", "n", "4"], [SECRET])
    out = capsys.readouterr().out
    hidden.assert_called_once()
    assert "ANALYSIS RESULTS" in out
    assert "PRIVACY NOTICE" in out


def test_tc18_password_never_appears_in_output(capsys):
    """TC-18: neither stdout nor stderr contains the entered password."""
    run_app(["1", "n", "n", "4"], [SECRET])
    captured = capsys.readouterr()
    assert SECRET not in captured.out
    assert SECRET not in captured.err


def test_tc18_no_files_or_log_records_are_created(tmp_path, monkeypatch, caplog):
    """TC-18: checking a password writes no files and emits no log records."""
    monkeypatch.chdir(tmp_path)
    with caplog.at_level(logging.DEBUG):
        run_app(["1", "n", "n", "4"], [SECRET])
    assert list(tmp_path.iterdir()) == []
    assert SECRET not in caplog.text


def test_tc18_result_objects_do_not_contain_the_password():
    """TC-18: analysis/score/suggestion objects hold no password text."""
    analysis, score, warnings, suggestions = main.evaluate_password(SECRET)
    combined = repr(analysis) + repr(score) + " ".join(warnings + suggestions)
    assert SECRET not in combined


def test_empty_password_shows_error_without_crashing(capsys):
    run_app(["1", "n", "4"], [""])
    out = capsys.readouterr().out
    assert "cannot be empty" in out
    assert "ANALYSIS RESULTS" not in out


def test_too_long_password_error_does_not_echo_it(capsys):
    run_app(["1", "n", "4"], [SECRET * 20])
    captured = capsys.readouterr()
    assert "too long" in captured.out
    assert SECRET not in captured.out + captured.err


def test_check_another_password(capsys):
    run_app(["1", "n", "y", "n", "n", "4"], ["abc", SECRET])
    assert capsys.readouterr().out.count("ANALYSIS RESULTS") == 2


def test_invalid_yes_no_answer_is_asked_again(capsys):
    run_app(["1", "maybe", "n", "n", "4"], ["abc"])
    out = capsys.readouterr().out
    assert "Please answer 'y'" in out


def test_ctrl_c_during_password_entry_returns_to_menu(capsys):
    run_app(["1", "4"], [KeyboardInterrupt()])
    assert "Thank you" in capsys.readouterr().out


def test_unexpected_error_message_is_generic(capsys):
    """An internal error must not leak the password through its message."""
    with patch("main.analyze_password", side_effect=RuntimeError(SECRET)):
        run_app(["1", "n", "4"], [SECRET])
    captured = capsys.readouterr()
    assert "unexpected error" in captured.out
    assert SECRET not in captured.out + captured.err


# ---- Hashing demo merged into option 1 -------------------------------------

def test_hashing_demo_runs_on_the_same_password_without_asking_again(capsys):
    """Answering 'y' shows the demo; the password is typed only once."""
    _, hidden = run_app(["1", "y", "n", "4"], [SECRET])
    out = capsys.readouterr().out
    hidden.assert_called_once()
    assert "ANALYSIS RESULTS" in out
    assert "HASHING DEMONSTRATION" in out


def test_hashing_demo_output_does_not_contain_the_password(capsys):
    run_app(["1", "y", "n", "4"], [SECRET])
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err


def test_hashing_demo_is_skipped_when_user_answers_no(capsys):
    run_app(["1", "n", "n", "4"], [SECRET])
    out = capsys.readouterr().out
    assert "ANALYSIS RESULTS" in out
    assert "HASHING DEMONSTRATION" not in out


def test_hashing_demo_is_not_offered_after_invalid_password():
    """No analysis happened, so only 'check another?' is asked."""
    with patch("builtins.input", side_effect=["1", "n", "4"]) as prompt, \
            patch("getpass.getpass", side_effect=[""]):
        main.main()
    asked = [call.args[0] for call in prompt.call_args_list]
    assert not any("hashing demo" in text for text in asked)


def test_hashing_demo_prompt_repeats_on_invalid_answer(capsys):
    run_app(["1", "maybe", "n", "n", "4"], [SECRET])
    assert "Please answer 'y'" in capsys.readouterr().out


def test_hashing_error_message_is_generic(capsys):
    """An internal hashing error must not leak the password."""
    with patch("main.build_demo_report", side_effect=RuntimeError(SECRET)):
        run_app(["1", "y", "n", "4"], [SECRET])
    captured = capsys.readouterr()
    assert "unexpected error" in captured.out
    assert SECRET not in captured.out + captured.err


def test_separate_hashing_menu_option_no_longer_exists(capsys):
    run_app(["5", "4"])
    assert "Invalid option" in capsys.readouterr().out
