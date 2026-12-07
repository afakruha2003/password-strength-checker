# Password Strength Checker

A Python command-line application that evaluates how strong a password is, explains which security rules it passes or fails, and gives specific suggestions for improvement.

**Course:** Software Security and Cryptography  |  **Project:** 8 (topic: Hashing)  |  **Language:** Python 3.11+  |  **Testing:** pytest


## Problem statement

Many accounts are compromised because people choose short, predictable, or reused passwords. Users rarely get clear feedback about *why* a password is weak. This project gives immediate, local, explainable feedback without sending the password anywhere.

## Objectives

- Evaluate a password against ten transparent security rules.
- Produce a 0-100 heuristic score and one of five strength levels.
- Give suggestions only for rules the password actually fails.
- Never display, store, log, or transmit the entered password.
- Demonstrate input validation, secure input handling, modular design, and automated testing.

## Main features

- Interactive menu: check a password, read a security guide, view project info, exit.
- Hidden password entry with `getpass`.
- Ten rules: length, uppercase, lowercase, digits, special characters, edge whitespace, repeated characters, sequences, common passwords (local list, including simple "leet" variants), predictable patterns (keyboard runs, repeated blocks, word + year).
- Transparent scoring with a printed score breakdown.
- Dynamic warnings and suggestions.
- Optional ANSI colors (automatically disabled if unsupported or if `NO_COLOR` is set).
- Works offline; runtime uses only the Python standard library.

## Technologies used

| Technology | Purpose |
|---|---|
| Python 3.11+ | Application language |
| `getpass` | Hidden password input |
| `re`, `string`, `itertools`, `dataclasses` | Pattern matching, character handling, structured results |
| `pytest` (development only) | Automated tests |
| `unittest.mock` | Mocking hidden input and menu input in tests |
| Git / GitHub | Version control and teamwork |


## Folder structure

```text
password-strength-checker/
├── main.py                  
├── core/
│   ├── analyzer.py          
│   ├── scorer.py           
│   ├── common_passwords.py  
│   └── suggestions.py       
├── utils/
│   ├── validators.py        
│   └── terminal.py          
├── tests/                   
├── docs/                    
├── pytest.ini
├── requirements.txt
├── .gitignore
└── LICENSE
```

## Installation

Requires **Python 3.11 or newer**. The application itself needs no third-party packages; `pytest` is only needed to run tests.

```bash

python -m venv venv


#    Windows (Command Prompt / PowerShell):
venv\Scripts\activate

source venv/bin/activate


pip install -r requirements.txt
```

(On some Linux/macOS systems the command is `python3` instead of `python`.)

## How to run

```bash
python main.py
```

## How to run tests

```bash
pytest -v
```

## Example terminal workflow

1. Run `python main.py`, choose **1**.
2. Type a password (nothing appears on screen) and press Enter.
3. Read the report, then answer `y` to check another password or `n` to return to the menu.

Real output (abridged) for the password `Summer2024`:

```text
====================================================
                  ANALYSIS RESULTS
====================================================

Password Strength: VERY WEAK

Strength Score: 0/100  [--------------------]
...
----------------------------------------------------
SECURITY WARNINGS
----------------------------------------------------
- Length is 10 characters; at least 12 are recommended.
- No special characters found.
- Matches or closely resembles a very common password.
- Predictable pattern detected: word followed by a year.
```

The full report also lists every rule with PASS/FAIL, a score breakdown, and suggestions. Complete sample sessions are in [docs/test-cases.md](docs/test-cases.md).

## Scoring (summary)

| Component | Points |
|---|---|
| Length: 2.5 per character, up to 20 characters | max 50 |
| Diversity: 7.5 per category (upper, lower, digit, special) | max 30 |
| Uniqueness: 20 x (distinct characters / length) | max 20 |
| Penalties: common -50; sequence -15; repeats -15; predictable pattern -15 | |
| Caps: under 8 chars -> max 24; under 10 chars -> max 49; common -> max 20 | |

| Score | Strength |
|---|---|
| 0-24 | Very Weak |
| 25-49 | Weak |
| 50-69 | Medium |
| 70-84 | Strong |
| 85-100 | Very Strong |

## Security and privacy considerations

- Hidden input via `getpass`; the password is never printed, logged, written to a file, or sent over a network.
- Analysis results contain only counts and rule outcomes, never the password text.
- Error messages never include the password; unexpected errors show a generic message.
- Input is validated (empty, over 128 characters, null characters, invalid menu entries).
- Python cannot reliably erase strings from memory; the program only avoids keeping references longer than needed.
- If the program is run without a real terminal (for example, piped input), `getpass` may fall back to visible input and Python prints a warning.

## Limitations

- The score is a heuristic, not a formal security measurement, and does not guarantee safety.
- The common-password list is illustrative and small, not exhaustive.
- Dictionary words beyond that list, names, and personal information are not detected.
- Caseless scripts (for example Chinese characters) count toward length and uniqueness but not toward the four character categories.
- Passwords longer than 128 characters are rejected.



