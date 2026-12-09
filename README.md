# Password Strength Checker

A command-line password security application written in Python.
It measures password strength, shows which security rules pass or fail, and provides improvement suggestions.

> **AI disclosure:** This README and parts of the project development process were created with the help of AI-powered tools.
> Code and README content should be run and verified as part of the project workflow.

## Features

- Hidden password entry using `getpass`
- 0-100 strength score and 5 levels: Very Weak, Weak, Medium, Strong, Very Strong
- 10 security rules:
  length, uppercase letters, lowercase letters, digits, special characters, whitespace,
  repeated characters, sequential characters, common passwords, and predictable patterns
- Warnings and suggestions generated only for failed rules
- Local common-password and basic leet-variant checks
- Optional terminal colors with `NO_COLOR` support
- Interactive hashing demonstration using PBKDF2-HMAC-SHA256
- Password text is not displayed, stored in a file, or sent over the network
- Input validation for passwords up to 128 characters

## Menu

1. Check password strength
2. Show the password security guide
3. Show project information
4. Demonstrate salt, PBKDF2, and plain SHA-256 differences
5. Exit

## Installation and Usage

Python 3.11 or later is required.

```powershell
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
python main.py
```

Run tests with:

```powershell
pytest -v
```

## Project Structure

```text
main.py
core/
  analyzer.py         
  scorer.py            
  suggestions.py       
  common_passwords.py  
  hasher.py            
  hash_demo.py         
utils
  terminal.py          
  validators.py        
tests/
  pytest test files
requirements.txt
pytest.ini
LICENSE
```

## Scoring

- Length: 2.5 points per character, up to 50 points
- Diversity: 7.5 points for each of uppercase, lowercase, digit, and special character categories, up to 30 points
- Unique characters: up to 20 points
- Penalties for common passwords, sequences, repeated characters, and predictable patterns
- Passwords shorter than 8 characters are capped at 24 points
- Passwords shorter than 10 characters are capped at 49 points

The score is a heuristic estimate, not a guarantee of real-world password security.

## Hashing

The hash demonstration uses PBKDF2-HMAC-SHA256 with 600,000 iterations.
It uses `secrets` to generate salts and `hmac.compare_digest` for secure comparison.
Plain SHA-256 is shown only for comparison because it is unsalted and should not be used alone for production password storage.

## Privacy and Limitations

- The application analyzes and hashes passwords locally
- Result objects do not contain the original password text
- The common-password list is illustrative and limited
- Names, personal information, and every dictionary word may not be detected
- The project does not include a permanent account system or real user database
