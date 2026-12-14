# Password Strength Checker

A command-line password security application written in Python.
It measures password strength, shows which security rules pass or fail, and provides improvement suggestions.

## Features

- Hidden password entry using `getpass`
- 0-100 strength score and 5 levels: Very Weak, Weak, Medium, Strong, Very Strong
- 10 security rules:
  length, uppercase letters, lowercase letters, digits, special characters, whitespace,
  repeated characters, sequential characters, common passwords, and predictable patterns
- Warnings and suggestions generated only for failed rules
- Local common-password and basic leet-variant checks
- Optional terminal colors with `NO_COLOR` support
- Optional hashing demonstration (PBKDF2-HMAC-SHA256) offered after the strength report, on the same password
- Password text is not displayed, stored in a file, or sent over the network
- Input validation for passwords up to 128 characters
- Empty and whitespace-only input produce the same validation error. Spaces inside a passphrase count toward its length.

## Menu

1. Check password strength and run hashing demo
   (after the report, the program asks "Run the hashing demo on this password? (y/n)";
   `y` shows salt, PBKDF2, and plain SHA-256 differences for the same password)
   Enter the password once. After displaying the strength report, the program asks whether to run the hashing demonstration. Enter `y` to run it on the same password or `n` to skip it. The program then asks whether to check another password.
2. Show the password security guide
3. Show project information
4. Exit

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

### Additional PowerShell commands

To run the application from the project folder, use `python main.py`. The application uses the Python standard library. The dependency in `requirements.txt` is used for automated testing.

You can also install the test dependency and run pytest with the virtual environment's Python directly:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m pytest -v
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
- Passwords of 10 or 11 characters are capped at 69 points (Medium)
- Passwords identified as common are capped at 20 points.

The final score determines the rating.

| Score | Rating |
| --- | --- |
| 0–24 | Very Weak |
| 25–49 | Weak |
| 50–69 | Medium |
| 70–84 | Strong |
| 85–100 | Very Strong |

A password must be at least 12 characters long to qualify for Strong or Very Strong. The final score still depends on the other checks and applicable penalties and caps.

The score is a heuristic estimate, not a guarantee of real-world password security.

## Hashing

The hash demonstration uses PBKDF2-HMAC-SHA256 with 600,000 iterations.
It uses `secrets` to generate salts and `hmac.compare_digest` for secure comparison.
The demonstration generates its salts with `secrets`. The separate password verification helper uses `hmac.compare_digest` to compare derived values.
Plain SHA-256 is shown only for comparison because it is unsalted and should not be used alone for production password storage.

## Privacy and Limitations

- The application analyzes and hashes passwords locally
- Result objects do not contain the original password text
- The common-password list is illustrative and limited
- Names, personal information, and every dictionary word may not be detected
- The project does not include a permanent account system or real user database
