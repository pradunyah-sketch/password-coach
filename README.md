# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 (Password Strength Checker)

![The tool running in a terminal](screenshot.png)

![All 15 checks passing](checks.png)

## What it does

- Checks a password policy: length, the four kinds of character, and no user name inside
- Shows the simple character-set estimate next to a realistic one
- Finds common words (even with @ for a), sequences, repeats, keyboard rows, years and breached passwords
- Works out the cheapest way to guess the whole password, in bits and in time
- Rates it Weak, Moderate, Strong or Exceptional, with advice that never repeats the password
- Rates a whole practice file at once and saves the results without passwords

## How strength is scored

The tool looks for patterns and finds the cheapest way to guess the whole password, measured in bits. Below 40 bits is Weak, 40 to 59 is Moderate, 60 to 79 is Strong, and 80 or more is Exceptional. A password on the breach list is always Weak.

## Run it

1. Install Python 3.10 or newer.
2. Rate a password: `python coach.py` (nothing shows as you type).
3. Rate the practice passwords: `python coach.py --file data/practice-passwords.csv`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` passes all 15 checks.
- By hand, I tested two made-up passwords. `Tiger@2020` was rated Weak (19 bits) and `lamp orbit velvet canoe` Exceptional (99 bits).

## Use it responsibly

Test only your own passwords and the practice files. The tool never prints, saves or sends a password, and the practice lists in data/ are made up.

## What this project taught me

While working on this project, I learned that adding symbols and numbers doesn't always make a password strong. Even a password that looks complicated can be easy to guess if it contains common words. I also learned how to work with Python and understood more about how password strength is checked. The most challenging part for me was setting up the project and placing the code correctly. In the future, I would like to improve it by adding a larger word list to make the password strength estimates more accurate.
