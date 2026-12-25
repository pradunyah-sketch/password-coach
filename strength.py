"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,          # characters
    'need_lower': True,        # a to z
    'need_upper': True,        # A to Z
    'need_digit': True,        # 0 to 9
    'need_symbol': True,       # anything else, such as ! # @ or a space
    'passphrase_length': 20,   # a password this long does not need the four kinds above
}

# Guesses a second: offline is about one graphics card against a fast hash such as MD5; online is a login
# form that locks the account for 15 minutes after 5 wrong tries (20 tries an hour).
RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    """One part of a password and how many guesses that part costs an attacker."""
    start: int                 # index of its first character
    end: int                   # index just after its last character, as in password[start:end]
    kind: str                  # word, sequence, repeat, keyboard, year, breached or brute force
    guesses: float
    detail: str = ''           # for example 'swapped' when a word had look-alike symbols in it


@dataclass
class Report:
    """What analyse() found. It never keeps the password itself."""
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------ practice files (done)
def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def load_ranked(path: Path) -> dict[str, int]:
    """{entry: rank}: the first line is rank 1, the most likely guess."""
    ranked: dict[str, int] = {}
    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)
    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    """The kind of one character and how many characters that kind has."""
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100        # letters and signs beyond plain ASCII, such as é or ₹


# ------------------------------------------------------------------------------ TODO 1: the policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    """Every rule the password breaks, as advice a person can act on. An empty list means it meets the
    policy. A password of policy['passphrase_length'] characters or more skips the four kinds."""
    problems = []

    if len(password) < policy['min_length']:
        problems.append(f"Use at least {policy['min_length']} characters.")

    if len(password) < policy['passphrase_length']:
        kinds = {char_kind(ch)[0] for ch in password}
        if policy['need_lower'] and 'lower' not in kinds:
            problems.append("Add a lowercase letter.")
        if policy['need_upper'] and 'upper' not in kinds:
            problems.append("Add a capital letter.")
        if policy['need_digit'] and 'digit' not in kinds:
            problems.append("Add a digit.")
        if policy['need_symbol'] and not kinds & {'symbol', 'other'}:
            problems.append("Add a symbol.")

    if username and username.lower() in password.lower():
        problems.append("Do not put your user name in the password.")

    return problems


# ------------------------------------------------------------------------------ TODO 2: the naive estimate
def charset_bits(password: str) -> float:
    """length x log2(pool), based on the kinds of characters used."""
    if not password:
        return 0.0

    kinds = {char_kind(ch) for ch in password}
    pool = sum(size for name, size in kinds)
    return len(password) * math.log2(pool)


# ------------------------------------------------------------------------------ patterns (done)
LEET = {'4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
        '7': 't', '+': 't', '2': 'z'}
KEY_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./']


def _plain_forms(piece: str) -> list[str]:
    """piece in lowercase with look-alike symbols turned back into letters ('1' can be i or l)."""
    forms = ['']
    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]
    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)
    if upper == 0:
        return 1
    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2
    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    """Common words anywhere in the password, in any case, with look-alike symbols such as @ for a."""
    found = []
    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]
            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(ch.lower() not in 'abcdefghijklmnopqrstuvwxyz' for ch in piece)
                    guesses = words[form] * _case_variants(piece) * 2 ** min(swapped, 4)
                    found.append(Match(i, j, 'word', guesses, 'swapped' if swapped else ''))
                    break
    return found


def find_keyboard(password: str) -> list[Match]:
    """Four or more neighbouring keys from one row, either way: qwer, poiu, asdf, 7890."""
    found, low = [], password.lower()
    for i in range(len(low)):
        best = 0
        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i
                while j < len(low) and low[i:j + 1] in line:
                    j += 1
                best = max(best, j - i)
        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))
    return found


def find_repeats(password: str) -> list[Match]:
    """One character three or more times in a row: aaa, 1111, !!!."""
    found, i = [], 0
    while i < len(password):
        j = i
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            found.append(Match(i, j, 'repeat', char_kind(password[i])[1] * (j - i)))
        i = j
    return found


def find_years(password: str) -> list[Match]:
    """Four digits that read as a year from 1900 to 2039."""
    return [Match(i, i + 4, 'year', 140) for i in range(len(password) - 3)
            if password[i:i + 4].isdigit() and 1900 <= int(password[i:i + 4]) <= 2039]


# ------------------------------------------------------------------------------ TODO 3: sequences
def find_sequences(password: str) -> list[Match]:
    """Find runs of 3 or more characters going up or down by one."""
    found = []
    i = 0
    while i < len(password) - 1:
        kind = char_kind(password[i])[0]
        step = ord(password[i + 1]) - ord(password[i])
        j = i

        if kind in ('lower', 'upper', 'digit') and step in (1, -1):
            while (j + 1 < len(password)
                   and char_kind(password[j + 1])[0] == kind
                   and ord(password[j + 1]) - ord(password[j]) == step):
                j += 1

        length = j - i + 1
        if length >= 3:
            if password[i] in 'azAZ019':
                starts = 4
            elif kind == 'digit':
                starts = 10
            else:
                starts = 26
            guesses = starts * length
            if step == -1:
                guesses *= 2
            found.append(Match(i, j + 1, 'sequence', guesses))

        i = j if j > i else i + 1

    return found


def all_matches(password: str) -> list[Match]:
    found = find_words(password) + find_keyboard(password) + find_repeats(password) + find_years(password)
    found += find_sequences(password)
    if password in BREACHED:
        found.append(Match(0, len(password), 'breached', BREACHED[password]))
    return found


# ------------------------------------------------------------------------------ TODO 4: the cheapest cover
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    """Find the cheapest chain of parts that covers the whole password."""
    best = [(0.0, [])]

    for end in range(1, len(password) + 1):
        size = char_kind(password[end - 1])[1]
        bits, parts = best[end - 1]
        choice = (bits + math.log2(size),
                  parts + [Match(end - 1, end, 'brute force', size)])

        for m in matches:
            if m.end == end:
                bits, parts = best[m.start]
                total = bits + math.log2(m.guesses)
                if total < choice[0]:
                    choice = (total, parts + [m])

        best.append(choice)

    total_bits, chain = best[-1]

    joined = []
    for p in chain:
        if joined and p.kind == 'brute force' and joined[-1].kind == 'brute force':
            last = joined[-1]
            joined[-1] = Match(last.start, p.end, 'brute force', last.guesses * p.guesses)
        else:
            joined.append(p)

    return total_bits, joined


# ------------------------------------------------------------------------------ TODO 5: the strength class
def classify(bits: float, breached: bool = False) -> str:
    # a leaked password is always weak
    if breached:
        return 'Weak'
    for limit, name in CLASSES:
        if bits >= limit:
            return name
    return 'Weak'


# ------------------------------------------------------------------------------ TODO 6: advice
def advice(report: Report) -> list[str]:
    tips = []

    if report.breached:
        tips.append("This password is on a breach list. Don't use it anywhere.")

    missing = POLICY['min_length'] - report.length
    if missing > 0:
        tips.append(f"Make it longer: add {missing} more character(s).")

    # point out patterns only for weaker passwords
    if report.strength in ('Weak', 'Moderate'):
        kinds = {p.kind for p in report.parts}
        word_length = sum(p.end - p.start for p in report.parts if p.kind == 'word')

        if word_length * 2 >= report.length:
            tips.append("Don't build it around common words or names.")
        if any(p.detail == 'swapped' for p in report.parts):
            tips.append("Swapping letters for symbols doesn't fool attackers.")
        if 'sequence' in kinds:
            tips.append("Avoid runs like abc or 321.")
        if 'repeat' in kinds:
            tips.append("Avoid repeating one character.")
        if 'keyboard' in kinds:
            tips.append("Avoid keys that sit next to each other.")
        if 'year' in kinds:
            tips.append("Avoid years, especially ones linked to you.")

    if not tips:
        if report.strength in ('Strong', 'Exceptional'):
            tips.append("Looks good. Use it for one account only.")
        else:
            tips.append("Make it longer, for example with a few random words.")

    return tips[:4]


# ------------------------------------------------------------------------------ putting it together (done)
def time_to_guess(bits: float, rate: float) -> str:
    """How long trying 2**bits guesses takes at rate guesses a second, in plain words."""
    seconds = 2 ** min(bits, 200) / rate
    for size, unit in [(31_557_600 * 1e6, None), (31_557_600, 'year'), (86_400, 'day'), (3_600, 'hour'),
                       (60, 'minute'), (1, 'second')]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'
            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'
    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)
    report = Report(len(password), naive, bits, classify(bits, breached), breached,
                    check_policy(password, username), parts)
    report.advice = advice(report)
    return report
