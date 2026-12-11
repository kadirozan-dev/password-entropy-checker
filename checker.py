import getpass
import math
import string
import sys

# The four character sets from the lecture, and how many characters each has
CHARACTER_SETS = {
    "lowercase": (string.ascii_lowercase, 26),
    "uppercase": (string.ascii_uppercase, 26),
    "digits": (string.digits, 10),
    "symbols": (string.punctuation + " ", 33),
}


def sets_used(password):
    """Return the names of the character sets that appear in the password."""
    used = []
    for name, (characters, size) in CHARACTER_SETS.items():
        if any(ch in characters for ch in password):
            used.append(name)
    return used


def pool_size(password):
    """Add up the sizes of every character set the password uses."""
    return sum(CHARACTER_SETS[name][1] for name in sets_used(password))


def combinations(password):
    """Number of possible passwords an attacker would have to try: pool ^ length."""
    return pool_size(password) ** len(password)


def entropy_bits(password):
    """The same idea in bits: length x log2(pool). Each extra bit doubles the guesses."""
    pool = pool_size(password)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


# A few of the most common leaked passwords. Real tools use lists with millions.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "qwerty", "abc123",
    "111111", "letmein", "iloveyou", "admin", "welcome", "monkey",
    "football", "dragon", "password1", "qwerty123",
}

# (minimum bits, rating): checked from the top down
RATINGS = [
    (128, "Very strong"),
    (60, "Strong"),
    (36, "Reasonable"),
    (28, "Weak"),
    (0, "Very weak"),
]


def rating_for(bits):
    for minimum, label in RATINGS:
        if bits >= minimum:
            return label
    return "Very weak"


def longest_repeat(password):
    """Length of the longest run of the same character, e.g. 'aaab' gives 3."""
    longest = current = 1 if password else 0
    for previous, ch in zip(password, password[1:]):
        current = current + 1 if ch == previous else 1
        longest = max(longest, current)
    return longest


# Common "leetspeak" swaps that rule-based cracking attacks (e.g. Hashcat rules) try
LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i",
                      "0": "o", "$": "s", "5": "s", "7": "t", "9": "g"})


def hidden_common_word(password):
    """Undo leetspeak and return a common password hidden inside, if any."""
    plain = password.lower().translate(LEET)
    for word in COMMON_PASSWORDS:
        if len(word) >= 5 and word.isalpha() and word in plain:
            return word
    return None


def assess(password):
    """Return (rating, bits, reasons): the reasons explain the score."""
    bits = entropy_bits(password)
    rating = rating_for(bits)
    reasons = []

    if password.lower() in COMMON_PASSWORDS:
        rating = "Very weak"
        reasons.append("It is one of the most common leaked passwords, so it is cracked instantly.")
    else:
        word = hidden_common_word(password)
        if word:
            rating = "Weak" if rating not in ("Very weak", "Weak") else rating
            reasons.append(f'It hides the common password "{word}" using letter swaps '
                           "(leetspeak). Rule-based attacks try these swaps automatically.")
    if len(password) < 12:
        reasons.append(f"It is only {len(password)} characters long. Aim for at least 12.")
    missing = [name for name in CHARACTER_SETS if name not in sets_used(password)]
    if missing:
        reasons.append("Add " + ", ".join(missing) + " to make the pool bigger.")
    if longest_repeat(password) >= 4:
        rating = "Weak" if rating not in ("Very weak", "Weak") else rating
        reasons.append("It repeats the same character 4+ times in a row, so the entropy "
                       "score overrates it: crackers try patterns like this early.")
    if not reasons:
        reasons.append("Long, uses every character set and has no obvious patterns.")
    return rating, bits, reasons


def report(password, show=True):
    rating, bits, reasons = assess(password)
    label = password if show else "Your password"
    print(f"\n{label}: {rating} ({bits:.1f} bits, {combinations(password):.2e} combinations)")
    for reason in reasons:
        print("  -", reason)


def main():
    # Passwords given on the command line are checked and shown;
    # otherwise ask interactively, hiding what is typed.
    if len(sys.argv) > 1:
        for password in sys.argv[1:]:
            report(password)
        return
    print("Password Entropy Checker: press Enter on an empty line to quit.")
    while True:
        password = getpass.getpass("\nPassword to check (hidden): ")
        if not password:
            break
        report(password, show=False)


if __name__ == "__main__":
    main()

