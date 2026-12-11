# Password Entropy Checker

A command-line tool that rates how strong a password is and **explains why**, instead of just giving a score.

It calculates password entropy from the character sets used and the length, and then checks for the weaknesses that the maths alone misses: common leaked passwords, repeated characters and **leetspeak** swaps such as `P4$sw0rd`, which rule-based cracking attacks try automatically.

## Example

```
$ python3 checker.py 'P4$sw0Rd_H@Ck!N9' 'Summer2024'

P4$sw0Rd_H@Ck!N9: Weak (105.1 bits, 4.40e+31 combinations)
  - It hides the common password "password" using letter swaps (leetspeak). Rule-based attacks try these swaps automatically.

Summer2024: Reasonable (59.5 bits, 8.39e+17 combinations)
  - It is only 10 characters long. Aim for at least 12.
  - Add symbols to make the pool bigger.
```

## How it works

1. **Character pool:** it works out which sets the password uses: lowercase (26), uppercase (26), digits (10) and symbols (33), 95 in total.
2. **Entropy:** the number of possible combinations is `pool ^ length`. In bits that is `length × log2(pool)`, and every extra bit doubles the number of guesses an attacker needs.
3. **Rating:** 128+ bits very strong · 60+ strong · 36+ reasonable · 28+ weak · below that very weak.
4. **Reality checks:** the entropy formula assumes every character is random, so the tool lowers the rating when the password:
   - is on a list of common leaked passwords
   - repeats the same character 4 or more times in a row
   - hides a common password behind leetspeak swaps (4→a, $→s, 0→o, …)

## Usage

Needs Python 3. There are no extra packages to install.

```bash
# Check passwords given on the command line (use single quotes)
python3 checker.py 'MyPassword123'

# Interactive mode: what you type is hidden, like a login prompt
python3 checker.py

# Run the tests
python3 -m unittest -v
```

Nothing is saved or sent anywhere: every check runs locally.

## What I learned

- **The entropy formula overrates predictable passwords.** `ps................` scores ~106 bits but is just two letters and a row of dots, which is why the extra pattern checks are needed.
- While testing against known examples I found that 59¹⁸ is **7.50 × 10³¹**, not the 7.63 × 10³¹ I had in my notes. Testing against worked examples catches mistakes on both sides.
- Real attackers don't brute-force blindly. They use word lists and rules first, so a strong password has to be **long and unpredictable**, not just mixed-character.

## Possible improvements

- Check against a large breached-password list (e.g. the Have I Been Pwned k-anonymity API)
- Detect keyboard patterns like `qwerty` and `asdf`, and dates
- A simple GUI
