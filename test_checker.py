import unittest

from checker import assess, combinations, entropy_bits, longest_repeat, pool_size, sets_used


class TestChecker(unittest.TestCase):
    def test_sets_used(self):
        self.assertEqual(sets_used("password"), ["lowercase"])
        self.assertEqual(sets_used("aB3!"), ["lowercase", "uppercase", "digits", "symbols"])

    def test_pool_size(self):
        self.assertEqual(pool_size("abc"), 26)
        self.assertEqual(pool_size("ps.."), 59)
        self.assertEqual(pool_size("P4$sw0Rd"), 95)

    def test_combinations_match_lecture_examples(self):
        self.assertEqual(combinations("P4$sw0Rd_H@Ck!N9"), 95 ** 16)
        self.assertEqual(combinations("Pas.............."), 85 ** 17)

    def test_entropy_bits(self):
        self.assertEqual(entropy_bits(""), 0.0)
        self.assertAlmostEqual(entropy_bits("P4$sw0Rd_H@Ck!N9"), 105.1, places=1)

    def test_longest_repeat(self):
        self.assertEqual(longest_repeat(""), 0)
        self.assertEqual(longest_repeat("abc"), 1)
        self.assertEqual(longest_repeat("aaab...."), 4)

    def test_common_password_is_very_weak(self):
        rating, _, _ = assess("password")
        self.assertEqual(rating, "Very weak")

    def test_leetspeak_is_caught(self):
        rating, _, reasons = assess("P4$sw0Rd_H@Ck!N9")
        self.assertEqual(rating, "Weak")
        self.assertTrue(any("leetspeak" in r for r in reasons))

    def test_strong_random_password(self):
        rating, _, _ = assess("vK9#qT2!mZ7&xR4p")
        self.assertEqual(rating, "Strong")


if __name__ == "__main__":
    unittest.main()
