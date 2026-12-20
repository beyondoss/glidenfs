"""Bound storage death by observing the child exit after an acknowledged reply."""
import unittest
from commit_range import cut_timing


class CutTiming(unittest.TestCase):
    def test_request_is_not_death(self):
        line = ("captured_to_validated_ns=681 validated_to_cut_request_ns=4321 "
                "captured_to_death_observed_ns=25000000")
        self.assertEqual(cut_timing(line), dict(captured_to_validated_ns=681,
            validated_to_cut_request_ns=4321, captured_to_death_observed_ns=25000000))
        for broken in (line.split()[1], line[:-1] + "x", line.replace("681", "-1"),
                       line.replace("4321", "0"), line.replace("25000000", "5001"),
                       line.replace("681", "0"), line + " " + line):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, "cut timing"):
                cut_timing(broken)
