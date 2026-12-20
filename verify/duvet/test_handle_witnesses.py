"""CURRENT_FH evidence for both peers, including controls and duplicates."""
import unittest

import evidence
from commit_pilot import render


def witnesses():
    bounds = [[37, 601], [4097, 0], [0, 0]]
    edges = [[2**64 - 2, 1], [2**64 - 2, 0], [0, 2**32 - 1], [2**64 - 1, 2**32 - 1]]
    pairs = {"writer": [n for pair in bounds + edges for n in [["data", *pair]] * 2],
             "observer": [n for pair in bounds for n in [["item", 0, 0]] * 2 + [["data", *pair]] * 2],
             "saved": ["data"] * 2 + ["item"] * 2 + ["d000"] * 4,
             "duplicate_rejected": True,
             "current": ["item", "item", "data", "data", "data", "data", "item", "item"],
             "restored": ["data"] * 4 + ["item"] * 4}
    roster = {p + "/" + peer: pairs for p in ("conformance", "live_ext4_operations-capture")
              for peer in ("candidate", "linux")}
    return roster


class HandleWitnesses(unittest.TestCase):
    def test_named_wire_pairs_require_all_four_profiles(self):
        roster = witnesses()
        pairs = roster["conformance/candidate"]
        evidence.handle_witnesses(roster)
        for folder in roster:
            with self.assertRaises(ValueError):
                evidence.handle_witnesses({k: v for k, v in roster.items() if k != folder})
            for case in pairs:
                changes = [False, 1] if case == "duplicate_rejected" else [
                    pairs[case][1:], ["directory"] + pairs[case][1:]]
                for bad in changes:
                    with self.assertRaises(ValueError):
                        evidence.handle_witnesses({**roster, folder: {**pairs, case: bad}})

    def test_only_checked_witnesses_report_a_wire_pass(self):
        self.assertNotIn("Wire checks passed", render())
        facts = {"handle": "observed GETFH"}
        self.assertNotIn("Wire checks passed", render(facts))
        facts["handle_pairs"] = evidence.handle_witnesses(witnesses())
        text = render(facts)
        self.assertEqual(text.count("Wire checks passed"), 1)
        line, = [line for line in text.splitlines() if "Wire checks passed" in line]
        self.assertIn("1124770", line)
        self.assertIn("84 originals and 84 duplicates", line)
        self.assertIn("COMMIT pilot · open", text)
        self.assertNotIn("independent review", text)
