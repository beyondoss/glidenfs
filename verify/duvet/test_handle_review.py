"""Review a single COMMIT rule only after observation readback."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

import evidence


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


class HandleReview(unittest.TestCase):
    def test_missing_wrong_or_incomplete_review(self):
        with TemporaryDirectory() as name:
            d = Path(name)
            record = d / "results.json"
            record.write_text("original build")
            path = d / "commit-review.json"
            self.assertFalse(evidence.handle_review(d, evidence.digest(record)))
            review = {"results_sha256": evidence.digest(record), "run": d.name,
                      "reviewer": "independent reader", "rule": "1124770",
                      "decision": "pass", "dispatch": "checked op 5 and GETFH",
                      "implementation": "checked shared borrow and immutable identity",
                      "wire": "compared both peers, transports and GETFH controls"}

            def attach(value):
                path.write_text(json.dumps(value))
                (d / "commit-review.sha256").write_text(evidence.digest(path) + "\n")
            path.write_text(json.dumps(review))
            with self.assertRaises(ValueError):
                evidence.handle_review(d, evidence.digest(record))
            attach(review)
            self.assertEqual(evidence.handle_review(d, evidence.digest(record))["reviewer"], "independent reader")
            attach(dict(review, decision="open"))
            self.assertEqual(evidence.handle_review(d, evidence.digest(record))["decision"], "open")
            for key in review:
                attach({k: v for k, v in review.items() if k != key})
                with self.assertRaises(ValueError):
                    evidence.handle_review(d, evidence.digest(record))
            for change in (dict(rule="1123314"), dict(run="another"), dict(implementation=" "),
                           dict(wire=False), dict(decision="skip"), dict(reviewer=""), dict(extra=True)):
                attach({**review, **change})
                with self.assertRaises(ValueError):
                    evidence.handle_review(d, evidence.digest(record))
            attach(review)
            path.write_text(json.dumps({**review, "reviewer": "substitute"}))
            with self.assertRaises(ValueError):
                evidence.handle_review(d, evidence.digest(record))
            attach(review)
            path.write_text('{"decision":"open",' + json.dumps(review)[1:])
            (d / "commit-review.sha256").write_text(evidence.digest(path) + "\n")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                evidence.handle_review(d, evidence.digest(record))
            attach(review)
            record.write_text("new build")
            with self.assertRaises(ValueError):
                evidence.handle_review(d, evidence.digest(record))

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

    def test_render_only_with_observation_and_review(self):
        from commit_pilot import render
        reviewed = {"handle_review": ("pass", "report")}
        for facts in ({}, {"handle": "case"}, reviewed,
                      {"handle": "case", "handle_review": ("open", "report")}):
            self.assertNotIn("Reviewed pass", render(facts))
        text = render({**reviewed, "handle": "case"})
        self.assertEqual(text.count("Reviewed pass"), 1)
        line, = [line for line in text.splitlines() if "Reviewed pass" in line]
        self.assertIn("1124770", line)
        self.assertIn("COMMIT pilot · open", text)
