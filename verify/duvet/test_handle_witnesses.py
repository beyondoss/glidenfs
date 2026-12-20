"""CURRENT_FH evidence for both peers, including controls and duplicates."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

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

    def test_handle_verdict_requires_caller_profiles_and_source(self):
        caller = "glidenfs volume::writeback::tests::successful_commit_preserves_current_and_saved_handles"
        live = evidence.LIVE + "operations"
        passed = {caller: "PASS"}
        data = dict(commit_offsets=[1124770], tests={live: "PASS"}, commit={"handles": witnesses()})
        with TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.parent / "links.tsv"
            pair = ("rfc8881.txt\t1124770\tAUTO\tCITATION crates/glidenfs/src/volume/writeback.rs:18, "
                    "TEST crates/verify/src/wire/conformance/commit.rs:2\n")
            links.write_text(pair)

            def decide():
                return evidence.handle_decision(report, "run", data, passed)

            self.assertEqual(evidence.handle_witnesses(witnesses()), 84)
            facts = {"handle": "observed GETFH"}
            self.assertNotIn("Verified for this build", render(facts))
            verdict = decide()
            text = render(facts, verified={"handle": verdict})
            line, = [line for line in text.splitlines() if "Verified for this build" in line]
            self.assertIn("1124770", line)
            self.assertIn("84 originals and 84 duplicates", line)
            self.assertIn("COMMIT pilot · open", text)
            for path in ("run/tests.xml", "run/commit.json", "volume/writeback.rs", "84 originals"):
                self.assertIn(path, verdict)
            for results, name in ((passed, caller), (data["tests"], live)):
                for status in ("FAILED", "IGNORED", "TIMEOUT", None):
                    with patch.dict(results, {name: status}), self.assertRaises(ValueError):
                        decide()
            with patch.dict(data, commit_offsets=[]), self.assertRaises(ValueError):
                decide()
            with patch.dict(data["commit"], handles={}), self.assertRaises(ValueError):
                decide()
            for bad in ("", pair + pair, pair.replace("writeback", "wrong"), pair.replace("1124770", "1123092")):
                links.write_text(bad)
                with self.assertRaises(ValueError):
                    decide()

    def test_stateid_verdict_needs_both_profiles_retirement_and_the_current_argument(self):
        states = {k: {"close": "invalid", "retired": [10025] * 4} for k in witnesses()}
        live = evidence.LIVE + "operations"
        passed = {evidence.HANDLE_TEST: "PASS"}
        data = dict(commit_offsets=[1086830], tests={live: "PASS"},
                    commit=dict(stateids=states, controls=["current CLOSE stateid"]))
        with TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.parent / "links.tsv"
            pair = ("rfc8881.txt\t1086830\tAUTO\tCITATION crates/glidenfs/src/volume/writeback.rs:18, "
                    "TEST crates/verify/src/wire/conformance/commit.rs:2\n")
            links.write_text(pair)

            def decide():
                return evidence.stateid_decision(report, "run", data, passed)

            verdict = decide()
            self.assertIn("run/tests.xml", verdict)
            self.assertIn("run/commit.json", verdict)
            for name, row in states.items():
                with patch.dict(states), self.assertRaises(ValueError):
                    del states[name]
                    decide()
                for change in (dict(retired=[0, 10025, 10025, 10025]), dict(close="other")):
                    with patch.dict(row, change), self.assertRaises(ValueError):
                        decide()
            with patch.dict(data["commit"], controls=[]), self.assertRaises(ValueError):
                decide()
            for roster, key in ((passed, evidence.HANDLE_TEST), (data["tests"], live)):
                for status in (None, "IGNORED", "FAILED", "TIMEOUT", "BLOCKED"):
                    with patch.dict(roster, {key: status}), self.assertRaises(ValueError):
                        decide()
            for bad in ("", pair + pair, pair.replace("1086830", "1124770")):
                links.write_text(bad)
                with self.assertRaises(ValueError):
                    decide()
