"""Verifier uniqueness, loss without restart and the resolved reference deviation."""
import copy
import unittest
from unittest.mock import patch

import evidence as ev
import commit_pilot as pilot


def writeback():
    trials = {f"{peer}-close-{close}": {"outcomes": [o, o]}
              for close in ("false", "true")
              for peer, o in (("candidate", "Error(5)"), ("linux", "SameVerifier"))}
    return {"verdicts": {"candidate": "PASS", "linux": "FAILED"}, "trials": trials,
            "captures": {"linux_delayed_writeback-capture/linux-close-true/a.wire": "x"},
            "controls": ["fenced WRITE", "COMMIT status"], "server": "s"}


class Deviation(unittest.TestCase):
    def test_resolved_only_with_all_three_conditions(self):
        result = writeback()
        self.assertIn("Reference deviates; RFC decides", pilot.resolved_deviation(result))
        self.assertIn("§18.3.3", pilot.resolved_deviation(result))
        self.assertEqual(ev.writeback_reference(result, "linux_delayed_writeback"), [ev.WRITEBACK_RESOLVED])
        # (b) no recorded Linux capture, or Linux outcomes differ
        bad = copy.deepcopy(result)
        bad["captures"] = {"live_delayed_writeback-capture/candidate-close-true/a.wire": "x"}
        self.assertIsNone(pilot.resolved_deviation(bad))
        bad = copy.deepcopy(result)
        bad["trials"]["linux-close-true"]["outcomes"] = ["Error(5)", "Error(5)"]
        self.assertIsNone(pilot.resolved_deviation(bad))
        # (a) GlideNFS failing, or any non-IO outcome, never resolves
        for change in ({"candidate": "FAILED"}, {"candidate": None}):
            bad = copy.deepcopy(result)
            bad["verdicts"].update(change)
            self.assertIsNone(pilot.resolved_deviation(bad))
        bad = copy.deepcopy(result)
        bad["trials"]["candidate-close-false"]["outcomes"] = ["Error(5)", "SameVerifier"]
        self.assertIsNone(pilot.resolved_deviation(bad))
        # (c) no citation, or a wrong one
        for sections in ((), ("18.3.3",), ("18.3.3", "18.3.4")):
            table = {"linux_delayed_writeback": {"sections": sections, "observed": ["SameVerifier"] * 4}}
            self.assertIsNone(pilot.resolved_deviation(result, table=table))
        self.assertIsNone(pilot.resolved_deviation(result, table={}))
        # An open Linux failure stays the open FAILED line
        bad = copy.deepcopy(result)
        bad["captures"] = {}
        self.assertEqual(ev.writeback_reference(bad, "linux_delayed_writeback"), [ev.WRITEBACK_FAILURE])


class Decisions(unittest.TestCase):
    def data(self):
        return dict(commit_offsets=[1270984, 1124102, 1268772], verus={"functions": [ev.UNIQUE_LEMMA]},
                    restart={"verifiers": ["01" * 8, "02" * 8, "03" * 8]}, writeback=writeback_candidate(),
                    tests={ev.WRITEBACK_SUITE + " fixture::writeback::live_delayed_writeback": "PASS"},
                    files={"server": "s"})

    def test_unique_needs_lemma_test_and_distinct_starts(self):
        data, passed = self.data(), {ev.UNIQUE_TEST: "PASS"}
        self.assertIn("n^2/2^65", ev.unique_decision(None, "run", data, passed))
        for bad in ({ev.UNIQUE_TEST: "FAILED"}, {}):
            with self.assertRaises(ValueError):
                ev.unique_decision(None, "run", data, bad)
        with patch.dict(data["verus"], functions=[]), self.assertRaises(ValueError):
            ev.unique_decision(None, "run", data, passed)
        with patch.dict(data["restart"], verifiers=["01" * 8, "01" * 8, "03" * 8]), self.assertRaises(ValueError):
            ev.unique_decision(None, "run", data, passed)

    def test_loss_needs_fenced_regression_and_the_recorded_trial(self):
        data, passed = self.data(), {ev.FENCED_TEST: "PASS"}
        self.assertIn("fenced", ev.loss_decision(None, "run", data, passed))
        with self.assertRaises(ValueError):
            ev.loss_decision(None, "run", data, {})
        with patch.dict(data["tests"], {k: "FAILED" for k in data["tests"]}), self.assertRaises(ValueError):
            ev.loss_decision(None, "run", data, passed)
        with patch.dict(data["writeback"]["verdicts"], candidate="FAILED"), self.assertRaises(ValueError):
            ev.loss_decision(None, "run", data, passed)
        with patch.dict(data["files"], server="other"), self.assertRaises(ValueError):
            ev.loss_decision(None, "run", data, passed)


def writeback_candidate():
    return writeback()


if __name__ == "__main__":
    unittest.main()
