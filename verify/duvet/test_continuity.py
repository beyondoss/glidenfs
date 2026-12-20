"""One rule, separate decisions for continuity and uniqueness."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import evidence as ev
from commit_pilot import render


class Continuity(unittest.TestCase):
    def test_replies_across_files_sessions_and_profiles(self):
        pair = ("rfc8881.txt\t1270984\tMUST\tCITATION crates/glidenfs/src/volume.rs:18, "
                "TEST crates/glidenfs/src/volume/writeback/tests.rs:3, TEST crates/verify/src/wire.rs:2\n")
        profiles = ("conformance/linux", "conformance/candidate",
                    "live_ext4_operations-capture/linux", "live_ext4_operations-capture/candidate")
        controls = ["stable WRITE verifier", "stable WRITE result", "single instance verifier",
                    "verifier result counts", "reconnect fresh WRITE verifier", "reconnect fresh COMMIT verifier"]
        totals = {name: {"writer": {"WRITE": 54, "COMMIT": 35}, "observer": {"WRITE": 0, "COMMIT": 12}}
                  for name in profiles}
        commit = dict(controls=controls, verifier_totals=totals)
        cases = ("one_write_verifier_across_clients_files_and_stability_levels",
                 "fresh_volume_draws_a_new_write_verifier_without_data_loss")
        passed = {"glidenfs volume::writeback::tests::" + name: "PASS" for name in cases}
        data = dict(commit_offsets=[1270984], commit=commit, tests={ev.LIVE + "operations": "PASS"},
                    verus=dict(functions=["commit::append_verifier"]))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            links = root / "links.tsv"

            def decide():
                return ev.continuity_decision(root / "report.json", "run", data, passed)

            for bad in ("", pair*2, pair.replace("volume.rs", "other.rs"),
                        pair.replace("wire.rs", "other.rs"), pair.replace("MUST", "MAY")):
                links.write_text(bad)
                with self.assertRaises(ValueError):
                    decide()
            links.write_text(pair)
            result = decide()
            for path in ("run/tests.xml", "run/proof.json", "run/commit.json"):
                self.assertIn(path, result)
            text = render({"continuous": "one instance", "unique": "samples"}, verified={"continuous": result})
            rows = [line for line in text.splitlines() if "1270984" in line]
            self.assertEqual(len(rows), 2)
            self.assertIn("Verified for this build", rows[0])
            self.assertNotIn("Verified for this build", rows[1])
            for roster in (passed, data["tests"]):
                for name in roster:
                    for status in ("FAILED", "TIMEOUT", "IGNORED", "BLOCKED", None):
                        with patch.dict(roster, {name: status}), self.assertRaises(ValueError):
                            decide()
            for name, streams in totals.items():
                with patch.dict(totals), self.assertRaises(ValueError):
                    del totals[name]
                    decide()
                for counts in streams.values():
                    for op, n in counts.items():
                        for value in (n+1, n-1, False):
                            with patch.dict(counts, {op: value}), self.assertRaises(ValueError):
                                decide()
            for reason in controls:
                with patch.dict(commit, controls=[c for c in controls if c != reason]), self.assertRaises(ValueError):
                    decide()
            with patch.dict(data["verus"], functions=[]), self.assertRaises(ValueError):
                decide()
