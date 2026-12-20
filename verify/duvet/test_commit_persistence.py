"""Persistent-session error applicability requires source, grant, proof and observations."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev
import commit_pilot as pilot


class PersistentSession(unittest.TestCase):
    def test_deadsession_exclusion_is_limited_to_the_observed_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.with_name("links.tsv")
            source = ("rfc8881.txt\t1330013\tMUST\tCITATION crates/glidenfs/src/session.rs:311, "
                      "TEST crates/glidenfs/src/session/lifecycle.rs:208\n")
            links.write_text(source)
            grants = {f"{suite}/{peer}": {side: dict(requested=0, granted=0, role=role)
                                          for side in ("writer", "observer")}
                      for suite in ("conformance", "live_ext4_operations-capture")
                      for peer, role in (("linux", 131072), ("candidate", 65536))}
            tests = dict.fromkeys(ev.GRANT_TESTS, "PASS")
            data = dict(commit_offsets=[1330013], tests={ev.LIVE + "operations": "PASS"},
                        commit=dict(negotiation=grants, controls=list(ev.GRANT_CONTROLS)),
                        verus=dict(functions=["session_replay::grant_flags"]))

            def decision():
                return ev.persistence_decision(report, "run", data, tests)

            self.assertIn("run/commit.json", decision())
            text = pilot.render({}, persistence=decision())
            self.assertIn("Inapplicable for the eight", text)
            self.assertIn("| NFS4ERR_DEADSESSION | 10078 | — | — |", text)
            self.assertIn("GlideNFS · 0/19", text)
            with self.assertRaises(ValueError):
                pilot.render(persistence=decision())
            for table in (tests, data["tests"], grants):
                for name in table.copy():
                    with patch.dict(table), self.assertRaises(ValueError):
                        del table[name]
                        decision()
            for pair in grants.values():
                for values in pair.values():
                    for field, wrong in (("granted", 1), ("granted", False), ("role", 0), ("requested", 1)):
                        with patch.dict(values, {field: wrong}), self.assertRaises(ValueError):
                            decision()
            for table, key in [(data, "commit_offsets"), (data["verus"], "functions"),
                               (data["commit"], "controls")]:
                with patch.dict(table, {key: []}), self.assertRaises(ValueError):
                    decision()
            for wrong in ("", source + source, source.replace("lifecycle", "other")):
                links.write_text(wrong)
                with self.assertRaises(ValueError):
                    decision()

    def test_indirect_errors_and_linux_only_results_are_never_candidate_hits(self):
        text = pilot.render({5: "IO", 70: "STALE during PUTFH", 10065: "limit",
                             "placements": {"candidate": {5: "COMMIT", 70: "PUTFH", 10065: "SEQUENCE"},
                                            "linux": {70: "COMMIT", 10065: "COMMIT"}}})
        self.assertIn("GlideNFS · 1/19", text)
        self.assertIn("Linux · 2/19", text)
        self.assertIn("| NFS4ERR_STALE | 70 | PUTFH | COMMIT |", text)
