"""A COMMIT limit verdict needs both measurements and the actual admitted request."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class Admission(unittest.TestCase):
    def test_requires_framing_admission_and_ordered_evidence(self):
        sources = {
            148048: ("AUTO", "kernels/src/session_replay"),
            148144: ("MAY", "glidenfs/src/nfs"),
            148621: ("SHOULD", "glidenfs/src/session"),
            1332961: ("AUTO", "glidenfs/src/rpc"),
            1333403: ("AUTO", "glidenfs/src/session"),
            1335957: ("MUST", "kernels/src/session_replay"),
        }
        pairs = [f"rfc8881.txt\t{key}\t{level}\tCITATION crates/{path}.rs:11, "
                 "TEST crates/verify/src/wire/commit_limits.rs:12\n" for key, (level, path) in sources.items()]
        passed = dict.fromkeys([
            "glidenfs-kernels::commit rpc_fragment_length_counts_only_contents",
            "glidenfs nfs::tests::exact_request_grant_excludes_every_rpc_fragment_marker",
            "glidenfs nfs::tests::request_limits_are_inclusive_before_slot_selection",
            "glidenfs nfs::tests::oversized_commit_preserves_remove_and_write_prefix",
        ], "PASS")
        functions = ["session_replay::admit_request", "session_replay::reserve_fragment"]
        live = ev.LIVE + "commit_limits"
        candidate = dict(prefix_write=False, request=dict(terminal=53), prefix_offset=8192)
        linux = dict(prefix_write=False, request=dict(terminal=53), prefix_offset=8192)
        data = dict(commit_offsets=list(sources), tests={live: "PASS"}, verus=dict(functions=functions),
                    limits=dict(trials=dict(candidate=candidate, linux=linux)))
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.parent / "links.tsv"
            links.write_text("".join(pairs))

            def decide():
                return ev.admission_decisions(report, "run", data, passed)

            verdicts = decide()
            self.assertEqual(set(verdicts), {"request_size", "request_over", "operations", "request_place", "crossing"})
            self.assertIn("SHOULD exception", verdicts["crossing"])
            # A reference that stops at COMMIT already executed WRITE.
            with patch.dict(linux["request"], terminal=5), patch.dict(linux, prefix_write=True):
                self.assertEqual(decide(), verdicts)
            with patch.dict(candidate["request"], terminal=5), patch.dict(candidate, prefix_write=True):
                with self.assertRaises(ValueError):
                    decide()
            for name in ("candidate", "linux"):
                with patch.dict(data["limits"]["trials"]), self.assertRaises(ValueError):
                    del data["limits"]["trials"][name]
                    decide()
            for peer in (candidate, linux):
                for bad_offset in (0, None, 8191):
                    with patch.dict(peer, prefix_offset=bad_offset), self.assertRaises(ValueError):
                        decide()
                with patch.dict(peer["request"], terminal=5), self.assertRaises(ValueError):
                    decide()
            for row in verdicts.values():
                for path in ("run/tests.xml", "run/limits.json", "run/proof.json"):
                    self.assertIn(path, row)
            for fn in functions:
                with patch.dict(data["verus"], functions=[fn]), self.assertRaises(ValueError):
                    decide()
            for results in (passed, data["tests"]):
                for name in results:
                    for value in ("FAILED", "TIMEOUT", "IGNORED", "BLOCKED", None):
                        with patch.dict(results, {name: value}), self.assertRaises(ValueError):
                            decide()
            for value in (True, None, 0):
                with patch.dict(candidate, prefix_write=value), self.assertRaises(ValueError):
                    decide()
            for row in pairs:
                for bad in ("", row*2, row.replace("commit_limits", "other"), row.replace("CITATION", "TEST")):
                    links.write_text("".join(pairs).replace(row, bad))
                    with self.assertRaises(ValueError):
                        decide()
