"""Storage verdicts depend on this build's paired cuts and production decisions."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class RangeDecisions(unittest.TestCase):
    def test_storage_prerequisites(self):
        offsets = (1123474, 1123785, 1125539, 1125762, 1126457, 1124853)
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            links = report.with_name("links.tsv")
            rows = [f"rfc8881.txt\t{n}\tAUTO\tCITATION crates/glidenfs/src/volume/writeback.rs:1, "
                    "TEST crates/verify/src/wire/recovery.rs:2\n" for n in offsets]
            rows[3] = rows[3].replace("TEST crates/verify", "TEST crates/glidenfs/src/volume/writeback/tests.rs:3, "
                                      "TEST crates/verify")
            rows[-1] = rows[-1].replace("verify/src/wire/recovery", "glidenfs/src/volume/writeback/tests")
            links.write_text("".join(rows))
            functions = ["commit::storage_error", ev.SUCCESS_PROOF, "commit::after_args", "commit::observe", "commit::select"]
            tests = (ev.ARGUMENT_TEST, ev.SNAPSHOT, ev.SELECTION, ev.BATCHES, ev.SELECTED_SYNC, ev.WRAP, ev.DRAIN, ev.DISJOINT, *ev.METADATA_TESTS, *ev.DIRTY_TESTS)
            passed = dict.fromkeys(tests, "PASS")
            data = dict(verus=dict(functions=functions), commit_offsets=offsets, range_trial="0" * 16,
                        tests={ev.RECOVERY: "PASS"})
            decoded = {f"{peer}-PrefixCommit": {"journal_interrupted": True} for peer in ("linux", "candidate")}
            def decide(trials):
                return ev.range_decisions(report, "run", data, passed, trials)
            with self.assertRaisesRegex(ValueError, "incomplete COMMIT"):
                decide(None)
            with self.assertRaisesRegex(ValueError, "recovery roster"):
                decide({"linux-RangeCommit": {}})
            with patch.dict(data):
                data.pop("range_trial")
                self.assertEqual(decide(None), {})
                with self.assertRaisesRegex(ValueError, "incomplete COMMIT"):
                    decide({"linux-RangeCommit": {}})

            keys = {"unstable", "start", "range", "eof", "whole", "metadata", "dirty", "storage"}
            with patch.object(ev.commit_pilot, "recovery_observations", return_value=dict.fromkeys(keys, "ok")):
                self.assertEqual(set(decide(decoded)), keys)
                with patch.dict(data["tests"], {ev.RECOVERY: "IGNORED"}), \
                        self.assertRaisesRegex(ValueError, "cascading loss"):
                    decide(decoded)
                for peer in ("linux", "candidate"):
                    with patch.dict(decoded[f"{peer}-PrefixCommit"], journal_interrupted=False), \
                            self.assertRaisesRegex(ValueError, "cascading loss"):
                        decide(decoded)
                for name in tests:
                    with patch.dict(passed, {name: "IGNORED"}), self.assertRaisesRegex(ValueError, "incomplete COMMIT"):
                        decide(decoded)
                for name in functions:
                    with patch.dict(data["verus"], functions=list(set(functions) - {name})), \
                            self.assertRaisesRegex(ValueError, "incomplete COMMIT"):
                        decide(decoded)
                for row in rows:
                    links.write_text("".join(rows).replace(row, row.replace("TEST crates/", "TEST crates/other/")))
                    with self.assertRaisesRegex(ValueError, "incomplete COMMIT"):
                        decide(decoded)
