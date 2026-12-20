"""A verifier change alone cannot close the recovery startup rule."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class EpochEvidence(unittest.TestCase):
    def test_reservation_is_scoped_to_restart(self):
        with tempfile.TemporaryDirectory() as home:
            report = Path(home) / "report.json"
            links = report.with_name("links.tsv")
            rows = [f"rfc8881.txt\t{n}\tAUTO\tCITATION crates/glidenfs/src/volume/epoch.rs:1, "
                    "TEST crates/glidenfs/src/volume/epoch.rs:2\n" for n in (1124102, 1268772)]
            links.write_text("".join(rows))
            profiles = {"candidate": {"controls": ["verifier epoch"]}, "linux": {}}
            proofs = [*ev.EPOCH_PROOFS, ev.SUCCESS_PROOF]
            data = dict(range_trial="a" * 16, commit_offsets=[1124102, 1268772],
                        restart={"controls": ["verifier epoch"]}, tests={ev.RECOVERY: "PASS"},
                        verus={"functions": proofs})
            passed = dict.fromkeys(ev.EPOCH_TESTS, "PASS")

            def decide(obs=profiles):
                return ev.restart_decisions(report, "run", data, passed, obs)

            self.assertEqual(set(decide()), {"restart"})
            for missing in (None, {}, {"candidate": profiles["candidate"]}, {"linux": {}}):
                with self.assertRaises(ValueError):
                    decide(missing)
            with patch.dict(data):
                del data["range_trial"]
                self.assertEqual(decide(None), {})
                with self.assertRaises(ValueError):
                    decide()
            for result in (profiles["candidate"], data["restart"]):
                with patch.dict(result, controls=[]), self.assertRaises(ValueError):
                    decide()
            for tests in (passed, data["tests"]):
                for name in tests:
                    with patch.dict(tests, {name: "IGNORED"}), self.assertRaises(ValueError):
                        decide()
            for proof in proofs:
                with patch.dict(data["verus"], functions=list(set(proofs) - {proof})), self.assertRaises(ValueError):
                    decide()
            for row in rows:
                for altered in ("", row + row, row.replace("epoch.rs", "other.rs")):
                    links.write_text("".join(rows).replace(row, altered))
                    with self.assertRaises(ValueError):
                        decide()
