"""Replay the two retained pynfs tables without invoking the verifier."""
from pathlib import Path
import tempfile
import unittest

import evidence as ev


class UpstreamReplay(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.run = Path(directory.name)
        (self.run / "server").write_bytes(b"candidate")
        (self.run / "verifier").write_bytes(b"release")
        (self.run / "upstream.log").write_text(f"pynfs verifier {ev.digest(self.run / 'verifier')}\n")
        inventory = Path(__file__).resolve().parents[1] / "pynfs.tsv"
        cases = [line.split("\t") for line in inventory.read_text().splitlines()[1:]]
        selected = {code: test for code, test, group, *_ in cases
                    if group in ("smoke", "normal", "seeded", "extended")}
        roster = " ".join(selected)
        (self.run / "roster").write_text(roster + "\n")
        self.record = {"upstream": {}}
        for peer in ("linux", "second"):
            path = self.run / peer
            path.mkdir()
            (path / "status").write_text("0\n")
            (path / "argv").write_text(f"localhost --showomit {roster}\n")
            rows = [f"{code} {test} : PASS" for code, test in selected.items()]
            (path / "pynfs.log").write_text("\n".join([
                "*" * 50, *rows, "*" * 50, "Command line asked for 114 of 266 tests",
                "Of those: 0 Skipped, 0 Failed, 0 Warned, 114 Passed", ""]))
            self.record["upstream"][peer] = dict.fromkeys(selected, "PASS")
        (self.run / "second/fixture.sha256").write_text(ev.digest(self.run / "server") + "\n")

    def replay(self, omit=None):
        # Rehash each mutation so these checks exercise more than file integrity.
        files = {str(p.relative_to(self.run)): ev.digest(p)
                 for p in self.run.rglob("*") if p.is_file()}
        if omit:
            del files[omit]
        ev.upstream_verifier(self.run, files, replay=self.record)

    def test_valid(self):
        self.replay()

    def test_wrong_fixture(self):
        (self.run / "second/fixture.sha256").write_text(ev.digest(self.run / "verifier") + "\n")
        with self.assertRaisesRegex(ValueError, "wrong pynfs server"):
            self.replay()

    def test_missing_attachments(self):
        for path in ("roster", "second/fixture.sha256", "linux/status", "second/pynfs.log"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "pynfs attachment"):
                self.replay(omit=path)

    def test_altered_roster(self):
        path = self.run / "roster"
        path.write_text(" ".join(reversed(path.read_text().split())) + "\n")
        with self.assertRaisesRegex(ValueError, "pynfs roster"):
            self.replay()

    def test_unreviewed_case_in_both_arguments_and_roster(self):
        for name in ("roster", "linux/argv", "second/argv"):
            path = self.run / name
            path.write_text(path.read_text().replace("COMP1 ", "FAKE1 "))
        with self.assertRaisesRegex(ValueError, "unexpected --extended roster"):
            self.replay()

    def test_incorrect_outcome(self):
        for peer, cases in self.record["upstream"].items():
            key = next(iter(cases))
            cases[key] = "WARNING"
            with self.subTest(peer=peer), self.assertRaisesRegex(ValueError, "pynfs outcomes"):
                self.replay()
            cases[key] = "PASS"


if __name__ == "__main__":
    unittest.main()
