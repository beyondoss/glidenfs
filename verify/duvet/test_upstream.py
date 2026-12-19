"""Controls for reading pinned pynfs results without starting a server."""
from pathlib import Path
import tempfile
import unittest

from upstream import outcomes


class Extended(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.run = Path(directory.name)
        registry = Path(__file__).resolve().parents[1] / "pynfs.tsv"
        cases = [line.split("\t") for line in registry.read_text().splitlines()[1:]]
        self.codes = [code for code, _, group, *_ in cases
                      if group in ("smoke", "normal", "seeded", "extended")]
        rows = [f"{code:<8} {test:<56} : PASS" for code, test, *_ in cases if code in self.codes]
        self.log = "\n".join(["*" * 50, *reversed(rows), "*" * 50,
                              "Command line asked for 114 of 266 tests",
                              "Of those: 0 Skipped, 0 Failed, 0 Warned, 114 Passed", ""])
        for peer in ("linux", "second"):
            path = self.run / peer
            path.mkdir()
            (path / "status").write_text("0\n")
            (path / "pynfs.log").write_text(self.log)
        self.candidate = self.run / "second/pynfs.log"

    def test_outcomes(self):
        labels = ["FAILURE", "OMIT", "WAITING TO RUN", "UNSUPPORTED", "WARNING"]
        log = self.log
        for label in labels:
            log = log.replace(" : PASS", f" : {label}\n           example diagnostic", 1)
        self.candidate.write_text(log.replace("0 Skipped, 0 Failed, 0 Warned, 114 Passed",
                                              "2 Skipped, 1 Failed, 2 Warned, 109 Passed"))
        results = outcomes(self.run, self.codes)
        passed = dict.fromkeys(self.codes, "PASS")
        self.assertEqual(results["linux"], passed)
        self.assertEqual(results["second"], passed | dict(zip(reversed(self.codes), labels)))

    def test_bad_tables(self):
        row = self.log.splitlines()[1] + "\n"
        for log in (self.log[:-1], self.log + "cleanup failed\n", self.log * 2,
                    self.log.replace(row, ""), self.log.replace(row, row * 2),
                    self.log.replace("st_compound.testZeroOps", "st_compound.testGoodTag"),
                    self.log.replace("COMP1 ", "FAKE1 "), self.log.replace("266 tests", "265 tests"),
                    self.log.replace(" : PASS", " : FAILURE", 1),
                    self.log.replace(" : PASS", " : PASS ?", 1)):
            self.candidate.write_text(log)
            with self.assertRaises(ValueError):
                outcomes(self.run, self.codes)

    def test_roster_and_completion(self):
        for codes in ([], self.codes[:-1], self.codes[1:] + self.codes[1:2]):
            with self.assertRaisesRegex(ValueError, "roster"):
                outcomes(self.run, codes)
        (self.run / "linux/status").write_text("124\n")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            outcomes(self.run, self.codes)


if __name__ == "__main__":
    unittest.main()
