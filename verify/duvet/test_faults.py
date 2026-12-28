"""The deliberate faults stay applicable: every name has its patch, every patch
says what must go red, and applies to the source as it is, without fuzz. That
they compile is `verify/faults.sh --check`, and that they still go red is what
verify/faults.sh shows."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
CRATES = [ROOT / "crates/kernels", ROOT / "crates/state", ROOT / "crates/glidenfs", ROOT / "crates/prepare",
          ROOT / "crates/client"]
RED = ("verus: refused", "tests: ", "surface: ", "server: ", "model: ", "sweep: ", "gate: ", "powercut: ",
       "ownercut: ", "prepare: ", "client: ", "lent: ", "binary: ")


def patches():
    return sorted(p for crate in CRATES for p in (crate / "faults").glob("*.patch"))


class Faults(unittest.TestCase):
    def test_every_named_fault_has_one_patch(self):
        for crate in CRATES:
            with self.subTest(crate.name):
                names = (crate / "faults.list").read_text().split()
                self.assertEqual(sorted(names), sorted(p.stem for p in (crate / "faults").glob("*.patch")))
                self.assertEqual(len(names), len(set(names)))
        stems = [p.stem for p in patches()]
        self.assertEqual(len(stems), len(set(stems)), "a name is in two crates")

    def test_every_patch_says_what_goes_red_and_applies(self):
        for patch in patches():
            with self.subTest(patch.stem):
                header = patch.read_text().split("\n--- ")[0].splitlines()
                self.assertTrue(any(line.startswith(RED) for line in header), "no red named")
                run = subprocess.run(["patch", "-p1", "-F0", "--dry-run", "--no-backup-if-mismatch", "-i", str(patch)],
                                     cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
