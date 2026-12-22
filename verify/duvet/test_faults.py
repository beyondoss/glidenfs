"""The deliberate faults stay applicable: every name has its patch, and every
patch applies to the source as it is, without fuzz. That they still go red is
what crates/kernels/faults.sh shows."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
KERNELS = ROOT / "crates/kernels"


class Faults(unittest.TestCase):
    def test_every_named_fault_has_one_patch(self):
        names = (KERNELS / "faults.list").read_text().split()
        self.assertEqual(sorted(names), sorted(p.stem for p in (KERNELS / "faults").glob("*.patch")))
        self.assertEqual(len(names), len(set(names)))

    def test_every_patch_applies(self):
        for patch in sorted((KERNELS / "faults").glob("*.patch")):
            with self.subTest(patch.stem):
                run = subprocess.run(["patch", "-p1", "-F0", "--dry-run", "--no-backup-if-mismatch", "-i", str(patch)],
                                     cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
