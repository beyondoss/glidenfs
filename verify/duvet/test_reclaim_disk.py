"""Disk controls for the single-block persistent reclaim trial."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import reclaim_disk


def digest(data):
    return sha256(data).hexdigest()


OLD, NEW = b"A" * 4096, b"B" * 4096
TAIL = bytes(1048576 - 4096)
ENTRIES = (b"/12/040700/1000/1000/.//\n/2/040700/1000/1000/..//\n"
           b"/13/100644/1000/1000/item/31/\n/14/100644/1000/1000/data/1048576/\n\n")
UUID = "12345678-1234-1234-1234-123456789abc"
STATS = f"Filesystem UUID:          {UUID}\nFilesystem state:         clean\n".encode()


class ReclaimDisk(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "replay").mkdir()
        (self.root / "restored").mkdir()
        (self.root / "journal.log").write_text("GLIDENFS_UNMOUNTED\n")
        for name in ("fsck.log", "restored/fsck.log"):
            (self.root / name).write_text("Pass 5: Checking group summary information\n")
        self.diagnostic = b"debugfs 1.47.2 (1-Jan-2025)\n"
        self.replay = {"ls -p /": b"/2/040700/1000/1000/d000//\n", "ls -p /d000": ENTRIES, "cat /d000/item": b"x" * 31, "stats": STATS}
        self.final = {**self.replay, "cat /d000/data": NEW + TAIL}
        self.images = {"replay.img": self.replay, "restored.img": self.final}
        self.times = {"replay.img": (202, 19), "restored.img": (203, 22)}
        self.enterContext(patch("reclaim_disk.subprocess.run", side_effect=self.debugfs))
        self.enterContext(patch("reclaim_disk.recovered_mtime",
                                side_effect=lambda image, inode, *_: self.times[image.name]))
        self.prepare(b"AB" * 2048)

    def debugfs(self, args, **kwargs):
        self.assertEqual(args[:2], ["/usr/sbin/debugfs", "-R"])
        self.assertEqual(len(args), 4)
        self.assertTrue(kwargs["check"])
        self.assertEqual(args[3].parent, self.root)
        return subprocess.CompletedProcess(args, 0, self.images[args[3].name][args[2]], self.diagnostic)

    def prepare(self, block, tail=TAIL):
        data = block + tail
        self.replay["cat /d000/data"] = data
        self.read = digest(block)
        self.obs = [f"OBSERVED {stage} 14 1048576 {sec} {digest(content)}" for stage, sec, content in
                    [("BASELINE", 201, OLD + TAIL), ("RECOVERED", 202, data), ("CHECKED", 202, data),
                     ("RESTORED", 203, NEW + TAIL)]]
        files = {"replay/read.img": b"raw", "replay.img": b"copy", "entries": ENTRIES,
                 "data": data, "item": b"x" * 31}
        for name, raw in files.items():
            (self.root / name).write_bytes(raw)
        (self.root / "hashes").write_text("".join(f"{digest(raw)}  {name}\n" for name, raw in files.items()))
        (self.root / "restored.img").write_bytes(b"final")
        (self.root / "restored.sha256").write_text(f"{digest(b'final')}  restored.img\n")

    def check(self):
        return reclaim_disk.check(self.root, self.obs, self.read)

    def test_prior_loss_and_intact(self):
        for raw, lost in [(OLD, 4096), (NEW, 0), (b"AB" * 2048, 2048), (NEW[:-1] + b"A", 1)]:
            self.prepare(raw)
            report = self.check()
            self.assertEqual(report, json.loads(json.dumps(report)))
            self.assertEqual(report["lost_bytes"], lost)
            self.assertEqual(report["outcome"], "healed" if lost else "intact")
            self.assertEqual(report["volume_uuid"], UUID)
            self.assertEqual(report["time_modify"]["restored"], [203, 22])

    def test_guest_and_wire(self):
        good = self.obs
        for lines in (good[:-1], good + good[:1], good[::-1]):
            self.obs = lines
            with self.assertRaises(ValueError):
                self.check()
        for i in range(len(good)):
            self.obs = good.copy()
            self.obs[i] = good[i][:-64] + "0" * 64
            with self.assertRaises(ValueError):
                self.check()
        for i, old, new in [(1, 202, 201), (2, 202, 203), (3, 203, 202),
                            (0, 14, 12), (1, 14, 12), (2, 1048576, 4096)]:
            self.obs = good.copy()
            self.obs[i] = good[i].replace(f" {old} ", f" {new} ")
            with self.assertRaises(ValueError):
                self.check()
        self.obs = good
        self.read = digest(NEW)
        with self.assertRaises(ValueError):
            self.check()

    def test_disk_hash_and_log(self):
        for name in ("hashes", "restored.sha256", "replay/read.img", "replay.img", "data", "item",
                     "entries", "restored.img", "journal.log", "fsck.log", "restored/fsck.log"):
            path = self.root / name
            raw = path.read_bytes()
            path.write_bytes(b"broken")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check()
            path.write_bytes(raw)

    def test_disallowed_content_even_with_matching_hashes(self):
        for block, tail in ((OLD[:-1] + b"C", TAIL), (NEW, TAIL[:-1] + b"A"), (OLD, TAIL[:-1])):
            self.prepare(block, tail)
            with self.assertRaises(ValueError):
                self.check()

    def test_manifest_roster_and_rehashed_copy(self):
        path = self.root / "hashes"
        lines = path.read_text().splitlines(keepends=True)
        for altered in (lines[:-1], lines + lines[:1], lines[::-1]):
            path.write_text("".join(altered))
            with self.assertRaisesRegex(ValueError, "reclaim hashes"):
                self.check()
        (self.root / "data").write_bytes(NEW + TAIL)
        lines[3] = f"{digest(NEW + TAIL)}  data\n"
        path.write_text("".join(lines))
        with self.assertRaisesRegex(ValueError, "extracted files"):
            self.check()

    def test_matching_guest_and_disk_still_require_full_repair(self):
        incomplete = NEW[:-1] + b"A" + TAIL
        self.final["cat /d000/data"] = incomplete
        self.obs[3] = self.obs[3][:-64] + digest(incomplete)
        with self.assertRaisesRegex(ValueError, "resend incomplete"):
            self.check()

    def test_independent_images(self):
        for image in self.images.values():
            for key, bad in (("ls -p /d000", ENTRIES.replace(b"/14/", b"/16/")),
                             ("ls -p /d000", ENTRIES.replace(b"100644", b"100600")),
                             ("cat /d000/item", b"y" * 31), ("cat /d000/data", OLD + TAIL),
                             ("stats", STATS.replace(b"clean", b"errors")),
                             ("stats", STATS.replace(b"12345678-", b"22345678-"))):
                with patch.dict(image, {key: bad}), self.assertRaises(ValueError):
                    self.check()
        self.diagnostic += b"Short read\n"
        with self.assertRaises(ValueError):
            self.check()


class Layout(unittest.TestCase):
    def test_the_files_are_under_v000_on_a_confined_volume(self):
        for listing, root in ((b"/12/040700/1000/1000/d000//\n", "/d000"),
                              (b"/12/040755/0/0/v000//\n/13/040700/0/0/private//\n", "/v000/d000")):
            with self.subTest(root=root), patch("reclaim_disk.debugfs", return_value=listing):
                self.assertEqual(reclaim_disk.tree("image"), root)

