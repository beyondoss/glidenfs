"""Read-only controls for the prefix cut's recovered inode."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from ext4_time import recovered_mtime


STAT = """Inode: 15   Type: regular    Mode:  0644   Flags: 0x80000
Generation: 3017224276    Version: 0x00000000:00000003
User:  1000   Group:  1000   Project:     0   Size: 1048576
File ACL: 0
Links: 1   Blockcount: 2048
Fragment:  Address: 0    Number: 0    Size: 0
 ctime: 0x6b25729d:d59f8000 -- Fri Dec 18 17:51:25 2026
 atime: 0x6b25729a:eb8ebc00 -- Fri Dec 18 17:51:22 2026
 mtime: 0x6b25729d:d59f8000 -- Fri Dec 18 17:51:25 2026
crtime: 0x6b25729a:c5691c00 -- Fri Dec 18 17:51:22 2026
Size of extra inode fields: 32
Inode checksum: 0xb1c2ea96
EXTENTS:
(0-1023):9217-10240
"""


class Ext4Time(unittest.TestCase):
    def read(self, text, stderr="debugfs 1.47.2 (1-Jan-2025)\n"):
        image = Path("replay.img")
        result = subprocess.CompletedProcess([], 0, text, stderr)
        with patch("ext4_time.subprocess.run", return_value=result) as run:
            stamp = recovered_mtime(image, "15")
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/debugfs", "-R", "stat /d000/data", image])
        self.assertTrue(run.call_args.kwargs["check"])
        return stamp

    def test_raw_timestamp(self):
        self.assertEqual(self.read(STAT), (1797616285, 896000000))
        for raw, expected in (("ffffffff:00000004", (-1, 1)),
                              ("80000000:00000001", (2147483648, 0)),
                              ("00000001:ee6b27ff", (12884901889, 999999999))):
            with self.subTest(raw=raw):
                self.assertEqual(self.read(STAT.replace("6b25729d:d59f8000", raw)), expected)

    def test_bad_stat(self):
        for before, after in (("Inode: 15", "Inode: 14"), ("regular", "directory"),
                              ("0644", "0600"), ("User:  1000", "User:  1001"),
                              ("Group:  1000", "Group:  1001"), ("1048576", "1048577"),
                              ("Links: 1", "Links: 2"), ("fields: 32", "fields: 8"),
                              (" mtime:", " atime:"), ("6b25729d", "6b25729"),
                              (":d59f8000", ""), ("d59f8000", "d59f800"),
                              ("d59f8000", "d59f80000"), ("d59f8000", "ee6b2800")):
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                self.read(STAT.replace(before, after))
        for duplicate in ("Inode: 15", " mtime: 0x00000000:", STAT):
            with self.subTest(duplicate=duplicate), self.assertRaises(ValueError):
                self.read(STAT + duplicate + "\n")
        with self.assertRaises(ValueError):
            self.read(STAT, "debugfs 1.47.2 (1-Jan-2025)\nshort read\n")
