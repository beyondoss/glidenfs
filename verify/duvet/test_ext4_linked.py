"""Both recovered names must resolve to the same two-link data inode."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from ext4_time import recovered_linked


STAT = """Inode: 14   Type: regular    Mode:  0644   Flags: 0x80000
User:  1000   Group:  1000   Project:     0   Size: 1052709
Links: 2   Blockcount: 2064
 ctime: 0x6b25729d:d59f8004 -- Fri Dec 18 17:51:25 2026
 mtime: 0x6b25729d:d59f8000 -- Fri Dec 18 17:51:25 2026
Size of extra inode fields: 32
"""


class LinkedInode(unittest.TestCase):
    def read(self, data=STAT, alias=STAT, diagnostic=""):
        image = Path("replay.img")
        banner = "debugfs 1.47.2 (1-Jan-2025)\n"
        results = [subprocess.CompletedProcess([], 0, data, banner),
                   subprocess.CompletedProcess([], 0, alias, banner + diagnostic)]
        with patch("ext4_time.subprocess.run", side_effect=results) as run:
            stamps = recovered_linked(image, "14")
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [["/usr/sbin/debugfs", "-R", f"stat /d000/{name}", image]
                          for name in ("data", "alias")])
        self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))
        return stamps

    def test_both_names(self):
        self.assertEqual(self.read(), ((1797616285, 896000000), (1797616285, 896000001)))

    def test_reject_wrong_metadata_even_when_names_agree(self):
        for old, new in (("14 ", "15 "), ("regular", "directory"), ("0644", "0600"),
                         ("User:  1000", "User:  1001"), ("Group:  1000", "Group:  1001"),
                         ("1052709", "1048576"), ("Links: 2", "Links: 1"),
                         ("fields: 32", "fields: 8"), ("ctime:", "atime:"),
                         ("d59f8004", "ee6b2800")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                changed = STAT.replace(old, new)
                self.read(changed, changed)

    def test_reject_inconsistent_names(self):
        for changed in ("", STAT + "ctime: invalid\n", STAT.replace("14 ", "15 "),
                        STAT.replace("d59f8000", "d59f8004"), STAT.replace("d59f8004", "d59f8000")):
            for name in ("data", "alias"):
                with self.subTest(name=name, changed=changed), self.assertRaises(ValueError):
                    self.read(**{name: changed})
        with self.assertRaises(ValueError):
            self.read(diagnostic="short read\n")
