"""Shared COMMIT must preserve every writer's block and the zero-filled gaps."""
import unittest

from commit_range import recovered


ENTRIES = ("/10/040700/1000/1000/.//\n/2/040700/1000/1000/..//\n"
           "/11/100644/1000/1000/item/31/\n/12/100644/1000/1000/data/1048576/\n")
ITEM = b"x" * 31
IMAGE = b"".join((0x123456789ABCDE00 + writer).to_bytes(8, "big") * 512 + bytes(61440)
                 for writer in range(1, 17))


class SharedDisk(unittest.TestCase):
    def test_complete_image(self):
        self.assertEqual(recovered(ENTRIES, IMAGE, ITEM, IMAGE, "SharedCommit"),
                         ("12", {"mode": "100644", "uid": 1000, "gid": 1000, "size": 1048576}))

    def test_block_edges_and_gaps(self):
        for offset in (0, 4095, 4096, 65535, 15 * 65536, 15 * 65536 + 4095, 1048575):
            changed = bytearray(IMAGE)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                recovered(ENTRIES, bytes(changed), ITEM, IMAGE, "SharedCommit")

    def test_omissions(self):
        middle = 8 * 65536
        missing = IMAGE[:middle] + bytes(4096) + IMAGE[middle + 4096:]
        for data, item in ((missing, ITEM), (IMAGE[:-1], ITEM), (IMAGE, b"")):
            with self.subTest(size=len(data), item=item), self.assertRaises(ValueError):
                recovered(ENTRIES, data, item, IMAGE, "SharedCommit")

    def test_metadata(self):
        for old, new in (("1048576", "1048575"), ("/12/", "/11/"), ("item", "other"),
                         ("/12/100644", "/12/100600"), ("1000/1000/data", "999/1000/data"),
                         ("1000/data", "999/data")):
            with self.subTest(change=new), self.assertRaises(ValueError):
                recovered(ENTRIES.replace(old, new), IMAGE, ITEM, IMAGE, "SharedCommit")
