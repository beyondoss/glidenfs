"""An observer commits data while another file also has an UNSTABLE write."""
import unittest

from commit_range import recovered, shared_wire, sync_trace, writer_payload


ENTRIES = ("/10/040700/1000/1000/.//\n/2/040700/1000/1000/..//\n"
           "/11/100644/1000/1000/item/31/\n/12/100644/1000/1000/data/1048576/\n")
IMAGE = (0x123456789ABCDEF0).to_bytes(8, "big") * 512 + bytes(1048576 - 4096)
TRACE = ("EXT4_SELECTED dev 253,16 data 12 item 11\n"
         "# entries-in-buffer/entries-written: 2/2   #P:2\n"
         " nfs-worker-3 [001] ..... 0.123456: ext4_sync_file_enter: dev 253,16 ino 12 parent 10 datasync 0 \n"
         " nfs-worker-3 [000] ..... 0.123463: ext4_sync_file_exit: dev 253,16 ino 12 ret 0\n"
         "EXT4_SYNC dev 253,16 ino 12  enter 1 exit 1 failed 0 intact 1\n")


class SelectedWriters(unittest.TestCase):
    def test_wrapping_client_owners_and_nonzero_data(self):
        nonce = 2**64 - 2
        self.assertEqual(writer_payload("SelectedCommit", nonce, 0),
                         (nonce + 1, b"data", 0, b"\xff" * 4096))
        self.assertEqual(writer_payload("SelectedCommit", nonce, 1), (0, b"item", 0, b"Y" * 31))
        with self.assertRaises(ValueError):
            writer_payload("SelectedCommit", nonce + 1, 0)
        self.assertEqual(writer_payload("SharedCommit", 1, 1),
                         (3, b"data", 65536, (3).to_bytes(8, "big") * 512))

    def test_exact_rpc_roster(self):
        for observer, writers in ((8, [7, 7]), (10, [7, 7]), (9, [7]), (9, [7, 7, 7]),
                                  (9, [6, 7]), (9, [7, 8]), (9, [7] * 16)):
            with self.subTest(writers=writers), self.assertRaisesRegex(ValueError, "shared roster"):
                shared_wire(range(observer), list(map(range, writers)), True, 1, "SelectedCommit")


class SelectedDisk(unittest.TestCase):
    def test_item_persistence_is_independent(self):
        for item in (b"x" * 31, b"Y" * 31, b"Yx" * 15 + b"Y"):
            with self.subTest(item=item):
                self.assertEqual(recovered(ENTRIES, IMAGE, item, IMAGE, "SelectedCommit")[0], "12")
        for item in (b"x" * 30, b"Y" * 32, b"x" * 30 + b"y", b"\0" + b"Y" * 30):
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "recovered item"):
                recovered(ENTRIES, IMAGE, item, IMAGE, "SelectedCommit")
        with self.assertRaisesRegex(ValueError, "recovered item"):
            recovered(ENTRIES, IMAGE, b"Y" * 31, IMAGE, "SharedCommit")

    def test_committed_file_and_clean_bytes(self):
        for pos in (0, 4095, 4096, 1048575):
            changed = bytearray(IMAGE)
            changed[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "recovered data"):
                recovered(ENTRIES, changed, b"x" * 31, IMAGE, "SelectedCommit")
        with self.assertRaisesRegex(ValueError, "recovered data"):
            recovered(ENTRIES, IMAGE[:-1], b"x" * 31, IMAGE[:-1], "SelectedCommit")

    def test_distinct_regular_files(self):
        for bad in ("/12/100644", "/11/100600"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "recovered metadata"):
                recovered(ENTRIES.replace("/11/100644", bad), IMAGE, b"x" * 31, IMAGE, "SelectedCommit")


class SelectedTrace(unittest.TestCase):
    def test_one_sync_on_monitored_data(self):
        sync_trace(TRACE, True, "12", False, "11")
        sync_trace(TRACE.replace("nfs-worker", "nfsd"), False, "12", False, "11")
        sync_trace(TRACE, True, "12", False)

    def test_selection_identity_and_counts(self):
        for old, new in (("EXT4_SELECTED", "OTHER"), ("253,16 data", "253,17 data"),
                         ("data 12", "data 11"), ("item 11", "item 12"), ("ino 12", "ino 11"),
                         ("2/2", "4/4"), ("2/2", "2/4"), ("ret 0", "ret 5"),
                         ("nfs-worker-3", "nfsd-3")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                sync_trace(TRACE.replace(old, new), True, "12", False, "11")
        for extra in TRACE.splitlines():
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                sync_trace(TRACE + extra.replace("ino 12", "ino 11") + "\n", True, "12", False, "11")
