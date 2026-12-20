"""OPEN and LOCK evidence for the three-start COMMIT recording."""
from types import SimpleNamespace as Record
import unittest

from commit_restart import writer_lock


class RestartGrants(unittest.TestCase):
    def setUp(self):
        self.opened = Record(seqid=1, other=b"a"*12)
        self.owner = Record(lock_owner=Record(clientid=44, owner=b"writer-lock"),
                            open_stateid=self.opened)
        self.locked = Record(seqid=1, other=b"b"*12)

    def test_first_grants_after_reclaim(self):
        self.assertEqual(writer_lock(44, self.opened, self.owner, self.locked), (1, b"b"*12))
        # Matching later uses of the returned ID cannot validate an invalid grant.
        with self.assertRaisesRegex(ValueError, "stateid grants"):
            writer_lock(44, self.opened, self.owner, self.opened)
        for seq, other in [(0, b"c"*12), (2, b"c"*12), (1, bytes(12)), (1, b"\xff"*12)]:
            bad = Record(seqid=seq, other=other)
            owner = Record(lock_owner=self.owner.lock_owner, open_stateid=bad)
            with self.subTest(seq=seq, other=other):
                with self.assertRaisesRegex(ValueError, "stateid grants"):
                    writer_lock(44, self.opened, self.owner, bad)
                with self.assertRaisesRegex(ValueError, "stateid grants"):
                    writer_lock(44, bad, owner, self.locked)

    def test_wrong_client_or_open(self):
        with self.assertRaisesRegex(ValueError, "LOCK state"):
            writer_lock(45, self.opened, self.owner, self.locked)
        self.owner.open_stateid = Record(seqid=1, other=b"c"*12)
        with self.assertRaisesRegex(ValueError, "LOCK state"):
            writer_lock(44, self.opened, self.owner, self.locked)
