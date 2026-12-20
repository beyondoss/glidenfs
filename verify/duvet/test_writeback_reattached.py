"""Check evidence tying the first recovered COMMIT to the failed export."""
import unittest

from commit_writeback import check_return, reattached


class ReturnToService(unittest.TestCase):
    def setUp(self):
        self.primary = dict(identity=["11", "22"], session="aa"*16, fh="ab"*16, writeverf="33"*8)
        self.returned = dict(identity=self.primary["identity"], sid=b"b"*16, handle=b"\xab"*16,
                           verifier=b"D"*8, data=bytes(8192))

    def test_identity_and_verifier(self):
        check_return(self.primary, **self.returned)
        for key, value, reason in (("identity", ["99", "22"], "identity"),
                                   ("identity", ["11", "99"], "identity"),
                                   ("sid", b"\xaa"*16, "session"),
                                   ("handle", b"\xac"*16, "handle"),
                                   ("verifier", b"3"*8, "verifier")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reattached " + reason):
                check_return(self.primary, **{**self.returned, key: value})

    def test_unchanged_extent_and_guard(self):
        for bad in (bytes(4096), bytes(8193), b"M"*4096 + bytes(4096),
                    bytes(4096) + b"next" + bytes(4092), bytes(8191) + b"x"):
            with self.assertRaisesRegex(ValueError, "reattached READ bytes"):
                check_return(self.primary, **{**self.returned, "data": bad})

    def test_no_extra_or_missing_rpc(self):
        for count in (0, 8, 10):
            with self.assertRaisesRegex(ValueError, "reattached roster"):
                reattached([None]*count, 1, self.primary)
