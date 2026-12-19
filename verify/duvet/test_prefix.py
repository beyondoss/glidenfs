"""Persistent COMMIT must cover both endpoints and the observed file metadata."""
import struct
import unittest

import commit_range as cr


class Prefix(unittest.TestCase):
    def check_image(self, cut, base, start, end, guard):
        payload = b"A" * 4096 + b"B" * 4096
        entries = ("/11/040700/1000/1000/.//\n/2/040700/1000/1000/..//\n"
                   "/13/100644/1000/1000/item/31/\n/14/100644/1000/1000/data/1048576/\n")
        image = bytearray(1048576)

        def read():
            return cr.recovered(entries, image, b"x" * 31, payload, cut)

        image[start:end] = payload[start - base:end - base]
        self.assertEqual(read()[0], "14")
        image[base:base + 8192:2] = payload[::2]
        read()
        image[base:base + 8192] = payload
        read()
        for pos in (start, base + 4095, base + 4096, end - 1):
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "committed slice"):
                image[pos] = 0
                read()
            image[pos] = payload[pos - base]
        fringe = (base, start - 1) if start > base else (end, base + 8191)
        for pos in (*fringe, *guard):
            reason = "clean guard" if pos in guard else "unexpected side bytes"
            saved = image[pos]
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, reason):
                image[pos] = 88
                read()
            image[pos] = saved

    def test_prefix_image(self):
        self.check_image("PrefixCommit", 0, 0, 4133, (8192, 1048575))

    def test_suffix_image(self):
        self.check_image("SuffixCommit", 1040384, 1040421, 1048576, (0, 1040383))

    def test_zero_count_through_eof(self):
        cut = "SuffixCommit"
        nonce = bytes(range(8))
        payload = b"A" + nonce + b"A" * 4087 + b"B" + nonce + b"B" * 4087
        self.assertEqual(cr.CUTS.get(cut), (1040421, 0))
        self.assertEqual(cr.OVERWRITES.get(cut), 1040384)
        self.assertEqual(cr.committed(cut, payload), b"A" * 4059 + b"B" + nonce + b"B" * 4087)
        for truncated in (payload[:37], payload[:-1]):
            with self.assertRaises(ValueError):
                cr.committed(cut, truncated)

    def test_wire_snapshot(self):
        def attrs(ino=14, size=1048576, mode=0o644, nanos=99):
            return struct.pack(">QQQQIqI", 100, size, ino, 2**63 - 1, mode, 10000, nanos)
        value = cr.modifications(attrs(), attrs(nanos=101))
        self.assertEqual(value, {"fileid": "14", "before": [10000, 99], "after": [10000, 101]})
        for after in (attrs(), attrs(ino=15, nanos=101), attrs(size=1048577, nanos=101),
                      attrs(mode=0o600, nanos=101), attrs(nanos=10**9)):
            with self.assertRaises(ValueError):
                cr.modifications(attrs(), after)
        for inode, stamp in [("13", (10000, 101)), ("14", (10000, 99)), ("14", (10000, 102))]:
            with self.assertRaises(ValueError):
                cr.verify_mtime(value, inode, stamp)
        cr.verify_mtime(value, "14", (10000, 101))
