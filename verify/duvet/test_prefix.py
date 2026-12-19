"""Persistent COMMIT must cover both endpoints and the observed file metadata."""
import struct
import unittest

import commit_range as cr


class Prefix(unittest.TestCase):
    def test_prefix_image(self):
        payload = b"A" * 4096 + b"B" * 4096
        entries = ("/11/040700/1000/1000/.//\n/2/040700/1000/1000/..//\n"
                   "/13/100644/1000/1000/item/31/\n/14/100644/1000/1000/data/1048576/\n")
        image = bytearray(1048576)

        def read():
            return cr.recovered(entries, image, b"x" * 31, payload, "PrefixCommit")

        image[:4133] = payload[:4133]
        self.assertEqual(read()[0], "14")
        image[4133:8192:2] = payload[4133::2]
        read()
        image[:8192] = payload
        read()
        for pos in (0, 4095, 4096, 4132, 4133, 8191, 8192, 1048575):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image[pos] = 0 if pos < 4133 else 88
                read()
            image[pos] = payload[pos] if pos < 8192 else 0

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
