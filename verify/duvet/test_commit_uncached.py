"""Offline controls for the uncached COMMIT error and its reconnect witness."""
import unittest

import commit_uncached as cu
from commit_wire import words


class Uncached(unittest.TestCase):
    def test_status_only_error(self):
        for status in (10020, 10068):
            tail = words(5, status)
            for extra in (words(0), bytes(8), words(10, 10020)):
                with self.subTest(status=status, extra=extra), self.assertRaises(ValueError):
                    cu.error_arm(tail + extra, status, False, True)
            for wrong in (words(22, status), words(5, 10008), words(5)):
                with self.assertRaises(ValueError):
                    cu.error_arm(wrong, status, False, True)

    def test_peer_policy(self):
        for candidate in (False, True):
            cu.error_arm(words(5, 10020), 10020, candidate, False)
            cu.error_arm(words(5, 10068), 10068, candidate, True)
            with self.assertRaises(ValueError):
                cu.error_arm(words(5, 10068), 10068, candidate, False)
        cu.error_arm(words(5, 10020), 10020, False, True)
        with self.assertRaises(ValueError):
            cu.error_arm(words(5, 10020), 10020, True, True)

    def test_reconnect_witness(self):
        line = "UNCACHED ports=10000,65535 original=10020 retry=10068 next=6"
        log = ["before", line, "after"]
        self.assertEqual(cu.witness(log, 10020, 10068),
                         dict(ports=[10000, 65535], original=10020, retry=10068, next=6))
        for wrong in ("0,65535", "10000,65536", "10000,10000", "1234", "10000,1,2"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                cu.witness(["before", line.replace("10000,65535", wrong), "after"], 10020, 10068)
        for wrong in (log[:-1], log + ["after"], ["before", line.replace("next=6", "next=7"), "after"]):
            with self.assertRaisesRegex(ValueError, "uncached manifest"):
                cu.witness(wrong, 10020, 10068)
        with self.assertRaisesRegex(ValueError, "uncached manifest"):
            cu.witness(log, 10020, 10020)
