"""Offline checks for malformed COMMIT end-of-record and guest evidence."""
from hashlib import sha256
from pathlib import Path
import unittest

from commit_args import backing, garbage, images, short_call
from commit_wire import words


class ArgumentBoundary(unittest.TestCase):
    def test_short_prefix_ends_at_last_supplied_byte(self):
        sid, fh = b"s" * 16, b"data!"
        header = words(0, 1, 3, 53) + sid + words(7, 0, 0, 1, 22, 5) + fh + bytes(3) + words(5)
        for n in range(12):
            body = header + bytes(range(1, n+1))
            short_call(body, sid, 7, fh, n)
            for wrong in (body[:-1], body + b"\0", body[:-1] + b"\xff",
                          body.replace(sid, bytes(16)), body.replace(fh, b"other")):
                with self.subTest(n=n), self.assertRaises(ValueError):
                    short_call(wrong, sid, 7, fh, n)

    def test_rpc_boundary_and_duplicate(self):
        ok, bad = words(1, 0, 0, 0, 0), words(1, 0, 0, 0, 4)
        for n in range(13):
            self.assertFalse(garbage((ok, ok), True, n))
            if n % 4:
                self.assertTrue(garbage((bad, bad), False, n))
            else:
                with self.assertRaises(ValueError):
                    garbage((bad, bad), False, n)
        for a, b in ((ok, bad), (bad, ok), (bad, bad + words(0)), (bad[:-1], bad),
                     (words(1, 0, 0, 0, 5),)*2):
            with self.assertRaises(ValueError):
                garbage((a, b), False, 3)
        with self.assertRaises(ValueError):
            garbage((bad, bad), True, 3)


class Guest(unittest.TestCase):
    def test_guest_hashes(self):
        kernel, server = "a"*64, "b"*64
        init = sha256((Path(__file__).resolve().parents[1] / "linux/init").read_bytes()).hexdigest()
        linux = [f"{kernel}  /boot/vmlinuz-test", f"{init}  /tmp/test/root/init"]
        candidate = linux + [f"{server}  /tmp/test/root/bin/glidenfs"]
        images("\n".join(linux), kernel, None)
        images("\n".join(candidate), kernel, server)
        with self.assertRaises(ValueError):
            images("\n".join(candidate), kernel, None)
        for i, line in enumerate(candidate):
            for wrong in ([], [line, line], ["c"*64 + line[64:]]):
                with self.assertRaises(ValueError):
                    images("\n".join(candidate[:i] + wrong + candidate[i+1:]), kernel, server)

    def test_seed_and_final_observations(self):
        seed = (f"OBSERVED data={sha256(bytes(1048576)).hexdigest()} "
                f"item={sha256(b'x'*31).hexdigest()}\n")
        backing("READY\n" + seed*2)
        for wrong in (seed*2, "READY\n"+seed, "READY\n"+seed*3,
                      "READY\n"+seed + seed.replace("item=", "item=0")):
            with self.assertRaisesRegex(ValueError, "backing"):
                backing(wrong)
