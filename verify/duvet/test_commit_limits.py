"""Offline controls for COMMIT request limits."""
from hashlib import sha256
from pathlib import Path
import unittest

from commit_limits import images


class Limits(unittest.TestCase):
    def test_only_the_expected_images(self):
        kernel, server = "a" * 64, "b" * 64
        init = sha256((Path(__file__).resolve().parents[1] / "linux/init").read_bytes()).hexdigest()
        linux = [f"{kernel}  /boot/vmlinuz-test", f"{init}  /tmp/test/root/init"]
        candidate = [*linux, f"{server}  /tmp/test/root/bin/glidenfs"]
        images("\n".join(linux), kernel, None)
        images("\n".join(candidate), kernel, server)
        with self.assertRaises(ValueError):
            images("\n".join(candidate), kernel, None)
        for i, line in enumerate(candidate):
            for change in ([], [line, line], ["f" * 64 + line[64:]]):
                with self.subTest(i=i, change=change), self.assertRaises(ValueError):
                    images("\n".join(candidate[:i] + change + candidate[i+1:]), kernel, server)

    def test_slot_after_limit_error(self):
        from commit_limits import disposition
        ops = [53, 22, 38, 5]
        for end in range(1, 5):
            results = list(zip(ops[:end], [0]*(end - 1) + [10065]))
            actual = disposition(ops, results, 10065, 7, False)
            self.assertEqual(actual, (ops[end - 1], 6 if end == 1 else 7, 7 if end == 1 else 8))
        for invalid in ([], [(53, 0)], [(53, 10070)], [(53, 0), (5, 10065)],
                        [(53, 10065), (22, 10065)], [(53, 10065), (22, 0)]):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "terminal"):
                disposition(ops, invalid, 10065, 7, False)
        with self.assertRaisesRegex(ValueError, "placement"):
            disposition(ops, [(53, 0), (22, 10065)], 10065, 7, True)

    def test_late_error_and_unmodified_sibling(self):
        from commit_limits import backing
        start = sha256(bytes(1048576)).hexdigest()
        end = (b"S"*8000 + bytes(192) + b"R"*8004).ljust(1048576, b"\0")
        item = sha256(b"x"*31).hexdigest()
        obs = [f"OBSERVED data={d} item={item}" for d in (start, sha256(end).hexdigest())]
        output = "READY\n" + "\n".join(obs) + "\n"
        backing(obs, output, end)
        with self.assertRaises(ValueError):
            backing(obs, output, end.replace(b"R", b"\0"))
        with self.assertRaises(ValueError):
            backing(obs, output.replace(item, start), end)
        with self.assertRaises(ValueError):
            backing(obs[::-1], output, end)
