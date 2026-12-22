"""Independent arithmetic checks for the measured COMMIT windows."""
from hashlib import sha256
from pathlib import Path
import unittest

from commit_budget import boundary, events, images, snapshots


class ReplyBoundary(unittest.TestCase):
    def test_fit_and_overflow(self):
        # Accepted RPC + COMPOUND + SEQUENCE + PUTFH + READ header = 104.
        # COMMIT consumes 16 bytes on success, 8 on error.
        for cache, limit, error in ((True, 512, 10067), (False, 4096, 10066)):
            for tail, reserve in ((0, 0), (10, 8), (34, 12)):
                fit = boundary(512, 4096, cache, tail, False)
                extra = boundary(512, 4096, cache, tail, True)
                self.assertEqual(fit, (limit - 120 - reserve, tail or 5, error if tail else 0, limit))
                self.assertEqual(extra, (limit - 116 - reserve, 5, error, limit - reserve - 4))

    def test_cache_requested_when_both_caps_are_exceeded(self):
        self.assertEqual(boundary(512, 512, True, 0, True), (396, 5, 10067, 508))
        self.assertEqual(boundary(512, 515, True, 0, True), (396, 5, 10067, 508))
        self.assertEqual(boundary(512, 515, True, 0, False), (392, 5, 0, 512))


class GuestTrace(unittest.TestCase):
    def test_seed_and_every_sync_counter_must_match(self):
        record = ("# entries-in-buffer/entries-written: 2/2   #P:2\n"
                  " nfs-worker-3 [001] ..... 0.123456: ext4_sync_file_enter: dev 253,16 ino 14 parent 11 datasync 0 \n"
                  " nfs-worker-3 [000] ..... 0.123463: ext4_sync_file_exit: dev 253,16 ino 14 ret 0\n"
                  "EXT4_SYNC dev 253,16 ino 14  enter 1 exit 1 failed 0 intact 1\n"
                  "EXT4_TIME total_us 7 max_us 7 p50_us 7 p95_us 7 p99_us 7\n")
        trace = "BUDGET SEED 42 dev 253,16 ino 14\n"
        for byte, repeats in [(0, 1)] + [(n, 3 if 7 <= n <= 12 else 4) for n in range(1, 25)]:
            digest = sha256(bytes([byte]) * 4096 + bytes(1048576 - 4096)).hexdigest()
            trace += (f"BUDGET DATA {digest}\n" + record) * repeats
        for line in record.splitlines()[1:3]:
            trace += "BUDGET EVENT " + line.strip() + "\n"
        status = "READY\n" + "OBSERVED BUDGET 1\n" * 91 + "OBSERVED BUDGET END\n"
        self.assertEqual(snapshots(status, trace, 42, True), [1] * 91)
        for start, wrong in (("SEED 42", "SEED 43"), (digest, "0"*64),
                             ("BUDGET EVENT nfs-worker-3", "BUDGET EVENT nfsd-3"),
                             ("ino 14  enter", "ino 13  enter"), ("total_us 7", "total_us 6"),
                             ("BUDGET END", "BUDGET STOP"),
                             ("ret 0", "ret 5"), ("nfs-worker-3", "nfsd-3"),
                             ("exit 1", "exit 0"), ("failed 0", "failed 1"), ("2/2", "2/3"),
                             ("intact 1", "intact 0"), ("BUDGET 1", "BUDGET 2"), (record, "")):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "budget"):
                snapshots(status.replace(start, wrong, 1), trace.replace(start, wrong, 1), 42, True)

    def test_later_syncs(self):
        key = "dev 253,16 ino 14"
        start = f"nfsd-3 [000] ..... 1.123456: ext4_sync_file_enter: {key} parent 11 datasync 0"
        end = f"nfsd-3 [001] ..... 1.123463: ext4_sync_file_exit: {key} ret 0"
        again = start.replace("123456", "123464")
        last = end.replace("123463", "123466")
        self.assertEqual(events([start, end, again, last], "nfsd", key), [0, 7, 9])
        for bad in (last.replace("3 [", "4 ["), last.replace("ret 0", "ret 1"),
                    last.replace("ino 14", "ino 15"), end):
            with self.assertRaisesRegex(ValueError, "budget event"):
                events([start, end, again, bad], "nfsd", key)

    def test_guest_images(self):
        guest = Path(__file__).resolve().parents[1] / "linux"
        kernel, server = "a" * 64, "b" * 64
        init = sha256((guest / "init").read_bytes()).hexdigest()
        awk = sha256((guest / "sync.awk").read_bytes()).hexdigest()
        linux = [f"{awk}  /tmp/case/root/trace-budget", f"{kernel}  /boot/vmlinuz-test",
                 f"{init}  /tmp/case/root/init"]
        candidate = [*linux, f"{server}  /tmp/case/root/bin/glidenfs"]
        images("\n".join(linux), kernel, None)
        images("\n".join(candidate), kernel, server)
        with self.assertRaisesRegex(ValueError, "budget"):
            images("\n".join(candidate), kernel, None)
        for i, line in enumerate(candidate):
            for changed in ([], [line, line], ["f"*64 + line[64:]]):
                with self.subTest(i=i, changed=changed), self.assertRaisesRegex(ValueError, "budget"):
                    images("\n".join(candidate[:i] + changed + candidate[i+1:]), kernel, server)
