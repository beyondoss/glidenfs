"""Only clean, recovery-enabled GlideNFS exports have a known start sequence."""
import unittest

from commit_restart import check_epochs, drift, same_start


def verifier(epoch, start, mask=0):
    return ((epoch << 40 | start) ^ mask).to_bytes(8, "big")


class VerifierEpochs(unittest.TestCase):
    def test_two_and_three_starts(self):
        for mask in (0, 1, 0x123456789ABCDEF0, 2**64 - 1):
            with self.subTest(mask=mask):
                values = [verifier(epoch, 7 * epoch, mask) for epoch in (1, 2, 3)]
                check_epochs(*values[:2])
                check_epochs(*values)

    def test_distinct_values_alone_are_insufficient(self):
        for starts in ((1, 3), (1, 2, 4), (1, 3, 2), (0, 1, 2)):
            values = [verifier(n, 7 * i) for i, n in enumerate(starts)]
            with self.subTest(starts=starts), self.assertRaisesRegex(ValueError, "verifier epoch"):
                check_epochs(*values)
        with self.assertRaisesRegex(ValueError, "verifier epoch"):
            check_epochs(*(verifier(n, n)[::-1] for n in (1, 2, 3)))
        with self.assertRaisesRegex(ValueError, "verifier epoch"):
            check_epochs(b"\x01", b"\x02")
        # Bit 39 is never drawn, so it belongs to the mask and cannot change.
        with self.assertRaisesRegex(ValueError, "verifier epoch"):
            check_epochs(verifier(1, 7), verifier(2, 1 << 39 | 9))

    def test_random_part_differs_between_starts(self):
        for drawn in ((0, 0), (7, 7, 9), (7, 9, 7), (7, 9, 9)):
            values = [verifier(epoch, start, 0x123456789ABCDEF0) for epoch, start in enumerate(drawn, 1)]
            with self.subTest(drawn=drawn), self.assertRaisesRegex(ValueError, "verifier start"):
                check_epochs(*values)
        stream = [(b"call", bytes(4) + verifier(2, 9))]
        self.assertEqual(same_start(stream, ((0, -8),), verifier(1, 7)),
                         [(b"call", bytes(4) + verifier(2, 7))])

    def test_drift_changes_every_result_of_one_start_only(self):
        old, new = (verifier(n, n) for n in (1, 2))
        # COMMIT GETFH has a trailing result. WRITE and terminal COMMIT do not.
        for positions in (((13, -8), (14, -8), (15, -8)), ((4, 96), (6, -8), (7, 96))):
            stream = [(b"call", b"unrelated")] * 23
            for i, offset in positions:
                stream[i] = b"call", bytes(96) + new + (b"GETFH" if offset == 96 else b"")
            original = stream.copy()
            changed = drift(stream, positions)
            self.assertEqual(original, stream)
            self.assertEqual([i for i in range(23) if stream[i] != changed[i]], [i for i, _ in positions])
            values = {changed[i][1][96:104] for i, _ in positions}
            self.assertEqual(len(values), 1)
            wrong, = values
            self.assertNotIn(wrong, (old, new))
            with self.assertRaisesRegex(ValueError, "verifier epoch"):
                check_epochs(old, wrong)
            for i, _ in positions:
                self.assertEqual(changed[i], (b"call", bytes(96) + wrong + original[i][1][104:]))


class ReclaimReservations(unittest.TestCase):
    def test_both_boot_boundaries(self):
        from commit_reclaim import check_reservations
        boots = ["first", "second"]
        one, two = ("RECLAIM_STATE " + b + " UUID volume digest" for b in boots)
        old = "RECLAIM_EPOCH first 0000000000000001"
        resumed = "RECLAIM_EPOCH second 0000000000000001"
        issued = "RECLAIM_EPOCH second 0000000000000002"
        linux = "\n".join([one, two])
        lines = [old, one, resumed, two, issued]
        trace = "\n".join(lines)
        check_reservations(linux, boots, False)
        check_reservations(trace, boots, True)
        with self.assertRaises(ValueError):
            check_reservations(trace, boots, False)
        for wrong in [linux, trace.replace(issued, resumed), trace.replace(old, resumed),
                      trace.replace(resumed, issued), trace.replace(issued, issued + '0'),
                      "\n".join([old, one, two, resumed, issued]), trace + "\n" + issued,
                      *(trace.replace(line, "") for line in lines)]:
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "reclaim epoch record"):
                check_reservations(wrong, boots, True)
