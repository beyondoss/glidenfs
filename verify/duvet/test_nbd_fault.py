import unittest
from nbd_fault import check

OFFSET = 9438208
WRITE = ("nbd_send_request Sending request to server: { .from = 9438208, .len = 4096, "
         ".cookie = 2, .flags = 0x0, .type = 1 (write) }")
FLUSH = ("nbd_send_request Sending request to server: { .from = 0, .len = 0, "
         ".cookie = 1, .flags = 0x0, .type = 3 (flush) }")
OK = "nbd_receive_simple_reply Got simple reply: { .error = 0 (success), cookie = 1 }"
ACK = OK.replace("cookie = 1", "cookie = 2")
EIO = OK.replace("0 (success)", "5 (EIO)")


def trace(*events):
    return "".join(f"{100 + i} {line}\n" for i, line in enumerate(events))


class DelayedError(unittest.TestCase):
    def test_seed_metadata_and_cookie_reuse(self):
        seed = trace(WRITE, ACK, FLUSH, OK)
        other = WRITE.replace("9438208", "0").replace("cookie = 2", "cookie = 1")
        data = trace(WRITE, ACK, FLUSH, OK, WRITE, other, OK, ACK, FLUSH, EIO, FLUSH, OK)
        self.assertEqual(check(data, OFFSET, len(seed)), dict(
            write_cookie=2, write_ack_ns=107, flush_cookie=1, flush_eio_ns=109,
            seed_requests=2, requests=4, writes=2, target_writes=1, flushes=2, failed_flushes=1))

    def test_rejects(self):
        for name, events in (
                ("wrong WRITE cookie", (WRITE, OK, FLUSH, EIO)),
                ("wrong FLUSH cookie", (WRITE, ACK, FLUSH, EIO.replace("cookie = 1", "cookie = 2"))),
                ("duplicate cookie", (WRITE, WRITE, ACK, FLUSH, EIO)),
                ("WRITE EIO", (WRITE, EIO.replace("cookie = 1", "cookie = 2"), FLUSH, OK)),
                ("FUA", (WRITE.replace("0x0", "0x1"), ACK, FLUSH, EIO)),
                ("wrong operation", (WRITE.replace("1 (write)", "0 (read)"), ACK, FLUSH, EIO)),
                ("short write", (WRITE.replace("4096", "512"), ACK, FLUSH, EIO)),
                ("wrong range", (WRITE.replace("9438208", "0"), ACK, FLUSH, EIO)),
                ("early FLUSH", (WRITE, FLUSH, ACK, EIO)),
                ("earlier success", (WRITE, ACK, FLUSH, OK, FLUSH, EIO)),
                ("missing reply", (WRITE, ACK, FLUSH)),
                ("trailing request", (WRITE, ACK, FLUSH, EIO, WRITE.replace("9438208", "0"))),
                ("partial reply", (WRITE, ACK, FLUSH, EIO[:-1]))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(trace(*events), OFFSET, 0)

    def test_framing_and_seed_only(self):
        data = trace(WRITE, ACK, FLUSH, EIO)
        for text, start in ((data, len(trace(WRITE))), (data, len(trace(WRITE, ACK))),
                            (data, 1), (data[:-1], 0), (data.replace("101 ", "104 "), 0)):
            with self.subTest(start=start), self.assertRaises(ValueError):
                check(text, OFFSET, start)

    def test_exact(self):
        first = WRITE.replace("9438208", "16841728").replace("4096", "2048")
        other = WRITE.replace("9438208", "16778240").replace("4096", "1024")
        before = (WRITE, ACK, first, ACK, FLUSH, EIO)
        after = (other, ACK, FLUSH, OK)
        result = check(trace(*before, *after), OFFSET, 0, exact=True)
        self.assertEqual(result["operations"], [
            (1, OFFSET, 4096, 0), (1, 16841728, 2048, 0), (3, 0, 0, 5),
            (1, 16778240, 1024, 0), (3, 0, 0, 0)])
        self.assertEqual(result["final_flush_ack_ns"], 109)
        # The reference's journal is where its own volume leaves it.
        reference = tuple(line.replace("16841728", "16793600") for line in before)
        extra = trace(*reference, *after, FLUSH, OK)
        self.assertEqual(check(extra, OFFSET, 0, exact=True, linux=True)["flushes"], 3)
        for text, linux in ((extra, False), (trace(*before, *after, FLUSH, OK), False),
                            (trace(*before, *after), True), (trace(*reference, *after), False)):
            with self.subTest(linux=linux), self.assertRaises(ValueError):
                check(text, OFFSET, 0, exact=True, linux=linux)
        for tail in [(FLUSH, EIO), (FLUSH, OK, FLUSH, OK), (other, ACK)]:
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                check(trace(*reference, *after, *tail), OFFSET, 0, exact=True, linux=True)
        for name, events in (
                ("missing final FLUSH", before + after[:2]),
                ("missing second write", before + after[2:]),
                ("missing first metadata", before[:2] + before[4:] + after),
                ("extra target write", before + (WRITE, ACK) + after),
                ("partial target overwrite", before + (WRITE.replace("4096", "512"), ACK) + after),
                ("overlapping metadata", before + (other.replace("16778240", "9437696"),) + after[1:]),
                ("wrong metadata", before + (first, ACK, FLUSH, OK)),
                ("second error", before + after[:-1] + (EIO,)),
                ("extra metadata", before + after + (other, ACK)),
                ("unexpected success", before[:-1] + (OK,) + after),
                ("swapped ordering", before[:2] + after[:2] + before[4:] + before[2:4] + after[2:]),
                ("wrong EIO", before[:-1] + (EIO.replace("(EIO)", "(success)"),) + after),
                ("unmatched teardown", before + after + (FLUSH,))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(trace(*events), OFFSET, 0, exact=True)
