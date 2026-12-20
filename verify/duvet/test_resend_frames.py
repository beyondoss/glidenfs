"""Offline controls for relay framing, phase boundaries and RPC correlation."""
import struct
import unittest

from resend_frames import frames


def record(xid, direction=0, payload=b""):
    return struct.pack(">III", 0x80000008 + len(payload), xid, direction) + payload


class RelayFrames(unittest.TestCase):
    def test_parallel_calls_and_out_of_order_replies(self):
        calls = [record(0, 0, b"data"), record(9), record(9, 1), record(0, 1), record(9)]
        for mode in ("hold", "disconnect"):
            self.assertEqual(frames(b"".join(calls), "CCSSH", "before", mode), [
                (0, 16, "C", calls[0][4:]), (16, 28, "C", calls[1][4:]),
                (28, 40, "S", calls[2][4:]), (40, 52, "S", calls[3][4:]),
                (52, 64, "H", calls[4][4:]),
            ])

    def test_released_or_reconnected_first_call(self):
        first = record(1, 0, bytes((1 << 20) - 8))
        for mode, source in (("hold", "R"), ("disconnect", "C")):
            got = frames(first + record(1, 1), source + "S", "after", mode)
            self.assertEqual(got[0], (0, len(first), source, first[4:]))
            self.assertEqual(got[1][1], len(first) + 12)

    def test_phase_and_source(self):
        for phase, mode, sources in (
                ("unknown", "hold", "CSH"), ("before", "other", "CSH"),
                ("before", "hold", "CS"), ("before", "hold", "HSH"),
                ("before", "hold", "RSH"), ("before", "hold", "XSH"),
                ("after", "hold", "CS"), ("after", "disconnect", "RS"),
                ("after", "hold", "RSHS"), ("after", "hold", "RSRS"),
                ("after", "disconnect", "CSRS"), ("after", "disconnect", "")):
            with self.subTest(sources=sources, mode=mode, phase=phase), self.assertRaises(ValueError):
                frames(b"".join(record(1, int(s == "S")) for s in sources), sources, phase, mode)

    def test_xid_and_direction(self):
        for sources, wire in (
                ("H", record(1, 1)), ("H", record(1, 2)),
                ("CSH", record(1, 1) + record(1) + record(2)),
                ("CSH", record(1) + record(1) + record(2)),
                ("CSH", record(1) + record(2, 1) + record(2)),
                ("CCSH", record(1) * 2 + record(1, 1) + record(2)),
                ("CH", record(1) + record(2))):
            with self.subTest(sources=sources, wire=wire), self.assertRaises(ValueError):
                frames(wire, sources, "before", "hold")
        with self.assertRaises(ValueError):
            frames(record(1), "R", "after", "hold")

    def test_marker_and_capture_lengths(self):
        one = record(1)
        for bad in (b"", one[:3], one[:-1], one + b"x", one * 2, b"\x00" + one[1:],
                    struct.pack(">II", 0x80000004, 1), record(1, 0, bytes((1 << 20) - 7))):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                frames(bad, "H", "before", "hold")
        with self.assertRaises(ValueError):
            frames(one, "CSH", "before", "hold")

    def test_parallel_callback_reuses_forward_xid(self):
        probe = self.probe(7)
        ack = record(7, 1, bytes(16))
        raw = record(7) + probe + record(7, 1) + ack
        got = frames(raw, "RSSC", "after", "hold")
        self.assertEqual([row[3] for row in got], [record(7)[4:], probe[4:], record(7, 1)[4:], ack[4:]])

    @staticmethod
    def probe(xid):
        return record(xid, 0, struct.pack(">8I", 2, 0x40000000, 1, 0, 1, 28, 42, 8)
                      + b"client-a" + bytes(20))

    def test_only_exact_callback_is_allowed(self):
        probe = self.probe(7)
        ack = record(7, 1, bytes(16))
        for offset in (8, 12, 20, 24, 28, 32, 40, 44, 52, 56, 60, 64, 68):
            bad = bytearray(probe)
            bad[offset] ^= 2
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                frames(bytes(bad) + ack + record(1), "SCH", "before", "hold")
        for bad in (record(7, 1), record(7, 1, bytes(20)), record(7, 1, bytes(15) + b"x"),
                    record(8, 1, bytes(16))):
            with self.subTest(reply=bad), self.assertRaises(ValueError):
                frames(probe + bad + record(1), "SCH", "before", "hold")

    def test_callback_pairing_and_source(self):
        probe = self.probe(7)
        ack = record(7, 1, bytes(16))
        for raw, sources in ((probe, "S"), (probe * 2 + ack, "SSC"), (ack, "C"),
                             (record(7) + ack, "CC"), (probe + ack, "SS")):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                frames(raw + record(1), sources + "H", "before", "hold")
        with self.assertRaises(ValueError):
            frames(probe + ack, "SH", "before", "hold")
        with self.assertRaises(ValueError):
            frames(ack, "R", "after", "hold")
