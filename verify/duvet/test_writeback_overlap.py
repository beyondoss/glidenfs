"""Offline checks for two connections in one issue-ordered wire capture."""
from itertools import permutations
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from commit_wire import words
from commit_writeback import Writer, outcome
from writeback_overlap import frames, post_verifier, streams, wire


def record(xid, direction, client):
    return words(xid, direction) + client


def exchanges(client, count):
    return [(record(x, 0, client), record(x, 1, client)) for x in range(1, count + 1)]


def capture(records):
    return b"".join(words(len(r)) + r for r in records)


class Overlap(unittest.TestCase):
    def setUp(self):
        self.a = exchanges(b"A", 12)
        self.b = exchanges(b"B", 9)
        before = self.a[:6] + self.b[:6] + self.a[6:8]
        self.before = [frame for pair in before for frame in pair]
        self.during = [self.a[8][0], *self.b[6], self.a[8][1]]
        self.after = [frame for pair in self.a[9:] + self.b[7:] for frame in pair]

    def test_separate_xid_spaces(self):
        raw = capture(self.before + self.during + self.after)
        self.assertEqual(streams(frames(raw)), (self.a, self.b))

    def test_only_nested_write(self):
        # Includes serialized calls in either order and both calls sent
        # together with the COMMIT reply read before the WRITE reply.
        for order in list(permutations(self.during))[1:]:
            with self.subTest(order=order), self.assertRaisesRegex(ValueError, "overlap order"):
                streams(self.before + list(order) + self.after)

    def test_incomplete_or_extra_frames(self):
        parts = self.before + self.during + self.after
        raw = capture(parts)
        for bad in (b"", raw[:-1], raw + b"x", raw + words(0), raw + capture(parts[:1]),
                    capture(parts[:-2]), capture(parts[:29] + parts[31:]),
                    capture([b"short", *parts[1:]]), words(0xffffffff) + raw[4:]):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                streams(frames(bad))

    def test_distinct_clients_on_one_live_server(self):
        raw = capture(self.before + self.during + self.after)

        def exchange(client, minor):
            result = NS(eir_clientid=client, eir_server_scope=b"scope",
                        eir_server_owner=NS(so_major_id=b"owner", so_minor_id=minor))
            return [], NS(resarray=[NS(opexchange_id=NS(eir_resok4=result))])

        a = (b"a", b"data", (1, b"A"))
        b = (b"b", b"data", (1, b"B"))
        for reason, client, minor, grant in (
                ("server", 2, 3, b), ("client", 1, 0, b),
                ("session", 2, 0, (a[0], *b[1:])),
                ("stateid", 2, 0, (*b[:2], a[2])),
                ("handles", 2, 0, (b[0], b"item", b[2]))):
            with (self.subTest(reason=reason),
                  patch("commit_writeback.open_file", side_effect=[a, grant]),
                  patch("writeback_overlap.decode", side_effect=[exchange(1, 0), exchange(client, minor)]),
                  self.assertRaisesRegex(ValueError, "overlap " + reason)):
                wire(raw, True, 1, True)


class CommitRetry(unittest.TestCase):
    def commit(self, candidate, verifier, change_call=False, change_reply=False):
        # Stub the XDR decoder and setup. The reader must compare actual
        # request and result bytes even when both decode successfully.
        q = NS(sa_sessionid=b"s", sa_slotid=0, sa_sequenceid=6, sa_highest_slotid=0, sa_cachethis=True)
        r = NS(sr_sessionid=b"s", sr_slotid=0, sr_sequenceid=6, sr_highest_slotid=0,
               sr_target_highest_slotid=0, sr_status_flags=1)
        args = [NS(argop=53, opsequence=q), NS(argop=22, opputfh=NS(object=b"fh")),
                NS(argop=5, switch=NS(offset=0, count=0)), NS(argop=10)]
        status = 5 if verifier is None else 0
        results = [NS(resop=53, opsequence=NS(sr_status=0, sr_resok4=r)), NS(resop=22, switch=NS(status=0)),
                   NS(resop=5, switch=NS(status=status), opcommit=NS(resok4=NS(writeverf=verifier)))]
        if not status:
            results.append(NS(resop=10, switch=NS(status=0), opgetfh=NS(resok4=NS(object=b"fh"))))
        reply = bytes(20) + words(status) + bytes(52)
        original = (words(8, 0), words(8) + reply + words(0))
        retry = (words(9, int(change_call)), words(9) + reply + words(int(change_reply)))
        with (patch("commit_writeback.open_file", return_value=(b"s", b"fh", None)),
              patch("commit_wire.decode", return_value=(args, NS(status=status, resarray=results)))):
            return outcome(Writer([original, retry], candidate, 1).commit(0, 6), b"original")

    def test_status_and_verifier(self):
        self.assertEqual(self.commit(True, None), "Error(5)")
        self.assertEqual(self.commit(False, None), "Error(5)")
        for verifier, expected in ((b"original", "SameVerifier"), (b"replaced", "NewVerifier")):
            self.assertEqual(self.commit(False, verifier), expected)
            with self.assertRaisesRegex(ValueError, "COMMIT status"):
                self.commit(True, verifier)

    def test_mismatched_retry(self):
        for change in ("change_call", "change_reply"):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "different retry"):
                self.commit(False, b"original", **{change: True})

    def test_changed_verifiers_must_match(self):
        self.assertIsNone(post_verifier(None, None))
        self.assertEqual(post_verifier(b"replaced", b"replaced"), b"replaced".hex())
        with self.assertRaisesRegex(ValueError, "post-COMMIT verifier"):
            post_verifier(b"replaced", b"distinct")
