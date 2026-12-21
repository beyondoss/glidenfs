"""The independent decoder reads captures with its own tables and rejects malformed ones."""
import unittest

from capsynth import call, capture, opaque, reply, seq_args, seq_res, u32
import wirecap as w

SID = bytes(range(16))


class Numbers(unittest.TestCase):
    def test_rfc_8881_error_and_operation_numbers(self):
        # RFC 8881 §15.1 and §18 numbers, written out here and not derived from the decoder tables.
        for number, name in ((10020, "NOFILEHANDLE"), (10036, "BADXDR"), (10052, "BADSESSION"),
                             (10053, "BADSLOT"), (10063, "SEQ_MISORDERED"), (10064, "SEQUENCE_POS"),
                             (10068, "RETRY_UNCACHED_REP"), (10071, "OP_NOT_IN_SESSION"),
                             (10074, "CLIENTID_BUSY"), (10081, "NOT_ONLY_OP"), (10022, "STALE_CLIENTID"),
                             (10070, "TOO_MANY_OPS"), (22, "INVAL"), (10006, "SERVERFAULT")):
            self.assertEqual(w.STATUS[number], name)
        for number, name in ((5, "COMMIT"), (24, "PUTROOTFH"), (38, "WRITE"), (41, "BIND_CONN_TO_SESSION"),
                             (42, "EXCHANGE_ID"), (43, "CREATE_SESSION"), (44, "DESTROY_SESSION"),
                             (53, "SEQUENCE"), (57, "DESTROY_CLIENTID"), (58, "RECLAIM_COMPLETE")):
            self.assertEqual(w.OPS[number], name)

    def test_layouts_parse(self):
        for text in (*w.ARGS.values(), *w.RESULTS.values()):
            w.parse_layout(text)
        with self.assertRaises(ValueError):
            w.parse_layout("{a:u33}")


class Decode(unittest.TestCase):
    def pair(self, xid=7):
        return [call(xid, seq_args(SID, 3, 0, 0), u32(24)),
                reply(xid, ("SEQUENCE", "OK", seq_res(SID, 3, 0)), ("PUTROOTFH", "OK", b""))]

    def test_sequence_fields_and_outcome(self):
        ex, = w.exchanges(capture(*self.pair()))
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "PUTROOTFH:OK"))
        self.assertEqual(ex.request.ops[0].sa_sequenceid, 3)
        self.assertEqual(ex.reply.ops[0].sr_sessionid, SID)

    def test_error_reply_has_no_body(self):
        ex, = w.exchanges(capture(call(9, seq_args(SID, 0, 0, 0)), reply(9, ("SEQUENCE", "SEQ_MISORDERED"))))
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:SEQ_MISORDERED",))
        self.assertEqual(ex.reply.status, "SEQ_MISORDERED")

    def test_malformed_captures_are_rejected(self):
        good = capture(*self.pair())
        for bad, why in ((good[:-1], "truncated"), (good[:6], "truncated"),
                         (capture(self.pair()[0]), "between a call and its reply"),
                         (capture(self.pair(7)[0], self.pair(8)[1]), "XID")):
            with self.assertRaisesRegex(w.WireError, why):
                w.exchanges(bad)
        # COMPOUND status must be the last operation's status (RFC 8881 §15.2).
        lie = bytearray(self.pair()[1])
        lie[24:28] = u32(10006)
        with self.assertRaisesRegex(w.WireError, "COMPOUND status"):
            w.exchanges(capture(self.pair()[0], bytes(lie)))
        # Nonzero XDR padding and trailing bytes.
        with self.assertRaises(w.WireError):
            w.exchanges(capture(self.pair()[0], self.pair()[1] + b"\0\0\0\0"))

    def test_a_deliberately_malformed_request_still_pairs_with_its_reply(self):
        short = call(5, seq_args(SID, 1, 0, 0), u32(5) + u32(1, 2))  # COMMIT with half its arguments
        ex, = w.exchanges(capture(short, reply(5, ("SEQUENCE", "OK", seq_res(SID, 1, 0)),
                                               ("COMMIT", "BADXDR"))))
        self.assertEqual([op.name for op in ex.request.ops], ["SEQUENCE", "COMMIT"])
        self.assertIn("malformed COMMIT arguments", ex.request.partial)
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "COMMIT:BADXDR"))

    def test_union_and_array_layouts(self):
        owner = bytes(8) + opaque(b"owner")
        args = u32(42) + owner + u32(0, 0) + u32(0)  # flags, SP4_NONE, no impl id
        ex, = w.exchanges(capture(call(1, args), reply(1, ("EXCHANGE_ID", "INVAL"))))
        self.assertEqual(ex.request.ops[0].eia_clientowner["co_ownerid"], b"owner")
        self.assertEqual(ex.request.ops[0].spa_how, 0)

    def readdir_reply(self, entries, tail=u32(1)):
        """READDIR4resok bytes (RFC 8881 §18.23.2): verifier, entries each preceded by TRUE, FALSE, eof."""
        body = bytes(8)
        for cookie, name in entries:
            body += u32(1) + u32(0, cookie) + opaque(name) + u32(0) + opaque(b"")
        return (call(3, seq_args(SID, 1, 0, 0), u32(26) + bytes(8) * 2 + u32(0, 4096, 1, 0)),
                reply(3, ("SEQUENCE", "OK", seq_res(SID, 1, 0)), ("READDIR", "OK", body + u32(0) + tail)))

    def test_an_optional_data_list_decodes_in_order_and_ends_at_false(self):
        ex, = w.exchanges(capture(*self.readdir_reply([(3, b"alpha"), (4, b"b")])))
        res = ex.reply.ops[1]
        self.assertEqual([(e["cookie"], e["name"]) for e in res.entries], [(3, "alpha"), (4, "b")])
        self.assertTrue(res.eof)
        empty, = w.exchanges(capture(*self.readdir_reply([], u32(0))))
        self.assertEqual((empty.reply.ops[1].entries, empty.reply.ops[1].eof), ([], False))

    def test_a_malformed_or_truncated_list_is_rejected(self):
        asked, answered = self.readdir_reply([(3, b"alpha"), (4, b"b")])
        # Tamper control: the reply cut anywhere inside the list or its eof flag (the frame length
        # follows the cut, so only the list grammar can reject it). The final 4 bytes are the flag.
        for cut in range(1, len(answered) - answered.index(b"alpha") + 8):
            with self.assertRaises(w.WireError, msg=f"cut {cut}"):
                w.exchanges(capture(asked, answered[:-cut]))
        # A discriminant that is neither TRUE nor FALSE.
        lie = answered.replace(u32(1) + u32(0, 3), u32(2) + u32(0, 3), 1)
        self.assertNotEqual(lie, answered)
        with self.assertRaisesRegex(w.WireError, "boolean 2"):
            w.exchanges(capture(asked, lie))
        # Trailing bytes after the eof flag.
        with self.assertRaisesRegex(w.WireError, "trailing"):
            w.exchanges(capture(*self.readdir_reply([(3, b"alpha")], u32(1) + u32(1))))


if __name__ == "__main__":
    unittest.main()
