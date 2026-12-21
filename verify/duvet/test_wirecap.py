"""The independent decoder reads captures with its own tables and rejects malformed ones."""
import unittest

from capsynth import (accepted, Back, call, capture, cb_call, cb_reply, compound_args, compound_results, denied,
                      gss_call, gss_cred, gss_reply, integrity, opaque, reply, rpc_call, seq_args, seq_res, u32)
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


class Illegal(unittest.TestCase):
    """RFC 8881 §15.1.3.4: an opcode the server does not know is answered OP_ILLEGAL, never by its own number."""

    def test_unknown_request_opcode_is_answered_as_illegal(self):
        ex, = w.exchanges(capture(call(4, seq_args(SID, 1, 0, 0), u32(59)),
                                  reply(4, ("SEQUENCE", "OK", seq_res(SID, 1, 0)), ("ILLEGAL", "OP_ILLEGAL"))))
        self.assertEqual([op.name for op in ex.request.ops], ["SEQUENCE", "OP59"])
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "ILLEGAL:OP_ILLEGAL"))

    def test_a_defined_operation_is_never_answered_as_illegal(self):
        with self.assertRaisesRegex(w.WireError, "result ILLEGAL answers PUTROOTFH"):
            w.exchanges(capture(call(4, u32(24)), reply(4, ("ILLEGAL", "OP_ILLEGAL"))))

    def test_an_unknown_opcode_answered_by_another_operation_is_rejected(self):
        with self.assertRaisesRegex(w.WireError, "result PUTROOTFH answers OP59"):
            w.exchanges(capture(call(4, u32(59)), reply(4, ("PUTROOTFH", "OK", b""))))
        with self.assertRaisesRegex(w.WireError, "result ILLEGAL answers OP59"):
            w.exchanges(capture(call(4, u32(59)), reply(4, ("ILLEGAL", "NOTSUPP"))))


class Direction(unittest.TestCase):
    PROG = 0x40000101

    def callback(self, xid=9):
        seq = (11, SID + u32(3, 0, 0, 0, 0))  # CB_SEQUENCE, no referring calls
        return (cb_call(xid, self.PROG, seq, (10, u32(5))),
                cb_reply(xid, 0, (11, 0, SID + u32(3, 0, 0, 5)), (10, 0, b"")))

    def test_a_callback_pairs_by_direction_and_may_nest_in_a_forechannel_call(self):
        fore = [call(9, seq_args(SID, 3, 0, 0), u32(24)),
                reply(9, ("SEQUENCE", "OK", seq_res(SID, 3, 0)), ("PUTROOTFH", "OK", b""))]
        cb_call_, cb_reply_ = self.callback(xid=9)  # the same XID in the other direction
        ex_fore, ex_cb = w.exchanges(capture(fore[0], cb_call_, cb_reply_, fore[1]))
        self.assertEqual((ex_fore.back, ex_cb.back), (False, True))
        self.assertEqual(ex_cb.request.rpc["minor"], 1)
        self.assertEqual([op.name for op in ex_cb.request.ops], ["CB_SEQUENCE", "CB_RECALL_SLOT"])
        self.assertEqual(ex_cb.request.ops[0].csa_referring_call_lists, [])
        self.assertEqual(ex_cb.request.ops[1].rsa_target_highest_slotid, 5)
        self.assertEqual(w.outcome(ex_cb.reply), ("CB_SEQUENCE:OK", "CB_RECALL_SLOT:OK"))

    def test_a_reply_that_answers_no_call_or_a_call_with_no_reply_is_rejected(self):
        c, r = self.callback()
        with self.assertRaisesRegex(w.WireError, "answers no call"):
            w.exchanges(capture(Back(bytes(r))))
        with self.assertRaisesRegex(w.WireError, "between a call and its reply"):
            w.exchanges(capture(c))
        plain = bytes(r)  # the same reply without the direction bit answers a forechannel call that was never made
        with self.assertRaisesRegex(w.WireError, "answers no call"):
            w.exchanges(capture(c, plain))

    def test_a_closed_call_is_the_last_frame_and_never_answered(self):
        # verify/EVIDENCE.md "Closed connections": nothing follows a closed call, and no reply answers it.
        a = [call(1, seq_args(SID, 1, 0, 0)), reply(1, ("SEQUENCE", "BADSLOT", b""))]
        b = call(2, seq_args(SID, 2, 0, 0))
        self.assertIsNone(w.exchanges(capture(*a, b), {2})[1].reply)
        with self.assertRaisesRegex(w.WireError, "between a call and its reply"):
            w.exchanges(capture(*a, b), set())
        with self.assertRaisesRegex(w.WireError, "frames follow its call"):
            w.exchanges(capture(*a, b, *a), {2})
        with self.assertRaisesRegex(w.WireError, "frames follow its call"):
            w.exchanges(capture(b, call(3, seq_args(SID, 3, 0, 0)), reply(3, ("SEQUENCE", "BADSLOT", b""))), {2})
        answered = w.exchanges(capture(b, reply(2, ("SEQUENCE", "BADSLOT", b""))), {2})
        self.assertIsNotNone(answered[0].reply)  # a claim over an answered call leaves the reply in place

    def test_cb_null_and_cb_recall(self):
        null = Back(rpc_call(2, self.PROG, 1, 0))
        recall = cb_call(3, self.PROG, (11, SID + u32(1, 0, 0, 0, 0)), (4, u32(1) + bytes(12) + u32(0) + opaque(b"fh")))
        a, b = w.exchanges(capture(null, Back(accepted(2, 0)), recall,
                                   cb_reply(3, 0, (11, 0, SID + u32(1, 0, 0, 0)), (4, 0, b""))))
        self.assertEqual((a.request.rpc["proc"], a.request.rpc["prog"], a.reply.rpc.get("accept_stat")), (0, self.PROG, None))
        self.assertEqual(b.request.ops[1].fh, b"fh")


class Rpc(unittest.TestCase):
    """Calls below COMPOUND keep their RPC header; replies keep the rejection detail (RFC 5531 §9)."""

    def test_null_has_a_void_argument_and_result(self):
        ex, = w.exchanges(capture(rpc_call(1, 100003, 4, 0), accepted(1, 0)))
        self.assertEqual((ex.request.rpc["proc"], ex.request.ops, ex.reply.ops), (0, [], []))
        with self.assertRaises(w.WireError):
            w.exchanges(capture(rpc_call(1, 100003, 4, 0), accepted(1, 0, u32(0))))
        with self.assertRaises(w.WireError):
            w.exchanges(capture(rpc_call(1, 100003, 4, 0, body=u32(0)), accepted(1, 0)))

    def test_rejections_carry_their_detail(self):
        for xid, raw, want in (
                (1, rpc_call(1, 100003, 4, 1, rpcvers=3), denied(1, 0, 2, 2)),
                (2, rpc_call(2, 100004, 4, 1), accepted(2, 1)),
                (3, rpc_call(3, 100003, 3, 1), accepted(3, 2, u32(4, 4))),
                (4, rpc_call(4, 100003, 4, 2), accepted(4, 3)),
                (5, rpc_call(5, 100003, 4, 1, flavor=99, body=opaque(b"") + u32(1, 0)), denied(5, 1, 2))):
            ex, = w.exchanges(capture(raw, want))
            self.assertEqual(ex.reply.ops, [], xid)
            self.assertIn(ex.reply.rpc.get("reply_stat") or ex.reply.rpc["accept_stat"], (1, 2, 3), xid)
        ex, = w.exchanges(capture(rpc_call(1, 100003, 4, 1, rpcvers=3), denied(1, 0, 2, 2)))
        self.assertEqual((ex.reply.rpc["reject_stat"], ex.reply.rpc["low"], ex.reply.rpc["high"]), (0, 2, 2))
        ex, = w.exchanges(capture(rpc_call(3, 100003, 3, 1), accepted(3, 2, u32(4, 4))))
        self.assertEqual((ex.reply.rpc["accept_stat"], ex.reply.rpc["low"]), (2, 4))


class Attributes(unittest.TestCase):
    def getattr_pair(self, mask, vals):
        res = u32(len(mask), *mask) + opaque(vals)
        return capture(call(1, seq_args(SID, 1, 0, 0), u32(9, 1, 1)),
                       reply(1, ("SEQUENCE", "OK", seq_res(SID, 1, 0)), ("GETATTR", "OK", res)))

    def test_supported_attrs_and_named_attr_decode_by_number(self):
        # supported_attrs (0) naming attributes 0 and 33, then named_attr (7) false.
        vals = u32(2, 1, 1 << 1) + u32(0)
        ex, = w.exchanges(self.getattr_pair([1 << 0 | 1 << 7], vals))
        attrs = ex.reply.ops[1].obj_attributes
        self.assertEqual((attrs["numbers"], attrs["attrs"], attrs["attrs_stop"]), ([0, 7], {0: [0, 33], 7: False}, None))

    def test_decoding_stops_at_an_attribute_without_a_layout_and_says_so(self):
        vals = u32(0)
        ex, = w.exchanges(self.getattr_pair([1 << 0 | 1 << 24], u32(0, 0)))
        attrs = ex.reply.ops[1].obj_attributes
        self.assertEqual((attrs["attrs"], attrs["attrs_stop"]), ({0: []}, 24))
        del vals


if __name__ == "__main__":
    unittest.main()


class Gss(unittest.TestCase):
    """RPCSEC_GSS (RFC 2203, RFC 5403): credential, context creation, the three services, the opaque ones."""

    ARGS = (compound_args(seq_args(SID, 3, 0, 0), u32(24)),
            compound_results(("SEQUENCE", "OK", seq_res(SID, 3, 0)), ("PUTROOTFH", "OK", b"")))

    def data(self, service, seq=5, xid=11, body_seq=None, reply_seq=None):
        args, results = self.ARGS
        cred = gss_cred("DATA", seq, service)
        if service == "integrity":
            args = integrity(seq if body_seq is None else body_seq, args)
            results = integrity(seq if reply_seq is None else reply_seq, results)
        return capture(gss_call(xid, cred, args), gss_reply(xid, results))

    def test_credential_fields_are_decoded(self):
        for version in (1, 2):
            ex, = w.exchanges(self.data("none") if version == 1 else capture(
                gss_call(1, gss_cred("DATA", 9, "none", b"handle!!", 2), self.ARGS[0]), gss_reply(1, self.ARGS[1])))
            self.assertEqual((ex.request.gss["procedure"], ex.request.gss["service"], ex.request.gss["version"]),
                             ("DATA", "none", version))
        self.assertEqual(ex.request.gss["seq_num"], 9)
        self.assertEqual(ex.request.gss["handle"], b"handle!!")
        self.assertEqual(ex.request.gss["verifier"], b"MIC-OF-HEADER")

    def test_bad_credentials_are_rejected(self):
        for cred, why in ((gss_cred(version=3), "version 3"),
                          (u32(1, 9, 1, 1) + opaque(b"h"), "procedure 9"),
                          (u32(1, 0, 1, 7) + opaque(b"h"), "service 7"),
                          (gss_cred() + u32(0), "trailing")):
            with self.assertRaisesRegex(w.WireError, why):
                w.exchanges(capture(gss_call(2, cred, self.ARGS[0]), gss_reply(2, self.ARGS[1])))

    def test_svc_none_carries_the_compound_in_the_clear(self):
        ex, = w.exchanges(self.data("none"))
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "PUTROOTFH:OK"))
        self.assertEqual(ex.request.ops[0].sa_sequenceid, 3)
        self.assertEqual(ex.reply.gss["service"], "none")

    def test_svc_integrity_carries_seq_num_then_the_compound(self):
        ex, = w.exchanges(self.data("integrity"))
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "PUTROOTFH:OK"))
        self.assertEqual(ex.request.ops[0].sa_sequenceid, 3)
        self.assertEqual(ex.request.gss["body_seq_num"], 5)
        self.assertEqual(ex.request.gss["checksum"], b"CHECKSUM")  # recorded, never verified
        self.assertEqual(ex.reply.gss["body_seq_num"], 5)
        # Offsets stay offsets into the reply message: the tamper controls write there.
        frame = w.frames(self.data("integrity"))[1][1]
        poked = bytearray(frame)
        poked[ex.reply.status_at:ex.reply.status_at + 4] = u32(10006)
        self.assertEqual(w.decode_reply(bytes(poked), ex.request).status, "SERVERFAULT")

    def test_a_body_seq_num_that_differs_from_the_credential_fails(self):
        # RFC 2203 §5.3.2.2: "seq_num must have the same value as in the credential". Tamper control.
        with self.assertRaisesRegex(w.WireError, "request body seq_num 6 differs from the credential's 5"):
            w.exchanges(self.data("integrity", body_seq=6))
        with self.assertRaisesRegex(w.WireError, "reply body seq_num 4 differs from the credential's 5"):
            w.exchanges(self.data("integrity", reply_seq=4))

    def test_integrity_body_is_bounded_and_needs_its_checksum(self):
        args, results = self.ARGS
        cred = gss_cred("DATA", 5, "integrity")
        # Bytes after the last operation inside databody_integ are the case's to assert, as for AUTH_SYS.
        ex, = w.exchanges(capture(gss_call(3, cred, integrity(5, args + u32(0))), gss_reply(3, integrity(5, results))))
        self.assertEqual(ex.request.trailing, 4)
        with self.assertRaises(w.WireError):  # no checksum
            w.exchanges(capture(gss_call(3, cred, opaque(u32(5) + args)), gss_reply(3, integrity(5, results))))
        with self.assertRaises(w.WireError):  # a result body cut inside its databody_integ
            w.exchanges(capture(gss_call(3, cred, integrity(5, args)), gss_reply(3, integrity(5, results[:-4]))))

    def test_privacy_is_opaque_and_says_so(self):
        # RFC 2203 §5.3.2.3: without keys the body is not readable. Nothing is guessed.
        args, results = self.ARGS
        ex, = w.exchanges(capture(gss_call(4, gss_cred("DATA", 7, "privacy"), opaque(b"\x01" * 40)),
                                  gss_reply(4, opaque(b"\x02" * 36))))
        self.assertEqual((ex.request.ops, ex.reply.ops), ([], []))
        self.assertIn("privacy", ex.request.partial)
        self.assertIn("privacy", ex.reply.partial)
        self.assertEqual(ex.request.gss["privacy_bytes"], 40)
        self.assertEqual(w.outcome(ex.reply), ())

    def test_context_creation_exchanges(self):
        init = gss_call(1, gss_cred("INIT", 0, "none", b""), opaque(b"AP-REQ"), procedure=0)
        done = gss_reply(1, opaque(b"ctx-handle") + u32(0, 0, 128) + opaque(b"AP-REP"))
        more = gss_call(2, gss_cred("CONTINUE_INIT", 0, "none", b"ctx-handle"), opaque(b"tok2"), procedure=0)
        cont = gss_reply(2, opaque(b"ctx-handle") + u32(1, 0, 128) + opaque(b"tok3"))
        destroy = gss_call(3, gss_cred("DESTROY", 4, "none", b"ctx-handle"), procedure=0)
        gone = gss_reply(3)
        a, b, c = w.exchanges(capture(init, done, more, cont, destroy, gone))
        self.assertEqual((a.request.gss["procedure"], a.request.gss["token"]), ("INIT", b"AP-REQ"))
        self.assertEqual(a.reply.gss["result"]["handle"], b"ctx-handle")
        self.assertEqual((a.reply.gss["result"]["major_name"], a.reply.gss["result"]["seq_window"]), ("COMPLETE", 128))
        self.assertEqual(b.reply.gss["result"]["major_name"], "CONTINUE_NEEDED")
        self.assertEqual(c.request.gss["procedure"], "DESTROY")
        self.assertEqual(w.outcome(a.reply), ())
        with self.assertRaises(w.WireError):  # an INIT that leaves bytes after its token
            w.exchanges(capture(init + u32(0), done))
        with self.assertRaises(w.WireError):  # an INIT reply cut short
            w.exchanges(capture(init, done[:-8]))

    def test_denied_reply_reports_the_auth_error(self):
        denied = u32(5, 1, 1, 1, 14)  # MSG_DENIED, AUTH_ERROR, RPCSEC_GSS_CTXPROBLEM
        ex, = w.exchanges(capture(gss_call(5, gss_cred("DATA", 2, "integrity"), integrity(2, self.ARGS[0])), denied))
        self.assertEqual((ex.reply.rpc["auth_stat"], ex.reply.rpc["auth_name"]), (14, "RPCSEC_GSS_CTXPROBLEM"))

    def test_channel_binding_procedure_and_service(self):
        # RFC 5403 §3.3: the NULL procedure; both verifiers carry the bind structures.
        verf = opaque(b"tls-unique") + opaque(b"\x06\x09oid") + opaque(b"MIC")
        bind = gss_call(6, gss_cred("BIND_CHANNEL", 3, "none", b"ctx", 2), verifier=verf, procedure=0)
        ok = gss_reply(6, verifier=u32(0) + opaque(b"MIC2"))
        ex, = w.exchanges(capture(bind, ok))
        self.assertEqual(ex.request.gss["bind"]["prefix"], b"tls-unique")
        self.assertEqual(ex.reply.gss["result"], {"stat": 0, "mic": b"MIC2"})
        # RFC 5403 §3.4: channel_prot is like none with AUTH_NONE verifiers.
        args, results = self.ARGS
        ex, = w.exchanges(capture(gss_call(7, gss_cred("DATA", 4, "channel_prot", b"ctx", 2), args,
                                           verifier=b"", verifier_flavor=0),
                                  gss_reply(7, results, verifier=b"", verifier_flavor=0)))
        self.assertEqual(w.outcome(ex.reply), ("SEQUENCE:OK", "PUTROOTFH:OK"))

    def test_an_auth_sys_credential_is_read_into_the_call_header(self):
        # RFC 5531 Appendix A authsys_parms: stamp 13, "fake name", uid 17, gid 19, no groups.
        body = u32(13) + opaque(b"fake name") + u32(17, 19, 0)
        ex, = w.exchanges(capture(rpc_call(5, 100003, 4, 0, flavor=1, cred=body), accepted(5, 0)))
        self.assertEqual(ex.request.rpc["auth_sys"],
                         {"stamp": 13, "machinename": b"fake name", "uid": 17, "gid": 19, "gids": []})
        # An empty credential names no user.
        ex, = w.exchanges(capture(rpc_call(5, 100003, 4, 0, flavor=1, cred=b""), accepted(5, 0)))
        self.assertNotIn("auth_sys", ex.request.rpc)
        # A body that is not exactly one authsys_parms is a malformed capture, never a guessed user:
        # trailing bytes, truncation, machinename over 255 bytes, more than 16 gids.
        for bad in (body + u32(1), body[:-4], u32(13) + opaque(b"x" * 256) + u32(17, 19, 0),
                    u32(13) + opaque(b"fake name") + u32(17, 19, 17) + u32(*range(17))):
            with self.assertRaises(w.WireError):
                w.exchanges(capture(rpc_call(5, 100003, 4, 0, flavor=1, cred=bad), accepted(5, 0)))

    def test_other_flavors_are_untouched(self):
        ex, = w.exchanges(capture(*Decode.pair(Decode())))
        self.assertIsNone(ex.request.gss)
        self.assertEqual(ex.request.rpc["flavor"], 1)
