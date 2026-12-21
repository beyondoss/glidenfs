"""The generic row decision: verified, mismatch, declared deviation, pynfs agreement and every control."""
import json
from pathlib import Path
import tempfile
import unittest

from capsynth import (call, capture, compound_args, compound_results, dump, gss_call, gss_cred, gss_reply, integrity,
                      manifest, opaque, reply, seq_args, seq_res, u32)
import rowev
import wirecap as w
import wirecap

SID = bytes(range(16))
BUILD = "ab" * 32
TABLE = """
family = "demo"
audit = ""
[[case]]
name = "demo"
test = "live_ext4_demo"

[[row]]
id = "D1"
case = "demo"
offsets = [10]
quote = "alpha beta"
step = "zero"
expect = ["SEQUENCE:SEQ_MISORDERED"]

[[row]]
id = "D2"
case = "demo"
offsets = [20]
quote = "gamma"
step = "slot"
expect = ["SEQUENCE:BADSLOT"]
[row.deviation.linux]
why = "Linux answers INVAL for a slot beyond the table"
expect = ["SEQUENCE:INVAL"]

[[row]]
id = "D3"
case = "demo"
offsets = [30]
quote = "delta"
step = "replay"
expect = ["SEQUENCE:OK"]
assert = ["res.SEQUENCE.sr_sequenceid == req.SEQUENCE.sa_sequenceid",
          "res.SEQUENCE.sr_slotid == at('first').res.SEQUENCE.sr_slotid"]
pynfs = ["SEQ9"]

[[row]]
id = "D4"
case = "demo"
offsets = [40]
quote = "eps"
step = "zero"
expect = ["SEQUENCE:SEQ_MISORDERED"]
peers = ["glidenfs"]
solo = "GlideNFS-only behaviour"

[[row]]
id = "D5"
"""
SPEC = " " * 10 + "alpha beta" + " " * 10 + "gamma" + " " * 5 + "delta" + " " * 5 + "eps" + " " * 600


def pair(xid, seqid, slot, status, flags=0):
    body = seq_res(SID, seqid, slot, flags=flags) if status == "OK" else b""
    return [call(xid, seq_args(SID, seqid, slot, slot)), reply(xid, ("SEQUENCE", status, body))]


def wire(slot_status):
    return capture(*pair(1, 0, 0, "SEQ_MISORDERED"), *pair(2, 1, 9, slot_status),
                   *pair(3, 1, 0, "OK"), *pair(4, 1, 0, "OK"))


def rows(peer):
    base = {"capture": "client.wire"}
    return [{**base, "id": "D1", "step": "zero", "xid": 1, "offsets": [10]},
            {**base, "id": "D2", "step": "slot", "xid": 2, "offsets": [20]},
            {**base, "id": "D3", "step": "replay", "xid": 4, "offsets": [30]},
            {**base, "id": "D4", "step": "zero", "xid": 1, "offsets": [40]}] + \
           [{**base, "id": "first-marker", "step": "first", "xid": 3, "offsets": []}]


class Rows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "demo.toml").write_text(TABLE)
        # The marker row is not in the table: drop it from the manifests, keep `first` for at().
        self.table = rowev.Table(self.root / "demo.toml")
        self.outcomes = {"linux": {"SEQ9": "PASS"}, "glidenfs": {"SEQ9": "PASS"}}

    def tearDown(self):
        self.tmp.cleanup()

    def data(self, linux_slot="INVAL", glide_slot="BADSLOT"):
        def case(peer, slot):
            entries = [e for e in rows(peer) if e["id"] != "first-marker"]
            entries[2]["step"] = "replay"
            entries.append({"capture": "client.wire", "id": "D1", "step": "first", "xid": 3, "offsets": [10]})
            m = manifest("demo", peer, BUILD, entries)
            return rowev.Case(json.loads(dump(m)), {"client.wire": wire(slot)})
        return {("demo", "linux"): case("linux", linux_slot), ("demo", "glidenfs"): case("glidenfs", glide_slot)}

    def decide(self, data=None, **kw):
        return rowev.decide(self.table, data or self.data(), BUILD, outcomes=kw.get("outcomes", self.outcomes),
                            spec=kw.get("spec"))

    def test_verified_with_declared_deviation_and_counts(self):
        # The `first` step is registered under D1 in both manifests so D3 can reference it.
        got, extra = self.decide()
        self.assertEqual({k: r.state for k, r in got.items()},
                         {"D1": "verified", "D2": "verified", "D3": "verified", "D4": "verified", "D5": "missing"})
        self.assertEqual(extra, [])
        self.assertEqual(got["D2"].deviations, ["slot: Linux answers INVAL for a slot beyond the table"])
        self.assertEqual(rowev.counts(self.table, got), (4, 4, 5))
        self.assertIn("demo: 4 verified / 4 observed / 5 total (1 reference deviations)", rowev.line(self.table, got))

    def test_glidenfs_breaking_the_rfc_is_a_mismatch(self):
        got, _ = self.decide(self.data(glide_slot="INVAL"))
        self.assertEqual(got["D2"].state, "mismatch")
        self.assertTrue(got["D2"].observed)
        self.assertEqual(rowev.counts(self.table, got)[:2], (3, 4))

    def test_undeclared_or_wrong_deviation_is_not_verified(self):
        got, _ = self.decide(self.data(linux_slot="BADSLOT"))
        self.assertEqual(got["D2"].state, "mismatch")  # Linux follows the RFC, so the declared deviation is wrong
        got, _ = self.decide(self.data(linux_slot="NOTSUPP"))
        self.assertEqual(got["D2"].state, "mismatch")
        self.assertIn("declared deviation", got["D2"].reasons[0])

    def test_legacy_rows_and_the_cross_check(self):
        text = TABLE.replace('id = "D5"', 'id = "D5"\nlegacy = "old5"').replace(
            'id = "D1"', 'id = "D1"\nlegacy = "old1"')
        (self.root / "legacy.toml").write_text(text)
        table = rowev.Table(self.root / "legacy.toml")
        both = {"old1": "verified", "old5": "verified"}
        got, _ = rowev.decide(table, self.data(), BUILD, outcomes=self.outcomes, external=both)
        self.assertEqual(got["D5"].state, "verified")  # no case: the family's own reader decides
        self.assertEqual(got["D1"].state, "verified")
        self.assertEqual(rowev.counts(table, got), (5, 5, 5))
        self.assertIn("(1 by the family's own reader)", rowev.line(table, got))
        # The reader disagrees with the wire: the row is not verified, and a reader that saw it only observed it.
        got, _ = rowev.decide(table, self.data(), BUILD, outcomes=self.outcomes,
                              external={"old1": "observed", "old5": "observed"})
        self.assertEqual((got["D1"].state, got["D5"].state), ("unverified", "unverified"))
        self.assertIn("family's own reader", got["D1"].reasons[0])
        got, _ = rowev.decide(table, self.data(), BUILD, outcomes=self.outcomes, external={})
        self.assertEqual(got["D5"].state, "missing")

    def test_pynfs_must_agree_on_both_peers(self):
        got, _ = self.decide(outcomes={"linux": {"SEQ9": "PASS"}, "glidenfs": {"SEQ9": "FAIL"}})
        self.assertEqual(got["D3"].state, "unverified")
        got, _ = self.decide(outcomes={"linux": {"SEQ9": "FAIL"}, "glidenfs": {"SEQ9": "FAIL"}})
        self.assertIn("no waiver", got["D3"].reasons[0])
        got, _ = self.decide(outcomes=None)
        self.assertEqual(got["D3"].reasons, ["pynfs not recorded"])

    def test_spec_offsets_are_checked(self):
        got, _ = self.decide(spec=SPEC)
        self.assertEqual(got["D1"].state, "verified")
        got, _ = self.decide(spec=SPEC.replace("gamma", "gammx"))
        self.assertEqual(got["D2"].state, "rejected")

    def test_expressions_refuse_python(self):
        for text in ("__import__('os')", "res.SEQUENCE.__class__", "[x for x in res]", "open('f')"):
            with self.assertRaises((ValueError, AttributeError)):
                rowev.evaluate(text, rowev.Pair(wirecap.exchanges(wire("BADSLOT"))[0]), {})

    def test_every_control_goes_red(self):
        names = list(rowev.controls(self.table, self.data(), BUILD, outcomes=self.outcomes))
        for expected in ("drop linux demo capture", "drop glidenfs demo manifest", "truncate glidenfs demo capture",
                         "wrong build linux demo", "wrong offsets glidenfs demo", "flip glidenfs demo status of D2",
                         "flip linux demo status of D2", "unknown row in manifest"):
            self.assertIn(expected, names)

    def test_a_control_that_cannot_break_a_row_raises(self):
        # An expectation-free row survives a status flip: the control must refuse it.
        self.table.rows["D1"]["check"][0]["expect"] = []
        with self.assertRaisesRegex(ValueError, "accepted flip"):
            list(rowev.controls(self.table, self.data(), BUILD, outcomes=self.outcomes))

    def test_a_closed_connection_is_a_recorded_outcome(self):
        # Linux closes the connection at D2's call; the table declares that and GlideNFS answers BADSLOT.
        data = self.data()
        linux = data["demo", "linux"]
        cut = capture(*pair(1, 0, 0, "SEQ_MISORDERED"), call(2, seq_args(SID, 1, 9, 9)))
        linux.captures["client.wire"] = cut
        for entry in linux.manifest["rows"]:
            if entry["xid"] in (3, 4):
                entry["xid"] = 1
        for entry in linux.manifest["rows"]:
            if entry["id"] == "D2":
                entry["closed"] = True
        text = TABLE.replace('expect = ["SEQUENCE:INVAL"]', 'expect = ["CLOSED"]')
        (self.root / "closed.toml").write_text(text)
        table = rowev.Table(self.root / "closed.toml")
        got, _ = rowev.decide(table, data, BUILD, outcomes=self.outcomes)
        self.assertEqual(got["D2"].state, "verified", got["D2"].reasons)
        self.assertEqual(got["D2"].deviations, ["slot: Linux answers INVAL for a slot beyond the table"])
        names = list(rowev.controls(table, data, BUILD, outcomes=self.outcomes))
        self.assertIn("claim linux demo answered, not closed, for D2", names)
        # The recorder's claim is checked both ways: no reply without `closed`, and `closed` with a reply.
        del linux.manifest["rows"][1]["closed"]
        got, _ = rowev.decide(table, data, BUILD, outcomes=self.outcomes)
        self.assertEqual(got["D2"].state, "unverified")
        linux.manifest["rows"][1]["closed"] = True
        data["demo", "glidenfs"].manifest["rows"][1]["closed"] = True
        got, _ = rowev.decide(table, data, BUILD, outcomes=self.outcomes)
        self.assertEqual(got["D2"].state, "rejected")

    def closed_data(self):
        """The demo case where Linux closes the connection at D2's call, the last frame of its capture."""
        data = self.data()
        linux = data["demo", "linux"]
        linux.captures["client.wire"] = capture(*pair(1, 0, 0, "SEQ_MISORDERED"), call(2, seq_args(SID, 1, 9, 9)))
        for entry in linux.manifest["rows"]:
            if entry["xid"] in (3, 4):
                entry["xid"] = 1
            if entry["id"] == "D2":
                entry["closed"] = True
        (self.root / "closed.toml").write_text(TABLE.replace('expect = ["SEQUENCE:INVAL"]', 'expect = ["CLOSED"]'))
        return data, rowev.Table(self.root / "closed.toml")

    def test_a_closed_exchange_passes_only_a_check_that_expects_closed(self):
        # verify/EVIDENCE.md: CLOSED satisfies only an explicit expectation; no expectation passes nothing.
        ex = w.exchanges(capture(call(2, seq_args(SID, 1, 9, 9))), {2})[0]
        base = {"expect": [], "assert": []}
        self.assertTrue(rowev.judge(base, ex, {}))
        self.assertTrue(rowev.judge({**base, "expect_any": []}, ex, {}))
        self.assertTrue(rowev.judge({**base, "expect": ["SEQUENCE:OK"]}, ex, {}))
        self.assertTrue(rowev.judge({**base, "expect_any": [["SEQUENCE:OK"]]}, ex, {}))
        self.assertTrue(rowev.judge({**base, "rpc": "SUCCESS"}, ex, {}))
        self.assertEqual(rowev.judge({**base, "expect": ["CLOSED"]}, ex, {}), [])
        self.assertEqual(rowev.judge({**base, "expect_any": [["SEQUENCE:OK"], ["CLOSED"]]}, ex, {}), [])

    def test_a_closed_claim_the_capture_does_not_back_is_rejected(self):
        data, table = self.closed_data()
        linux = data["demo", "linux"]
        entry = next(e for e in linux.manifest["rows"] if e["id"] == "D2")
        good = linux.captures["client.wire"]

        def reasons():
            got, _ = rowev.decide(table, data, BUILD, outcomes=self.outcomes)
            self.assertNotEqual(got["D2"].state, "verified")
            return "; ".join(got["D2"].reasons)

        # A frame after the closed call: the server cannot have sent it on a closed connection.
        linux.captures["client.wire"] = good + capture(*pair(7, 1, 0, "OK"))
        self.assertIn("frames follow its call", reasons())
        linux.captures["client.wire"] = good
        for bad in ("yes", 1, 0):
            entry["closed"] = bad
            self.assertIn("malformed closed claim", reasons())
        entry["closed"] = True
        entry["back"] = True
        self.assertIn("malformed closed claim", reasons())

    def test_controls_forge_delete_and_append_around_closed_exchanges(self):
        data, table = self.closed_data()
        names = list(rowev.controls(table, data, BUILD, outcomes=self.outcomes))
        for expected in ("claim linux demo closed for the answered D1",
                         "delete the reply of D1 from linux demo",
                         "delete the reply of D1 from linux demo and claim it closed",
                         "claim linux demo answered, not closed, for D2",
                         "append a frame after the closed call of D2 in linux demo"):
            self.assertIn(expected, names)

    def test_controls_pick_the_entry_by_row_step_capture_and_direction(self):
        # Two entries share a row id and xid on different captures: the control must tamper with its own.
        data = self.data()
        glide = data["demo", "glidenfs"]
        glide.manifest["captures"] = ["client.wire", "client-b.wire"]
        glide.captures["client-b.wire"] = wire("BADSLOT")
        glide.manifest["rows"].append({"capture": "client-b.wire", "id": "D2", "step": "slot", "xid": 2, "offsets": [20]})
        key = rowev._key(glide.manifest["rows"][-1])
        self.assertIs(rowev._entry(glide, key), glide.manifest["rows"][-1])
        with self.assertRaisesRegex(ValueError, "0 manifest entries"):
            rowev._entry(glide, ("D2", "slot", "client-b.wire", True, 2))
        list(rowev.controls(self.table, data, BUILD, outcomes=self.outcomes))

    def test_load_reads_the_peer_directories(self):
        for role, directory in rowev.PEERS.items():
            base = self.root / "live_ext4_demo-capture" / directory
            base.mkdir(parents=True)
            case = self.data()["demo", role]
            (base / "evidence.json").write_text(dump(case.manifest))
            (base / "client.wire").write_bytes(case.captures["client.wire"])
        got, _ = rowev.decide(self.table, rowev.load(self.root, self.table), BUILD, outcomes=self.outcomes)
        self.assertEqual(got["D1"].state, "verified")


OWN = """
family = "own"
audit = ""
[[case]]
name = "demo"
test = "live_ext4_demo"

[[row]]
id = "G1"
case = "demo"
offsets = [10]
quote = "alpha beta"
step = "slot"
expect = ["SEQUENCE:BADSLOT"]
[row.deviation.glidenfs]
why = "GlideNFS answers INVAL for a slot beyond the table"
ledger = "12-20 lead decision: keep the window"
rfc = "alpha beta"
expect = ["SEQUENCE:INVAL"]
[row.deviation.linux]
why = "Linux answers NOTSUPP"
expect = ["SEQUENCE:NOTSUPP"]

[[row]]
id = "E1"
case = "demo"
offsets = [20]
quote = "gamma"
step = "zero"
expect = ["SEQUENCE:SEQ_MISORDERED"]
[row.error_set]
op = "SEQUENCE"
allowed = ["SEQ_MISORDERED", "BADSLOT", "INVAL", "NOTSUPP"]
"""


class OwnDeviationsAndErrorSets(unittest.TestCase):
    """GlideNFS's declared deviations (never verified) and the error-set rows (nothing else is returned)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "own.toml"
        self.path.write_text(OWN)
        self.table = rowev.Table(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def data(self, glide="INVAL", linux="NOTSUPP"):
        def case(peer, slot):
            entries = [{"capture": "client.wire", "id": "G1", "step": "slot", "xid": 2, "offsets": [10]},
                       {"capture": "client.wire", "id": "E1", "step": "zero", "xid": 1, "offsets": [20]}]
            return rowev.Case(json.loads(dump(manifest("demo", peer, BUILD, entries))), {"client.wire": wire(slot)})
        return {("demo", "linux"): case("linux", linux), ("demo", "glidenfs"): case("glidenfs", glide)}

    def decide(self, data=None, table=None, spec=None):
        return rowev.decide(table or self.table, data or self.data(), BUILD, spec=spec)[0]

    def test_a_declared_deviation_is_observed_never_verified_and_counted_apart(self):
        got = self.decide()
        self.assertEqual((got["G1"].state, got["E1"].state), ("deviation", "verified"))
        self.assertEqual(rowev.counts(self.table, got), (1, 2, 2))
        self.assertIn("own: 1 verified / 2 observed / 2 total (1 GlideNFS deviations)", rowev.line(self.table, got))
        self.assertIn("GLIDENFS DEVIATION G1: slot: GlideNFS answers INVAL", rowev.report(self.table, got))
        self.assertIn("ledger: 12-20 lead decision", got["G1"].own[0])

    def test_a_deviation_that_is_not_what_glidenfs_gives_is_a_mismatch(self):
        got = self.decide(self.data(glide="BADSLOT"))  # GlideNFS follows the RFC: the declaration is wrong
        self.assertEqual(got["G1"].state, "mismatch")
        self.assertIn("declares a deviation but follows the RFC", got["G1"].reasons[0])
        got = self.decide(self.data(glide="NOTSUPP"))  # a third answer is neither the RFC's nor the declared one
        self.assertEqual(got["G1"].state, "mismatch")
        self.assertIn("differs from its declared deviation", got["G1"].reasons[0])

    def test_linux_is_still_judged_against_the_rfc_or_its_own_declaration(self):
        got = self.decide(self.data(linux="INVAL"))
        self.assertEqual(got["G1"].state, "mismatch")
        self.assertIn("linux slot", got["G1"].reasons[0])

    def test_an_incomplete_or_unquoted_declaration_is_rejected(self):
        for field in ("ledger", "why", "rfc"):
            text = "\n".join(line for line in OWN.splitlines() if not line.startswith(field + " = ")
                             or "glidenfs" in line)
            lines, inside, out = OWN.splitlines(), False, []
            for line in lines:
                inside = line == "[row.deviation.glidenfs]" or (inside and not line.startswith("["))
                if not (inside and line.startswith(field + " = ")):
                    out.append(line)
            self.path.write_text("\n".join(out))
            got = self.decide(table=rowev.Table(self.path), spec=" " * 10 + "alpha beta" + " " * 600)
            self.assertEqual(got["G1"].state, "rejected", field)
        spec = " " * 10 + "alpha bet-" + " " * 600
        self.path.write_text(OWN.replace('quote = "alpha beta"', 'quote = "alpha bet-"'))
        got = self.decide(table=rowev.Table(self.path), spec=spec)
        self.assertEqual(got["G1"].state, "rejected")  # rfc names text the span does not open
        self.assertIn("rfc sentence", got["G1"].reasons[0])
        got = self.decide(spec=" " * 10 + "alpha beta" + " " * 600)
        self.assertEqual(got["G1"].state, "deviation")

    def test_the_error_set_judges_every_recorded_exchange_in_both_peers(self):
        # The case also sent SEQUENCE at xid 2, 3 and 4: any answer outside the set is red even off the row's step.
        self.assertEqual(self.decide()["E1"].state, "verified")
        got = self.decide(self.data(glide="CLID_INUSE"))
        self.assertEqual(got["E1"].state, "unverified")
        self.assertIn("glidenfs SEQUENCE xid 2 answered CLID_INUSE, outside the error set", got["E1"].reasons[0])
        got = self.decide(self.data(linux="CLID_INUSE"))
        self.assertEqual(got["E1"].state, "unverified")
        self.assertIn("linux SEQUENCE xid 2", got["E1"].reasons[0])

    def test_an_error_set_row_needs_the_operation_to_have_been_sent(self):
        self.path.write_text(OWN.replace('op = "SEQUENCE"', 'op = "CLOSE"'))
        got = self.decide(table=rowev.Table(self.path))
        self.assertEqual(got["E1"].state, "unverified")
        self.assertIn("sent CLOSE 0 times", got["E1"].reasons[0])

    def test_controls_break_both_kinds_of_row(self):
        names = list(rowev.controls(self.table, self.data(), BUILD))
        for expected in ("flip glidenfs demo status of G1", "flip linux demo status of G1",
                         "stray glidenfs demo status outside the error set of E1",
                         "stray linux demo status outside the error set of E1"):
            self.assertIn(expected, names)

    def test_a_deviation_row_without_an_rfc_expectation_cannot_pass(self):
        # With nothing the RFC requires there is nothing to deviate from: the declaration is a mismatch, so the
        # row is not wired and no control can be fooled by it.
        self.table.rows["G1"]["check"][0]["expect"] = []
        got = self.decide()
        self.assertEqual(got["G1"].state, "mismatch")
        self.assertIn("follows the RFC", got["G1"].reasons[0])


def gss_pair(xid, seqid, slot, status, flags=0):
    """The same exchange under RPCSEC_GSS krb5i: xid doubles as the GSS sequence number."""
    body = seq_res(SID, seqid, slot, flags=flags) if status == "OK" else b""
    args = compound_args(seq_args(SID, seqid, slot, slot))
    results = compound_results(("SEQUENCE", status, body))
    return [gss_call(xid, gss_cred("DATA", xid, "integrity"), integrity(xid, args)),
            gss_reply(xid, integrity(xid, results))]


class GssRows(Rows):
    """Every row test again over integrity-protected captures, and the RFC 2203 §5.3.2.2 control."""

    def data(self, linux_slot="INVAL", glide_slot="BADSLOT"):
        data = super().data(linux_slot, glide_slot)
        for (case, role), entry in data.items():
            slot = linux_slot if role == "linux" else glide_slot
            entry.captures["client.wire"] = capture(*gss_pair(1, 0, 0, "SEQ_MISORDERED"), *gss_pair(2, 1, 9, slot),
                                                    *gss_pair(3, 1, 0, "OK"), *gss_pair(4, 1, 0, "OK"))
        return data

    def test_a_body_seq_num_that_disagrees_with_the_credential_stops_every_row(self):
        names = list(rowev.controls(self.table, self.data(), BUILD, outcomes=self.outcomes))
        self.assertIn("tamper glidenfs demo client.wire GSS body seq_num", names)
        self.assertIn("tamper linux demo client.wire GSS body seq_num", names)
        data = self.data()
        blob = rowev._gss_seq(data["demo", "glidenfs"].captures["client.wire"])
        data["demo", "glidenfs"].captures["client.wire"] = blob
        got, _ = self.decide(data)
        self.assertEqual({got[rid].state for rid in ("D1", "D2", "D3", "D4")}, {"rejected"})
        self.assertIn("differs from the credential", got["D1"].reasons[0])


class CompoundRules(unittest.TestCase):
    """The expression fields behind the RFC 8881 §16.2.3 rows: tag, last result, failures, trailing bytes, RPC."""

    def stopped(self):
        lookup = u32(15) + opaque(b"absent")
        request = call(7, seq_args(SID, 1, 0, 0), u32(24), lookup, u32(10), tag=b"nine-byte")
        answer = reply(7, ("SEQUENCE", "OK", seq_res(SID, 1, 0)), ("PUTROOTFH", "OK", b""), ("LOOKUP", "NOENT"), tag=b"nine-byte")
        return wirecap.exchanges(capture(request, answer))[0]

    def test_a_reply_that_stops_at_the_first_failure_satisfies_the_rules(self):
        check = {"expect": ["SEQUENCE:OK", "PUTROOTFH:OK", "LOOKUP:NOENT"], "assert": [
            "res.status == res.last.status", "req.count == 4 and res.count == 3 and res.failed == 1",
            "res.tag == req.tag and len(req.tag) == 9"]}
        self.assertEqual(rowev.judge(check, self.stopped(), {}), [])

    def test_the_rules_fail_when_the_reply_breaks_them(self):
        exchange = self.stopped()
        for text in ("res.count == 4", "res.failed == 0", "res.tag == b'other'"):
            self.assertTrue(rowev.judge({"expect": [], "assert": [text]}, exchange, {}), text)
        exchange.reply.status = "OK"  # the decoder refuses this capture; the expression refuses it too
        self.assertTrue(rowev.judge({"expect": [], "assert": ["res.status == res.last.status"]}, exchange, {}))
        with self.assertRaises(LookupError):
            rowev.evaluate("res.last.status", rowev.Pair(rowev.wirecap.exchanges(capture(
                call(1), reply(1)))[0]), {})

    def test_bytes_after_the_last_operation_are_recorded_not_ignored(self):
        request = call(3, seq_args(SID, 1, 0, 0), u32(24), u32(10)) + u32(0)
        answer = reply(3, ("SEQUENCE", "OK", seq_res(SID, 1, 0)), ("PUTROOTFH", "OK", b""), ("GETFH", "BADXDR"))
        exchange = wirecap.exchanges(capture(request, answer))[0]
        self.assertEqual(rowev.judge({"expect": [], "assert": ["req.trailing == 4"]}, exchange, {}), [])
        self.assertIn("4 trailing bytes", exchange.request.partial)
        # A check that does not assert the trailing bytes may not accept the exchange.
        self.assertTrue(rowev.judge({"expect": [], "assert": []}, exchange, {}))
        self.assertTrue(rowev.judge({"expect": [], "assert": ["res.status == 'BADXDR'"]}, exchange, {}))

    def test_an_rpc_level_refusal_is_a_row_outcome_and_a_flip_breaks_it(self):
        garbage = u32(9, 1, 0, 0) + opaque(b"") + u32(4)
        exchange = wirecap.exchanges(capture(call(9, seq_args(SID, 1, 0, 0)), garbage))[0]
        check = {"expect": [], "assert": [], "rpc": "GARBAGE_ARGS"}
        self.assertEqual(rowev.judge(check, exchange, {}), [])
        self.assertTrue(rowev.judge({**check, "rpc": "SYSTEM_ERR"}, exchange, {}))
        flipped = rowev._poke(capture(call(9, seq_args(SID, 1, 0, 0)), garbage), (9, False), lambda reply: reply.accept_at)
        self.assertTrue(rowev.judge(check, wirecap.exchanges(flipped)[0], {}))
        # An RPC refusal where the check expects COMPOUND results is still a failure.
        self.assertTrue(rowev.judge({"expect": ["SEQUENCE:OK"], "assert": []}, exchange, {}))


if __name__ == "__main__":
    unittest.main()


class DecodeMemo(unittest.TestCase):
    """rowev remembers decodes by the capture's bytes, so a tamper control's changed bytes are never judged
    with the decode of the untouched capture."""

    def test_changed_bytes_get_their_own_decode(self):
        clean, other = wire("OK"), wire("BADSLOT")
        first = rowev._exchanges(clean, set())
        self.assertIs(rowev._exchanges(clean, set()), first)
        self.assertEqual(w.outcome(rowev._exchanges(other, set())[1].reply), ("SEQUENCE:BADSLOT",))
        self.assertEqual(w.outcome(first[1].reply), ("SEQUENCE:OK",))
