"""The generic row decision: verified, mismatch, declared deviation, pynfs agreement and every control."""
import json
from pathlib import Path
import tempfile
import unittest

from capsynth import call, capture, dump, manifest, reply, seq_args, seq_res
import rowev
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

    def test_load_reads_the_peer_directories(self):
        for role, directory in rowev.PEERS.items():
            base = self.root / "live_ext4_demo-capture" / directory
            base.mkdir(parents=True)
            case = self.data()["demo", role]
            (base / "evidence.json").write_text(dump(case.manifest))
            (base / "client.wire").write_bytes(case.captures["client.wire"])
        got, _ = rowev.decide(self.table, rowev.load(self.root, self.table), BUILD, outcomes=self.outcomes)
        self.assertEqual(got["D1"].state, "verified")


if __name__ == "__main__":
    unittest.main()
