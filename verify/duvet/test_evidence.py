"""Build identity and negative controls for the local verification run."""
from pathlib import Path
import json
import tempfile
import unittest

import evidence as ev


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "target/duvet"
        self.run = self.out / "evidence-example"
        self.run.mkdir(parents=True)
        (self.run / "server").write_bytes(b"candidate")
        (self.run / "proof.json").write_bytes(b"results")
        (self.root / "Cargo.lock").write_text("locked")

    def test_share_proof_boundary(self):
        offsets = [461890, 461986, 462152, 462248]
        links = self.run / "links.tsv"
        links.write_text("".join(f"rfc8881.txt\t{n}\tMUST\tCITATION src, TEST test\n" for n in offsets))
        functions = ["shares::Scan::" + name for name in ["new", "add", "granted"]]
        data = {"verus": {"functions": functions}}
        report = self.run / "report.json"
        rows = ev.share_links(report, data)
        self.assertEqual(rows["462248"]["functions"], [])
        self.assertEqual(rows["462248"]["tests"], [ev.LIVE + "shares"])
        functions.pop()
        with self.assertRaisesRegex(ValueError, "missing share proof"):
            ev.share_links(report, data)
        links.write_text(links.read_text().replace("TEST ", ""))
        with self.assertRaisesRegex(ValueError, "share links changed"):
            ev.share_links(report, data)

    def test_original_failure_retained(self):
        path = self.run / "tests.xml"
        path.write_text("<testsuites tests='1' failures='1' errors='0'><testsuite name='a'>"
                        "<testcase classname='a' name='b'><failure/></testcase></testsuite></testsuites>")
        observed = {}
        with self.assertRaises(ValueError):
            ev.junit(path, {"a b"}, observed)
        self.assertEqual(observed, {"a b": "FAILURE"})

    def test_failed_capture(self):
        peer = self.root / "target/verification/example/linux"
        peer.mkdir(parents=True)
        (peer / "holder.wire").write_bytes(b"partial trace")
        (peer / "manifest").write_text("started")
        (peer / "server").write_bytes(b"executable")
        (peer / "alternate.wire").symlink_to(peer / "server")
        ev.preserve_failure(self.root, self.run)
        saved = self.run / "incomplete/example/linux"
        self.assertEqual((saved / "holder.wire").read_bytes(), b"partial trace")
        self.assertEqual((saved / "manifest").read_text(), "started")
        self.assertFalse((saved / "server").exists())
        self.assertFalse((saved / "alternate.wire").exists())

    def test_identity(self):
        ev.publish(self.out, self.run, {"source": ev.source_id(self.root), "state": "example"})
        self.assertEqual(ev.current(self.root, self.out)["state"], "example")
        with self.assertRaisesRegex(ValueError, "candidate"):
            ev.current(self.root, self.out, self.root / "Cargo.lock")
        (self.root / "Cargo.lock").write_text("changed")
        with self.assertRaisesRegex(ValueError, "source"):
            ev.current(self.root, self.out)
        (self.root / "Cargo.lock").write_text("locked")
        (self.run / "server").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "server"):
            ev.current(self.root, self.out)
        (self.run / "server").write_bytes(b"candidate")
        (self.run / "proof.json").unlink()
        with self.assertRaisesRegex(ValueError, "proof.json"):
            ev.current(self.root, self.out)

    def test_modified_record(self):
        ev.publish(self.out, self.run, {"source": ev.source_id(self.root), "state": "failed"})
        (self.run / "results.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "record"):
            ev.current(self.root, self.out)

    def test_zero_subset_and_dependency_only_proofs(self):
        summary = dict(success=True, verified=24, errors=0)
        summary.update({"is-verifying-entire-crate": True, "encountered-error": False,
                        "encountered-vir-error": False})
        proof = {"verification-results": summary, "func-details": {"vstd::x": {}}}
        with self.assertRaisesRegex(ValueError, "kernel"):
            ev.proofs(json.dumps(proof))
        proof["func-details"] = {"glidenfs_kernels::shares::Scan::add": {}}
        for key, value in [("verified", 0), ("is-verifying-entire-crate", False), ("errors", 1)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                ev.proofs(json.dumps({**proof, "verification-results": {**summary, key: value}}))

    def test_nextest_optional_skipped_count(self):
        report = self.run / "tests.xml"
        report.write_text("<testsuites tests='1' failures='0' errors='0'><testsuite name='a'>"
                          "<testcase classname='a' name='b'/></testsuite></testsuites>")
        self.assertEqual(ev.junit(report, {"a b"}), {"a b": "PASS"})

    def test_short_share_manifest(self):
        (self.run / "manifest").write_text("owner=1\nOBSERVED x\nOBSERVED x\n")
        with self.assertRaisesRegex(ValueError, "incomplete OPEN"):
            ev.share_capture(self.run, "candidate")

    def test_missing_skipped_duplicate_and_failed_tests(self):
        report = self.run / "tests.xml"
        for rows in ("", "<testcase classname='a' name='b'><skipped/></testcase>",
                     "<testcase classname='a' name='b'/>" * 2,
                     "<testcase classname='a' name='b'><failure/></testcase>"):
            report.write_text(f"<testsuites tests='1' skipped='0' failures='0' errors='0'>"
                              f"<testsuite name='a'>{rows}</testsuite></testsuites>")
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                ev.junit(report, {"a b"})


if __name__ == "__main__":
    unittest.main()
