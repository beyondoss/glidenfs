"""Negative controls run real Duvet on private, independent source copies."""
from pathlib import Path
import json
import re
import tempfile
import unittest
from unittest.mock import patch

import audit


class Traceability(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.run_dir = Path(directory.name)
        audit.prepare(self.run_dir, False)

    def change(self, name, before, after):
        path = self.run_dir / name
        text = path.read_text()
        self.assertEqual(text.count(before), 1)
        path.write_text(text.replace(before, after))

    def test_baseline(self):
        audit.check_operations(self.run_dir)
        self.assertEqual(audit.report(self.run_dir), 1193)

        report = (self.run_dir / "worklist.md").read_text()
        self.assertEqual(report.count("Check applicability"), 1193)
        self.assertEqual(report.count("Check behavioral evidence"), 43)
        linked = (self.run_dir / "links.tsv").read_text().splitlines()
        for start, level, source in [
            (147679, "AUTO", "session/args.rs"),
            (1333677, "AUTO", "nfs.rs"),
            (1334446, "MUST", "session.rs"),
        ]:
            row, = (s for s in linked if s.startswith(f"rfc8881.txt\t{start}\t{level}\t"))
            self.assertIn(f"CITATION crates/glidenfs/src/{source}:", row)
            self.assertIn("TEST crates/verify/src/wire/commit_budget.rs:", row)
        crossing, = (s for s in linked if s.startswith("rfc8881.txt\t148621\tSHOULD\t"))
        self.assertIn("CITATION crates/state/src/session/sequence.rs:", crossing)
        self.assertIn("TEST crates/verify/src/wire/commit_limits.rs:", crossing)
        grant, = (s for s in linked if s.startswith("rfc8881.txt\t1330013\tMUST\t"))
        self.assertIn("CITATION crates/glidenfs/src/session.rs:", grant)
        self.assertIn("TEST crates/glidenfs/src/session/lifecycle.rs:", grant)
        for start in (57805, 942817, 1431705, 1432543):
            self.assertIn(f"Byte {start} · Check applicability, missing implementation and test. AUTO", report)
        for start in (1080503, 1080660, 1082079):
            row, = (s for s in linked if s.startswith(f"rfc8881.txt\t{start}\tAUTO\t"))
            self.assertIn("CITATION crates/glidenfs/src/nfs/request.rs:", row)
            self.assertIn("TEST crates/verify/src/wire/conformance/commit.rs:", row)
        for start in (1124102, 1268772):
            row, = (s for s in linked if s.startswith(f"rfc8881.txt\t{start}\tAUTO\t"))
            for kind in ("CITATION", "TEST"):
                self.assertIn(f"{kind} crates/glidenfs/src/volume/epoch.rs:", row)
        for start in (1123474, 1123785, 1125539, 1125762, 1126457):
            row, = (s for s in linked if s.startswith(f"rfc8881.txt\t{start}\tAUTO\t"))
            self.assertIn("CITATION crates/glidenfs/src/volume/writeback.rs:", row)
            self.assertIn("TEST crates/verify/src/wire/recovery.rs:", row)
        self.assertEqual(report.count("Check unmatched"), 57)
        self.assertEqual(report.count("Repeated source span"), 11)
        self.assertIn("| ACCESS | REQ | 18.1 | 13 |", report)
        self.assertIn("| COMMIT | REQ | 18.3 | 14 |", report)
        self.assertIn("| SECINFO_NO_NAME | REC | 18.45,13.12 | 8 |", report)
        self.assertIn("| OPEN_CONFIRM | MNI | N/A |", report)
        self.assertEqual(report.count("Read unkeyed prose"), 10)
        self.assertEqual(report.count("| REQ |"), 39)
        self.assertIn("FREE_STATEID, LOOKUP, PUTROOTFH, RESTOREFH, SAVEFH, TEST_STATEID.", report)
        audit.audit(self.run_dir)
        self.assertEqual(report, (self.run_dir / "worklist.md").read_text())

    def test_repeated_fields(self):
        audit.report(self.run_dir)
        report = (self.run_dir / "worklist.md").read_text()
        for byte, field in (
            (1213472, "share_access"), (1213704, "share_deny"),
            (1306460, "spo_must_enforce"), (1307569, "spo_must_allow"),
            (1333887, "ca_maxresponsesize"), (1334608, "ca_maxresponsesize_cached"),
            (1336808, "ca_rdma_ird"), (1335795, "ca_maxoperations"),
            (1335882, "ca_maxoperations"), (1336459, "ca_maxrequests"),
            (1336546, "ca_maxrequests"),
        ):
            marker = f"Field `{field}` at byte {byte}"
            self.assertEqual(report.count(marker), 1, marker)
        # Reuse the response quote for the cached response. All the words
        # still match. The preserved line breaks now select the wrong field.
        path = self.run_dir / ".duvet/requirements/rfc8881/section-18.36.3.toml"
        original = path.read_text()
        lines = original.splitlines(keepends=True)
        path.write_text("".join(lines[:373] + lines[357:359] + [lines[376], "\n"] + lines[377:]))
        with self.assertRaisesRegex(ValueError, "repeated field"):
            audit.audit(self.run_dir)

        # A swap still has all eleven distinct quotes and byte offsets.
        lines[357:359], lines[418:420] = lines[418:420], lines[357:359]
        path.write_text("".join(lines))
        with self.assertRaisesRegex(ValueError, "repeated field"):
            audit.audit(self.run_dir)

    def test_commit_source_blocks(self):
        audit.report(self.run_dir)
        data = json.loads((self.run_dir / "report.json").read_bytes())
        inline = next(v for k, v in data["sources"].items() if k.endswith("#inline"))
        key, = (k for k, v in inline.items() if v["file_name"] == "rfc8881.txt")
        text = inline[key]["contents"].encode()
        start, end = text.index(b"\n18.3.1.  "), text.index(b"\n18.4.  ")

        def positions(left, right):
            return [i for i in range(left, right) if text[i] not in b" \t\n"]

        # Compare each paragraph separately, including repeated prose and
        # each XDR declaration. A union would hide merged or duplicated rows.
        blocks = [positions(start + m.start(), start + m.end())
                  for m in re.finditer(rb"(?m)(?:^   [^\n]+\n)+", text[start:end])]
        self.assertEqual(len(blocks), 14)
        rows = next(v for k, v in data["annotations"].items() if k.endswith("#requirement"))
        actual = []
        for row in rows.values():
            origin = row["origin"]
            if origin["src"] == key and start <= origin["ranges"][0]["start"] < end:
                self.assertEqual(row["level"], "AUTO")
                actual.append([i for r in origin["ranges"] for i in positions(r["start"], r["end"])])
        self.assertEqual(sorted(actual), blocks)

    def test_commit_handle_link_points_to_close(self):
        # The sentence appears verbatim in both operation descriptions.
        self.change("crates/verify/src/wire/conformance/commit.rs",
                    "#section-18.3.3", "#section-18.2.3")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_whole_file_link_requires_observer(self):
        # A writer's COMMIT would not isolate the single observer response.
        self.change("crates/verify/src/wire/recovery.rs",
                    "observer.commit_range(", "writer.commit_range(")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_write_stability(self):
        xml = audit.ElementTree.parse(self.run_dir / "rfc8881.xml")
        xdr = (self.run_dir / "rfc5662.txt").read_text()
        self.assertEqual(audit.write_stability(xml, xdr).strip(),
                         "[(0, 0), (0, 1), (0, 2), (1, 1), (1, 2), (2, 2)]")
        with self.assertRaisesRegex(ValueError, "stable_how4"):
            audit.check_xdr(xml, xdr.replace("DATA_SYNC4      = 1", "DATA_SYNC4      = 9"))
        row = xml.find(".//table[@pn='table-20']/tbody/tr[2]/td[2]")
        for invalid in ("FILE_SYNC4", "FILE_SYNC4, FILE_SYNC4", "FILE_SYNC4, BAD"):
            row.text = invalid
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "Table 20"):
                audit.write_stability(xml, xdr)

    def test_commit_error_tables(self):
        xml = audit.ElementTree.parse(self.run_dir / "rfc8881.xml")
        inverse = xml.find(".//table[@pn='table-14']/tbody/tr/td[2]")
        self.assertIn("COMMIT,", inverse.text)
        inverse.text = inverse.text.replace("COMMIT,", "")
        with self.assertRaisesRegex(ValueError, "COMMIT error tables"):
            audit.commit_errors(xml, (self.run_dir / "rfc5662.txt").read_text())

    def test_persistent_flag_and_grant_field(self):
        path = self.run_dir / "rfc5662.txt"
        original = path.read_text()
        self.change("rfc5662.txt", "CREATE_SESSION4_FLAG_PERSIST              = 0x00000001;",
                    "CREATE_SESSION4_FLAG_PERSIST              = 0x00000002;")
        with self.assertRaisesRegex(ValueError, "CREATE_SESSION flags"):
            audit.check_operations(self.run_dir)
        path.write_text(original)
        self.change("rfc5662.txt", "csr_flags;", "other_flags;")
        with self.assertRaisesRegex(ValueError, "CREATE_SESSION4resok"):
            audit.check_operations(self.run_dir)

    def test_commit_verifier_type(self):
        self.change("rfc5662.txt", "struct COMMIT4resok {\n   ///         verifier4",
                    "struct COMMIT4resok {\n   ///         uint32_t")
        with self.assertRaisesRegex(ValueError, "COMMIT4resok"):
            audit.check_operations(self.run_dir)

    def test_record_requires_a_readable_result(self):
        out = self.run_dir / "out"
        out.mkdir()
        (out / "tools").symlink_to(audit.OUT / "tools", target_is_directory=True)
        (out / "inputs").symlink_to(audit.OUT / "inputs", target_is_directory=True)

        def bad_record(*_):
            (out / "evidence.current").write_text("evidence-missing " + "0" * 64)

        with patch.object(audit, "OUT", out), patch.object(audit.evidence, "track", bad_record):
            with self.assertRaisesRegex(ValueError, "evidence"):
                audit.main(["--record", "--offline"])
            self.assertIn("Build evidence unavailable", (out / "worklist.md").read_text())
            audit.main(["--offline"])

    def test_partial_record_keeps_worklist_and_exits_nonzero(self):
        out = self.run_dir / "partial"
        out.mkdir()
        for key in ("tools", "inputs"):
            (out / key).symlink_to(audit.OUT / key, target_is_directory=True)
        with patch.object(audit, "OUT", out), patch.object(audit.evidence, "track", return_value="partial"), \
                patch.object(audit.evidence, "summary", return_value=(True, "partial result")):
            with self.assertRaisesRegex(SystemExit, "partial"):
                audit.main(["--record", "--offline"])
            self.assertIn("partial result", (out / "worklist.md").read_text())

    def test_incomplete_cache(self):
        target = self.run_dir / "worklist.md"
        target.write_text("old results")
        with patch.object(audit, "OUT", self.run_dir), patch.object(audit.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "incomplete Duvet cache"):
                audit.main(["--offline"])
            self.assertFalse(target.exists())
            run.assert_not_called()

    def test_relabelled_section(self):
        audit.report(self.run_dir)
        path = self.run_dir / "report.json"
        data = json.loads(path.read_bytes())
        for name, items in data["annotations"].items():
            if name.endswith("#section"):
                for section in items.values():
                    if section["short_name"] == "section-18.1.3":
                        section["short_name"] = "section-18.10.3"
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "wrong section number"):
            audit.audit(self.run_dir)

    def test_missing_sections(self):
        audit.report(self.run_dir)
        path = self.run_dir / "report.json"
        data = json.loads(path.read_bytes())
        for name in data["annotations"]:
            if name.endswith("#section"):
                data["annotations"][name] = {}
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "ambiguous or missing section"):
            audit.audit(self.run_dir)

    def test_empty_source_selection(self):
        self.change(".duvet/config.toml", "crates/**/*.rs", "absent/**/*.rs")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_missing_implementation(self):
        self.change("crates/state/src/holding/open.rs", "//= " + audit.SECTION, "// disabled")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_todo_instead_of_test(self):
        self.change("crates/verify/src/wire/conformance/shares.rs",
                    "type=test\n    //# file_state", "type=todo\n    //# file_state")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_partial_quote(self):
        self.change("crates/state/src/holding/open.rs",
                    "        //# file_state used in the algorithm includes bits that reflect all\n", "")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_misplaced_link(self):
        self.change("crates/state/src/holding/open.rs", "self.on_file(file, Kind::Open, None)\n            .filter(|(_, h)| Some(h.client) != own)",
                    "let _unrelated = ();\n        self.on_file(file, Kind::Open, None)\n            .filter(|(_, h)| Some(h.client) != own)")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_unkeyed_rule_removed(self):
        path = self.run_dir / "supplement.toml"
        entries = path.read_text().split("[[spec]]")
        keep = [entry for entry in entries if "return (NFS4ERR_OK)" not in entry]
        self.assertEqual(len(entries), len(keep) + 1)
        path.write_text("[[spec]]".join(keep))
        with self.assertRaisesRegex(ValueError, "changed inventory"):
            audit.report(self.run_dir)

    def test_missing_xdr_operation(self):
        self.change("rfc5662.txt", "OP_ACCESS              = 3,", "OP_UNKNOWN = 3,")
        with self.assertRaisesRegex(ValueError, "nfs_opnum4"):
            audit.check_operations(self.run_dir)

    def test_retired_opcode(self):
        self.change("rfc5662.txt", "OP_OPEN_CONFIRM        = 20,", "OP_OPEN_CONFIRM        = 21,")
        with self.assertRaisesRegex(ValueError, "nfs_opnum4"):
            audit.check_operations(self.run_dir)

    def test_callback_result(self):
        self.change("rfc5662.txt", "CB_SEQUENCE4res opcbsequence", "CB_RECALL4res opcbsequence")
        with self.assertRaisesRegex(ValueError, "nfs_cb_resop4"):
            audit.check_operations(self.run_dir)

    def test_wrong_heading_number(self):
        self.change("rfc8881.xml", ">Operation 3: ACCESS - Check Access Rights</name>",
                    ">Operation 4: ACCESS - Check Access Rights</name>")
        with self.assertRaisesRegex(ValueError, "operation headings"):
            audit.check_operations(self.run_dir)

    def test_duplicate_union(self):
        with (self.run_dir / "rfc5662.txt").open("a") as xdr:
            print("\n   /// union nfs_argop4 switch (nfs_opnum4 argop) { case OP_ACCESS: void; };",
                  file=xdr)
        with self.assertRaisesRegex(ValueError, "nfs_argop4"):
            audit.check_operations(self.run_dir)

    def test_feature_obligation(self):
        self.change("rfc8881.xml", ">pNFS file layout (REQ)</td>", ">pNFS file layout (OPT)</td>")
        with self.assertRaisesRegex(ValueError, "operation inventory"):
            audit.check_operations(self.run_dir)

    def test_definition_target(self):
        self.change("rfc8881.xml", 'target="OP_SECINFO_NO_NAME" format="default" '
                    'sectionFormat="of" derivedContent="Section 18.45"/>,',
                    'target="OP_SECINFO" derivedContent="Section 18.45"/>,')
        with self.assertRaisesRegex(ValueError, "definition"):
            audit.check_operations(self.run_dir)

    def test_valid_quote_at_the_wrong_decision(self):
        self.change("crates/kernels/src/shares.rs", "//# return (NFS4ERR_OK);",
                    "//# file_state used in the algorithm includes bits that reflect all\n"
                    "        //# current opens, including those for the open-owner making the new OPEN request.")
        with self.assertRaisesRegex(ValueError, "changed links"):
            audit.report(self.run_dir)

    def test_orphan_exception(self):
        (self.run_dir / "crates/extra.rs").write_text(
            "//= rfc8881.txt#section-9.7\n//= type=exception\n"
            "//= reason=Control only\n//# return (NFS4ERR_OK);\n")
        with self.assertRaisesRegex(ValueError, "uncredited"):
            audit.report(self.run_dir)

    def test_fuzzy_quote(self):
        self.change("crates/state/src/holding/open.rs", "file_state used", "file_state useD")
        with self.assertRaisesRegex(ValueError, "inexact quote"):
            audit.report(self.run_dir)

    def test_missing_correction(self):
        self.change("rfc8881.txt", "CREATE_SESSION, DESTROY_SESSION, and DESTROY_CLIENTID, MUST NOT",
                    "CREATE_SESSION, and DESTROY_SESSION, MUST NOT")
        with self.assertRaisesRegex(ValueError, "changed inventory"):
            audit.report(self.run_dir)


if __name__ == "__main__":
    unittest.main()
