"""Every evidence table matches the audit file, the RFC text and the Rust recorder that fills it."""
from pathlib import Path
import re
import unittest

import rowev

ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "crates/verify/src"
CONST = re.compile(r'const (\w+): \(&str, &\[u64\]\) = \("([\w-]+)", &\[([\d_, ]+)\]\);')


class Tables(unittest.TestCase):
    def test_every_table_loads_and_rows_exist_in_their_audit_file(self):
        tables = rowev.tables()
        self.assertIn("sessions", tables)
        for name, table in tables.items():
            if table.audit:
                self.assertLessEqual(set(table.rows), rowev.audit_ids(table.audit), name)
            for rid, row in table.rows.items():
                self.assertTrue(row["offsets"], f"{name} {rid} has no Duvet offset")
                self.assertTrue(row.get("quote"), f"{name} {rid} has no quote")

    def test_offsets_start_the_quoted_rfc_text(self):
        spec = rowev.corrected_spec(ROOT / "target/duvet/inputs")
        for name, table in rowev.tables().items():
            for rid, row in table.rows.items():
                self.assertEqual(rowev.spec_reasons(row, spec), [], f"{name} {rid}")

    def test_each_case_has_its_paired_test_and_recorder(self):
        paired = (RUST / "fixture/paired.rs").read_text()
        for name, table in rowev.tables().items():
            for case in table.cases.values():
                self.assertRegex(paired, rf"fn {case['test']}\(\)", f"{name} {case['name']}")
                self.assertRegex(paired, rf'"{case["name"]}"|wire::{case["name"]}_rows::check', case["name"])

    def test_recorder_constants_carry_the_table_offsets(self):
        # The Rust side names each row's Duvet offsets; the manifest must say what the table says.
        seen = {}
        for source in (RUST / "wire").glob("*_rows.rs"):
            family = source.stem.removesuffix("_rows").replace("_", "-")
            for const, rid, offsets in CONST.findall(source.read_text()):
                seen.setdefault(family, {})[rid] = [int(o.replace("_", "")) for o in offsets.split(",")]
        tables = rowev.tables()
        for family, rows in seen.items():
            table = tables[family]
            for rid, offsets in rows.items():
                self.assertIn(rid, table.rows, f"{family} {rid}")
                self.assertEqual(offsets, table.rows[rid]["offsets"], f"{family} {rid}")
            wired = {rid for rid, row in table.rows.items() if row.get("case")}
            self.assertEqual(wired - set(rows), set(), f"{family}: wired rows no recorder marks")


if __name__ == "__main__":
    unittest.main()
