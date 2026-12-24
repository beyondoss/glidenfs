"""The citation check fails on each way an audit row goes stale."""
from pathlib import Path
import tempfile
import unittest

import citations

AUDIT = """| id | rule | status |
| --- | --- | --- |
| A-1 | rule | covered: {} |
"""


class Citations(unittest.TestCase):
    def found(self, status):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "crates/a").mkdir(parents=True)
            (root / "verify/audit").mkdir(parents=True)
            (root / "crates/a/tests.rs").write_text("fn a_rule_is_kept_here() {}\n")
            (root / "verify/audit/a.md").write_text(AUDIT.format(status))
            return citations.check(root)

    def test_what_exists_passes(self):
        for status in ("`crates/a/tests.rs::a_rule_is_kept_here`", "a/tests.rs::a_rule_is_kept_here",
                       "`a_rule_is_kept_here` (`a/tests.rs`)"):
            with self.subTest(status):
                self.assertEqual(self.found(status), [])

    def test_what_is_gone_fails(self):
        for status in (
            "a/tests.rs::a_rule_was_renamed",         # the name is gone from the file
            "a/moved.rs::a_rule_is_kept_here",        # the file is gone
            "`a/moved.rs`",                           # a file cited alone
            "`a_rule_was_renamed`",                   # a backticked bare name
            "`a_rule_was_renamed (with a note)`",     # one with text after it
            "another test + a_rule_was_renamed",      # one without backticks
        ):
            with self.subTest(status):
                self.assertEqual(len(self.found(status)), 1)

    def test_the_audit_tables_of_this_tree(self):
        self.assertEqual(citations.check(Path(__file__).resolve().parents[2]), [])


if __name__ == "__main__":
    unittest.main()
