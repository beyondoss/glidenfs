from pathlib import Path
import tempfile
import unittest

import doc_links


class DocLinks(unittest.TestCase):
    def test_architecture_refers_only_to_what_exists(self):
        doc_links.check(Path(__file__).resolve().parents[2])

    def test_each_kind_of_broken_reference_is_refused(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "crates").mkdir()
            (root / "crates/here.rs").write_text("")
            for text in ("[a](crates/gone.rs)", "[a](#no-such)", "# T\n[a](A.md#no-such)", "see `gone.rs`"):
                (root / "A.md").write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    doc_links.check(root, "A.md")
            (root / "A.md").write_text("# A b\n[a](crates/here.rs) [b](#a-b) `here.rs`")
            doc_links.check(root, "A.md")
