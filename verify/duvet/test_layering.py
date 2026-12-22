"""The leaf modules of the server import only each other, so the module graph
points one way. A leaf that reaches up makes a cycle again."""
import re
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "crates/glidenfs/src"
LEAVES = {"buffers", "ids", "limits", "random", "report", "status", "sync", "wake", "xdr"}
# `crate::name`, and each first segment inside `crate::{...}`.
DIRECT = re.compile(r"\bcrate::(\w+)")
GROUPED = re.compile(r"\bcrate::\{")


def imports(source):
    """The crate modules `source` names, test modules excluded."""
    code = re.sub(r"//[^\n]*", "", source.split("#[cfg(test)]\nmod ", 1)[0])
    found = set(DIRECT.findall(code))
    for group in GROUPED.finditer(code):
        depth, item = 1, ""
        for char in code[group.end():]:
            depth += {"{": 1, "}": -1}.get(char, 0)
            if depth == 0 or (depth == 1 and char == ","):
                found.update(re.findall(r"^\s*(\w+)", item))
                item = ""
                if depth == 0:
                    break
            else:
                item += char
    return found


class Layering(unittest.TestCase):
    def test_leaves_import_only_leaves(self):
        present = [leaf for leaf in sorted(LEAVES) if (SOURCE / f"{leaf}.rs").exists()]
        self.assertIn("sync", present)
        for leaf in present:
            upward = imports((SOURCE / f"{leaf}.rs").read_text()) - LEAVES
            self.assertEqual(upward, set(), f"{leaf}.rs reaches out of the leaves")

    def test_the_check_sees_every_form_of_import(self):
        self.assertEqual(
            imports("use crate::{\n    a::{B, C},\n    d,\n};\nfn f() { crate::e::g() }"),
            {"a", "d", "e"},
        )


if __name__ == "__main__":
    unittest.main()
