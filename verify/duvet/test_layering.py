"""The module graph of the server points one way, except inside one named knot.

The leaves import only each other. Every other module lists what it may import.
A new import that is not listed fails here: add it only if it points down, and
move the code otherwise."""
import re
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "crates/glidenfs/src"
# `invalid` is the one function lib.rs defines; `seam` holds the test hooks.
LEAVES = {
    "budget", "buffers", "digest", "grant", "identity", "ids", "invalid", "lease", "limits", "random", "report", "seam",
    "status", "sync", "wake", "xdr",
}
# Still a cycle: state is reached through `core`, whose files and callback
# channels call back into it, a Kerberos export's acceptor runs COMPOUNDs, and
# `owner` applies changes through `volume`, which asks it before it runs one.
KNOT = {"core", "export", "nfs", "owner", "rpc", "session", "volume"}
# Bottom up: a module may name the leaves and what is listed for it.
ALLOWED = {
    "descriptors": set(),
    "handover": set(),
    "pool": set(),
    "admission": {"pool"},
    "core": {"session", "volume"},
    "volume": {"core", "handover", "owner", "pool", "session"},
    "session": {"core", "export", "owner", "rpc"},
    "nfs": {"core", "export", "session", "volume"},
    "rpc": {"admission", "export", "nfs", "owner", "session"},
    "export": {"core", "owner", "rpc", "volume"},
    "owner": {"core", "export", "rpc", "session", "volume"},
    "server": {"admission", "descriptors", "export", "handover", "pool", "rpc", "volume"},
    "supervisor": {"descriptors", "handover", "server"},
}
TEST_MODULE = re.compile(
    r"#\[cfg\((?:test|all\(test[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([a-z]+\))?\s+)?mod\s+(\w+)\s*;"
)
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


def production():
    """(module, path) of every source file outside test modules."""
    tests = set()
    for path in SOURCE.rglob("*.rs"):
        for name in TEST_MODULE.findall(path.read_text()):
            parent = path.parent if path.name in ("lib.rs", "mod.rs", "main.rs") else path.with_suffix("")
            tests |= {parent / f"{name}.rs", parent / name}
    for path in SOURCE.rglob("*.rs"):
        parts = path.relative_to(SOURCE).parts
        if path in tests or any(p in tests for p in path.parents) or parts[-1] == "tests.rs" or "tests" in parts:
            continue
        if parts[0] not in ("lib.rs", "main.rs", "testing.rs"):
            yield parts[0].removesuffix(".rs"), path


class Layering(unittest.TestCase):
    def test_each_module_imports_only_what_is_listed(self):
        seen = set()
        for module, path in production():
            seen.add(module)
            allowed = LEAVES if module in LEAVES else LEAVES | ALLOWED.get(module, set()) | {module}
            upward = imports(path.read_text()) - allowed
            self.assertEqual(upward, set(), f"{path.relative_to(SOURCE)} reaches {upward}")
        self.assertEqual(seen - LEAVES, set(ALLOWED), "every module has a layer, and only those")

    def test_the_only_cycle_is_the_knot(self):
        def reach(module):
            found, open_ = set(), list(ALLOWED[module])
            while open_:
                for name in {open_.pop()} - found:
                    found.add(name)
                    open_ += ALLOWED[name]
            return found

        self.assertEqual({m for m in ALLOWED if m in reach(m)}, KNOT)

    def test_the_check_sees_every_form_of_import(self):
        self.assertEqual(
            imports("use crate::{\n    a::{B, C},\n    d,\n};\nfn f() { crate::e::g() }"),
            {"a", "d", "e"},
        )


if __name__ == "__main__":
    unittest.main()
