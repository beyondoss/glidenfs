"""Every test or file an audit row cites must be in the tree (verify/audit/*.md).

A `path::name` citation is checked wherever it is written. In a row's status
(its claim today) a backticked file and a backticked name with two or more
underscores are checked too. Other columns record what the audit saw then."""
from pathlib import Path
import re

NAMED = re.compile(r"(?<![\w./{-])([\w./-]+\.(?:rs|py))::((?:\w+::)*\w+)")
# A file alone, with no line number (file.rs:12 points at production code as it was then).
FILE = re.compile(r"`([\w./-]+\.(?:rs|py))`")
# A test-shaped name: three words or more opening a backticked span, or four or more anywhere.
BARE = re.compile(r"`(?:\w+::)*([a-z0-9]+(?:_[a-z0-9]+){2,})(?![\w.])"
                  r"|(?<![\w./`:{-])([a-z0-9]+(?:_[a-z0-9]+){3,})(?![\w.*/{-])")
DEFINED = re.compile(r"\b(?:fn|def|mod|struct|enum|const|static|type|trait)\s+(\w+)")
# `name: Type` fields, and names registered in a list of planted bugs or in a manifest.
FIELD = re.compile(r"^\s*(?:pub(?:\([a-z]+\))? )?([a-z0-9]+(?:_[a-z0-9]+){2,}):", re.M)
HEADERS = ("status", "red tests", "after")


def tree(root):
    """Source files by path relative to the root, and every name they define."""
    files, names = {}, set()
    for top in ("crates", "verify"):
        for path in (root / top).rglob("*"):
            if not path.is_file() or "target" in path.parts:
                continue
            relative = path.relative_to(root).as_posix()
            if path.suffix in (".rs", ".py"):
                text = path.read_text()
                files[relative] = text
                names.update(DEFINED.findall(text))
                names.update(FIELD.findall(text))
                names.add(path.stem)
            elif path.suffix == ".patch":
                names.add(path.stem)
            elif path.suffix in (".toml", ".list", ".sh"):
                names.update(re.findall(r"\b[a-z0-9]+(?:_[a-z0-9]+){2,}\b", path.read_text()))
    return files, names


def cells(line):
    """Split a table row on pipes that are neither escaped nor inside backticks."""
    parts = re.findall(r"(?:\\.|`[^`]*`|[^|\\`]|`)+|\|", line.strip())
    out, current = [], ""
    for part in parts:
        if part == "|":
            out.append(current)
            current = ""
        else:
            current += part
    return (out + [current])[1:]


def claims(text):
    """(line number, text of the status column or None for other text)."""
    status = None
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("|"):
            status = None
        elif index + 1 < len(lines) and re.match(r"\|[\s:|-]+$", lines[index + 1]):
            header = [cell.strip().lower() for cell in cells(line)]
            status = next((header.index(name) for name in HEADERS if name in header), None)
        row = cells(line) if status is not None else []
        yield index + 1, line, row[status] if status is not None and status < len(row) else None


def missing(files, names, path, name=None):
    """Why the citation does not resolve, or None."""
    found = [text for file, text in files.items() if file == path or file.endswith("/" + path)]
    if not found:
        return f"no file {path}"
    if name is None:
        return None
    last = name.split("::")[-1]
    if any(re.search(rf"\b(?:fn|def|mod|struct|enum|const|static)\s+{last}\b", text) for text in found):
        return None
    return f"{path} has no {name}"


def check(root):
    """Every unresolved citation as 'file:line: reason'."""
    files, names = tree(root)
    bad = []
    for audit in sorted((root / "verify/audit").glob("*.md")):
        for number, line, status in claims(audit.read_text()):
            reasons = [missing(files, names, path, name) for path, name in NAMED.findall(line)]
            if status is not None:
                reasons += [missing(files, names, path) for path in FILE.findall(status)]
                reasons += [f"no {name} in the tree" for name in map("".join, BARE.findall(status))
                            if name not in names]
            bad += [f"{audit.relative_to(root)}:{number}: {reason}" for reason in dict.fromkeys(reasons) if reason]
    return bad


if __name__ == "__main__":
    import sys
    found = check(Path(__file__).resolve().parents[2])
    print("\n".join(found))
    sys.exit(1 if found else 0)
