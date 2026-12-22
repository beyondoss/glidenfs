"""ARCHITECTURE.md may name only what exists: its relative links, their heading
anchors and the source files it quotes. audit.py runs this."""
import re
from pathlib import Path

LINK = re.compile(r"\]\(([^)\s]+)\)")
QUOTED = re.compile(r"`([A-Za-z0-9_./-]+\.(?:rs|py|md|sh|toml|json))(?::\d+)?`")
HEADING = re.compile(r"^#{1,6} (.+)$", re.M)


def anchors(text):
    """The anchors GitHub gives the headings of `text`."""
    return {re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-") for h in HEADING.findall(text)}


def missing(root, name, tracked):
    """What `name`, a Markdown file under `root`, refers to and is not there."""
    doc = root / name
    text = doc.read_text()
    found = []
    for target in LINK.findall(text):
        if "://" in target or target.startswith("mailto:"):
            continue
        path, _, anchor = target.partition("#")
        to = doc.parent / path if path else doc
        if not to.exists():
            found.append(f"link {target}")
        elif anchor and to.suffix == ".md" and anchor not in anchors(to.read_text()):
            found.append(f"anchor {target}")
    # A quoted file is a path from the root or the tail of one.
    for quoted in QUOTED.findall(text):
        if not any(f == quoted or f.endswith("/" + quoted) for f in tracked):
            found.append(f"file {quoted}")
    return found


def check(root, name="ARCHITECTURE.md"):
    # Files on disk rather than git's index: the check also runs on synced trees.
    tracked = [str(p.relative_to(root)) for top in ("crates", "verify") for p in (root / top).rglob("*") if p.is_file()]
    broken = missing(Path(root), name, tracked)
    if broken:
        raise ValueError(f"{name} refers to what does not exist: {', '.join(broken)}")
