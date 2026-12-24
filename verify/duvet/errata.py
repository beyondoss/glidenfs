"""The reviewed RFC Editor errata of the five documents, kept in errata.json beside this file.

The landing check reads that file, so another person's change to the web page stops no landing.
`audit.py --refresh` compares it with the live list and fails, naming what changed (verify/README.md).
"""
from hashlib import sha256
import json
from pathlib import Path

FILE = Path(__file__).resolve().parent / "errata.json"
REVIEWED = "162392856b7669b0240ce9006ab8c21db7f57df955b8384734be428ddf7edef9"
DOCS = {"RFC5661", "RFC5662", "RFC8178", "RFC8434", "RFC8881"}
KEYS = ("doc-id", "errata_id", "errata_status_code", "section", "orig_text", "correct_text", "notes")
# Verified reports whose quote is not the RFC's own layout: the words they change.
QUOTED = {"6611": ("CB_BACK_CHAN_BUSY", "NFS4ERR_BACK_CHAN_BUSY")}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def select(published):
    """The rows of our documents from the parsed web list, in a stable order."""
    rows = sorted([row[key] for key in KEYS] for row in published if row["doc-id"] in DOCS)
    return [dict(zip(KEYS, row)) for row in rows]


def reviewed():
    rows = json.loads(FILE.read_text())
    digest = sha256(json.dumps([[row[key] for key in KEYS] for row in rows]).encode()).hexdigest()
    require(digest == REVIEWED, f"{FILE.name} is not the reviewed list: {digest}")
    return rows


def compare(rows, live):
    """Fail, naming every erratum that was added, removed or changed since the review."""
    before, after = ({row["errata_id"]: row for row in side} for side in (rows, live))
    named = []
    for eid in sorted(before.keys() | after.keys(), key=int):
        old, new = before.get(eid), after.get(eid)
        if old == new:
            continue
        row = new or old
        what = ("added" if old is None else "removed" if new is None else
                ", ".join(key for key in KEYS if old[key] != new[key]) + " changed")
        status = " -> ".join(dict.fromkeys(side["errata_status_code"] for side in (old, new) if side))
        named.append(f"{row['doc-id']} erratum {eid} ({status}): {what}")
    require(not named, "review changed errata, see verify/README.md:\n" + "\n".join(named))


def apply(text, rows):
    """RFC 8881 with its verified errata, and the replacements made. Never 5661's reports."""
    fixes = {}
    for row in rows:
        if row["doc-id"] != "RFC8881" or row["errata_status_code"] != "Verified":
            continue
        old, new = QUOTED.get(str(row["errata_id"]),
                              [row[key].strip().replace("\r", "") for key in ("orig_text", "correct_text")])
        require(text.count(old) == 1, f"ambiguous EID {row['errata_id']}")
        text = text.replace(old, new)
        fixes[old] = new
    return text, fixes
