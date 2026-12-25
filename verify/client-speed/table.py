#!/usr/bin/env python3
"""table.py LOGS COMMIT: one table of every result-*.tsv: n, p50 and range per
side, and whether B is at least level with C and D (not more than 5% worse, or
the ranges overlap)."""
import glob
import re
import statistics
import sys

logs, commit = sys.argv[1], sys.argv[2]
values, fails, notes = {}, {}, []
for path in sorted(glob.glob(f"{logs}/result-*.tsv")):
    trial, side = re.search(r"result-(\d+)-(\w+)\.tsv$", path).groups()
    text = open(path, errors="replace").read().replace("\r", "")
    for line in text.splitlines():
        f = line.split("\t")
        if f[0] == "R" and len(f) == 6:
            _, side_, _, name, value, unit = f
            if value.startswith("FAIL"):
                fails.setdefault((name, side_), []).append(trial)
            else:
                values.setdefault((name, side_), []).append(float(value))
        elif line.startswith(("GUEST-", "DIFFER", "CLIENTLOG-COUNT")) and not line.startswith(
            ("GUEST-DONE", "GUEST-LOST ", "CLIENTLOG-COUNT lost=0 eio=0 never-lent=0")
        ):
            notes.append(f"- trial {trial} {side}: {line[:200]}")
    if "GUEST-DONE" not in text:
        notes.append(f"- trial {trial} {side}: did not finish")

ROWS = [
    ("git clone, s", "git-clone"), ("git clone durable, s", "git-clone.durable"),
    ("git status warm, s", "git-status-warm"), ("git status cold, s", "git-status-cold"),
    ("npm ci, s", "npm-ci"), ("npm ci durable, s", "npm-ci.durable"),
    ("untar, s", "untar"), ("untar durable, s", "untar.durable"),
    ("cargo build, s", "cargo-build"), ("cargo build durable, s", "cargo-build.durable"),
    ("SQLite WAL FULL 1 writer, commits/s", "sqlite-full-1"),
    ("SQLite WAL FULL 16 writers, commits/s", "sqlite-full-16"),
    ("small files 1: create/s", "meta1-create"), ("small files 1: stat/s", "meta1-stat"),
    ("small files 1: remove/s", "meta1-remove"),
    ("small files 16: create/s", "meta16-create"), ("small files 16: stat/s", "meta16-stat"),
    ("small files 16: remove/s", "meta16-remove"),
    ("1 GiB write+fsync, s", "seq-write"), ("1 GiB read, s", "seq-read"),
    ("handover: read a file just written, ms", "hand-read"),
    ("handover: create in the folder, ms", "hand-make"),
    ("handover: read, worst, ms", "hand-read-max"), ("handover: create, worst, ms", "hand-make-max"),
    ("names said absent after a cache drop, of 4000", "lost-enoent"),
    ("ping guest to server, ms", "ping"),
]
SIDES = [s for s in "ABCDE" if any(side == s for _, side in [*values, *fails])]


def num(x):
    return f"{x:.3g}" if abs(x) < 1000 else f"{x:.0f}"


def cell(name, side):
    got, bad = values.get((name, side), []), fails.get((name, side), [])
    out = ""
    if got:
        out = f"{num(statistics.median(got))} [{num(min(got))}-{num(max(got))}] n={len(got)}"
    if bad:
        out += f" FAIL {len(bad)}"
    return out or "-"


def verdict(name, label):
    b = values.get((name, "B"), [])
    if fails.get((name, "B")):
        return "B FAILS"
    if name == "lost-enoent":
        return "B WRONG" if any(b) else ""
    if name == "ping" or not b:
        return ""
    higher = "/s" in label
    worse = []
    for side in "CD":
        o = values.get((name, side), [])
        if not o:
            continue
        mb, mo = statistics.median(b), statistics.median(o)
        overlap = len(b) > 1 and len(o) > 1 and min(b) <= max(o) and min(o) <= max(b)
        behind = mb < mo / 1.05 if higher else mb > mo * 1.05
        if behind and not overlap:
            worse.append(f"{side} ({num(mo / mb if higher else mb / mo)}x)")
    return "behind " + ", ".join(worse) if worse else "level or better"


print(f"# Speed of the client, commit {commit}\n")
print("A local ext4 in the guest, B our client with the folder lent, C Linux client on our server,")
print("D Linux client on Linux nfsd" + (", E AWS EFS." if "E" in SIDES else ".") + " p50 [range] n. Rig: verify/client-speed/table.sh.\n")
print("| row | " + " | ".join(SIDES) + " | B against C, D |")
print("|---" * (len(SIDES) + 2) + "|")
for label, name in ROWS:
    print(f"| {label} | " + " | ".join(cell(name, s) for s in SIDES) + f" | {verdict(name, label)} |")

m3 = sorted({s for _, s in values if s.startswith("M")}, key=lambda s: int(s[1:]))
if m3:
    print("\n## Audit M3: a lent folder listed again because a node was forgotten (client with counters)\n")
    print("| load, guest MiB | time, s | forgets that unlisted a folder | listed again | names asked again | time in those listings, ms | first listings | ms |")
    print("|---" * 8 + "|")
    for load in ("git-clone", "git-status-warm", "git-status-cold", "npm-ci"):
        for s in m3:
            cols = [load] + [f"{load}.m3-{w}" for w in ("dropped", "relisted", "relisted-names", "relisted-ms", "listed-first", "listed-first-ms")]
            print(f"| {load}, {s[1:]} | " + " | ".join(cell(c, s) for c in cols) + " |")

print("\n## Runs that did not go through\n")
print("\n".join(notes) or "none")
