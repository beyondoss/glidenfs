#!/usr/bin/env python3
"""lost.py DIR N PHASE: N files in one folder, sync, every cache dropped, every
name looked up. PHASE "make" creates them and drops; "stat" looks every name
up and prints how many say ENOENT; "again" looks up those once more; "ls"
lists the folder, says how many of them it shows, and looks them up after."""
import os
import sys

root, count, phase = sys.argv[1], int(sys.argv[2]), sys.argv[3]
names = [f"{root}/f{i}" for i in range(count)]
kept = "/tmp/lost.missing"


def missing(of):
    gone = []
    for n in of:
        try:
            os.stat(n)
        except FileNotFoundError:
            gone.append(n)
    return gone


def report(what, gone):
    first = os.path.basename(gone[0]) if gone else "-"
    print(f"{what} enoent={len(gone)} of={count} first={first}")


if phase == "make":
    os.mkdir(root)
    for n in names:
        os.close(os.open(n, os.O_CREAT | os.O_WRONLY, 0o644))
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")
elif phase == "stat":
    gone = missing(names)
    open(kept, "w").write("\n".join(gone))
    report("stat", gone)
elif phase == "again":
    report("second-stat", missing(open(kept).read().split()))
else:
    listed = set(os.listdir(root))
    gone = open(kept).read().split()
    shown = sum(os.path.basename(n) in listed for n in gone)
    print(f"ls entries={len(listed)} shows-of-the-missing={shown}")
    report("stat-after-ls", missing(gone))
