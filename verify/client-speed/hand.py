#!/usr/bin/env python3
"""hand.py ONE OTHER N: a file handed from one mount of a folder to another.
Each try uses a folder of its own, made through ONE and worked in for 0.7 s.
"read": ONE writes a file, OTHER opens and reads it. "make": OTHER creates a
file there. Prints "kind ms" of OTHER's call, and "held-kind n": tries in which
ONE's own create just before took under 0.25 ms, so the server was not asked."""
import os
import sys
import time

one, other, tries = sys.argv[1], sys.argv[2], int(sys.argv[3])


def write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
    os.write(fd, data)
    os.close(fd)


for kind in ("read", "make"):
    held, took = 0, []
    for i in range(tries):
        name = f"{kind}{i}"
        os.mkdir(f"{one}/{name}")
        write(f"{one}/{name}/seed", b"seed")
        time.sleep(0.7)
        start = time.monotonic()
        write(f"{one}/{name}/probe", b"")
        held += time.monotonic() - start < 0.00025
        data = os.urandom(4096)
        write(f"{one}/{name}/f", data)
        start = time.monotonic()
        if kind == "read":
            fd = os.open(f"{other}/{name}/f", os.O_RDONLY)
            got = os.read(fd, 8192)
            os.close(fd)
        else:
            write(f"{other}/{name}/x", b"x")
        took.append((time.monotonic() - start) * 1000)
        if kind == "read" and got != data:
            sys.exit(f"DIFFER: {name}: read {len(got)} bytes that are not what was written")
        time.sleep(0.3)
    took.sort()
    print(f"{kind} {took[len(took) // 2]:.2f}")
    print(f"{kind}-max {took[-1]:.2f}")
    print(f"held-{kind} {held}")
