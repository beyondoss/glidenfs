#!/usr/bin/env python3
"""One line per entry under a directory: type, mode, owner, group, then content
(sha256), link target, and the hard links an entry shares.

    manifest.py DIR [--no-content REGEX] [--skip REGEX]

--no-content: compare everything but the bytes (logs, databases with times).
--skip: leave the entry and what is under it out."""
import argparse
import hashlib
import os
import re
import stat

p = argparse.ArgumentParser()
p.add_argument("top")
p.add_argument("--no-content", default=r"(?!)")
p.add_argument("--skip", default=r"(?!)")
a = p.parse_args()
no_content, skip = re.compile(a.no_content), re.compile(a.skip)
paths = []


def walk(rel):
    for name in os.listdir(os.path.join(a.top, rel)):
        child = os.path.join(rel, name)
        # The server's own folder: no mount lists it.
        if child == ".glidenfs-new-kept" or skip.search(child):
            continue
        paths.append(child)
        if stat.S_ISDIR(os.lstat(os.path.join(a.top, child)).st_mode):
            walk(child)


walk("")
first = {}
for rel in sorted(paths):
    full = os.path.join(a.top, rel)
    s = os.lstat(full)
    line = f"{rel!r} {stat.filemode(s.st_mode)} {s.st_uid}:{s.st_gid}"
    if stat.S_ISLNK(s.st_mode):
        line += f" -> {os.readlink(full)!r}"
    elif stat.S_ISREG(s.st_mode) and not no_content.search(rel):
        h = hashlib.sha256()
        with open(full, "rb") as f:
            while block := f.read(1 << 20):
                h.update(block)
        line += f" {s.st_size} {h.hexdigest()[:16]}"
    if not stat.S_ISDIR(s.st_mode) and s.st_nlink > 1:
        origin = first.setdefault(s.st_ino, rel)
        line += f" links={s.st_nlink} with={origin!r}"
    print(line)
