#!/usr/bin/env python3
"""manifest.py DIR: one line per entry below DIR: path, kind, permissions, content."""
import hashlib, os, stat, sys

root = sys.argv[1]
lines = []
for base, dirs, files in os.walk(root):
    for name in dirs + files:
        path = os.path.join(base, name)
        st = os.lstat(path)
        rel = os.path.relpath(path, root)
        perm = oct(st.st_mode & 0o7777)
        if stat.S_ISLNK(st.st_mode):
            lines.append(f"{rel!r} link {os.readlink(path)!r}")
        elif stat.S_ISDIR(st.st_mode):
            lines.append(f"{rel!r} dir {perm}")
        elif stat.S_ISREG(st.st_mode):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
            lines.append(f"{rel!r} file {perm} {st.st_size} {h.hexdigest()}")
        else:
            lines.append(f"{rel!r} other {st.st_mode:o}")
print("\n".join(sorted(lines)))
