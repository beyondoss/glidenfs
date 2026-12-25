#!/usr/bin/env python3
"""hands.py M1 M2 [ROUNDS]: one folder passed between two mounts. Each turn one
mount changes it alone, after a pause long enough to be lent it again, and
first checks every byte, name and mode the other mount left."""
import hashlib
import os
import random
import sys
import time

mounts = sys.argv[1:3]
rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 20
rng = random.Random(1)
files = {}  # name -> (bytes, mode)
wrong = 0


def bad(what):
    global wrong
    wrong += 1
    print("WRONG", what, flush=True)


for m in mounts[:1]:
    os.mkdir(f"{m}/hands")
for turn in range(rounds):
    me = turn % 2
    top = f"{mounts[me]}/hands"
    time.sleep(4)
    seen = set(os.listdir(top))
    if seen != set(files):
        bad(f"turn {turn}: names missing {sorted(set(files) - seen)[:5]} extra {sorted(seen - set(files))[:5]}")
    for name, (data, mode) in files.items():
        try:
            with open(f"{top}/{name}", "rb") as f:
                got = f.read()
            st = os.stat(f"{top}/{name}")
        except OSError as e:
            bad(f"turn {turn}: {name}: {e}")
            continue
        if got != data or st.st_size != len(data) or st.st_mode & 0o7777 != mode:
            bad(f"turn {turn}: {name}: {len(got)} bytes, want {len(data)}, mode {st.st_mode & 0o7777:o} want {mode:o}")
    errors = 0
    for i in range(300):
        kind = rng.randrange(8) if files else 0
        try:
            if kind <= 2:
                name, data = f"f{turn}-{i}", rng.randbytes(rng.choice((0, 7, 4096, 70000, 300000)))
                with open(f"{top}/{name}", "xb") as f:
                    f.write(data)
                    os.fchmod(f.fileno(), 0o644)
                files[name] = (data, 0o644)
                continue
            name = rng.choice(sorted(files))
            data, mode = files[name]
            path = f"{top}/{name}"
            if kind == 3:
                at, new = rng.randrange(len(data) + 1), rng.randbytes(5000)
                with open(path, "r+b") as f:
                    f.seek(at)
                    f.write(new)
                files[name] = (data[:at] + new + data[at + len(new):], mode)
            elif kind == 4:
                size = rng.randrange(len(data) + 100)
                os.truncate(path, size)
                files[name] = (data[:size].ljust(size, b"\0"), mode)
            elif kind == 5:
                to = f"r{turn}-{i}" if rng.random() < 0.5 else rng.choice(sorted(files))
                os.rename(path, f"{top}/{to}")
                if to != name:
                    files[to] = files.pop(name)
            elif kind == 6:
                os.unlink(path)
                del files[name]
            else:
                new_mode = rng.choice((0o600, 0o640, 0o755))
                os.chmod(path, new_mode)
                files[name] = (data, new_mode)
        except OSError as e:
            errors += 1
            bad(f"turn {turn} op {i} kind {kind}: {e}")
            if errors > 5:
                break
    print(f"turn {turn} by {me}: {len(files)} files, wrong={wrong}", flush=True)
digest = hashlib.sha256(b"".join(n.encode() + d for n, (d, _) in sorted(files.items()))).hexdigest()[:16]
print(f"end files={len(files)} digest={digest} wrong={wrong}")
sys.exit(1 if wrong else 0)
