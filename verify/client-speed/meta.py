#!/usr/bin/env python3
"""meta.py DIR PROCS FILES: FILES files split over PROCS processes; ops/s of create, stat, remove."""
import os, sys, time
root, procs, files = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
each = files // procs

def names(w):
    return (f"{root}/d{w}/f{i}" for i in range(each))

def create(w):
    for n in names(w):
        os.close(os.open(n, os.O_CREAT | os.O_WRONLY, 0o644))

def stat(w):
    for n in names(w):
        os.stat(n)

def remove(w):
    for n in names(w):
        os.unlink(n)

def run(fn):
    start = time.monotonic()
    kids = []
    for w in range(procs):
        pid = os.fork()
        if pid == 0:
            fn(w)
            os._exit(0)
        kids.append(pid)
    for pid in kids:
        if os.waitpid(pid, 0)[1]:
            sys.exit("a worker failed")
    return each * procs / (time.monotonic() - start)

for w in range(procs):
    os.mkdir(f"{root}/d{w}")
print("create", round(run(create)))
# nothing is answered from what the creating process cached
os.sync()
with open("/proc/sys/vm/drop_caches", "w") as f:
    f.write("3\n")
print("stat", round(run(stat)))
print("remove", round(run(remove)))
