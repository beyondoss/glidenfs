#!/usr/bin/env python3
"""diag.py STRACE: from `strace -f -yy -xx -s 8` of the client, its system
calls by kind and target (calls, bytes returned) and its FUSE requests by opcode."""
import collections
import re
import sys

OPCODES = {1: "LOOKUP", 2: "FORGET", 3: "GETATTR", 4: "SETATTR", 5: "READLINK", 6: "SYMLINK", 8: "MKNOD", 9: "MKDIR",
           10: "UNLINK", 11: "RMDIR", 12: "RENAME", 13: "LINK", 14: "OPEN", 15: "READ", 16: "WRITE", 17: "STATFS",
           18: "RELEASE", 20: "FSYNC", 21: "SETXATTR", 22: "GETXATTR", 23: "LISTXATTR", 24: "REMOVEXATTR", 25: "FLUSH",
           27: "OPENDIR", 28: "READDIR", 29: "RELEASEDIR", 30: "FSYNCDIR", 34: "ACCESS", 35: "CREATE", 36: "INTERRUPT",
           42: "BATCH_FORGET", 44: "READDIRPLUS", 45: "RENAME2", 46: "LSEEK"}
calls, bytes_, ops, opbytes = (collections.Counter() for _ in range(4))
pending = {}
start = re.compile(r"^(\d+)\s+(\w+)\((.*)$")
resumed = re.compile(r"^(\d+)\s+<\.\.\. (\w+) resumed>(.*)$")


def target(args):
    m = re.match(r"\d+<(.*?)>[,)\s]", args)
    if not m:
        return "-"
    t = bytes(m.group(1), "latin-1").decode("unicode_escape")
    if "fuse" in t:
        return "fuse"
    if t.startswith(("TCP", "socket", "UNIX")):
        return "socket" if not t.startswith("UNIX") else "unix"
    if "/ring" in t:
        return "ring"
    return re.sub(r"\d+", "N", t)[:40]


def done(name, where, rest):
    m = re.search(r"= (-?\d+)", rest.rsplit(")", 1)[-1]) if ")" in rest else None
    n = int(m.group(1)) if m else 0
    key = f"{name} {where}"
    calls[key] += 1
    if name.startswith(("read", "write", "pread", "pwrite", "send", "recv", "splice")) and n > 0:
        bytes_[key] += n
    if name == "read" and where == "fuse" and n >= 40:
        data = re.search(r'"((?:\\x[0-9a-f]{2}){8})', rest)
        if data:
            raw = bytes.fromhex(data.group(1).replace("\\x", ""))
            op = int.from_bytes(raw[4:8], "little")
            ops[OPCODES.get(op, f"op{op}")] += 1
            opbytes[OPCODES.get(op, f"op{op}")] += n


with open(sys.argv[1], encoding="latin-1") as f:
    for line in f:
        line = line.rstrip("\n")
        if m := resumed.match(line):
            pid, name, rest = m.groups()
            where, head = pending.pop(pid, ("-", ""))
            done(name, where, head + rest)
        elif m := start.match(line):
            pid, name, rest = m.groups()
            if rest.endswith("<unfinished ...>"):
                pending[pid] = (target(rest), rest[: -len("<unfinished ...>")])
            else:
                done(name, target(rest), rest)
for key, n in calls.most_common(25):
    print(f"SYSCALL {key}: calls={n} bytes={bytes_[key]}")
for op, n in ops.most_common():
    print(f"FUSE {op}: requests={n} bytes={opbytes[op]}")
print(f"FUSE total: requests={sum(ops.values())}")
