"""Summarize completed calls in one traced, disposable SQLite storage trial.

This is a timing diagnostic. It does not decide the recovery verdict.
"""
from collections import defaultdict
from pathlib import Path
import re
import sys


def report(samples):
    for op, times in sorted(samples.items()):
        times.sort()
        print(f"  {op:18} count={len(times):4} total={sum(times):9.3f} ms "
              f"p50={times[(len(times)-1)//2]:8.3f} ms max={times[-1]:9.3f} ms")


def writer(path):
    samples = defaultdict(list)
    for line in path.read_text().splitlines():
        if " --- SIG" in line or " +++ " in line:
            continue
        call = re.fullmatch(r"[0-9.]+ (\w+)\((.*)\) += (.*) <([0-9.]+)>", line)
        if not call:
            raise ValueError(f"malformed or truncated syscall in {path}")
        op, args, result, seconds = call.groups()
        if op == "fcntl" and "F_SETLK" in args:
            if result.startswith(("-1 EAGAIN ", "-1 EACCES ")):
                op = "denied SETLK"
            elif result == "0":
                op = "granted SETLK"
            else:
                raise ValueError(f"unexpected lock result {result}")
        elif op in ("fsync", "fdatasync"):
            if result != "0":
                raise ValueError(f"sync failed with {result}")
            op = "journal sync" if "agents.db-journal>" in args else (
                "db sync" if "agents.db>" in args else "other sync")
        samples[op].append(float(seconds) * 1000)
    if "granted SETLK" not in samples:
        raise ValueError(f"missing lock activity in {path}")
    report(samples)


def nbd(path):
    samples = defaultdict(list)
    pending = {}
    previous = 0
    for line in path.read_text().splitlines():
        stamp, event, data = line.split(" ", 2)
        now = int(stamp)
        if now < previous:
            raise ValueError("NBD clock went backwards")
        previous = now
        match = re.search(r"cookie = (\d+)", data)
        if not match:
            raise ValueError("missing NBD cookie")
        cookie = match[1]
        if event == "nbd_send_request":
            kind = re.search(r"\.type = \d+ \((read|write|flush)\)", data)
            if not kind or cookie in pending:
                raise ValueError("unexpected or duplicate NBD request")
            pending[cookie] = now, kind[1]
        elif event == "nbd_receive_simple_reply":
            if ".error = 0 (success)" not in data or cookie not in pending:
                raise ValueError("NBD error or unmatched reply")
            start, op = pending.pop(cookie)
            samples[op].append((now - start) / 1_000_000)
        else:
            raise ValueError(f"unknown NBD event {event}")
    if not {"write", "flush"} <= samples.keys():
        raise ValueError("missing NBD write or flush replies")
    print(f"  requests without reply at end of capture = {len(pending)}")
    report(samples)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 verify/linux/sqlite-profile.py PRIVATE_TRIAL_DIR")
    root = Path(sys.argv[1])
    print((root / "verdict").read_text(), end="")
    for server in ("linux-normal", "candidate-normal"):
        for client in ("client-a", "client-b"):
            print(server, client, "guest syscall durations")
            writer(root / server / client / "writer.trace")
        print(server, "host NBD log arrival intervals, including setup")
        nbd(root / server / "vm/nbd.trace")
