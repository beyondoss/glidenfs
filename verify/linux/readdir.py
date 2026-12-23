#!/usr/bin/env python3
"""Listing a directory while its names change, through a real client.

    readdir.py check DIR   every name present throughout is returned exactly once
    readdir.py time DIR    n=30 cold listings of 20,000 names: p50, p95
"""
import ctypes
import os
import struct
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)


def batches(fd, size):
    """The names of each getdents64 call (x86_64), until the end."""
    buf = ctypes.create_string_buffer(size)
    while (got := libc.syscall(217, fd, buf, len(buf))) != 0:
        if got < 0:
            raise OSError(ctypes.get_errno(), "getdents64")
        at, names = 0, []
        while at < got:
            length = struct.unpack_from("H", buf, at + 16)[0]
            name = ctypes.string_at(ctypes.addressof(buf) + at + 19)
            at += length
            if name not in (b".", b".."):
                names.append(name)
        yield names


def fill(top, n):
    os.mkdir(top)
    names = [f"{i:05}-package_{'v' * 30}.deb".encode() for i in range(n)]
    for name in names:
        os.close(os.open(os.path.join(os.fsencode(top), name), os.O_CREAT | os.O_WRONLY, 0o644))
    return names


def remove(top, n, listed_first):
    """Unlink every name as readdir gives it (rm -r, apt's cleanup)."""
    fill(top, n)
    if listed_first:
        os.listdir(top)
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    for names in batches(fd, 1024 if n < 5000 else 32768):
        for name in names:
            os.unlink(name, dir_fd=fd)
    os.close(fd)
    left = len(os.listdir(top))
    return f"{left} of {n} names left" if left else None


def churn(top, n):
    """Remove returned names, create and rename others, between batches."""
    original = fill(top, n)
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    seen, renamed, unseen = {}, set(), list(original)
    for step, names in enumerate(batches(fd, 1024 if n < 5000 else 32768)):
        for i, name in enumerate(names):
            seen[name] = seen.get(name, 0) + 1
            if i % 2 == 0 and seen[name] == 1:
                os.unlink(name, dir_fd=fd)
        os.close(os.open(f"new-{step}", os.O_CREAT | os.O_WRONLY, 0o644, dir_fd=fd))
        while unseen:
            other = unseen.pop()
            if other not in seen:
                os.rename(other, f"ren-{step}".encode(), src_dir_fd=fd, dst_dir_fd=fd)
                renamed.add(other)
                break
    os.close(fd)
    missed = [x for x in original if x not in renamed and x not in seen]
    twice = [x for x, k in seen.items() if k > 1]
    if missed or twice:
        return f"{len(missed)} never listed, {len(twice)} listed twice, of {n}"


def check(top):
    failed = 0
    for n in (30, 1000, 20000):
        for label, run in (
            ("remove", lambda d, n: remove(d, n, False)),
            ("list-then-remove", lambda d, n: remove(d, n, True)),
            ("churn", churn),
        ):
            try:
                wrong = run(os.path.join(top, f"{label}-{n}"), n)
            except OSError as error:
                wrong = str(error)
            print(f"{'FAIL' if wrong else 'PASS'} {label}-{n}" + (f": {wrong}" if wrong else ""), flush=True)
            failed += bool(wrong)
    sys.exit(failed != 0)


def timing(top):
    top = os.path.join(top, "timed")
    fill(top, 20000)
    times = []
    for _ in range(30):
        os.sync()
        with open("/proc/sys/vm/drop_caches", "w") as caches:
            caches.write("3")
        start = time.monotonic()
        count = len(os.listdir(top))
        times.append((time.monotonic() - start) * 1000)
        assert count == 20000, count
    times.sort()
    print(f"listing-20000 n=30 p50={(times[14] + times[15]) / 2:.1f}ms p95={times[28]:.1f}ms")


if __name__ == "__main__":
    {"check": check, "time": timing}[sys.argv[1]](sys.argv[2])
