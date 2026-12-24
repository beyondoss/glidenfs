"""Microseconds a program waits per change, one kind at a time.

lat.py DIR KIND N: KIND is chmod, utimes, create or write. A warm-up of N/10
is not counted. Prints "KIND us".
"""
import os
import sys
import time


def main():
    folder, kind, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    target = os.path.join(folder, "f")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT, 0o644)
    block = b"x" * 4096
    made = [0]

    def create():
        made[0] += 1
        path = os.path.join(folder, "n%06d" % made[0])
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))

    call = {
        "chmod": lambda: os.chmod(target, 0o600),
        "utimes": lambda: os.utime(target, (1, 1)),
        "create": create,
        "write": lambda: os.pwrite(fd, block, 0),
    }[kind]
    for _ in range(count // 10):
        call()
    start = time.perf_counter_ns()
    for _ in range(count):
        call()
    print(kind, "%.2f" % ((time.perf_counter_ns() - start) / count / 1000))


main()
