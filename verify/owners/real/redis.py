#!/usr/bin/env python3
"""redis.py load ACKED STOP   SET one key at a time; record it after the reply.
   redis.py check ACKED       every recorded key has its value."""
import os
import socket
import sys
import time


def connect():
    s = socket.create_connection(("127.0.0.1", 6379), timeout=300)
    return s, s.makefile("rb")


def command(s, f, *words):
    s.sendall(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w) for w in words))
    line = f.readline()
    if line.startswith(b"$") and line != b"$-1\r\n":
        return f.read(int(line[1:]) + 2)[:-2]
    if not line.endswith(b"\r\n"):
        raise OSError("closed")
    return line[:-2]


def value(i):
    return (b"%d:" % i) * 40


if sys.argv[1] == "load":
    acked = open(sys.argv[2], "a", buffering=1)
    i, conn = sum(1 for _ in open(sys.argv[2])) * 2 + 1, None
    while not os.path.exists(sys.argv[3]):
        try:
            conn = conn or connect()
            i += 1
            if command(*conn, b"SET", b"k%d" % i, value(i)) == b"+OK":
                print(i, file=acked)
            else:
                time.sleep(0.2)
        except OSError:
            conn = None
            time.sleep(0.2)
else:
    conn = connect()
    ids = [int(x) for x in open(sys.argv[2])]
    lost = [i for i in ids if command(*conn, b"GET", b"k%d" % i) != value(i)]
    print(f"acknowledged={len(ids)} lost={len(lost)} {lost[:5]}")
    sys.exit(1 if lost or not ids else 0)
