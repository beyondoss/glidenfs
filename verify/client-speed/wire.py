#!/usr/bin/env python3
"""wire.py PCAP: count the calls a client sent to port 2049, by kind.
A COMPOUND counts as its first operation after SEQUENCE/PUTFH/PUTROOTFH/SAVEFH;
a call of the ownership program as its procedure. Prints "k=v ..." and "gaps=N"
(places where the capture lost bytes and counting resumed at a later call)."""
import collections
import struct
import sys

NFS, OWNER = 100003, 0x20474E46
OWNPROC = {1: "HELLO", 2: "GRANT", 3: "META", 4: "APPLY", 5: "SYNC", 6: "RELEASE", 11: "ADOPT", 12: "RENEW", 13: "NAMES"}
OPS = {3: "ACCESS", 4: "CLOSE", 5: "COMMIT", 6: "CREATE", 9: "GETATTR", 10: "GETFH", 11: "LINK", 12: "LOCK",
       13: "LOCKT", 14: "LOCKU", 15: "LOOKUP", 16: "LOOKUPP", 18: "OPEN", 25: "READ", 26: "READDIR",
       27: "READLINK", 28: "REMOVE", 29: "RENAME", 34: "SETATTR", 38: "WRITE"}
counts = collections.Counter()


def word(b, o):
    return struct.unpack_from(">I", b, o)[0]


def pad(n):
    return (n + 3) & ~3


def call(rec):
    try:
        if word(rec, 4) != 0 or word(rec, 8) != 2:
            return
        prog, proc = word(rec, 12), word(rec, 20)
        o = 24
        for _ in range(2):  # credential, verifier
            o += 8 + pad(word(rec, o + 4))
        if prog == OWNER:
            counts[OWNPROC.get(proc, f"own{proc}")] += 1
        elif prog == NFS and proc == 1:
            o += 4 + pad(word(rec, o))  # tag
            n, o = word(rec, o + 4), o + 8
            for _ in range(n):
                op, o = word(rec, o), o + 4
                if op == 53:
                    o += 32
                elif op == 22:
                    o += 4 + pad(word(rec, o))
                elif op not in (24, 32):
                    counts[OPS.get(op, f"op{op}")] += 1
                    return
            counts["compound"] += 1
    except struct.error:
        counts["short"] += 1


class Flow:
    def __init__(self):
        self.next, self.buf, self.skip, self.gaps = None, bytearray(), 0, 0
        self.held = {}

    def add(self, seq, data):
        if self.next is None:
            self.next = seq
        if (seq - self.next) & 0xFFFFFFFF >= 0x80000000:  # sent again
            data = data[(self.next - seq) & 0xFFFFFFFF:]
            seq = self.next
            if not data:
                return
        self.held[seq] = data
        while self.held:
            data = self.held.pop(self.next, None)
            if data is None:
                if len(self.held) < 512:
                    return
                # Lost by the capture: go on at a segment that starts a call.
                self.gaps += 1
                starts = [s for s, d in self.held.items() if len(d) > 16 and word(d, 8) == 0 and word(d, 12) == 2]
                self.next = min(starts or self.held, key=lambda s: (s - self.next) & 0xFFFFFFFF)
                self.buf.clear()
                self.skip = 0
                continue
            self.next = (self.next + len(data)) & 0xFFFFFFFF
            self.feed(data)

    def feed(self, data):
        if self.skip:
            n = min(self.skip, len(data))
            self.skip -= n
            data = data[n:]
        self.buf += data
        while len(self.buf) >= 4:
            size = word(self.buf, 0) & 0x7FFFFFFF
            head = min(size, 1024)  # the operation is named well within this
            if len(self.buf) < 4 + head:
                return
            call(bytes(self.buf[4:4 + head]))
            if len(self.buf) >= 4 + size:
                del self.buf[:4 + size]
            else:
                self.skip = 4 + size - len(self.buf)
                self.buf.clear()


flows = collections.defaultdict(Flow)
with open(sys.argv[1], "rb") as f:
    link = struct.unpack_from("<I", f.read(24), 20)[0]
    ip = {1: 14, 113: 16, 276: 20}[link]
    while len(rec := f.read(16)) == 16:
        p = f.read(struct.unpack_from("<I", rec, 8)[0])
        ihl = (p[ip] & 15) * 4
        total = struct.unpack_from(">H", p, ip + 2)[0] or len(p) - ip
        tcp = ip + ihl
        key = (p[ip + 12:ip + 16], struct.unpack_from(">H", p, tcp)[0])
        if p[tcp + 13] & 2:  # SYN: a new stream on this port
            flows.pop(key, None)
            continue
        data = p[tcp + (p[tcp + 12] >> 4) * 4:ip + total]
        if data:
            flows[key].add(word(p, tcp + 4), data)
print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())), f"gaps={sum(x.gaps for x in flows.values())}")
