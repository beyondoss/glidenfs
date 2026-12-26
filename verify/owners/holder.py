"""A holder of the ownership program, scripted: what the owner power cut and the
full-volume check speak through. The messages are `glidenfs_wire::owner`."""
import struct

import nfs
from nfs import R, opq, u32, u64

PROGRAM, VERSION = 0x20474E46, 2
HELLO, GRANT, APPLY, SYNC, NAMES = 1, 2, 4, 5, 13
DELAY, GRACE = 10008, 10013
FAILED = 0xFFFFFFFF


class Refused(Exception):
    def __init__(self, procedure, status):
        super().__init__(f"procedure {procedure} refused with {status}")
        self.status = status


def boolean(v):
    return u32(1 if v else 0)


def held(handle):
    return u32(0) + opq(handle)


def created(number):
    return u32(1) + u64(number)


def optional(v, encode):
    return u32(0) if v is None else u32(1) + encode(v)


def write(file, offset, data):
    return u32(1) + file + u64(offset) + opq(data)


def setattr_(obj, mode=None, size=None):
    nothing = u32(0)
    return (u32(2) + obj + optional(mode, u32) + nothing + nothing + optional(size, u64)
            + nothing + nothing)


def rename(source, old, to, new, keep=None):
    return u32(3) + source + opq(old) + to + opq(new) + optional(keep, u64)


def link(obj, parent, name):
    return u32(4) + obj + parent + opq(name)


def remove(parent, name, directory, keep=None):
    return u32(5) + parent + opq(name) + boolean(directory) + optional(keep, u64)


def create(parent, name, number, kind, mode, uid, target=b""):
    new = {"file": u32(1), "dir": u32(2), "symlink": u32(3) + opq(target)}[kind]
    return u32(6) + parent + opq(name) + u64(number) + new + u32(mode, uid, uid)


def drop(number):
    return u32(7) + u64(number)


class Holder(nfs.Client):
    """One NFS session with the ownership program on its connection."""

    def __init__(self, port, owner, name, boot=1):
        super().__init__(port, name=name)
        self.owner, self.boot = owner, boot

    def rpc_record(self):
        out, last = b"", False
        while not last:
            mark = struct.unpack(">I", self.exact(4))[0]
            last, n = mark >> 31, mark & 0x7FFFFFFF
            out += self.exact(n)
        return out

    def ask(self, procedure, args):
        """The result of `procedure`, or `Refused`. A call of the server's own
        (RECALL, PROCEED) is passed over."""
        self.xid += 1
        message = u32(self.xid, 0, 2, PROGRAM, VERSION, procedure) + nfs.ROOT + u32(0, 0) + args
        self.sock.sendall(u32(0x80000000 | len(message)) + message)
        while True:
            record = self.rpc_record()
            r = R(record)
            xid, kind = r.u32(), r.u32()
            if kind == 1 and xid == self.xid:
                break
        assert r.u32() == 0, f"rpc denied for procedure {procedure}"
        r.u32(), r.opq()
        accepted = r.u32()
        assert accepted == 0, f"procedure {procedure} not accepted: {accepted}"
        return r

    def answer(self, procedure, args):
        r = self.ask(procedure, args)
        status = r.u32()
        if status == FAILED:
            at = (r.u64(), r.u64())
            raise Refused(procedure, f"Failed at {at} with {r.u32()}")
        if status != 0:
            raise Refused(procedure, status)
        return r

    def position(self, seq):
        return u64(self.boot) + u64(seq)

    def hello(self, end=1 << 63):
        """(kind, applied): kind is "welcome", "restarted" or "unknown". `end` is where the holder's log
        ends: a restarted server takes its mark back to it. By default nothing of the log is lost."""
        r = self.ask(HELLO, u32(VERSION) + self.session + self.owner + self.position(end))
        status = r.u32()
        if status != 0:
            raise Refused(HELLO, status)
        kind = r.u32()
        if kind == 2:
            return "unknown", 0
        assert kind in (0, 3), f"hello answered {kind}"
        _, applied = r.u64(), r.u64()
        return ("welcome" if kind == 0 else "restarted"), applied

    def grant(self, handle):
        """The grant's number, or None when refused."""
        r = self.answer(GRANT, self.session + opq(handle))
        return r.u64() if r.u32() else None

    def apply(self, grant, seq, change):
        """("taken", handles made by id) or ("unplaced", {})."""
        args = self.session + u64(grant) + self.position(seq) + u64(1_700_000_000 + seq) + u32(0) + change
        r = self.answer(APPLY, args)
        if r.u32() == 1:
            return "unplaced", {}
        _, upto = r.u64(), r.u64()
        assert upto >= seq, f"APPLY {seq} answered {upto}"
        made = {}
        for _ in range(r.u32()):
            number = r.u64()
            made[number] = r.opq()
        return "taken", made

    def sync(self, seq, known):
        """What the server keeps for each grant: {number: (blocks, inodes)}."""
        r = self.answer(SYNC, self.session + self.position(seq) + u64(known))
        _, durable = r.u64(), r.u64()
        assert durable >= seq, f"SYNC {seq} answered {durable}"
        r.u64()
        kept = {}
        for _ in range(r.u32()):
            grant = r.u64()
            kept[grant] = (r.u64(), r.u64())
        return kept

    def names(self, entries):
        """NAMES pages for [(seq, change)]; the handles the last page answers."""
        pages = [entries[i:i + 1024] for i in range(0, len(entries), 1024)] or [[]]
        before, made = 0, {}
        for number, page in enumerate(pages):
            body = u32(len(page)) + b"".join(u64(seq) + change for seq, change in page)
            r = self.answer(NAMES, self.session + u32(before) + boolean(number == len(pages) - 1) + body)
            before += len(page)
            for _ in range(r.u32()):
                made_id = r.u64()
                made[made_id] = r.opq()
        return made
