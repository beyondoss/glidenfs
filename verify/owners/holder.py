"""A holder of the ownership program, scripted: what the owner power cut and the
full-volume check speak through. The messages are `glidenfs_wire::owner`; what a holder does after the
server restarted (`Recovery`) is the client's `link/history.rs` and `link/recover.rs`, with
`ownership::redo`."""
import select
import struct

import nfs
from nfs import R, opq, u32, u64

PROGRAM, VERSION = 0x20474E46, 3
HELLO, GRANT, APPLY, SYNC, RELEASE, FIND = 1, 2, 4, 5, 6, 13
RECALL = 9
DELAY, GRACE = 10008, 10013
FAILED = 0xFFFFFFFF
# `ownership::redo::BATCH`, and the limits of one FIND page.
BATCH, FINDS, PLACES, PAGE = 32, 1024, 20_000, 512 << 10


class Refused(Exception):
    def __init__(self, procedure, status):
        super().__init__(f"procedure {procedure} refused with {status}")
        self.status = status


def boolean(v):
    return u32(1 if v else 0)


# An object is ("h", handle) or ("m", id); a change is a tuple of its kind and fields.
def held(handle):
    return ("h", handle)


def created(number):
    return ("m", number)


def optional(v, encode):
    return u32(0) if v is None else u32(1) + encode(v)


def write(file, offset, data):
    return ("write", file, offset, data)


def setattr_(obj, mode=None, size=None):
    return ("setattr", obj, mode, size)


def rename(source, old, to, new, keep=None):
    return ("rename", source, old, to, new, keep)


def link(obj, parent, name):
    return ("link", obj, parent, name)


def remove(parent, name, directory, keep=None):
    return ("remove", parent, name, directory, keep)


def create(parent, name, number, kind, mode, uid, target=b""):
    return ("create", parent, name, number, kind, mode, uid, target)


def drop(number):
    return ("drop", number)


# Where each kind of change names objects.
OBJECTS = dict(write=(1,), setattr=(1,), rename=(1, 3), link=(1, 2), remove=(1,), create=(1,), drop=())


def renamed(change, how):
    """`change` with `how(object)` for every object it names."""
    return tuple(how(v) if i in OBJECTS[change[0]] else v for i, v in enumerate(change))


def new_object(kind, target):
    return {"file": u32(1), "dir": u32(2), "symlink": u32(3) + opq(target)}[kind]


def named(obj):
    kind, value = obj
    return u32(0) + opq(value) if kind == "h" else u32(1) + u64(value)


def encode(change):
    op, *f = change
    if op == "write":
        return u32(1) + named(f[0]) + u64(f[1]) + opq(f[2])
    if op == "setattr":
        nothing = u32(0)
        return (u32(2) + named(f[0]) + optional(f[1], u32) + nothing + nothing + optional(f[2], u64)
                + nothing + nothing)
    if op == "rename":
        return u32(3) + named(f[0]) + opq(f[1]) + named(f[2]) + opq(f[3]) + optional(f[4], u64)
    if op == "link":
        return u32(4) + named(f[0]) + named(f[1]) + opq(f[2])
    if op == "remove":
        return u32(5) + named(f[0]) + opq(f[1]) + boolean(f[2]) + optional(f[3], u64)
    if op == "create":
        parent, name, number, kind, mode, uid, target = f
        return u32(6) + named(parent) + opq(name) + u64(number) + new_object(kind, target) + u32(mode, uid, uid)
    assert op == "drop", op
    return u32(7) + u64(f[0])


def to_json(v):
    if isinstance(v, bytes):
        return {"x": v.hex()}
    return [to_json(i) for i in v] if isinstance(v, tuple) else v


def from_json(v):
    if isinstance(v, dict):
        return bytes.fromhex(v["x"])
    return tuple(from_json(i) for i in v) if isinstance(v, list) else v


def history(entries, found):
    """What the name changes [(seq, change)] say of the ids the log made, with the handles of `found`
    standing for their ids."""
    names, kept, places, expects, kinds, born, touches = {}, {}, {}, {}, {}, {}, []
    by_handle = {handle: number for number, handle in found.items()}

    def normal(obj):
        return held(found[obj[1]]) if obj[0] == "m" and obj[1] in found else obj

    def name_at(folder, name, number):
        names[folder, name] = number
        places.setdefault(number, []).append(("name", folder, name))

    def keep_as(keep, number):
        kept[keep] = number
        places.setdefault(number, []).append(("kept", keep))

    for seq, change in entries:
        op, *f = change
        touched, objects = [], []
        if op == "create":
            folder, name, number = normal(f[0]), f[1], f[2]
            touched.append((folder, name))
            objects.append(created(number))
            kinds[number], born[number] = (f[3], f[6]), seq
            name_at(folder, name, number)
        elif op == "rename":
            source, old, to, new, keep = normal(f[0]), f[1], normal(f[2]), f[3], f[4]
            touched += [(source, old), (to, new)] + ([] if keep is None else [("hidden", keep)])
            moved, over = names.pop((source, old), None), names.pop((to, new), None)
            expects[seq] = (moved, over)
            if over is not None and keep is not None:
                keep_as(keep, over)
            if moved is not None:
                name_at(to, new, moved)
        elif op == "link":
            obj, folder, name = normal(f[0]), normal(f[1]), f[2]
            touched.append((folder, name))
            objects.append(obj)
            number = obj[1] if obj[0] == "m" else by_handle.get(obj[1])
            if number is not None:
                name_at(folder, name, number)
        elif op == "remove":
            folder, name, keep = normal(f[0]), f[1], f[3]
            touched += [(folder, name)] + ([] if keep is None else [("hidden", keep)])
            removed = names.pop((folder, name), None)
            expects[seq] = (removed, None)
            if removed is not None and keep is not None:
                keep_as(keep, removed)
        elif op == "drop":
            touched.append(("hidden", f[0]))
            kept.pop(f[0], None)
        else:
            continue
        touches.append((seq, (set(touched), set(objects))))
    alive = set(names.values()) | set(kept.values())
    gone = {number for number in places if number not in alive}
    return places, expects, gone, kinds, born, touches


def batch_end(touches):
    """How many of the first name changes one mark covers."""
    for at, (names, objects) in enumerate(touches):
        if at == BATCH or any(names & n or objects & o for n, o in touches[:at]):
            return at
    return len(touches)


class Recovery:
    """What a holder does between HELLO and its first APPLY: it asks where the objects its log made are
    (FIND), and for a server that read its log from disk (`mark` is set) decides what each change sent
    again needs. `ring` is [(seq, change)] of what the holder has that is not durable; `had` the handles
    it was given for the ids, offered as candidates. FIND keeps nothing, so a refused one is made anew."""

    def __init__(self, client, ring, mark, had):
        self.mark, self.found = mark, {}
        entries = [(seq, c) for seq, c in ring if c[0] not in ("write", "setattr")]
        wanted = [c[3] for _, c in entries if c[0] == "create"]
        at, progress, blocked = 0, False, False
        while True:
            if at < len(wanted):
                places, _, _, kinds, _, _ = history(entries, self.found)
                items, asked, within, size = [], [], {}, 0
                while at < len(wanted) and len(items) < FINDS and size < PAGE:
                    number = wanted[at]
                    at += 1
                    if number in self.found:
                        continue
                    where, long = [], 96
                    for spot in reversed(places.get(number, [])):
                        if spot[0] == "kept":
                            place, length = u32(2) + u64(spot[1]), 0
                        else:
                            (kind, value), name = spot[1], spot[2]
                            if kind == "h":
                                place = u32(0) + opq(value) + opq(name)
                            elif value in within:
                                place = u32(1, within[value]) + opq(name)
                            else:
                                blocked = True
                                continue
                            length = len(name)
                        if len(where) == PLACES or long + 48 + length > PAGE:
                            break
                        long += 48 + length
                        where.append(place)
                    handle = had.get(number)
                    if not where and handle is None:
                        continue
                    if items and size + long > PAGE:
                        at -= 1
                        break
                    size += long
                    within[number] = len(items)
                    handles = [] if handle is None else [handle]
                    items.append(u64(number) + new_object(*kinds[number]) + u32(len(where)) + b"".join(where)
                                 + u32(len(handles)) + b"".join(opq(h) for h in handles))
                    asked.append(number)
                if items:
                    for number, handle in zip(asked, client.find(items)):
                        if handle is not None:
                            self.found[number] = handle
                            progress = True
                    continue
            # A pass that found folders may now reach into them.
            if progress and blocked:
                at, progress, blocked = 0, False, False
                continue
            break
        if mark is None:
            return
        _, self.expects, self.gone, self.kinds, born, touches = history(entries, self.found)
        after = [(seq, touch) for seq, touch in touches if seq > mark]
        end = batch_end([touch for _, touch in after])
        self.end = after[end - 1][0] if end else mark
        self.lost = {i for i in self.gone if i in born and born[i] <= mark and i not in self.found}

    def redo(self, seq, change):
        """What the server is to do with `change`, as it is sent at `seq`."""
        run, skip = u32(0), u32(1)
        if self.mark is None:
            return run
        if change[0] in ("write", "setattr"):
            if seq > self.end and seq > self.mark:
                return run
            kind, value = change[1]
            return u32(3) + boolean(kind == "h" or value in self.gone)
        if seq <= self.mark:
            return skip
        if seq > self.end:
            return run
        # It ran before the object went; a look would be refused STALE.
        if any(change[i][0] == "m" and change[i][1] in self.lost for i in OBJECTS[change[0]]):
            return skip
        expect = self.expects.get(seq, (None, None))

        def expected(number):
            if number is None or number not in self.kinds:
                return u32(0)
            return u32(1) + u64(number) + new_object(*self.kinds[number])

        return u32(2) + expected(expect[0]) + expected(expect[1])


class Holder(nfs.Client):
    """One NFS session with the ownership program on its connection."""

    def __init__(self, port, owner, name, boot=1):
        super().__init__(port, name=name)
        self.owner, self.boot = owner, boot
        # What the last Welcome said: the server's instance, and where its saved mark stands if it read
        # this owner's log from disk.
        self.instance, self.mark = None, None
        # The grants the server has asked back.
        self.recalled = set()

    def called(self, r):
        _, program, _, procedure = r.u32(), r.u32(), r.u32(), r.u32()
        for _ in range(2):  # credential, verifier
            r.u32(), r.opq()
        if program == PROGRAM and procedure == RECALL:
            self.recalled.add(r.u64())

    def asked_back(self):
        """Read the server's calls that have come in, between calls of our own: the grants asked back."""
        while select.select([self.sock], [], [], 0)[0]:
            r = R(self.rpc_record())
            r.u32()
            assert r.u32() == 0, "a reply nobody waits for"
            self.called(r)
        return self.recalled

    def rpc_record(self):
        out, last = b"", False
        while not last:
            mark = struct.unpack(">I", self.exact(4))[0]
            last, n = mark >> 31, mark & 0x7FFFFFFF
            out += self.exact(n)
        return out

    def ask(self, procedure, args):
        """The result of `procedure`, or `Refused`. A call of the server's own
        is noted if it asks a grant back, and passed over."""
        self.xid += 1
        message = u32(self.xid, 0, 2, PROGRAM, VERSION, procedure) + nfs.ROOT + u32(0, 0) + args
        self.sock.sendall(u32(0x80000000 | len(message)) + message)
        while True:
            record = self.rpc_record()
            r = R(record)
            xid, kind = r.u32(), r.u32()
            if kind == 1 and xid == self.xid:
                break
            if kind == 0:
                self.called(r)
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
        """(kind, applied): kind is "welcome" or "unknown". `end` is where the holder's log ends: a
        restarted server takes its mark back to it. By default nothing of the log is lost. A welcome
        from a server that read the log from disk sets `mark`."""
        r = self.ask(HELLO, u32(VERSION) + self.session + self.owner + self.position(end))
        status = r.u32()
        if status != 0:
            raise Refused(HELLO, status)
        kind = r.u32()
        self.instance, self.mark = None, None
        if kind == 2:
            return "unknown", 0
        assert kind == 0, f"hello answered {kind}"
        _, applied = r.u64(), r.u64()
        for _ in range(r.u32()):
            r.u64()
        self.instance = r.u64()
        self.mark = r.u64() if r.u32() else None
        return "welcome", applied

    def grant(self, handle):
        """The grant's number, or None when refused."""
        r = self.answer(GRANT, self.session + opq(handle))
        return r.u64() if r.u32() else None

    def release(self, grant):
        """Give `grant` back."""
        self.answer(RELEASE, self.session + u64(grant))

    def apply(self, grant, seq, change, redo=None):
        """("taken", handles made by id) or ("unplaced", {}). `redo` is `Recovery.redo`'s; None: Run."""
        args = (self.session + u64(grant) + self.position(seq) + u64(1_700_000_000 + seq) + u32(0)
                + encode(change) + (u32(0) if redo is None else redo))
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

    def sync(self, seq):
        """What the server keeps for each grant: {number: (blocks, inodes)}."""
        r = self.answer(SYNC, self.session + self.position(seq))
        _, durable = r.u64(), r.u64()
        assert durable >= seq, f"SYNC {seq} answered {durable}"
        r.u64()
        kept = {}
        for _ in range(r.u32()):
            grant = r.u64()
            kept[grant] = (r.u64(), r.u64())
        return kept

    def find(self, items):
        """For each encoded FIND item in order, its handle or None."""
        r = self.answer(FIND, self.session + u32(len(items)) + b"".join(items))
        count = r.u32()
        assert count == len(items), f"FIND answered {count} of {len(items)} items"
        return [r.opq() if r.u32() else None for _ in range(count)]
