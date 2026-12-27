"""A small NFSv4.1 client that sends COMPOUNDs as any user: what the owners
sweep and reclaim tests speak through. `server[0]` is the address to reach."""
import os
import socket
import struct

OK, PERM, NOENT, ACCESS, EXIST, INVAL, STALE = 0, 1, 2, 13, 17, 22, 70
BADOWNER, BADNAME, OPENMODE, FALSE_RETRY, GRACE = 10039, 10041, 10038, 10076, 10013

server = ["127.0.0.1"]
path_to_export = ["v000"]


def u32(*v):
    return b"".join(struct.pack(">I", x) for x in v)


def u64(v):
    return struct.pack(">Q", v)


def opq(b):
    return u32(len(b)) + b + bytes(-len(b) % 4)


class R:
    def __init__(self, data):
        self.d, self.at = data, 0

    def raw(self, n):
        out = self.d[self.at : self.at + n]
        self.at += n
        return out

    def u32(self):
        return struct.unpack(">I", self.raw(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.raw(8))[0]

    def opq(self):
        n = self.u32()
        out = self.raw(n)
        self.raw(-n % 4)
        return out

    def bitmap(self):
        words = [self.u32() for _ in range(self.u32())]
        return sum(w << (32 * i) for i, w in enumerate(words))


def bitmap(bits):
    words = []
    while bits:
        words.append(bits & 0xFFFFFFFF)
        bits >>= 32
    return u32(len(words), *words)


def cred(uid, gid, groups=()):
    body = u32(0) + opq(b"sweep") + u32(uid, gid, len(groups), *groups)
    return u32(1) + opq(body)


ROOT, OWNER, STRANGER = cred(0, 0), cred(1000, 1000), cred(2000, 2000)


def fattr(size=None, mode=None, owner=None, group=None, mtime=None, now=False):
    bits, body = 0, b""
    if size is not None:
        bits |= 1 << 4
        body += u64(size)
    if mode is not None:
        bits |= 1 << 33
        body += u32(mode)
    if owner is not None:
        bits |= 1 << 36
        body += opq(str(owner).encode())
    if group is not None:
        bits |= 1 << 37
        body += opq(str(group).encode())
    if mtime is not None or now:
        bits |= 1 << 54
        body += u32(0) if now else u32(1) + u64(mtime) + u32(0)
    return bitmap(bits) + opq(body)


def bare_call(port, proc, flavor, cred_body=None, args=b""):
    """One call from an unprivileged source port, without a session. Returns
    "accepted <accept_stat>" (with the results, for RPCSEC_GSS) or
    "denied <reject_stat> <auth_stat>"."""
    if cred_body is None:
        cred_body = cred(1000, 1000)[8:] if flavor == 1 else b""
    with socket.create_connection((server[0], port), timeout=60) as sock:
        assert sock.getsockname()[1] >= 1024, "not an unprivileged port"
        call = u32(7, 0, 2, 100003, 4, proc, flavor) + opq(cred_body) + u32(0) + opq(b"") + args
        sock.sendall(u32(0x80000000 | len(call)) + call)
        data = b""
        while len(data) < 4 or len(data) < 4 + (R(data).u32() & 0x7FFFFFFF):
            part = sock.recv(65536)
            if not part:
                return "closed"
            data += part
    r = R(data[4:])
    assert (r.u32(), r.u32()) == (7, 1), "not the reply"
    if r.u32() != 0:
        return f"denied {r.u32()} {r.u32()}"
    r.u32(), r.opq()
    return f"accepted {r.u32()}"


class Client:
    """One connection and session: what one mount would be, shared by users."""

    count = 0

    def __init__(self, port, privileged=True, name=None, verifier=None, reclaimed=True):
        self.sock = socket.socket()
        self.sock.settimeout(60)
        if privileged:
            for p in range(1023, 500, -1):
                try:
                    self.sock.bind(("", p))
                    break
                except OSError:
                    continue
        self.sock.connect((server[0], port))
        self.xid = 0
        self.seq = {}
        Client.count += 1
        self.name = name or f"owners-{os.getpid()}-{port}-{Client.count}".encode()
        self.verifier = verifier or os.urandom(8)
        r = self.bare(u32(42) + self.verifier + opq(self.name) + u32(0, 0, 0))
        self.clientid, seq = r.u64(), r.u32()
        channel = u32(0, 1 << 20, 1 << 20, 1 << 16, 64, 8, 0)
        r = self.bare(u32(43) + u64(self.clientid) + u32(seq, 0) + channel + channel + u32(0x40000000, 1, 0))
        self.session = r.raw(16)
        if reclaimed:
            self.reclaim_complete()

    def reclaim_complete(self):
        st, _ = self.call(ROOT, [u32(58, 0)])
        assert st == OK, f"reclaim complete {st}"

    def rpc(self, auth, compound):
        self.xid += 1
        head = u32(self.xid, 0, 2, 100003, 4, 1) + auth + u32(0, 0)
        msg = head + compound
        self.sock.sendall(u32(0x80000000 | len(msg)) + msg)
        while True:
            out, last = b"", False
            while not last:
                mark = struct.unpack(">I", self.exact(4))[0]
                last, n = mark >> 31, mark & 0x7FFFFFFF
                out += self.exact(n)
            r = R(out)
            xid, kind = r.u32(), r.u32()
            if kind != 0:
                break
            self.called(r)
        assert xid == self.xid and kind == 1, "not the reply"
        if r.u32():
            # MSG_DENIED: reject_stat, then auth_stat (RFC 5531 section 9).
            raise PermissionError(f"rpc denied {r.u32()} {r.u32()}")
        r.u32(), r.opq()
        assert r.u32() == 0, "rpc not accepted"
        return r

    def called(self, r):
        """A call of the server's own (a holder is recalled), its xid and kind read: passed over."""

    def exact(self, n):
        out = b""
        while len(out) < n:
            piece = self.sock.recv(n - len(out))
            if not piece:
                raise ConnectionError("closed")
            out += piece
        return out

    def bare(self, op):
        r = self.rpc(ROOT, opq(b"") + u32(1, 1) + op)
        status = r.u32()
        r.opq(), r.u32(), r.u32()
        st = r.u32()
        assert status == OK and st == OK, f"session setup {status}"
        return r

    def call(self, auth, ops, slot=0, seq=None):
        """SEQUENCE and `ops`: the status of the COMPOUND and the last result."""
        if seq is None:
            seq = self.seq.get(slot, 0) + 1
        sequence = u32(53) + self.session + u32(seq, slot, 7, 1)
        r = self.rpc(auth, opq(b"") + u32(1, 1 + len(ops)) + sequence + b"".join(ops))
        status = r.u32()
        r.opq()
        done = r.u32()
        if done == 0:
            return status, r
        r.u32()
        if r.u32() != OK:
            return status, r
        self.seq[slot] = seq
        r.raw(36)
        for i in range(1, done):
            code, st = r.u32(), r.u32()
            if i == done - 1:
                break
            if code == 10:  # GETFH
                r.opq()
            elif code in (32, 22, 24, 15, 16):
                pass
            else:
                raise AssertionError(f"unexpected inner op {code}")
        return status, r


def putfh(fh):
    return u32(22) + opq(fh)


def lookup(name):
    return u32(15) + opq(name.encode())


GETFH = u32(10)
ANON = bytes(16)


def root_fh():
    return [u32(24)] + [lookup(p) for p in path_to_export if p]


def walk(path):
    return root_fh() + [lookup(p) for p in path.split("/") if p]


def opening(name=None, access=1, create=None, owner=b"o", how=0, attrs=None, verifier=b"v" * 8, clientid=0, deny=0):
    """OPEN by `name`, or of the current filehandle when it is None."""
    head = u32(18, 0, access, deny) + u64(clientid) + opq(owner)
    if create is None:
        head += u32(0)
    else:
        head += u32(1, create)
        head += verifier if create == 2 else (attrs or fattr(mode=0o644))
    return head + (u32(4) if name is None else u32(0) + opq(name.encode()))


def stateid_of(r):
    return r.raw(16)


def read(sid, count=16, offset=0):
    return u32(25) + sid + u64(offset) + u32(count)


def write(sid, data=b"x", offset=0):
    return u32(38) + sid + u64(offset) + u32(2) + opq(data)


def commit():
    return u32(5) + u64(0) + u32(0)


def setattr_(sid=ANON, **kw):
    return u32(34) + sid + fattr(**kw)


def remove(name):
    return u32(28) + opq(name.encode())


def mkdir(name, mode=0o755, **kw):
    return u32(6, 2) + opq(name.encode()) + fattr(mode=mode, **kw)


def symlink(name, to):
    return u32(6, 5) + opq(to.encode()) + opq(name.encode()) + fattr()


def mkfifo(name):
    return u32(6, 7) + opq(name.encode()) + fattr()


def rename(a, b):
    return u32(29) + opq(a.encode()) + opq(b.encode())


def link(name):
    return u32(11) + opq(name.encode())


def readdir(bits=0, cookie=0, verifier=bytes(8), maxcount=1 << 16):
    return u32(26) + u64(cookie) + verifier + u32(maxcount, maxcount) + bitmap(bits)


def access(mask=0x3F):
    return u32(3, mask)


def getattr_(bits):
    return u32(9) + bitmap(bits)


def handle(c, path):
    st, r = c.call(ROOT, walk(path) + [GETFH])
    assert st == OK, f"handle of {path}: {st}"
    return r.opq()


def attributes(c, path):
    """mode, owner, group and size as root sees them."""
    st, r = c.call(ROOT, walk(path) + [getattr_(1 << 4 | 1 << 33 | 1 << 36 | 1 << 37)])
    assert st == OK, f"getattr {path}: {st}"
    r.bitmap()
    a = R(r.opq())
    size = a.u64()
    mode = a.u32()
    return mode, a.opq().decode(), a.opq().decode(), size
