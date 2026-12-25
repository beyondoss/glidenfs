"""A minimal NFSv4.1 client for the power-cut harness (RFC 8881, AUTH_SYS, one session, one slot).

It exists so the harness controls WRITE stable_how and sees every verifier, which a kernel client
hides. It imports no server, verifier or Duvet code: every XDR layout below is read from RFC 8881
section 18 (operation numbers from the XDR in section 20).
"""
import socket
import struct

OP = dict(ACCESS=3, CLOSE=4, COMMIT=5, CREATE=6, GETATTR=9, GETFH=10, LINK=11, LOOKUP=15, OPEN=18,
          PUTFH=22, PUTROOTFH=24, READ=25, REMOVE=28, RENAME=29, SAVEFH=32, SETATTR=34, WRITE=38,
          EXCHANGE_ID=42, CREATE_SESSION=43, DESTROY_SESSION=44, DESTROY_CLIENTID=57, SEQUENCE=53,
          RECLAIM_COMPLETE=58)
ANON = bytes(16)  # RFC 8881 section 8.2.3 anonymous special stateid
UNSTABLE, DATA_SYNC, FILE_SYNC = 0, 1, 2
OK, NOENT, EXIST, GRACE, DELAY = 0, 2, 17, 10013, 10008
NF4DIR, NF4LNK, NF4FIFO = 2, 5, 7
UNCHECKED4, GUARDED4, EXCLUSIVE4, EXCLUSIVE4_1 = 0, 1, 2, 3
ATTR_SIZE, ATTR_MODE = 4, 33


# The server's address.
HOST = "127.0.0.1"


class NfsError(Exception):
    def __init__(self, op, status):
        super().__init__(f"{op} -> NFS4ERR {status}")
        self.op, self.status = op, status


class Out:
    def __init__(self):
        self.b = bytearray()

    def w(self, *words):
        for x in words:
            self.b += struct.pack(">I", x)
        return self

    def q(self, x):
        self.b += struct.pack(">Q", x)
        return self

    def fixed(self, data):
        self.b += data
        return self

    def opaque(self, data):
        self.b += struct.pack(">I", len(data)) + data + bytes(-len(data) % 4)
        return self


class In:
    def __init__(self, data):
        self.d, self.p = data, 0

    def take(self, n):
        if self.p + n > len(self.d):
            raise ValueError("short XDR")
        v = self.d[self.p:self.p + n]
        self.p += n
        return v

    def w(self):
        return struct.unpack(">I", self.take(4))[0]

    def q(self):
        return struct.unpack(">Q", self.take(8))[0]

    def opaque(self):
        n = self.w()
        v = self.take(n)
        self.take(-n % 4)
        return v


def bitmap(*attrs):
    words = [0] * (max(attrs) // 32 + 1)
    for a in attrs:
        words[a // 32] |= 1 << (a % 32)
    return words


def fattr(size=None, mode=None):
    """fattr4 carrying only size (attribute 4) and mode (attribute 33), in attribute order."""
    ids = ([ATTR_SIZE] if size is not None else []) + ([ATTR_MODE] if mode is not None else [])
    body = Out()
    if size is not None:
        body.q(size)
    if mode is not None:
        body.w(mode)
    words = bitmap(*ids) if ids else []
    o = Out().w(len(words), *words)
    o.opaque(bytes(body.b))
    return o


class Client:
    def __init__(self, port, nonce, uid=1000, gid=1000, host=None, timeout=120):
        self.sock = socket.create_connection((host or HOST, port), timeout=timeout)
        self.xid = 0
        self.uid, self.gid = uid, gid
        self.nonce = nonce
        self.seq = 0
        self.session = None
        self.clientid = None
        self.owner = f"powercut-{nonce}".encode()
        self.verifier = None  # last write verifier seen on this connection

    def close(self):
        self.sock.close()

    def _recv(self, n):
        buf = bytearray()
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("server closed the connection")
            buf += c
        return bytes(buf)

    def compound(self, ops, tag=b""):
        """Send COMPOUND; return (status, In over the results, op count answered)."""
        self.xid += 1
        o = Out().w(self.xid, 0, 2, 100003, 4, 1, 1, 28, 0).opaque(b"powercut").w(self.uid, self.gid, 0, 0, 0)
        o.opaque(tag).w(1, len(ops))
        for op in ops:
            o.fixed(bytes(op.b))
        body = bytes(o.b)
        self.sock.sendall(struct.pack(">I", 0x80000000 | len(body)) + body)
        data = b""
        while True:
            hdr = struct.unpack(">I", self._recv(4))[0]
            data += self._recv(hdr & 0x7FFFFFFF)
            if hdr & 0x80000000:
                break
        r = In(data)
        if r.w() != self.xid or r.w() != 1 or r.w() != 0:
            raise ValueError("RPC reply header")
        r.w()
        r.opaque()
        if r.w() != 0:
            raise ValueError("RPC not accepted")
        status = r.w()
        r.opaque()
        n = r.w()
        return status, r, n

    def run(self, ops, cache=True, seq=True):
        """COMPOUND of ops behind SEQUENCE. Returns one decoded result per op (SEQUENCE excluded).

        Raises NfsError on the first failing operation, naming it.
        """
        if seq:
            self.seq += 1
            ops = [Out().w(OP["SEQUENCE"]).fixed(self.session).w(self.seq, 0, 0, int(cache))] + list(ops)
        status, r, n = self.compound(ops)
        names = {v: k for k, v in OP.items()}
        out = []
        for i, op in enumerate(ops):
            code = struct.unpack(">I", bytes(op.b[:4]))[0]
            if i >= n:
                raise NfsError(names.get(code, code), status)
            got, st = r.w(), r.w()
            if got != code:
                raise ValueError(f"expected op {code} reply, got {got}")
            if st != 0:
                raise NfsError(names.get(code, code), st)
            out.append(self._result(code, r))
        return out[1:] if seq else out

    def _result(self, code, r):
        if code == OP["SEQUENCE"]:
            r.take(36)
        elif code == OP["GETFH"]:
            return r.opaque()
        elif code == OP["OPEN"]:
            state = r.take(16)
            self._change(r)
            r.w()
            for _ in range(r.w()):
                r.w()
            assert r.w() == 0, "unexpected delegation"
            return state
        elif code == OP["CLOSE"]:
            r.take(16)
        elif code == OP["WRITE"]:
            return r.w(), r.w(), r.q()
        elif code == OP["COMMIT"]:
            return r.q()
        elif code == OP["READ"]:
            return r.w(), r.opaque()
        elif code == OP["GETATTR"]:
            words = [r.w() for _ in range(r.w())]
            v = In(r.opaque())
            return v.q() if words and words[0] & (1 << ATTR_SIZE) else None
        elif code == OP["SETATTR"]:
            for _ in range(r.w()):
                r.w()
        elif code == OP["CREATE"]:
            self._change(r)
            for _ in range(r.w()):
                r.w()
        elif code == OP["REMOVE"] or code == OP["LINK"]:
            self._change(r)
        elif code == OP["RENAME"]:
            self._change(r)
            self._change(r)
        return None

    # ---- session setup ---------------------------------------------------------------------------------
    def setup(self, reclaim_complete=True):
        verifier = struct.pack(">Q", self.nonce)
        status, r, n = self.compound([Out().w(OP["EXCHANGE_ID"]).fixed(verifier).opaque(self.owner).w(0, 0, 0)])
        assert status == 0, f"EXCHANGE_ID {status}"
        r.w(); r.w()
        self.clientid = r.q()
        first = r.w()
        out = Out().w(OP["CREATE_SESSION"]).q(self.clientid).w(first, 0, 0, 1048576, 1048576, 65536, 16, 1, 0, 0, 4096, 4096, 0, 2, 1, 0, 0, 1, 0)
        status, r, n = self.compound([out])
        assert status == 0, f"CREATE_SESSION {status}"
        r.w(); r.w()
        self.session = r.take(16)
        if reclaim_complete:
            try:
                self.run([Out().w(OP["RECLAIM_COMPLETE"], 0)])
            except NfsError as e:
                if e.status not in (GRACE, DELAY):
                    raise

    def destroy(self):
        self.compound([Out().w(OP["DESTROY_SESSION"]).fixed(self.session)])
        self.compound([Out().w(OP["DESTROY_CLIENTID"]).q(self.clientid)], tag=b"")

    # ---- operations ------------------------------------------------------------------------------------
    @staticmethod
    def _root(path):
        ops = [Out().w(OP["PUTROOTFH"])]
        for part in path.split("/"):
            if part:
                ops.append(Out().w(OP["LOOKUP"]).opaque(part.encode()))
        return ops

    @staticmethod
    def _change(r):
        r.w(); r.q(); r.q()

    def lookup(self, path):
        return self.run(self._root(path) + [Out().w(OP["GETFH"])])[-1]

    def open(self, dirpath, name, create=False, mode=0o600, how=UNCHECKED4, verifier=None, access=3, size=None):
        o = Out().w(OP["OPEN"], 0, access, 0).q(self.clientid).opaque(self.owner + b"/" + dirpath.encode() + b"/" + name.encode())
        if create:
            o.w(1, how)
            if how in (EXCLUSIVE4, EXCLUSIVE4_1):
                o.fixed(verifier)
                if how == EXCLUSIVE4_1:
                    o.fixed(fattr(mode=mode).b)
            else:
                o.fixed(fattr(size=size, mode=mode).b)
        else:
            o.w(0)
        o.w(0).opaque(name.encode())
        res = self.run(self._root(dirpath) + [o, Out().w(OP["GETFH"])])
        return res[-2], res[-1]

    def close_file(self, fh, state):
        self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["CLOSE"], 0).fixed(state)])

    def write(self, fh, state, offset, data, stable):
        res = self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["WRITE"]).fixed(state).q(offset).w(stable).opaque(data)])
        count, committed, verifier = res[-1]
        self.verifier = verifier
        return count, committed, verifier

    def commit(self, fh, offset=0, count=0):
        return self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["COMMIT"]).q(offset).w(count)])[-1]

    def read_all(self, fh, state=ANON):
        data = bytearray()
        while True:
            eof, chunk = self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["READ"]).fixed(state).q(len(data)).w(65536)], cache=False)[-1]
            data += chunk
            if eof or not chunk:
                return bytes(data)

    def size(self, fh):
        return self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["GETATTR"], 1, 1 << ATTR_SIZE)], cache=False)[-1]

    def setattr_size(self, fh, state, size):
        self.run([Out().w(OP["PUTFH"]).opaque(fh), Out().w(OP["SETATTR"]).fixed(state).fixed(fattr(size=size).b)])

    def mkdir(self, dirpath, name, mode=0o700):
        self.run(self._root(dirpath) + [Out().w(OP["CREATE"], NF4DIR).opaque(name.encode()).fixed(fattr(mode=mode).b)])

    def symlink(self, dirpath, name, target):
        self.run(self._root(dirpath) + [Out().w(OP["CREATE"], NF4LNK).opaque(target.encode()).opaque(name.encode()).fixed(fattr(mode=0o777).b)])

    def mkfifo(self, dirpath, name, mode=0o600):
        self.run(self._root(dirpath) + [Out().w(OP["CREATE"], NF4FIFO).opaque(name.encode()).fixed(fattr(mode=mode).b)])

    def remove(self, dirpath, name):
        self.run(self._root(dirpath) + [Out().w(OP["REMOVE"]).opaque(name.encode())])

    def rename(self, src_dir, old, dst_dir, new):
        self.run(self._root(src_dir) + [Out().w(OP["SAVEFH"])] + self._root(dst_dir) + [
            Out().w(OP["RENAME"]).opaque(old.encode()).opaque(new.encode())])

    def link(self, file_path, dir_path, name):
        self.run(self._root(file_path) + [Out().w(OP["SAVEFH"])] + self._root(dir_path) + [Out().w(OP["LINK"]).opaque(name.encode())])
