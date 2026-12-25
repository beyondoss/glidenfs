"""The workload and the durability contract it must satisfy, as plain data (no server code).

`workload()` is the operation list the harness runs through GlideNFS. `World` is the set of states
a power cut may legally leave after a prefix of those operations was acknowledged. Every allowed
state comes from RFC 8881 text, quoted at the rule:

  A  18.32.3  WRITE: FILE_SYNC4 "MUST commit the data written plus all file system metadata to
              stable storage before returning results"; DATA_SYNC4 "MUST commit all of the data to
              stable storage and enough of the metadata to retrieve the data"; UNSTABLE4 "free to
              commit any part of the data ... There is no guarantee whether or when". The reply's
              `committed` is what the server promised, so the model credits the reply, not the
              request.
  B  18.3.3   COMMIT "forces or flushes uncommitted, modified data to stable storage for the file";
              18.3.4 "any metadata associated with the file must be flushed to stable storage
              before returning". A range COMMIT is credited for that range only.
  C  18.26.3  RENAME "is required to be atomic to the client": after any cut exactly one of the old
              and new states, never both names or neither.
  D  18.16.4  EXCLUSIVE create: "The verifier MUST be stored in stable storage".
  E  (policy) RFC 8881 has no durability sentence for CREATE, REMOVE, LINK or SETATTR; GlideNFS
              syncs the parent before replying (volume/namespace.rs), the NFSv2/v3 behaviour. The
              model asserts that stronger rule as "policy" and the report names it separately.
"""
import copy
import hashlib

PAGE = 4096
ZERO = bytes(PAGE)
UNSTABLE, DATA_SYNC, FILE_SYNC = 0, 1, 2
# The folder of the base image with a default ACL, and the permission bits it
# leaves a file made in it until the server sets the mode asked.
ACL_DIR, ACL_LEAVES = "acl", 0o750


def pat(seed, n):
    """n deterministic bytes, distinct per seed, no repeating period under 32 bytes."""
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.blake2b(f"{seed}/{i}".encode(), digest_size=32).digest()
        i += 1
    return bytes(out[:n])


def workload():
    ops, n = [], iter(range(1, 10**6))

    def op(kind, **kw):
        ops.append(dict(id=next(n), kind=kind, **kw))

    # A: FILE_SYNC / DATA_SYNC data and size
    op("create", path="fs")
    for off, ln, st in [(0, 4096, FILE_SYNC), (4096, 8192, FILE_SYNC), (12288, 65536, FILE_SYNC),
                        (100000, 100, FILE_SYNC), (0, 4096, FILE_SYNC), (1048576, 4096, FILE_SYNC),
                        (8192, 4096, DATA_SYNC), (3, 5000, FILE_SYNC)]:
        op("write", path="fs", off=off, len=ln, stable=st)
    # R: a second client that opens and leaves, so recovery records are written between data writes
    op("client", path="fs")
    # B: UNSTABLE + COMMIT (whole file and a range)
    op("create", path="fc")
    op("write", path="fc", off=0, len=16384, stable=UNSTABLE)
    op("write", path="fc", off=16384, len=8192, stable=UNSTABLE)
    op("commit", path="fc", off=0, count=0)
    op("write", path="fc", off=4096, len=4096, stable=UNSTABLE)
    op("write", path="fc", off=40960, len=4096, stable=UNSTABLE)
    op("commit", path="fc", off=0, count=0)
    op("write", path="fc", off=0, len=16384, stable=UNSTABLE)
    op("commit", path="fc", off=4096, count=4096)
    op("commit", path="fc", off=0, count=0)
    op("client", path="fc")
    # C: UNSTABLE never committed
    op("create", path="fu")
    op("write", path="fu", off=0, len=8192, stable=UNSTABLE)
    op("write", path="fu", off=8192, len=4096, stable=UNSTABLE)
    op("client", path="fu")
    # D: SETATTR(size)
    op("create", path="ft")
    op("write", path="ft", off=0, len=65536, stable=FILE_SYNC)
    op("setsize", path="ft", size=10000)
    op("setsize", path="ft", size=200000)
    op("write", path="ft", off=150000, len=4096, stable=FILE_SYNC)
    op("setsize", path="ft", size=0)
    # E: namespace
    op("mkdir", path="d1")
    op("create", path="n1")
    op("write", path="n1", off=0, len=4096, stable=FILE_SYNC)
    op("create", path="n2")
    op("write", path="n2", off=0, len=8192, stable=FILE_SYNC)
    op("rename", old="n1", new="r1")
    op("rename", old="n2", new="d1/n2")
    op("create", path="n3")
    op("write", path="n3", off=0, len=4096, stable=FILE_SYNC)
    op("rename", old="r1", new="n3")  # replaces n3
    op("remove", path="n3")
    op("remove", path="d1/n2")
    op("mkdir", path="d2")
    op("rename", old="d1", new="d2/d1")
    op("remove", path="d2/d1")
    op("remove", path="d2")
    op("symlink", path="sl", target="fs")
    op("link", old="sl", new="sl.lnk")  # a second name of the link itself
    op("remove", path="sl")
    op("mkfifo", path="pp")  # made under a private name and renamed, unlike a folder or symlink
    op("link", old="fs", new="fs.lnk")
    op("write", path="fs.lnk", off=65536, len=4096, stable=FILE_SYNC)
    op("remove", path="fs.lnk")
    # F: exclusive create
    op("excl", path="ex1", verifier=b"powercut")
    op("write", path="ex1", off=0, len=4096, stable=FILE_SYNC)
    # H: stable write or resize on a file with pending UNSTABLE data (RFC 8881 18.32.3: the stable bytes
    # and the size survive; the earlier UNSTABLE bytes have no promise until a COMMIT)
    op("create", path="fi")
    op("write", path="fi", off=0, len=16384, stable=UNSTABLE)
    op("write", path="fi", off=100, len=200, stable=FILE_SYNC)  # inside UNSTABLE page 0
    op("write", path="fi", off=8192, len=4096, stable=DATA_SYNC)  # whole UNSTABLE page 2
    op("setsize", path="fi", size=6000)  # shrink mid page 1, drops pending pages 2 and 3
    op("write", path="fi", off=8192, len=4096, stable=UNSTABLE)
    op("setsize", path="fi", size=100000)  # grow with pending data
    op("commit", path="fi", off=0, count=0)
    op("create", path="fj")
    op("write", path="fj", off=0, len=8192, stable=UNSTABLE)
    op("write", path="fj", off=4096, len=4096, stable=FILE_SYNC)  # then cut with fj never COMMITted
    op("write", path="fj", off=20000, len=100, stable=FILE_SYNC)  # extends past the pending data
    # I: a plain create (one ext4 create under the name): the mode asked, GUARDED4, O_CREAT|O_TRUNC
    # ("trunc": UNCHECKED4 with size 0), a mode that admits no writer, and the same under a default ACL,
    # where the server sets the mode after the name is made (RFC 8881 18.16.3).
    plain = [("unchecked", 0o640), ("guarded", 0o604), ("trunc", 0o664), ("unchecked", 0o400)]
    for i, (how, mode) in enumerate(plain):
        op("create", path=f"m{i}", how=how, mode=mode)
    for i, (how, mode) in enumerate([("unchecked", 0o666), ("guarded", 0o664), ("trunc", 0o606), ("unchecked", 0o406)]):
        op("create", path=f"{ACL_DIR}/m{i}", how=how, mode=mode)
    # G: churn
    for i in range(6):
        op("create", path=f"g{i}")
        op("write", path=f"g{i}", off=0, len=4096 * (i + 1), stable=FILE_SYNC)
        op("rename", old=f"g{i}", new=f"h{i}")
        if i:
            op("remove", path=f"h{i - 1}")
    return ops


def random_workload(seed, count):
    """A seeded mix of the same operations over a small name pool, so renames replace, removes race
    earlier writes and sizes cross page boundaries. UNSTABLE writes are whole pages (the model's one
    constraint). A file with uncommitted UNSTABLE data (`dirty`) also gets FILE_SYNC/DATA_SYNC writes
    (partial pages included) and SETATTR size: the stable bytes and the size must survive, the earlier
    UNSTABLE bytes have no promise until a COMMIT (RFC 8881 18.32.3, 18.3.3; model.World._write)."""
    import random
    rng = random.Random(seed)
    ops, n = [], iter(range(1, 10**6))
    files, dirty, dirs = {}, set(), {""}
    names = [f"f{i}" for i in range(6)]

    def op(kind, **kw):
        ops.append(dict(id=next(n), kind=kind, **kw))

    def path(d, name):
        return f"{d}/{name}" if d else name

    while len(ops) < count:
        r = rng.random()
        d = rng.choice(sorted(dirs))
        name = path(d, rng.choice(names))
        if name not in files and r < 0.5:
            if rng.random() < 0.15 and d == "" and f"d{len(dirs)}" not in dirs and len(dirs) < 3:
                dirs.add(f"d{len(dirs)}")
                op("mkdir", path=f"d{len(dirs) - 1}")
            else:
                files[name] = 0
                op("create", path=name)
        elif name in files:
            if rng.random() < 0.05:
                op("client", path=name)
            elif r < 0.6:
                size = files[name]
                if rng.random() < (0.4 if name in dirty else 0.6):
                    off, ln = rng.randrange(0, max(size, 1) + 8192), rng.choice([100, 4096, 5000, 8192, 20000])
                    op("write", path=name, off=off, len=ln, stable=rng.choice([1, 2, 2]))
                else:
                    off, ln = rng.randrange(0, 6) * PAGE, rng.choice([1, 2, 4]) * PAGE
                    op("write", path=name, off=off, len=ln, stable=UNSTABLE)
                    dirty.add(name)
                files[name] = max(size, off + ln)
            elif r < 0.7 and name in dirty:
                op("commit", path=name, off=0, count=0)
                dirty.discard(name)
            elif r < 0.78:
                size = rng.choice([0, 1000, 4096, 10000, 70000])
                op("setsize", path=name, size=size)
                files[name] = size
            elif r < 0.9:
                new = path(d, rng.choice(names))
                if new != name:
                    op("rename", old=name, new=new)
                    files[new] = files.pop(name)
                    (dirty.add(new) if name in dirty else dirty.discard(new))
                    dirty.discard(name)
            else:
                op("remove", path=name)
                del files[name]
                dirty.discard(name)
    return ops


class Node:
    def __init__(self, kind, target=None):
        self.kind, self.target = kind, target
        self.logical = bytearray()
        self.size = {0} if kind == "f" else set()
        self.cands = {}  # page -> set of allowed page images (trimmed to the file at that time)
        self.mode = set()  # a file's allowed permission bits

    def page_of(self, p):
        return bytes(self.logical[p * PAGE:(p + 1) * PAGE]).ljust(PAGE, b"\0")


class World:
    """One legal state: namespace -> Node. `policy` lists claims that are GlideNFS policy, not RFC."""

    def __init__(self):
        self.ns = {}

    def clone(self):
        return copy.deepcopy(self)

    # ---- apply one acknowledged operation ---------------------------------------------------------------
    def apply(self, o, reply=None, loose=False):
        k = o["kind"]
        ns = self.ns
        if k in ("create", "excl"):
            node = ns[o["path"]] = Node("f")
            mode = o.get("mode", 0o600)
            node.mode = {mode}
            if loose and o["path"].startswith(ACL_DIR + "/"):
                node.mode.add(mode & ACL_LEAVES)  # unanswered: as ext4 made it
        elif k == "mkdir":
            ns[o["path"]] = Node("d")
        elif k == "mkfifo":
            ns[o["path"]] = Node("p")
        elif k == "symlink":
            ns[o["path"]] = Node("l", o["target"])
        elif k == "remove":
            del ns[o["path"]]
        elif k == "rename":
            node = ns.pop(o["old"])
            if node.kind == "d":  # children move with the directory
                for p in sorted(p for p in ns if p.startswith(o["old"] + "/")):
                    ns[o["new"] + p[len(o["old"]):]] = ns.pop(p)
            ns[o["new"]] = node
        elif k == "link":
            ns[o["new"]] = ns[o["old"]]
        elif k == "write":
            self._write(ns[o["path"]], o, reply["committed"], loose)
        elif k == "commit":
            self._commit(ns[o["path"]], o["off"], o["count"], loose)
        elif k == "setsize":
            self._setsize(ns[o["path"]], o["size"], loose)
        return self

    def _write(self, node, o, committed, loose):
        off, data = o["off"], pat(o["id"], o["len"])
        end = off + len(data)
        if committed == UNSTABLE:
            assert off % PAGE == 0 and len(data) % PAGE == 0, "unstable writes are whole pages"
        old = len(node.logical)
        if end > old:
            node.logical += bytes(end - old)
        node.logical[off:end] = data
        durable = committed >= DATA_SYNC and not loose
        self._grow(node, old, off // PAGE, loose)
        for p in range(off // PAGE, (end - 1) // PAGE + 1):
            img = node.page_of(p)
            lo, hi = max(off, p * PAGE) - p * PAGE, min(end, (p + 1) * PAGE) - p * PAGE
            if not durable:
                node.cands[p] = node.cands.get(p, {ZERO}) | {img}
            elif lo == 0 and hi == PAGE:
                node.cands[p] = {img}
            else:
                # 18.32.3: the bytes of this write are on stable storage; the rest of the page is not
                # this write's: it holds the earlier UNSTABLE bytes (img) or whatever was durable
                # before them (an earlier candidate), because no COMMIT promised the former.
                mine = img[lo:hi]
                node.cands[p] = {img} | {c[:lo] + mine + c[hi:] for c in node.cands.get(p, {ZERO})}
        new = len(node.logical)
        # ext4 writeback moves the on-disk size up page by page as the data pages land, so a write
        # that is not yet durable may leave the file at any page boundary between the old end and the new.
        steps = {q * PAGE for q in range(-(-old // PAGE), new // PAGE + 1) if old < q * PAGE <= new}
        node.size = {new} if durable else node.size | {new} | steps

    @staticmethod
    def _grow(node, old, upto, loose):
        """Pages from the old end of file to `upto` are holes: they read as zeros."""
        for p in range(-(-old // PAGE), upto):
            node.cands[p] = node.cands.get(p, set()) | {ZERO} if loose else {ZERO}

    def _commit(self, node, off, count, loose):
        end = len(node.logical) if count == 0 else min(off + count, len(node.logical))
        for p in range(off // PAGE, -(-end // PAGE)):
            img = node.page_of(p)
            node.cands[p] = node.cands.get(p, set()) | {img} if loose else {img}
        node.size = node.size | {len(node.logical)} if loose else {len(node.logical)}

    def _setsize(self, node, size, loose):
        old = len(node.logical)
        if size < old:
            del node.logical[size:]
            if not loose:  # an unacknowledged shrink may leave every old page in place
                for p in [p for p in node.cands if p * PAGE >= size]:
                    del node.cands[p]
        else:
            node.logical += bytes(size - old)
            self._grow(node, old, -(-size // PAGE), loose)
        if size % PAGE and size < old:
            p = size // PAGE
            img = node.page_of(p)
            if loose:
                node.cands[p] = node.cands.get(p, set()) | {img}
            else:
                # the kept prefix is the logical bytes, or (if its UNSTABLE writes were never COMMITted) an
                # earlier durable image's prefix; everything past `size` in the page reads as zero
                r = size % PAGE
                node.cands[p] = {img} | {(c[:r]).ljust(PAGE, b"\0") for c in node.cands.get(p, {ZERO})}
        node.size = node.size | {size} if loose else {size}


def worlds(acks):
    """W[k]: the state after the first k operations were acknowledged (strict).
    L[k]: W[k-1] with operation k applied loosely: the states an unacknowledged op k may leave."""
    w = [World()]
    loose = [None]
    for a in acks:
        loose.append(w[-1].clone().apply(a["op"], a.get("reply"), loose=True))
        w.append(w[-1].clone().apply(a["op"], a.get("reply")))
    return w, loose


def match(obs, world):
    """Reasons `obs` (path -> ('d',) | ('p',) | ('l', target) | ('f', size, bytes[, mode])) is not `world`; [] if it is.
    An observation made over the wire has no mode."""
    why = []
    for p in sorted(set(obs) | set(world.ns)):
        if p not in obs:
            why.append(f"{p}: missing")
            continue
        if p not in world.ns:
            why.append(f"{p}: unexpected {obs[p][0]}")
            continue
        node, o = world.ns[p], obs[p]
        if o[0] != node.kind:
            why.append(f"{p}: kind {o[0]} want {node.kind}")
        elif node.kind == "l" and o[1] != node.target:
            why.append(f"{p}: target {o[1]!r}")
        elif node.kind == "f":
            size, data = o[1], o[2]
            if size not in node.size:
                why.append(f"{p}: size {size} want one of {sorted(node.size)}")
                continue
            if len(data) != size:
                why.append(f"{p}: read {len(data)} bytes for size {size}")
                continue
            if len(o) > 3 and o[3] not in node.mode:
                why.append(f"{p}: mode {o[3]:o} want one of {sorted(oct(m) for m in node.mode)}")
            for q in range(-(-size // PAGE)):
                got = data[q * PAGE:(q + 1) * PAGE]
                allowed = node.cands.get(q, {ZERO})
                if not any(c[:len(got)] == got for c in allowed):
                    why.append(f"{p}: page {q} (bytes {q * PAGE}..) is neither an acknowledged nor an in-flight value")
                    break
    return why
