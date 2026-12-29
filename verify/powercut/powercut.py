#!/usr/bin/env python3
"""Power-loss durability harness for GlideNFS (run as root on a disposable Linux host).

record: GlideNFS serves an ext4 volume on a dm-log-writes device. A wire client runs the workload in
        model.py; after every reply it writes a mark into the block log, so the log says exactly
        which block writes were durable (flushed) when each reply went out.
cuts:   for every flush/FUA boundary and every mark, build the disk a power cut there leaves (base
        image + the durable prefix of the log, optionally plus a random subset of the writes the
        device had not been asked to flush), mount it (journal replay), restart GlideNFS on it, and
        check the contract in model.py through the wire and on the filesystem. Not a process kill:
        everything the device had not flushed is gone.

What the cut model does not cover: a drive that lies about FLUSH/FUA, torn sector writes below one
logged bio, and bit rot. It treats the dm-log-writes order (see dmlog.py) as the device's durability
order.
"""
import argparse
import copy
import errno
import itertools
import json
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dmlog  # noqa: E402
import model  # noqa: E402
import nfs4  # noqa: E402

IMAGE_MB = 128
DM = f"pc{os.getpid()}"
EXPORT = "v000/d000"  # relative to the NFS root: the pseudo-root's v000 export, directory d000
UID = 1000
SKIP_IDENTICAL = "no unflushed writes, identical to the exact cut"
SKIP_MAX_RED = "--max-red reached"
# A second client whose first OPEN is the last thing before the first cut, and the file
# it reclaims: beside the export's directory, so outside what the workload's model sees.
WITNESS, WITNESS_FILE = 9, "v000/witness"
# --confined: the server runs as a release serves, confined and given its volume
# by `glidenfs add`, instead of the unconfined fixture.
CONFINED = False
SERVE = Path(__file__).resolve().parent.parent / "owners" / "serve.sh"
# The server lends folders to owners (ownercut.py).
OWNERS = False
# The fixture server reopens by handle (staged.py): its binary's capability
# must survive setpriv.
BY_HANDLE = False
PRIVATE = 4294967294


def sh(*args, **kw):
    return subprocess.run([str(a) for a in args], check=True, **kw)


def out(*args):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True).stdout.strip()


def holders(loop):
    """The processes in whose mount namespace `loop` is still mounted."""
    rdev = os.stat(loop).st_rdev
    device = f"{os.major(rdev)}:{os.minor(rdev)}"
    found = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if any(line.split()[2] == device for line in (proc / "mountinfo").read_text().splitlines()):
                command = (proc / "cmdline").read_bytes().replace(bytes(1), b" ").decode(errors="replace")
                found.append(f"{proc.name} {command.strip()[:160]}")
        except OSError:  # it has gone
            pass
    return found


def check_unmounted(res, loop, seconds=60):
    """e2fsck of `loop`, once no file system holds it. umount returns while a copy of the mount in
    another mount namespace keeps the file system alive (a parallel cut's server starting is one),
    and e2fsck then reads something still being written. O_EXCL on a block device is refused for as
    long as it is held. A device that does not come free was not checked."""
    who, busy, end = [], False, time.monotonic() + seconds
    while True:
        try:
            os.close(os.open(loop, os.O_RDONLY | os.O_EXCL))
            break
        except OSError as e:
            if e.errno != errno.EBUSY:
                raise
        busy, who = True, who or holders(loop)
        if time.monotonic() > end:
            res["not_run"] = f"{loop} did not come free: {holders(loop) or who}"
            return
        time.sleep(0.05)
    if busy:  # recorded even when the holder had gone before it was looked for
        res["held"] = who
    f = subprocess.run(["e2fsck", "-fn", loop], capture_output=True, text=True)
    if f.returncode:
        last = f.stdout.strip().splitlines()[-1] if f.stdout else f.stderr[:100]
        res["problems"].append(f"e2fsck -fn exit {f.returncode}: {last}")


class Server:
    def __init__(self, binary, root, port, log, more=()):
        """`more`: the (root, port) of further volumes of the same server, confined only."""
        self.binary, self.root, self.port = binary, root, port
        flags = ["--recovery"]
        assert CONFINED or not more, "several volumes are served confined"
        if not CONFINED:
            command = ["setpriv", f"--reuid={UID}", f"--regid={UID}", "--clear-groups",
                       *([] if BY_HANDLE else ["--no-new-privs"]),
                       binary, *flags, "127.0.0.1", str(port), str(root), "127.0.0.1"]
        else:
            # A socket of its own: many run at once.
            command = ["bash", str(SERVE), binary, f"/run/gnfs-pc-{port}.sock", "268435456", *flags, "--attested",
                       *(["--owners"] if OWNERS else []), "--", 
                       *(f"{nfs4.HOST} {p} {r} {nfs4.HOST} any-port" for r, p in [(root, port), *more])]
        self.proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=open(log, "ab"), text=True)
        line = self.proc.stdout.readline().strip()
        if line != "READY":
            self.proc.kill()
            self.proc.wait()
            raise RuntimeError(f"server did not become READY (said {line!r}, exit {self.proc.returncode}): "
                               + Path(log).read_text(errors="replace")[-300:])

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return self.proc.returncode


def make_base(base):
    sh("truncate", "-s", f"{IMAGE_MB}M", base)
    sh("mkfs.ext4", "-q", "-F", "-b", "4096", base)
    loop = out("losetup", "--find", "--show", base)
    mnt = Path(str(base) + ".mnt")
    mnt.mkdir(exist_ok=True)
    try:
        sh("mount", loop, mnt)
        root = mnt  # a volume root is the root of its own file system
        (root / "v000" / "d000").mkdir(parents=True)
        (root / WITNESS_FILE).write_bytes(b"w")
        acl_dir = root / EXPORT / model.ACL_DIR
        acl_dir.mkdir()
        private = root / "private" if CONFINED else root
        private.mkdir(exist_ok=True)
        (private / ".glidenfs-key").write_bytes(os.urandom(32))
        (private / ".glidenfs-epoch").write_bytes(b"GNFSNEW1")
        for p in (private / ".glidenfs-key", private / ".glidenfs-epoch"):
            p.chmod(0o600)
        if not CONFINED:
            sh("chown", "-R", f"{UID}:{UID}", root)
        else:
            sh("chown", "-R", f"{UID}:{UID}", root / "v000")
            sh("chown", "-R", f"{PRIVATE}:{PRIVATE}", private)
            private.chmod(0o700)
            root.chmod(0o700)
        # A default ACL (version 2): owner rwx, group r-x, other nothing (model.ACL_LEAVES).
        entries = ((0x01, 7), (0x04, 5), (0x20, 0))  # USER_OBJ, GROUP_OBJ, OTHER
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, 0xFFFFFFFF) for tag, perm in entries)
        os.setxattr(acl_dir, "system.posix_acl_default", acl)
        sh("sync")
    finally:
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["losetup", "-d", loop], check=False)
    mnt.rmdir()


class Recorder:
    """Run the workload on one volume and write one mark per acknowledged operation."""

    def __init__(self, a, work=None, dm=DM, port=None, seed=None):
        self.a, self.dm = a, dm
        self.work = Path(work or a.work)
        self.port = port or a.port
        self.seed = a.workload_seed if seed is None else seed
        self.handles = {}  # path -> (fh, stateid)
        self.acks = []
        self.v0 = None
        self.loops = []
        self.mnt = self.work / "mnt"

    def mark(self, name):
        sh("dmsetup", "message", self.dm, "0", "mark", name)

    def attach(self):
        """A fresh volume on a dm-log-writes device, mounted."""
        w = self.work
        w.mkdir(parents=True)
        make_base(w / "base.img")
        shutil.copy(w / "base.img", w / "data.img")
        sh("truncate", "-s", "2G", w / "log.img")
        for image in ("data.img", "log.img"):
            self.loops.append(out("losetup", "--find", "--show", w / image))
        ld, ll = self.loops
        self.mnt.mkdir()
        sh("modprobe", "dm-log-writes")
        sh("dmsetup", "create", self.dm, "--table", f"0 {out('blockdev', '--getsz', ld)} log-writes {ld} {ll}")
        sh("mount", f"/dev/mapper/{self.dm}", self.mnt)

    def detach(self):
        subprocess.run(["umount", str(self.mnt)], check=False)
        subprocess.run(["dmsetup", "remove", self.dm], check=False)
        for loop in self.loops:
            subprocess.run(["losetup", "-d", loop], check=False)

    def connect(self):
        self.client = nfs4.Client(self.port, 1)
        self.client.setup()
        # Its record is the last thing written before the cut at "start": no later sync hides a
        # record the server answered for before it was durable.
        self.witness = nfs4.Client(self.port, WITNESS)
        self.witness.setup()
        self.witness.open("v000", "witness", access=1)
        self.mark("start")

    def operations(self):
        return model.random_workload(self.seed, self.a.ops) if self.seed else model.workload()

    def finish(self):
        self.mark("end")
        for fh, st in list(self.handles.values()):
            self.client.close_file(fh, st)
        self.client.destroy()
        self.client.close()
        self.witness.close()

    def save(self):
        json.dump(dict(v0=self.v0, acks=self.acks), open(self.work / "acks.json", "w"), indent=1)
        print(f"recorded {len(self.acks)} acknowledged operations; verifier {self.v0:#018x}")

    # ---- one operation ------------------------------------------------------------------------------
    @staticmethod
    def split(path):
        d, _, n = path.rpartition("/")
        return (f"{EXPORT}/{d}" if d else EXPORT), n

    def fh_of(self, c, path):
        if path not in self.handles:
            d, n = self.split(path)
            st, fh = c.open(d, n)
            self.handles[path] = (fh, st)
        return self.handles[path]

    def release(self, c, prefix):
        for p in [p for p in self.handles if p == prefix or p.startswith(prefix + "/")]:
            fh, st = self.handles.pop(p)
            c.close_file(fh, st)

    def verifier(self, v):
        if self.v0 is None:
            self.v0 = v
        assert v == self.v0, f"write verifier changed within one server instance: {v:#x} != {self.v0:#x}"

    def step(self, c, o):
        k, reply = o["kind"], {}
        if k in ("create", "excl"):
            d, n = self.split(o["path"])
            if k == "excl":
                st, fh = c.open(d, n, create=True, how=nfs4.EXCLUSIVE4_1, verifier=o["verifier"])
            else:
                how = o.get("how", "unchecked")
                st, fh = c.open(d, n, create=True, mode=o.get("mode", 0o600), size=0 if how == "trunc" else None,
                                how=nfs4.GUARDED4 if how == "guarded" else nfs4.UNCHECKED4)
            self.handles[o["path"]] = (fh, st)
        elif k == "write":
            fh, st = self.fh_of(c, o["path"])
            count, committed, v = c.write(fh, st, o["off"], model.pat(o["id"], o["len"]), o["stable"])
            assert count == o["len"], f"short write {count}"
            assert committed >= o["stable"], f"RFC 8881 18.32.3 table: asked {o['stable']}, committed {committed}"
            self.verifier(v)
            reply = dict(committed=committed, verifier=v)
        elif k == "commit":
            fh, _ = self.fh_of(c, o["path"])
            v = c.commit(fh, o["off"], o["count"])
            self.verifier(v)
            reply = dict(verifier=v)
        elif k == "setsize":
            fh, st = self.fh_of(c, o["path"])
            c.setattr_size(fh, st, o["size"])
        elif k == "client":
            # The server's recovery book: confirm, first state, then forgotten again (no file changes).
            other = nfs4.Client(self.port, 1000 + o["id"])
            other.setup()
            d, n = self.split(o["path"])
            st, fh = other.open(d, n)
            other.close_file(fh, st)
            other.destroy()
            other.close()
        elif k == "mkdir":
            d, n = self.split(o["path"])
            c.mkdir(d, n)
        elif k == "mkfifo":
            d, n = self.split(o["path"])
            c.mkfifo(d, n)
        elif k == "symlink":
            d, n = self.split(o["path"])
            c.symlink(d, n, o["target"])
        elif k == "remove":
            self.release(c, o["path"])
            d, n = self.split(o["path"])
            c.remove(d, n)
        elif k == "rename":
            self.release(c, o["old"])
            self.release(c, o["new"])
            (sd, sn), (dd, dn) = self.split(o["old"]), self.split(o["new"])
            c.rename(sd, sn, dd, dn)
        elif k == "link":
            d, n = self.split(o["new"])
            c.link(f"{EXPORT}/{o['old']}", d, n)
        else:
            raise ValueError(k)
        o = dict(o)
        if "verifier" in o and isinstance(o["verifier"], bytes):
            o["verifier"] = o["verifier"].hex()
        self.acks.append(dict(op=o, reply=reply))


def record(a, volumes):
    """One server serves every one of `volumes`, each on its own log, and their workloads interleave:
    an acknowledgement owed to one volume is then not covered by a flush of another."""
    first, *others = volumes
    shutil.rmtree(first.work, ignore_errors=True)
    server = None
    try:
        for v in volumes:  # the first is first: the others' directories are inside its own
            v.attach()
        server = Server(a.server, first.mnt, first.port, first.work / "server.log", [(v.mnt, v.port) for v in others])
        for v in volumes:
            v.connect()
        for ops in itertools.zip_longest(*(v.operations() for v in volumes)):
            for v, o in zip(volumes, ops):
                if o:
                    v.step(v.client, o)
                    v.mark(f"op{o['id']}")
        for v in volumes:
            v.finish()
    finally:
        if server:
            server.stop()
        for v in volumes:
            v.detach()
    for v in volumes:
        v.save()


def chain_record(a):
    """Generation 2: restart GlideNFS from generation 1's final durable image on a fresh log and let a
    client write UNSTABLE and FILE_SYNC data. Cuts inside the restart (epoch publication) and after it
    are the repeated power failure of RFC 8881 section 2 'Stable Storage'."""
    w = Path(a.work)
    cu = Cutter(a, 1)
    rec = json.load(open(w / "acks.json"))
    shutil.copy(w / "base.img", w / "gen1.img")
    with open(w / "log.img", "rb") as lf, open(w / "gen1.img", "r+b") as im:
        dmlog.apply(im, lf, cu.entries[:cu.marks["end"].index + 1], cu.sectorsize)
    shutil.copy(w / "gen1.img", w / "data2.img")
    sh("truncate", "-s", "2G", w / "log2.img")
    ld, ll = out("losetup", "--find", "--show", w / "data2.img"), out("losetup", "--find", "--show", w / "log2.img")
    dm = DM + "g2"
    mnt = w / "mnt2"
    mnt.mkdir(exist_ok=True)
    server = None
    new = []
    try:
        sh("dmsetup", "create", dm, "--table", f"0 {out('blockdev', '--getsz', ld)} log-writes {ld} {ll}")
        sh("mount", f"/dev/mapper/{dm}", mnt)
        mark = lambda n: sh("dmsetup", "message", dm, "0", "mark", n)  # noqa: E731
        mark("g2boot")
        server = Server(a.server, mnt, a.port + 1, w / "server2.log")
        mark("g2ready")
        c = nfs4.Client(a.port + 1, 77)
        c.setup(reclaim_complete=False)
        end = time.time() + 240
        while True:  # READ is refused with GRACE until the first run's client lease has run out
            try:
                fh_fs = c.lookup(f"{EXPORT}/fs")
                c.read_all(fh_fs)
                break
            except nfs4.NfsError as e:
                if e.status not in (nfs4.GRACE, nfs4.DELAY) or time.time() > end:
                    raise
                time.sleep(2)
        fh_fu = c.lookup(f"{EXPORT}/fu")
        v1 = None
        for oid, kind, fh, op in ((1001, "write", fh_fu, dict(path="fu", off=8192, len=4096, stable=nfs4.UNSTABLE)),
                                  (1002, "write", fh_fs, dict(path="fs", off=8192, len=4096, stable=nfs4.FILE_SYNC)),
                                  (1003, "commit", fh_fu, dict(path="fu", off=8192, count=4096))):
            op = dict(id=oid, kind=kind, **op)
            if kind == "write":
                count, committed, v = c.write(fh, nfs4.ANON, op["off"], model.pat(oid, op["len"]), op["stable"])
                assert count == op["len"] and committed >= op["stable"]
                reply = dict(committed=committed, verifier=v)
            else:
                v = c.commit(fh, op["off"], op["count"])
                reply = dict(verifier=v)
            assert v1 in (None, v), "write verifier changed within the second run"
            v1 = v
            mark(f"op{oid}")
            new.append(dict(op=op, reply=reply))
        mark("end2")
        c.close()
    finally:
        if server:
            server.stop()
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["dmsetup", "remove", dm], check=False)
        subprocess.run(["losetup", "-d", ld], check=False)
        subprocess.run(["losetup", "-d", ll], check=False)
    assert v1 != rec["v0"], "the restarted server reused the first run's write verifier"
    json.dump(dict(v0=rec["v0"], v1=v1, skip=len(rec["acks"]), acks=rec["acks"] + new), open(w / "acks2.json", "w"), indent=1)
    print(f"generation 2 recorded: {len(new)} operations, verifier {v1:#018x} (first run {rec['v0']:#018x})")


# ---- cut phase -------------------------------------------------------------------------------------------
class Cutter:
    """Cuts of one generation: 1 is the workload's log over base.img; 2 is the log of the server
    that was restarted from generation 1's final durable image (a repeated power failure)."""

    def __init__(self, a, gen=1):
        self.a, self.gen = a, gen
        self.work = Path(a.work)
        names = dict(base="base.img", log="log.img", acks="acks.json", start="start", end="end") if gen == 1 else \
            dict(base="gen1.img", log="log2.img", acks="acks2.json", start="g2boot", end="end2")
        self.names = names
        rec = json.load(open(self.work / names["acks"]))
        self.v0, self.acks = rec["v0"], rec["acks"]
        self.v1 = rec.get("v1")
        self.skip = rec.get("skip", 0)  # operations acknowledged before this log began
        self.entries, self.sectorsize = dmlog.parse(self.work / names["log"])
        self.worlds, self.loose = model.worlds(self.acks)
        self.marks = {e.name: e for e in self.entries if e.is_mark}
        self.lock = threading.Lock()
        self.red = 0
        self.ports = iter(range(a.port + 1, a.port + 5000))

    def cut_points(self):
        lo, hi = self.marks[self.names["start"]].index, self.marks[self.names["end"]].index
        pts = [e.index + 1 for e in self.entries[lo:hi + 1] if e.barrier or e.is_mark]
        return [c for c in pts if self.ops_acked(self.entries[:c]) >= self.a.first_op]

    def ops_acked(self, prefix):
        ids = {e.name for e in prefix if e.is_mark and e.name.startswith("op")}
        k = self.skip
        while k < len(self.acks) and f"op{self.acks[k]['op']['id']}" in ids:
            k += 1
        return k

    def after_ready(self, c):
        """The second run served clients (its epoch was durable) before position c."""
        return "g2ready" in self.marks and self.marks["g2ready"].index < c

    def unflushed(self, c):
        """Writes logged after position c up to the next barrier: completed, not yet flushed.

        A mark in that stretch means an operation was acknowledged inside it, so some of the writes
        belong to a later operation than the cut's: persisting them would be time travel. Such a
        stretch offers no extra writes."""
        got = []
        for e in self.entries[c:]:
            if e.barrier:
                break
            if e.is_mark:
                return []
            if e.data_len:
                got.append(e)
        return got

    def job(self, n, c, variant, seed):
        a = self.a
        if a.max_red and self.red >= a.max_red:
            return SKIP_MAX_RED
        tag = f"c{c}" + (f"v{variant}" if variant else "")
        prefix = self.entries[:c]
        extra = []
        if variant:
            rng = random.Random(f"{seed}/{c}/{variant}")
            u = self.unflushed(c)
            extra = [e for e in u if rng.random() < 0.5] if variant > 1 else list(u)
            if not u:
                return SKIP_IDENTICAL
        k = self.ops_acked(prefix)
        res = dict(tag=f"g{self.gen}{tag}", cut=c, acked=k, unflushed_applied=len(extra), problems=[])
        d = self.work / f"cut{self.gen}-{n}"
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir()
        img, mnt = d / "cut.img", d / "mnt"
        mnt.mkdir()
        shutil.copy(self.work / self.names["base"], img)
        with open(self.work / self.names["log"], "rb") as lf, open(img, "r+b") as im:
            dmlog.apply(im, lf, prefix, self.sectorsize)
            for e in extra:  # the extra writes the device happened to persist
                lf.seek(e.data_at)
                im.seek(e.sector * self.sectorsize)
                im.write(lf.read(e.data_len))
        loop = out("losetup", "--find", "--show", img)
        server = None
        mounted = False
        try:
            r = subprocess.run(["mount", loop, str(mnt)], capture_output=True, text=True)
            if r.returncode:
                res["problems"].append(f"mount failed after the cut: {r.stderr.strip()[:200]}")
                return res
            mounted = True
            self.check(res, d, mnt, k, tag, variant)
        except Exception as e:  # a harness or server fault is a failure, never a pass
            res["problems"].append(f"{type(e).__name__}: {e}"[:300])
        finally:
            if mounted:
                subprocess.run(["umount", str(mnt)], check=False)
                check_unmounted(res, loop)
            subprocess.run(["losetup", "-d", loop], check=False)
            shutil.rmtree(d, ignore_errors=True)
        return res

    def observe_fs(self, mnt):
        base = mnt / "v000" / "d000"
        obs = {}
        for dp, dn, fn in os.walk(base):
            for name in dn + fn:
                p = Path(dp) / name
                rel = str(p.relative_to(base))
                if p.is_symlink():
                    obs[rel] = ("l", os.readlink(p))
                elif p.is_fifo():  # never read: an open would wait for a writer
                    obs[rel] = ("p",)
                elif p.is_dir():
                    if rel != model.ACL_DIR:  # the base image's, like the witness: no operation made it
                        obs[rel] = ("d",)
                else:
                    st = p.stat()
                    obs[rel] = ("f", st.st_size, p.read_bytes(), st.st_mode & 0o7777)
        return obs

    def verdict(self, obs, k):
        cands = [("acked", self.worlds[k])]
        if k < len(self.acks):
            cands.append(("in-flight", self.loose[k + 1]))
        reasons = []
        for name, w in cands:
            why = model.match(obs, w)
            if not why:
                return []
            reasons.append(f"vs {name} state {k}{'+1' if name == 'in-flight' else ''}: " + "; ".join(why[:4]))
        return reasons

    def check(self, res, d, mnt, k, tag, variant):
        a = self.a
        obs = self.observe_fs(mnt)
        for r in self.verdict(obs, k):
            res["problems"].append("filesystem " + r)
        # a server restart (and its 90 s grace wait) on every exact cut and on variants up to
        # --server-variants whose filesystem check passed; the rest are filesystem-level checks
        res["server"] = False
        if a.no_server or variant > a.server_variants or res["problems"]:
            return
        res["server"] = True
        with self.lock:
            port = next(self.ports)
        server = Server(a.server, mnt, port, d / "server.log")
        try:
            probe = next((p for p, o in obs.items() if o[0] == "f"), None)
            if self.gen == 1 and res["cut"] == self.marks["start"].index + 1:
                self.reclaim(res, port)
            c = self.nfs_ready(port, probe)
            wire = {}
            for p, o in obs.items():
                if o[0] == "f":
                    fh = c.lookup(f"{EXPORT}/{p}")
                    wire[p] = ("f", c.size(fh), c.read_all(fh))
                else:
                    wire[p] = o
            for r in self.verdict(wire, k):
                res["problems"].append("wire " + r)
            files = [p for p, o in obs.items() if o[0] == "f"]
            if files:
                v = c.commit(c.lookup(f"{EXPORT}/{files[0]}"))
                res["verifier"] = v
                seen = {"first run": self.v0}
                if self.gen == 2 and self.after_ready(res["cut"]):
                    seen["second run"] = self.v1
                for name, old in seen.items():
                    if v == old:
                        res["problems"].append(f"write verifier did not change across the restart ({v:#x} is the {name}'s): RFC 8881 18.32.3, 18.3.3")
            if k and self.acks[k - 1]["op"]["kind"] == "excl" and a.excl:
                self.excl_retry(res, port, self.acks[k - 1]["op"])
            c.close()
        finally:
            rc = server.stop()
            if rc not in (0, None, -signal.SIGTERM):
                res["problems"].append(f"server exited {rc} on SIGTERM")

    def reclaim(self, res, port):
        """RFC 8881 8.4.3: the server records its clients in stable storage, so a client whose
        OPEN was answered before the failure may reclaim it; NFS4ERR_NO_GRACE says the record
        was lost."""
        witness = nfs4.Client(port, WITNESS)
        witness.setup(reclaim_complete=False)
        # OPEN4_NOCREATE, CLAIM_PREVIOUS with no delegation, to read.
        claim = nfs4.Out().w(nfs4.OP["OPEN"], 0, 1, 0).q(witness.clientid).opaque(b"witness").w(0, 1, 0)
        try:
            witness.run(witness._root(WITNESS_FILE) + [claim])
        except nfs4.NfsError as e:
            res["problems"].append(f"a client recorded before the cut cannot reclaim: {e}")
        witness.close()

    def nfs_ready(self, port, probe):
        """A restarted recovery server answers READ with NFS4ERR_GRACE until the old clients' lease
        ends (90 s), so wait on a real file; with no file in the namespace nothing can be read."""
        c = nfs4.Client(port, 2 + port)
        c.setup(reclaim_complete=False)
        end = time.time() + 240
        while probe:
            try:
                c.read_all(c.lookup(f"{EXPORT}/{probe}"))
                break
            except nfs4.NfsError as e:
                if e.status not in (nfs4.GRACE, nfs4.DELAY) or time.time() > end:
                    raise
                time.sleep(2)
        return c

    def excl_retry(self, res, port, op):
        """RFC 8881 18.16.4: the exclusive-create verifier is in stable storage, so the retransmission
        after a restart (new session, no reply cache) finds the file and succeeds. A non-reclaim OPEN
        waits for the client's own RECLAIM_COMPLETE, which in turn waits for the old leases (8.4.2.1)."""
        c = nfs4.Client(port, 99 + port)
        c.setup(reclaim_complete=False)
        end = time.time() + 240
        done = False
        while True:
            try:
                if not done:
                    try:
                        c.run([nfs4.Out().w(nfs4.OP["RECLAIM_COMPLETE"], 0)])
                    except nfs4.NfsError as e:
                        if e.status != 10061:  # COMPLETE_ALREADY
                            raise
                    done = True
                c.open(EXPORT, op["path"], create=True, how=nfs4.EXCLUSIVE4_1, verifier=bytes.fromhex(op["verifier"]))
                return
            except nfs4.NfsError as e:
                if e.status in (nfs4.GRACE, nfs4.DELAY) and time.time() < end:
                    time.sleep(2)
                    continue
                res["problems"].append(f"exclusive create retransmitted after the cut: {e}")
                return


def cuts(a, gen=1):
    cu = Cutter(a, gen)
    pts = cu.cut_points()
    if a.limit:
        step = max(1, len(pts) // a.limit)
        pts = pts[::step]
    jobs = [(c, v) for c in pts for v in range(0, a.variants + 1)]
    print(f"{len(cu.entries)} log entries, {len(pts)} cut points, {len(jobs)} images, {a.jobs} parallel", flush=True)
    results, bad, not_run, skipped = [], 0, 0, {}
    t0 = time.time()
    with ThreadPoolExecutor(a.jobs) as ex:
        futs = [ex.submit(cu.job, i, c, v, a.seed) for i, (c, v) in enumerate(jobs)]
        for f in futs:
            r = f.result()
            if isinstance(r, str):
                skipped[r] = skipped.get(r, 0) + 1
                continue
            results.append(r)
            if "held" in r:
                print(f"HELD {r['tag']}: {r['held']}", flush=True)
            if "not_run" in r:
                not_run += 1
                print(f"NOT RUN {r['tag']}: {r['not_run']}", flush=True)
            if r["problems"]:
                bad += 1
                cu.red += 1
                print(f"RED {r['tag']} acked={r['acked']}: " + " | ".join(r["problems"])[:400], flush=True)
    json.dump(results, open(Path(a.work) / f"results{gen}.json", "w"), indent=1)
    kinds = {}
    for r in results:
        for p in r["problems"]:
            key = re.sub(r"[0-9]+", "N", p)[:70]
            kinds[key] = kinds.get(key, 0) + 1
    srv = sum(1 for r in results if r.get("server"))
    print(f"{len(results)} images checked in {time.time() - t0:.0f}s, {bad} red, {not_run} NOT RUN")
    print(f"{len(jobs)} jobs: {len(results)} images ({srv} restarted GlideNFS and read over NFS, {len(results) - srv} filesystem level only), "
          f"{sum(skipped.values())} skipped" + "".join(f"; {n} skipped: {why}" for why, n in sorted(skipped.items())))
    for key, n in sorted(kinds.items(), key=lambda x: -x[1]):
        print(f"  {n:5d}  {key}")
    return 1 if bad or not_run else 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["record", "cuts", "chain", "all"])
    p.add_argument("--work", required=True)
    p.add_argument("--server", required=True)
    p.add_argument("--port", type=int, default=24049)
    p.add_argument("--variants", type=int, default=2, help="extra images per cut with unflushed writes (1: all of them, 2+: random subsets)")
    p.add_argument("--jobs", type=int, default=24)
    p.add_argument("--limit", type=int, default=0, help="keep about this many cut points (0: all)")
    p.add_argument("--seed", default="1")
    p.add_argument("--workload-seed", type=int, default=0, help="run a seeded random workload of --ops operations instead of the fixed one")
    p.add_argument("--ops", type=int, default=150)
    p.add_argument("--no-chain", action="store_true", help="skip the second power failure (generation 2)")
    p.add_argument("--first-op", type=int, default=0, help="only cut after this many operations were acknowledged")
    p.add_argument("--max-red", type=int, default=0, help="stop starting images after this many red ones (mutant runs)")
    p.add_argument("--no-server", action="store_true", help="filesystem check only (no GlideNFS restart)")
    p.add_argument("--server-variants", type=int, default=99, help="restart GlideNFS and read over NFS on variants 1..N of each cut too (0: exact cuts only)")
    p.add_argument("--excl", action="store_true", help="retransmit the exclusive create after the cut that follows it")
    p.add_argument("--staged", metavar="TESTBIN", help="cut inside staged creates instead of the workload (staged.py)")
    p.add_argument("--two", action="store_true", help="record two volumes of one server at once, then cut each (needs --confined)")
    p.add_argument("--confined", action="store_true", help="serve confined, as a release; --work below directories only root writes")
    a = p.parse_args()
    global CONFINED
    if a.confined:
        CONFINED = True
        nfs4.HOST = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
    if os.geteuid():
        sys.exit("run as root")
    os.umask(0o022)
    if a.staged:
        import staged
        sys.exit(staged.run(a))
    if a.two and not (a.confined and a.mode == "all"):
        sys.exit("--two records and cuts in one run, confined")
    each = [a]
    volumes = [Recorder(a)]
    if a.two:
        second = copy.copy(a)
        second.work = str(Path(a.work) / "second")
        second.no_chain = True  # the chain reads files only the fixed workload makes
        each.append(second)
        # Its own workload, so that one volume's bytes never pass for the other's.
        volumes.append(Recorder(second, dm=DM + "b", port=a.port - 1, seed=a.workload_seed + 7))
    rc = 0
    if a.mode in ("record", "all"):
        record(a, volumes)
    for n, one in enumerate(each):
        if a.two:
            print(f"== volume {n + 1} of {len(each)}", flush=True)
        if one.mode in ("cuts", "all"):
            rc |= cuts(one)
        if one.mode == "chain" or (one.mode == "all" and not one.no_chain):
            chain_record(one)
            rc |= cuts(one, 2)
    sys.exit(rc)


if __name__ == "__main__":
    main()
