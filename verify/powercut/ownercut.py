#!/usr/bin/env python3
"""Power cuts under an owner (run as root on a disposable Linux host).

A scripted holder is lent a folder and applies a seeded mix of creates, writes, renames, renames over,
links, removes (of open files too), attribute changes and SYNCs on an ext4 volume over dm-log-writes,
marking the block log before it makes a group of changes, and after every SYNC answer. For every cut the
disk a power cut there leaves is built, the server is restarted on it, and the holder does what the
protocol says: HELLO, FIND for what its log made, then APPLY from what the server answers, each change with
what the holder decided a repeat of it needs, then SYNC.

The contract: the folder then equals the changes the holder had made, run once, in order; the server
keeps no more room for the grant than at the last SYNC it had answered; and it
never answers a position below one a SYNC had acknowledged. This is what decides whether ext4 keeps the
order of metadata operations that `owner/` rests on.

    ownercut.py --work DIR --server BIN --confined PREPARE [--cuts N] [--seeds 1,2] [--groups N]
"""
import argparse
import itertools
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "owners"))
import dmlog  # noqa: E402
import holder  # noqa: E402
import nfs  # noqa: E402
import powercut as pc  # noqa: E402

OWNER = bytes(range(16))
OWNER_HEX = f"{int.from_bytes(OWNER, 'big'):032x}"
NAME = b"ownercut-holder"
LENT = "d000/lent"
PRIVATE_NAME = ".glidenfs-new-"
KEPT = PRIVATE_NAME + "kept"
UID = 1000
# A port also picks the server's host ids (`powercut.Server`), which end near 2^32: the ports are a few
# hundred used in turn, below the ephemeral range.
PORTS = 600
# How often, after a change, somebody else on the volume fsyncs.
NEIGHBOUR = 0.1
# A grant sets 200 MiB and 20,000 inodes aside: the volume must have them.
pc.IMAGE_MB = 768


# ---- the folder as the holder has it ------------------------------------------------------------------------
class Node:
    def __init__(self, number, kind, mode=0o644, target=b""):
        self.number, self.kind, self.mode, self.target = number, kind, mode, target
        self.data = bytearray()
        self.names = {}  # for a folder: name -> Node
        self.handle = None
        self.made = None  # the holder's id, if its log made it

    def ref(self):
        return holder.held(self.handle) if self.handle is not None else holder.created(self.made)


class Script:
    """The changes, made one group at a time against the folder."""

    def __init__(self, seed, lent_handle):
        self.rng = random.Random(seed)
        self.root = Node(0, "dir", 0o777)
        self.root.handle = lent_handle
        self.ids = 0
        self.seq = 0
        self.kept = {}  # keep id -> node
        self.made = {}  # holder id -> node
        self.made_at = {}  # holder id -> position of the change that made it
        self.had = {}  # node number -> every path it has had

    def new_id(self):
        self.ids += 1
        return self.ids

    def folders(self):
        out, todo = [], [(self.root, "")]
        while todo:
            node, path = todo.pop()
            out.append((node, path))
            todo += [(c, f"{path}{n}/") for n, c in sorted(node.names.items()) if c.kind == "dir"]
        return out

    def entries(self):
        """Every name: (folder, folder path, name, node)."""
        return [(f, p, n, c) for f, p in self.folders() for n, c in sorted(f.names.items())]

    def links(self, node):
        return sum(1 for e in self.entries() if e[3] is node)

    def path_of(self, node):
        return next((p + n for _, p, n, c in self.entries() if c is node), None)

    def note(self):
        for _, path, name, node in self.entries():
            self.had.setdefault(node.number, set()).add(path + name)

    def where(self, *nodes):
        """The nodes a change names that a LOOKUP may have to place."""
        return [n.number for n in nodes if n is not self.root]

    def inside(self, folder, node):
        return folder is node or any(self.inside(folder, c) for c in node.names.values() if c.kind == "dir")

    def free_name(self, folder, kind):
        pool = [f"{kind}{i}" for i in range(5 if kind == "d" else 12)]
        free = [n for n in pool if n not in folder.names]
        return self.rng.choice(free) if free else None

    def step(self):
        """One change: (bytes, the paths of what it names, as before it), or None."""
        rng = self.rng
        folders = self.folders()
        files = [e for e in self.entries() if e[3].kind == "file"]
        everything = self.entries()
        what = rng.choices(
            ["create", "mkdir", "symlink", "write", "setattr", "rename", "link", "remove", "keep", "drop", "kept-write"],
            [24, 7, 3, 24, 8, 13, 7, 9, 4, 3, 3])[0]
        folder, _ = rng.choice(folders)
        if what in ("create", "mkdir", "symlink"):
            kind = {"create": "file", "mkdir": "dir", "symlink": "symlink"}[what]
            if kind == "dir" and len(folders) > 6:
                return None
            name = self.free_name(folder, "d" if kind == "dir" else "f")
            if name is None:
                return None
            number = self.new_id()
            mode = {"file": rng.choice([0o644, 0o600, 0o755]), "dir": 0o755, "symlink": 0o777}[kind]
            node = Node(number, kind, mode, f"to-{number}".encode() if kind == "symlink" else b"")
            node.made = number
            change = holder.create(folder.ref(), name.encode(), number, kind, mode, UID, node.target)
            paths = self.where(folder)
            folder.names[name] = node
            self.made[number] = node
            self.made_at[number] = self.seq + 1
            return change, paths
        if what in ("write", "kept-write"):
            pool = [e[3] for e in files] if what == "write" else list(self.kept.values())
            if not pool:
                return None
            node = rng.choice(pool)
            offset, length = rng.choice([0, 0, 100, 4096, 8192]), rng.choice([1, 17, 4096, 6000])
            data = bytes([(self.seq % 250) + 1]) * length
            change = holder.write(node.ref(), offset, data)
            node.data.extend(bytes(max(0, offset + length - len(node.data))))
            node.data[offset:offset + length] = data
            return change, self.where(node)
        if what == "setattr":
            if not files:
                return None
            node = rng.choice(files)[3]
            if rng.random() < 0.5:
                node.mode = rng.choice([0o600, 0o640, 0o444, 0o664])
                return holder.setattr_(node.ref(), mode=node.mode), self.where(node)
            size = rng.choice([0, 3, 4096, 9000])
            node.data = node.data[:size] + bytes(max(0, size - len(node.data)))
            return holder.setattr_(node.ref(), size=size), self.where(node)
        if what == "link":
            candidates = [e[3] for e in everything if e[3].kind == "file"]
            name = self.free_name(folder, "f")
            if not candidates or name is None:
                return None
            node = rng.choice(candidates)
            change = holder.link(node.ref(), folder.ref(), name.encode())
            paths = self.where(node, folder)
            folder.names[name] = node
            return change, paths
        if what == "rename":
            if not everything:
                return None
            source, _, old, node = rng.choice(everything)
            if node.kind == "dir" and self.inside(folder, node):
                return None
            pool = "d" if node.kind == "dir" else "f"
            new = f"{pool}{rng.randrange(5 if pool == 'd' else 12)}"
            over = folder.names.get(new)
            if over is node or (folder is source and new == old):
                return None
            if over is not None and (over.kind == "dir") != (node.kind == "dir"):
                return None
            if over is not None and over.kind == "dir" and over.names:
                return None
            keep = None
            if over is not None and over.kind == "file" and self.links(over) == 1 and rng.random() < 0.3:
                keep = self.new_id()
                self.kept[keep] = over
            change = holder.rename(source.ref(), old.encode(), folder.ref(), new.encode(), keep)
            paths = self.where(source, folder)
            del source.names[old]
            folder.names[new] = node
            return change, paths
        if what in ("remove", "keep"):
            pool = everything if what == "remove" else [e for e in files if self.links(e[3]) == 1]
            if not pool:
                return None
            source, _, name, node = rng.choice(pool)
            if node.kind == "dir" and node.names:
                return None
            keep = None
            if what == "keep":
                keep = self.new_id()
                self.kept[keep] = node
            change = holder.remove(source.ref(), name.encode(), node.kind == "dir", keep)
            paths = self.where(source)
            del source.names[name]
            return change, paths
        if not self.kept:
            return None
        number = rng.choice(sorted(self.kept))
        del self.kept[number]
        return holder.drop(number), []

    def group(self):
        out = []
        for _ in range(self.rng.choice([1, 2, 4, 8, 12, 40])):
            made = self.step()
            self.note()
            if made:
                self.seq += 1
                out.append((self.seq, made[0], made[1]))
        return out

    def expected(self):
        """What the disk must show: names, kinds, modes, data and which names are one file."""
        tree, inodes = {}, {}
        for _, path, name, node in self.entries():
            rel = path + name
            if node.kind == "dir":
                tree[rel] = ["d", node.mode]
            elif node.kind == "symlink":
                tree[rel] = ["l", node.target.decode()]
            else:
                inodes.setdefault(node.number, []).append(rel)
                tree[rel] = ["f", node.mode, bytes(node.data).hex()]
        for names in inodes.values():
            for rel in names:
                tree[rel].append(sorted(names))
        kept = {f"{OWNER_HEX}-{number:016x}": bytes(node.data).hex() for number, node in self.kept.items()}
        return dict(tree=tree, kept=kept)


def observe(mnt):
    base = mnt / "v000" / LENT
    tree, inodes, private = {}, {}, []
    for dp, dirs, files in os.walk(base):
        for name in sorted(dirs + files):
            p = Path(dp) / name
            rel = str(p.relative_to(base))
            if name.startswith(PRIVATE_NAME):
                private.append(rel)
                if name in dirs:
                    dirs.remove(name)
                continue
            st = os.lstat(p)
            if p.is_symlink():
                tree[rel] = ["l", os.readlink(p)]
            elif p.is_dir():
                tree[rel] = ["d", st.st_mode & 0o7777]
            else:
                inodes.setdefault(st.st_ino, []).append(rel)
                tree[rel] = ["f", st.st_mode & 0o7777, p.read_bytes().hex()]
    for names in inodes.values():
        for rel in names:
            tree[rel].append(sorted(names))
    kept = {}
    for folder in mnt.rglob(KEPT):
        for p in folder.iterdir():
            kept[p.name] = p.read_bytes().hex()
    return dict(tree=tree, kept=kept), private


def differences(want, got):
    out = []
    for part in ("tree", "kept"):
        for key in sorted(set(want[part]) | set(got[part])):
            a, b = want[part].get(key), got[part].get(key)
            if a != b:
                def short(v):
                    if v is None:
                        return "absent"
                    if isinstance(v, str):
                        return f"{len(v) // 2}B {v[:16]}"
                    return str([x if not isinstance(x, str) or len(x) < 20 else f"{len(x) // 2}B {x[:16]}" for x in v])
                out.append(f"{part} {key}: want {short(a)}, got {short(b)}")
    return out


def retry(call, seconds=240):
    end = time.time() + seconds
    while True:
        try:
            return call()
        except holder.Refused as e:
            if e.status not in (holder.DELAY, holder.GRACE) or time.time() > end:
                raise
            time.sleep(0.5)


def lookup(client, path):
    st, r = client.call(nfs.ROOT, nfs.walk(f"{LENT}/{path}") + [nfs.GETFH])
    assert st == nfs.OK, f"LOOKUP {path}: {st}"
    return r.opq()


def apply(client, grant, seq, change, refs, had, counts, redo=None):
    what, made = retry(lambda: client.apply(grant, seq, change, redo))
    if what == "unplaced":
        counts["unplaced"] += 1
        # The disk may be ahead of this change or behind the holder: every name the object has had.
        paths = [path for number in refs for path in had.get(str(number), [])]
        assert paths, f"APPLY {seq} unplaced and nothing to look up"
        for path in paths:
            client.call(nfs.ROOT, nfs.walk(f"{LENT}/{path}"))
        what, made = retry(lambda: client.apply(grant, seq, change, redo))
        assert what == "taken", f"APPLY {seq} still unplaced after LOOKUP of {paths}"
    return made


# ---- record ---------------------------------------------------------------------------------------------------
def make_base(base):
    pc.make_base(base)
    loop = pc.out("losetup", "--find", "--show", base)
    mnt = Path(str(base) + ".mnt")
    mnt.mkdir(exist_ok=True)
    try:
        pc.sh("mount", loop, mnt)
        lent = mnt / "v000" / LENT
        lent.mkdir()
        lent.chmod(0o777)
        pc.sh("chown", f"{UID}:{UID}", lent)
        pc.sh("sync")
    finally:
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["losetup", "-d", loop], check=False)
    mnt.rmdir()


def neighbour_fsync(mnt):
    """Somebody else on the volume makes a file of theirs durable, outside the lent folder. On ext4 that
    commits the journal, so every name change made so far survives a cut with whatever mark there is: a
    real volume has this (another client's COMMIT, another owner's SYNC, the journal's own timer), and
    without it a name change is only ever on disk together with the mark of the owner's own SYNC."""
    with open(mnt / "v000" / "neighbour", "wb") as f:
        f.write(b"theirs")
        f.flush()
        os.fsync(f.fileno())


def record(a, seed, w):
    shutil.rmtree(w, ignore_errors=True)
    w.mkdir(parents=True)
    make_base(w / "base.img")
    pc.sh("cp", "--sparse=always", w / "base.img", w / "data.img")
    pc.sh("truncate", "-s", "4G", w / "log.img")
    ld, ll = pc.out("losetup", "--find", "--show", w / "data.img"), pc.out("losetup", "--find", "--show", w / "log.img")
    dm = f"oc{os.getpid()}-{seed}"
    mnt = w / "mnt"
    mnt.mkdir()
    server = None
    entries, groups = [], []
    rooms = {}  # for each SYNC's position: the room then kept for the grant
    counts = dict(unplaced=0, syncs=0, neighbour=0)
    try:
        pc.sh("modprobe", "dm-log-writes")
        pc.sh("dmsetup", "create", dm, "--table", f"0 {pc.out('blockdev', '--getsz', ld)} log-writes {ld} {ll}")
        pc.sh("mount", f"/dev/mapper/{dm}", mnt)
        mark = lambda n: pc.sh("dmsetup", "message", dm, "0", "mark", n)  # noqa: E731
        server = pc.Server(a.server, mnt, a.port + seed, w / "server.log")
        client = holder.Holder(a.port + seed, OWNER, NAME)
        assert retry(client.hello)[0] == "unknown"
        script = Script(seed, lookup(client, ""))
        grant = retry(lambda: client.grant(script.root.handle))
        assert grant is not None, "the grant was refused"
        mark("granted")
        # Its own generator: the holder's changes are the same with or without the neighbour.
        neighbour = random.Random(f"neighbour {seed}")
        for number in range(a.groups):
            group = script.group()
            if not group:
                continue
            index = len(groups)
            groups.append(dict(last=group[-1][0], expected=script.expected()))
            entries += [dict(seq=s, change=holder.to_json(c), refs=r) for s, c, r in group]
            had = {str(k): sorted(v) for k, v in script.had.items()}
            mark(f"g{index}")
            for seq, change, refs in group:
                for made_id, handle in apply(client, grant, seq, change, refs, had, counts).items():
                    script.made[made_id].handle = handle
                if neighbour.random() < NEIGHBOUR:
                    neighbour_fsync(mnt)
                    counts["neighbour"] += 1
            if script.rng.random() < 0.4:
                kept = retry(lambda: client.sync(group[-1][0]))
                rooms[str(group[-1][0])] = kept[grant]
                counts["syncs"] += 1
                mark(f"s{group[-1][0]}")
        mark("end")
    finally:
        if server:
            server.stop()
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["dmsetup", "remove", dm], check=False)
        subprocess.run(["losetup", "-d", ld], check=False)
        subprocess.run(["losetup", "-d", ll], check=False)
    got, _ = observe_image(w, w / "data.img")
    last = groups[-1]["expected"]
    assert not differences(last, got), f"the run without a cut is already wrong: {differences(last, got)[:6]}"
    made = [[i, script.made_at[i], n.handle.hex()] for i, n in script.made.items() if n.handle is not None]
    had = {str(k): sorted(v) for k, v in script.had.items()}
    json.dump(dict(seed=seed, grant=grant, entries=entries, groups=groups, made=made, had=had, rooms=rooms), open(w / "record.json", "w"))
    print(f"seed {seed}: recorded {len(entries)} changes in {len(groups)} groups, {counts['syncs']} syncs, "
          f"{counts['unplaced']} unplaced, {counts['neighbour']} journal commits by a neighbour", flush=True)


def observe_image(w, image):
    loop = pc.out("losetup", "--find", "--show", image)
    mnt = w / "observe"
    mnt.mkdir(exist_ok=True)
    try:
        pc.sh("mount", loop, mnt)
        return observe(mnt)
    finally:
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["losetup", "-d", loop], check=False)


# ---- cuts -----------------------------------------------------------------------------------------------------
def check_cut(a, w, rec, log, sectorsize, c, variant, n, port):
    prefix = log[:c]
    marks = [e.name for e in prefix if e.is_mark]
    synced = max([int(m[1:]) for m in marks if m[0] == "s" and m[1:].isdigit()], default=0)
    made = max([int(m[1:]) for m in marks if m[0] == "g" and m[1:].isdigit()], default=-1)
    res = dict(tag=f"s{rec['seed']}-c{c}v{variant}", cut=c, synced=synced, group=made, problems=[], unplaced=0, resent=0, private=0)
    extra = []
    if variant:
        unflushed = []
        for e in log[c:]:
            if e.barrier:
                break
            if e.is_mark:
                unflushed = []
                break
            if e.data_len:
                unflushed.append(e)
        if not unflushed:
            return None
        rng = random.Random(f"{rec['seed']}/{c}/{variant}")
        extra = unflushed if variant == 1 else [e for e in unflushed if rng.random() < 0.5]
    d = w / f"cut{n}"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    img, mnt = d / "cut.img", d / "mnt"
    mnt.mkdir()
    pc.sh("cp", "--sparse=always", w / "base.img", img)
    with open(w / "log.img", "rb") as lf, open(img, "r+b") as im:
        dmlog.apply(im, lf, prefix, sectorsize)
        for e in extra:
            lf.seek(e.data_at)
            im.seek(e.sector * sectorsize)
            im.write(lf.read(e.data_len))
    loop = pc.out("losetup", "--find", "--show", img)
    server, mounted = None, False
    try:
        r = subprocess.run(["mount", loop, str(mnt)], capture_output=True, text=True)
        if r.returncode:
            res["problems"].append(f"mount failed after the cut: {r.stderr.strip()[:200]}")
            return res
        mounted = True
        last = rec["groups"][made]["last"] if made >= 0 else 0
        want = rec["groups"][made]["expected"] if made >= 0 else dict(tree={}, kept={})
        try:
            server = pc.Server(a.server, mnt, port, d / "server.log")
        except (RuntimeError, OSError) as e:  # nothing was checked: a harness error, not a state
            res["not_run"] = str(e)[:600]
            return res
        client = holder.Holder(port, OWNER, NAME)
        # The holder's log ends with the last group it had made.
        kind, applied = retry(lambda: client.hello(last))
        if "granted" in marks and client.mark is None:
            res["problems"].append(f"HELLO answered {kind} with no mark though a grant had been answered")
        if applied < synced:
            res["problems"].append(f"the server has up to {applied}, a SYNC had answered {synced}")
        # What the holder made since its last SYNC may not be on disk under the handle it was given:
        # it forgets that handle and names the object by its id. What was durable it names by handle.
        had_handle = {i: bytes.fromhex(h) for i, _, h in rec["made"]}
        born = {i: at for i, at, _ in rec["made"]}
        forgotten = {had_handle[i]: i for i, at in born.items() if at > synced}

        def named(obj):
            kind, value = obj
            if kind == "h" and value in forgotten:
                return holder.created(forgotten[value])
            if kind == "m" and value in born and born[value] <= synced:
                return holder.held(had_handle[value])
            return obj

        ring = []
        for e in rec["entries"]:
            if synced < e["seq"] <= last:
                change = holder.renamed(holder.from_json(e["change"]), named)
                ring.append(dict(seq=e["seq"], change=change, refs=e["refs"]))
        if kind == "welcome":
            recovery = retry(lambda: holder.Recovery(client, [(e["seq"], e["change"]) for e in ring],
                                                     client.mark, had_handle))
            # A create the server has taken and FIND did not find is waited for no more: the handle
            # the holder had names it.
            handles = {i: h for i, h in had_handle.items() if born[i] <= applied}
            handles.update(recovery.found)

            def by_handle(obj):
                return holder.held(handles[obj[1]]) if obj[0] == "m" and obj[1] in handles else obj

            send = [e for e in ring if e["seq"] > applied]
            res["resent"] = len(send)
            # The grant of the recording: the server's table has it.
            for e in send:
                change = holder.renamed(e["change"], by_handle)
                handles.update(apply(client, rec["grant"], e["seq"], change, e["refs"], rec["had"], res,
                                     recovery.redo(e["seq"], change)))
            if last:
                kept = retry(lambda: client.sync(max(last, applied)))
                # Changes only take room here: a share is never half spent.
                was = rec["rooms"].get(str(synced))
                if was and any(now > then for now, then in zip(kept[rec["grant"]], was)):
                    res["problems"].append(f"after the restart {kept[rec['grant']]} is kept, {was} at SYNC {synced}")
        got, private = observe(mnt)
        res["private"] = len(private)
        res["problems"] += differences(want, got)[:6]
    except Exception as e:  # a harness or server fault is a failure, never a pass
        res["problems"].append(f"{type(e).__name__}: {e}"[:300])
    finally:
        if server:
            rc = server.stop()
            if rc not in (0, None, -signal.SIGTERM):
                res["problems"].append(f"server exited {rc} on SIGTERM")
        if (res["problems"] or "not_run" in res) and (d / "server.log").exists():
            shutil.copy(d / "server.log", a.out / f"{res['tag']}.server.log")
        if mounted:
            subprocess.run(["umount", str(mnt)], check=False)
            pc.check_unmounted(res, loop)
        subprocess.run(["losetup", "-d", loop], check=False)
        shutil.rmtree(d, ignore_errors=True)
    return res


def cuts(a, seed, w, ports):
    rec = json.load(open(w / "record.json"))
    log, sectorsize = dmlog.parse(w / "log.img")
    lo = next(e.index for e in log if e.is_mark and e.name == "granted")
    hi = next(e.index for e in log if e.is_mark and e.name == "end")
    points = [e.index + 1 for e in log[lo:hi + 1] if e.barrier or e.is_mark]
    rng = random.Random(f"cuts/{seed}")
    # Power goes at random moments: between any two writes, not only at barriers and marks.
    anywhere = list(range(lo + 1, hi + 1))
    share = a.cuts // len(a.seed_list) + 1
    jobs = [(c, v) for c in rng.sample(points, min(share * 2 // 3, len(points))) for v in (0,)]
    jobs += [(c, rng.choice([1, 2])) for c in rng.sample(anywhere, min(share, len(anywhere)))]
    jobs += [(c, 0) for c in rng.sample(anywhere, min(share // 3, len(anywhere)))]
    print(f"seed {seed}: {len(log)} log entries, {len(points)} barriers and marks, {len(jobs)} cuts", flush=True)
    results, t0 = [], time.time()
    with ThreadPoolExecutor(a.jobs) as pool:
        futures = [pool.submit(check_cut, a, w, rec, log, sectorsize, c, v, i, next(ports)) for i, (c, v) in enumerate(jobs)]
        for future in futures:
            r = future.result()
            if r is None:
                continue
            results.append(r)
            if "held" in r:
                print(f"HELD {r['tag']}: {r['held']}", flush=True)
            if "not_run" in r:
                print(f"NOT RUN {r['tag']}: {r['not_run']}", flush=True)
            if r["problems"]:
                print(f"RED {r['tag']} synced={r['synced']} group={r['group']}: " + " | ".join(r["problems"])[:600], flush=True)
    json.dump(results, open(a.out / f"results-{seed}.json", "w"), indent=1)
    ran = [r for r in results if "not_run" not in r]
    red = sum(1 for r in ran if r["problems"])
    print(f"seed {seed}: {len(ran)} images checked in {time.time() - t0:.0f}s, {red} red, {len(results) - len(ran)} NOT RUN; "
          f"{sum(1 for r in ran if r['resent'])} resent changes, {sum(r['unplaced'] for r in ran)} unplaced, "
          f"{sum(1 for r in ran if r['private'])} left a private name in the folder", flush=True)
    return len(ran), red, len(results) - len(ran)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--server", required=True)
    p.add_argument("--confined", required=True, metavar="PREPARE")
    p.add_argument("--port", type=int, default=27000)
    p.add_argument("--seeds", default="1,2,3")
    p.add_argument("--groups", type=int, default=60)
    p.add_argument("--cuts", type=int, default=300)
    p.add_argument("--jobs", type=int, default=8)
    p.add_argument("--record-only", action="store_true")
    a = p.parse_args()
    a.seed_list = [int(s) for s in a.seeds.split(",")]
    ephemeral = int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
    if a.port + PORTS >= ephemeral:
        sys.exit(f"ports {a.port}..{a.port + PORTS} reach the ephemeral range from {ephemeral}")
    if os.geteuid():
        sys.exit("run as root")
    os.umask(0o022)
    a.out.mkdir(parents=True, exist_ok=True)
    pc.PREPARE, pc.OWNERS = a.confined, True
    host = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
    pc.nfs4.HOST = nfs.server[0] = host
    (pc.CGROUP / "cgroup.subtree_control").write_text("+cpu +io +memory +pids")
    ports = itertools.cycle(range(a.port + 100, a.port + PORTS))
    images = red = not_run = 0
    for seed in a.seed_list:
        w = Path(a.work) / f"seed{seed}"
        record(a, seed, w)
        shutil.copy(w / "record.json", a.out / f"record-{seed}.json")
        subprocess.run(["zstd", "-q", "-f", "-T0", str(w / "log.img"), "-o", str(a.out / f"log-{seed}.img.zst")], check=False)
        if not a.record_only:
            n, bad, missed = cuts(a, seed, w, ports)
            images, red, not_run = images + n, red + bad, not_run + missed
    print(f"owner power cut: {images} images, {red} red, {not_run} NOT RUN", flush=True)
    sys.exit(1 if red or not_run or (not images and not a.record_only) else 0)


if __name__ == "__main__":
    main()
