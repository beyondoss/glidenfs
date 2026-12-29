"""`powercut.py --staged TESTBIN`: a power cut inside a create that is staged under a private name.

Each case serves a fresh volume on a dm-log-writes device, holds one create at the `created` fault
(the object is made under its private name, nothing is renamed), commits the file system, and ends
the log. At every flush boundary and mark of that log the disk is rebuilt, mounted and served again:
no private name may be left. A case in which no image held one before the start shows nothing and
fails. The owner's CREATE has no wire client here, so TESTBIN (the crate's `fixture` library tests)
applies it in a process of its own.
"""
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import dmlog
import nfs4
import powercut
from powercut import DM, EXPORT, UID, out, sh

PREFIX, KEPT = ".glidenfs-new-", ".glidenfs-new-kept"
APPLY = "volume::staged::tests::killed_apply"
ATTR_MODE, ATTR_OWNER = 33, 36


def owned(mode):
    """fattr4 with a mode and the caller as owner: an owner asked makes the create a staged one."""
    values = nfs4.Out().w(mode).opaque(str(UID).encode())
    words = nfs4.bitmap(ATTR_MODE, ATTR_OWNER)
    return nfs4.Out().w(len(words), *words).opaque(bytes(values.b))


def over_the_wire(kind):
    create = nfs4.Out()
    if kind == "fifo":
        create.w(nfs4.OP["CREATE"], nfs4.NF4FIFO).opaque(b"made").fixed(nfs4.fattr(mode=0o600).b)
    elif kind == "folder":
        create.w(nfs4.OP["CREATE"], nfs4.NF4DIR).opaque(b"made").fixed(owned(0o700).b)
    else:
        create.w(nfs4.OP["CREATE"], nfs4.NF4LNK).opaque(b"target").opaque(b"made").fixed(owned(0o777).b)
    return create


CASES = [("client", kind) for kind in ("fifo", "folder", "symlink")] + \
        [("owner", kind) for kind in ("folder", "symlink", "fifo", "socket")]


def private_names(mnt):
    return [os.path.join(at, n) for at, dirs, files in os.walk(mnt) for n in dirs + files
            if n.startswith(PREFIX) and n != KEPT]


def record(a, w, who, kind, port):
    """The log of one create held at `created`; the file system is committed while it is held."""
    powercut.make_base(w / "base.img")
    shutil.copy(w / "base.img", w / "data.img")
    sh("truncate", "-s", "512M", w / "log.img")
    ld, ll = out("losetup", "--find", "--show", w / "data.img"), out("losetup", "--find", "--show", w / "log.img")
    mnt, held = w / "mnt", w / "held"
    mnt.mkdir()
    held.mkdir()
    held.chmod(0o777)
    plan = f"created=stall:{held / 'at'}"
    server = process = None
    refused = []
    try:
        sh("modprobe", "dm-log-writes")
        sh("dmsetup", "create", DM, "--table", f"0 {out('blockdev', '--getsz', ld)} log-writes {ld} {ll}")
        sh("mount", f"/dev/mapper/{DM}", mnt)
        mark = lambda name: (sh("sync", "-f", mnt), sh("dmsetup", "message", DM, "0", "mark", name))  # noqa: E731
        if who == "client":
            os.environ["GLIDENFS_FAULT"] = plan
            try:
                server = powercut.Server(a.server, mnt, port, w / "server.log")
            finally:
                del os.environ["GLIDENFS_FAULT"]
            c = nfs4.Client(port, 1)
            c.setup()
            mark("start")

            def send():
                try:
                    c.run(c._root(EXPORT) + [over_the_wire(kind)])
                    refused.append("answered")
                except nfs4.NfsError as e:
                    refused.append(str(e))
                except OSError:  # the server was killed
                    pass

            threading.Thread(target=send, daemon=True).start()
        else:
            mark("start")
            env = dict(os.environ, GNFS_STAGED_OWNER_ROOT=str(mnt), GNFS_STAGED_OWNER_KIND=kind, GLIDENFS_FAULT=plan)
            process = subprocess.Popen(["setpriv", f"--reuid={UID}", f"--regid={UID}", "--clear-groups", a.staged,
                                        "--exact", APPLY, "--test-threads=1", "--nocapture"],
                                       env=env, stdin=subprocess.DEVNULL, stdout=open(w / "server.log", "ab"),
                                       stderr=subprocess.STDOUT)
        end = time.monotonic() + 60
        while not (held / "at").exists():
            if refused or (process and process.poll() is not None) or time.monotonic() > end:
                raise RuntimeError(f"{who} {kind}: the create never reached the fault {refused}: "
                                   + (w / "server.log").read_text(errors="replace")[-400:])
            time.sleep(0.02)
        mark("end")
    finally:
        if process:
            process.send_signal(signal.SIGKILL)
            process.wait()
        if server:
            server.proc.kill()
            server.proc.wait()
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["dmsetup", "remove", DM], check=False)
        subprocess.run(["losetup", "-d", ld], check=False)
        subprocess.run(["losetup", "-d", ll], check=False)


def cut(a, w, entries, sectorsize, point, port):
    res = dict(cut=point, problems=[], before=[])
    d = w / f"cut{point}"
    d.mkdir()
    img, mnt = d / "cut.img", d / "mnt"
    mnt.mkdir()
    shutil.copy(w / "base.img", img)
    with open(w / "log.img", "rb") as lf, open(img, "r+b") as im:
        dmlog.apply(im, lf, entries[:point], sectorsize)
    loop = out("losetup", "--find", "--show", img)
    mounted = False
    try:
        sh("mount", loop, mnt)
        mounted = True
        res["before"] = private_names(mnt)
        powercut.Server(a.server, mnt, port, d / "server.log").stop()
        left = private_names(mnt)
        if left:
            said = (d / "server.log").read_text(errors="replace")[-200:]
            res["problems"].append(f"private name left after the start: {left} {said}")
    except Exception as e:  # a harness or server fault is a failure, never a pass
        res["problems"].append(f"{type(e).__name__}: {e}"[:300])
    finally:
        if mounted:
            subprocess.run(["umount", str(mnt)], check=False)
            powercut.check_unmounted(res, loop)
        subprocess.run(["losetup", "-d", loop], check=False)
        shutil.rmtree(d, ignore_errors=True)
    return res


def run(a):
    # A start reopens a recorded folder by handle: CAP_DAC_READ_SEARCH, from the
    # capabilities of the server and of the test binary that applies.
    powercut.BY_HANDLE = True
    for binary in (a.server, a.staged):
        powercut.sh("setcap", "cap_dac_read_search=p", binary)
    top = Path(a.work)
    shutil.rmtree(top, ignore_errors=True)
    images = red = empty = 0
    for n, (who, kind) in enumerate(CASES):
        w = top / f"{who}-{kind}"
        w.mkdir(parents=True)
        port = a.port + n * 100
        record(a, w, who, kind, port)
        entries, sectorsize = dmlog.parse(w / "log.img")
        marks = {e.name: e.index for e in entries if e.is_mark}
        points = [e.index + 1 for e in entries[marks["start"]:marks["end"] + 1] if e.barrier or e.is_mark]
        with ThreadPoolExecutor(a.jobs) as ex:
            results = list(ex.map(lambda p: cut(a, w, entries, sectorsize, p[1], port + 1 + p[0]), enumerate(points)))
        had = sum(1 for r in results if r["before"])
        for r in results:
            if "not_run" in r:
                r["problems"].append(r["not_run"])
            if r["problems"]:
                red += 1
                print(f"RED {who} {kind} c{r['cut']}: " + " | ".join(r["problems"])[:400], flush=True)
        images += len(results)
        empty += not had
        print(f"{who} {kind}: {len(results)} cut points, {had} held a private name before the start, "
              f"{sum(1 for r in results if r['problems'])} red" + ("" if had else "; SHOWS NOTHING"), flush=True)
    print(f"{images} jobs: {len(CASES)} creates, {red} red images, {empty} creates with no private name in any image")
    return 1 if red else 2 if empty else 0
