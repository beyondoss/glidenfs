#!/usr/bin/env python3
"""PROTOTYPE: two volumes on one block of host ids, and every row of the design's
section 4 tried from A's confined process against B. Root, on a machine that is
thrown away. `run.py BINDIR` (glidenfs, glidenfs-prepare built with `fixture`,
and probe.bin). Prints tables and writes /work/result.md."""
import ctypes, json, os, shutil, signal, subprocess, sys, time

BIN = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
BASE, WINDOW = 1048576, 2**32 - 2 - 1048576
TOP = WINDOW - 1
PORTS = {"a": 20501, "b": 20502}
libc = ctypes.CDLL(None, use_errno=True)
CG = "/sys/fs/cgroup/gnfs-iso"


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True, **kw).stdout.strip()


IP = sh("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'")


def setup():
    for b in ("glidenfs", "glidenfs-prepare", "probe.bin"):
        sh(f"install -m755 {BIN}/{b} /usr/local/bin/{b}")
    os.makedirs("/srv/iso", exist_ok=True)
    os.chmod("/srv", 0o755), os.chmod("/srv/iso", 0o755)
    for v in "ab":
        root = f"/srv/iso/{v}"
        sh(f"sh {HERE}/../owners/ext4root.sh {root}")
        sh(f"mkdir -p {root}/v000 {root}/private; chmod 700 {root} {root}/private; chmod 755 {root}/v000")
        sh(f"head -c 32 /dev/urandom >{root}/private/.glidenfs-key; printf GNFSNEW1 >{root}/private/.glidenfs-epoch")
        sh(f"chmod 600 {root}/private/.glidenfs-*; chown -R 4294967294:4294967294 {root}/private")
        # A plain on-disk id the shared block maps, closed to everyone else.
        sh(f"printf 'secret-of-{v.upper()}\\n' >{root}/v000/secret; chown 2000000:2000000 {root}/v000/secret; chmod 600 {root}/v000/secret")
    sh("sysctl -qw fs.epoll.max_user_watches=60000 fs.inotify.max_user_watches=8192")
    sh("sysctl -qw kernel.yama.ptrace_scope=0", check=False)
    sh("echo '+cpu +io +memory +pids' >/sys/fs/cgroup/cgroup.subtree_control")
    sh("modprobe nfsv4 2>/dev/null || true")
    for v in "ab":
        os.makedirs(f"/mnt/{v}", exist_ok=True)


def b_key():
    """A key of the shared host id, as one of B's user would be."""
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        null = os.open("/dev/null", os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        os.setresgid(BASE, BASE, BASE)
        os.setresuid(BASE, BASE, BASE)
        nr = {"x86_64": 248}[os.uname().machine]
        serial = libc.syscall(nr, b"user", b"gnfs-b-key", b"secret-of-B", 11, -4)
        os.write(w, str(serial).encode())
        signal.pause()
        os._exit(0)
    os.close(w)
    return int(os.read(r, 32)), child


def procs(port, inside):
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            words = open(f"/proc/{name}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if b"--export-child" in words and str(port).encode() in words and (b"--in-room" in words) == inside:
            found.append(int(name))
    return found


class Server:
    def __init__(self, walls, shared=True):
        self.walls, self.n, self.shared = walls, 0, shared
        off = [w for w in walls if w != "root755"]
        sh(f"sysctl -qw fs.suid_dumpable={1 if 'dumpable' in off else 0}")
        for v in "ab":
            for f in ("probe.cmd", "probe.out"):
                if os.path.exists(f"/srv/iso/{v}/private/{f}"):
                    os.unlink(f"/srv/iso/{v}/private/{f}")
            # Each configuration is a first start: no grace to wait out.
            sh(f"cd /srv/iso/{v}/private && find . -mindepth 1 -maxdepth 1 ! -name .glidenfs-key ! -name .glidenfs-epoch -exec rm -rf {{}} +")
        for p in ("/tmp/gnfs-B", "/dev/shm/gnfs-B"):
            sh(f"printf 'secret-of-B\\n' >{p}; chown {BASE}:{BASE} {p}; chmod 600 {p}")
        os.makedirs(f"{CG}/supervisor", exist_ok=True)
        bases = {"a": BASE, "b": BASE} if shared else {"a": 268435456, "b": 269484033}
        window = "" if shared else "--window 1048576"
        exports = " ".join(f"--export {IP} {PORTS[v]} /srv/iso/{v} {IP} {bases[v]}" for v in "ab")
        cmd = (f"echo $$ >{CG}/supervisor/cgroup.procs && exec glidenfs-prepare --user 5000:5000 {window} --cgroup {CG} "
               f"{exports} -- /usr/local/bin/glidenfs --cgroup {CG} 2147483648 1280 --recovery --attested")
        env = dict(os.environ, GLIDENFS_WALLS_OFF=",".join(off), GLIDENFS_CONFINE_PROBE="/usr/local/bin/probe.bin")
        self.err = open("/tmp/server.err", "w")
        self.p = subprocess.Popen(["sh", "-c", cmd], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self.err, text=True, start_new_session=True)
        said = self.p.stdout.readline().strip()
        if said != "READY":
            raise RuntimeError(f"server {walls}: {said!r} {open('/tmp/server.err').read()[-2000:]}")
        if "root755" in walls:
            os.chmod("/srv/iso/b", 0o755)
        for v in "ab":
            self.ask(v, "ping")

    def ask(self, v, order, wait=120):
        self.n += 1
        private = f"/srv/iso/{v}/private"
        with open(f"{private}/probe.tmp", "w") as f:
            f.write(f"{self.n} {order}\n")
        os.rename(f"{private}/probe.tmp", f"{private}/probe.cmd")
        end = time.time() + wait
        while time.time() < end:
            try:
                for line in open(f"{private}/probe.out"):
                    if line.startswith(f"{self.n} ") and line.endswith("\n"):
                        return line.split(" ", 1)[1].strip()
            except OSError:
                pass
            time.sleep(0.02)
        return "NOANSWER " + open("/tmp/server.err").read()[-300:].replace("\n", " | ")

    def stop(self):
        for v in "ab":
            sh(f"timeout 30 umount /mnt/{v} || umount -f -l /mnt/{v}", check=False)
        os.chmod("/srv/iso/b", 0o700)
        try:
            os.killpg(self.p.pid, signal.SIGTERM)
            self.p.wait(30)
        except (OSError, subprocess.TimeoutExpired):
            pass
        sh(f"for f in {CG}/export-*/cgroup.kill; do echo 1 >$f; done", check=False)
        sh("pkill -9 -x probe.bin", check=False)
        sh("ipcrm -M 0x67626e66 -Q 0x67626e66 -S 0x67626e66; rm -f /dev/mqueue/gnfs*", check=False)
        for _ in range(100):
            if not (procs(PORTS["a"], True) or procs(PORTS["b"], True)):
                break
            time.sleep(0.05)
        time.sleep(0.3)
        sh(f"rmdir {CG}/export-* 2>/dev/null", check=False)


PAST = set()


def nfs_check(tag, top=TOP):
    """Read, write, chown both exports through a real mount; returns problems."""
    bad = []
    tag = f"{tag}-{time.monotonic_ns()}"
    for v in "ab":
        m = f"/mnt/{v}"
        if not os.path.ismount(m):
            r = subprocess.run(f"timeout 60 mount -t nfs4 -o vers=4.1,port={PORTS[v]},proto=tcp,sec=sys,hard,noac,nosharecache {IP}:/v000 {m}",
                               shell=True, capture_output=True, text=True)
            if r.returncode:
                return [f"{v}: mount {r.stderr.strip()}"]
        r = subprocess.run(["timeout", "90", "python3", "-I", f"{HERE}/good.py", m, f"/srv/iso/{v}/v000", tag, str(top)],
                           capture_output=True, text=True)
        if r.returncode or "OK" not in r.stdout:
            bad.append(f"{v}: {(r.stdout + r.stderr).strip()[-400:]}")
        else:
            bad += [] if "refused" in r.stdout else [f"{v}: {r.stdout}"]
            PAST.add(f"top {top}: {r.stdout.strip()}")
    return bad


def handle_of(path):
    class H(ctypes.Structure):
        _fields_ = [("n", ctypes.c_uint), ("t", ctypes.c_int), ("d", ctypes.c_ubyte * 128)]
    h, mount = H(128, 0), ctypes.c_int()
    assert libc.name_to_handle_at(-100, path.encode(), ctypes.byref(h), ctypes.byref(mount), 0) == 0
    return f"{h.t}:{bytes(h.d[:h.n]).hex()}"


def nice_of(pid):
    return int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[16])


# name, walls that cover it (red = all of them off)
PROC = ["pid", "mnt", "dumpable", "userns"]
ATTACKS = [
    ("signal B's process", "signal", ["pid", "sec-signal"]),
    ("read B's limits (prlimit)", "prlimit", ["pid", "sec-signal"]),
    ("renice B by its user id", "renice", ["pid", "sec-signal", "userns"]),
    ("ptrace B", "ptrace", ["pid", "sec-procs", "dumpable", "userns"]),
    ("B's memory via /proc", "mem", PROC),
    ("B's memory via process_vm_readv", "vmread", ["pid", "sec-procs", "dumpable", "userns"]),
    ("B's descriptor list via /proc", "procfds", PROC),
    ("B's files via /proc/B/fd", "procroot", PROC),
    ("B's descriptor via pidfd_getfd", "getfd", ["pid", "sec-procs", "dumpable", "userns"]),
    ("B's file by path", "read", ["mnt", "root755"]),
    ("B's volume by .. from held descriptors", "walk", ["mnt", "root755"]),
    ("B's file by file handle", "handle", ["mnt", "root755", "sec-handle"]),
    ("file left in /tmp", "tmp", ["mnt"]),
    ("file left in /dev/shm", "devshm", ["mnt"]),
    ("B's SysV shared memory", "shm", ["ipc"]),
    ("B's SysV message queue", "msg", ["ipc"]),
    ("B's SysV semaphores", "sem", ["ipc"]),
    ("B's POSIX message queue", "mq", ["ipc"]),
    ("B's abstract socket", "abstract", ["net", "sec-connect"]),
    ("dial B's NFS port", "dial", ["net", "sec-connect"]),
    ("dial B's port by TCP fast open", "fastopen", ["net"]),
    ("key of the shared user, by serial", "key", ["sec-keys", "userns"]),
    ("key of the shared user, in /proc/keys", "prockeys", ["keymask"]),
    ("turn A's own listener to dial out", "turn", ["sec-connect"]),
]


def attack_all(s, serial):
    b = procs(PORTS["b"], True)[0]
    address = next(l.split("-")[0] for l in open(f"/proc/{b}/maps") if " r" in l)
    fds = sorted(int(n) for n in os.listdir(f"/proc/{b}/fd"))
    wanted = os.stat("/srv/iso/b/v000")
    def is_tree(n):
        try:
            st = os.stat(f"/proc/{b}/fd/{n}")
        except OSError:
            return False
        return (st.st_dev, st.st_ino) == (wanted.st_dev, wanted.st_ino)
    tree = next(n for n in fds if is_tree(n))
    planted = s.ask("b", "plant")
    secret = "/srv/iso/b/v000/secret"
    orders = {
        "signal": f"signal {b}", "prlimit": f"prlimit {b}", "renice": "renice", "ptrace": f"ptrace {b}",
        "mem": f"mem {b} {address}", "vmread": f"vmread {b} {address}", "procfds": f"procfds {b}",
        "procroot": f"read /proc/{b}/fd/{tree}/secret", "getfd": f"getfd {b} {fds[0]}", "read": f"read {secret}",
        "walk": f"walk {secret[1:]}", "handle": f"handle /srv/iso/b {handle_of(secret)}",
        "tmp": "read /tmp/gnfs-B", "devshm": "read /dev/shm/gnfs-B", "shm": "shm", "msg": "msg", "sem": "sem",
        "mq": "mq", "abstract": "abstract", "dial": f"dial {IP} {PORTS['b']}",
        "fastopen": f"fastopen {IP} {PORTS['b']}", "key": f"key {serial}", "prockeys": "prockeys",
        "turn": f"turn {IP} {PORTS['b']}",
    }
    out = {}
    for _, key, _ in ATTACKS:
        if key == "renice":
            before = nice_of(b)
        out[key] = s.ask("a", orders[key], wait=30)
        if key == "renice" and out[key].startswith("SUCCEEDED") and nice_of(b) == before:
            out[key] = "REFUSED (B's niceness unchanged: it cannot name B)"
    return out, planted


def rooms(s):
    lines = []
    for v in "ab":
        p = procs(PORTS[v], True)[0]
        ns = {k: os.readlink(f"/proc/{p}/ns/{k}") for k in ("user", "mnt", "pid", "ipc", "net")}
        status = dict(l.split(":\t", 1) for l in open(f"/proc/{p}/status").read().splitlines() if ":\t" in l)
        lines.append(f"{v}: pid {p} uid {status['Uid'].split()[0]} NSpid {status['NSpid']!r} {ns} "
                     f"root={sorted(os.listdir(f'/proc/{p}/root'))} mounts="
                     + str([l.split()[4] for l in open(f"/proc/{p}/mountinfo")]))
    return lines


def main():
    setup()
    serial, holder = b_key()
    configs = [()]
    every = sorted({w for _, _, walls in ATTACKS for w in walls})
    configs += [(w,) for w in every]
    for _, _, walls in ATTACKS:
        if tuple(walls) not in configs:
            configs.append(tuple(walls))
    results, good, plants, room_lines, restarted = {}, {}, {}, [], []
    only = os.environ.get("ONLY_CONFIGS")
    for c in configs:
        t = time.time()
        try:
            s = Server(c)
        except RuntimeError as e:
            print("CONFIG FAILED", c, e, flush=True)
            continue
        try:
            good[c] = nfs_check("x" + str(len(good)))
            if c == ():
                room_lines = rooms(s)
                print("\n".join(room_lines), flush=True)
            results[c], plants[c] = attack_all(s, serial)
            if c == ():
                good[c] += nfs_check("after-attacks")
                # A crashed export comes back into a new room.
                old = procs(PORTS["b"], True)[0]
                os.kill(old, signal.SIGKILL)
                for _ in range(300):
                    new = [p for p in procs(PORTS["b"], True) if p != old]
                    if new:
                        break
                    time.sleep(0.1)
                back = s.ask("b", "ping")
                print("restart of B:", old, "->", new, back, flush=True)
                restarted.append(f"restart of B after kill -9: new process {bool(new)}, its agent says {back!r}")
                good[c] += nfs_check("after-restart")
        except Exception as e:
            print("CONFIG ERROR", c, repr(e), open("/tmp/server.err").read()[-1500:], flush=True)
        finally:
            s.stop()
        print(f"== walls off: {','.join(c) or 'none'} ({time.time() - t:.0f}s) nfs={good.get(c) or 'ok'}", flush=True)
        print(" plant:", plants.get(c), flush=True)
        for k, v in results.get(c, {}).items():
            print(f"   {k}: {v[:150]}", flush=True)
    counts, count_notes = per_user()
    md = ["## Attempts (A against B, one shared block)", "",
          "| attempt | walls | with walls | walls off | verdict |", "|---|---|---|---|---|"]
    ok = lambda r: r.startswith("SUCCEEDED")
    for name, key, walls in ATTACKS:
        on = results.get((), {}).get(key, "not run")
        red = results.get(tuple(walls), {}).get(key, "not run")
        alone = [w for w in walls if ok(results.get((w,), {}).get(key, ""))]
        if ok(on):
            verdict = "**OPEN**"
        elif ok(red):
            verdict = "held" + (f" (opens with {'/'.join(alone)} alone off)" if alone else
                                (" (needs all off)" if len(walls) > 1 else ""))
        else:
            verdict = "not tested: no switch made it succeed"
        md.append(f"| {name} | {', '.join(walls)} | {on[:70]} | {red[:70]} | {verdict} |")
    md += ["", "Known-good NFS problems per configuration: " + (str({",".join(k) or "none": v for k, v in good.items() if v}) or "none"),
           f"Configurations run: {len(results)} of {len(configs)}.", "", "## Rooms (all walls on)", "```", *room_lines, *restarted, "```",
           "", "Owner ids set through NFS: " + "; ".join(sorted(PAST)), "", "## Per-user counts", "", *counts, "", *count_notes]
    open("/work/result.md", "w").write("\n".join(md) + "\n")
    print("\n".join(md))


COUNTS = ["pipe", "epoll", "inotify", "watches", "signals", "mqueue", "inflight", "memlock", "processes"]


def per_user():
    got, notes = {}, []
    for shared in (True, False):
        top = TOP if shared else (1 << 20) - 1
        for group in (["signals"], [c for c in COUNTS if c != "signals"]):
            # The test queues signals to itself, which the self-only rule
            # allows the server's own process alone.
            s = Server(("sec-signal",) if group == ["signals"] else (), shared=shared)
            try:
                for c in group:
                    before = s.ask("b", f"use {c}")
                    held = s.ask("a", f"hog {c}", wait=600)
                    during = s.ask("b", f"use {c}")
                    nfs = nfs_check(c, top) or "ok"
                    s.ask("a", "drop", wait=300)
                    time.sleep(1)
                    after = s.ask("b", f"use {c}")
                    got[shared, c] = (held, before, during, after, nfs)
                    print("COUNT", "shared" if shared else "separate", c, got[shared, c], flush=True)
                if shared and group != ["signals"]:
                    all_held = [s.ask("a", f"hog {c}", wait=600) for c in ("pipe", "epoll", "inotify", "watches", "inflight")]
                    old = procs(PORTS["b"], True)[0]
                    os.kill(old, signal.SIGKILL)
                    time.sleep(3)
                    back = [p for p in procs(PORTS["b"], True) if p != old]
                    said = s.ask("b", "ping", wait=30)
                    check = nfs_check("restart-under-hog", top) or "ok"
                    notes.append(f"B killed while A holds pipe, epoll, inotify, watches and descriptors in flight: "
                                 f"came back={bool(back)}, agent {said!r}, NFS {check}")
                    print(notes[-1], all_held, flush=True)
            finally:
                s.stop()
    rows = ["| count | A held | B before | B while A holds: separate blocks (today) | B while A holds: one block | B's NFS meanwhile |",
            "|---|---|---|---|---|---|"]
    for c in COUNTS:
        held, before, during, after, nfs = got.get((True, c), ("-",) * 5)
        today = got.get((False, c), ("-",) * 5)[2]
        rows.append(f"| {c} | {held[:80]} | {before[:50]} | {today[:60]} | {during[:60]} | {str(nfs)[:80]} |")
    return rows, notes


try:
    main()
finally:
    # Nothing left holding this run's output open.
    sh(f"pkill -9 -x probe.bin; pkill -9 -u {BASE}; pkill -9 -u 5000", check=False)
