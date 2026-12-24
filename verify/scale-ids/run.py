#!/usr/bin/env python3
"""PROTOTYPE (proto/scale-ids): how many volumes one server holds. Root, on a
machine that is thrown away. `run.py HEAD_BINDIR BASE_BINDIR SIZES`, SIZES
like `256,1000,4000`. The first 16 volumes are the busy ones."""
import json, os, random, re, resource, select, signal, socket, struct, subprocess, sys, time, traceback
from concurrent.futures import ThreadPoolExecutor

HEAD, BASEBIN = sys.argv[1], sys.argv[2]
SIZES = [int(x) for x in sys.argv[3].split(",")]
BUSY = 16
ADDS = 30
PROBES = 30
RUNTIME = 30
CG = "/sys/fs/cgroup/gnfs"
SHARED = 1048576
SHARED_WINDOW = 2**32 - 2 - SHARED
PORT0, SPARE_PORT = 20000, 30000
OUT = "/work/scale"
T0 = time.time()


def say(*a):
    print(f"[{time.time() - T0:6.0f}s]", *a, flush=True)


def sh(c, check=True, timeout=1200):
    r = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{c}: {r.returncode} {r.stderr[-600:]}")
    return r.stdout.strip()


def read(p):
    with open(p) as f:
        return f.read()


IP = sh("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'")


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(p * len(v)))] if v else float("nan")


# ---------------------------------------------------------------- volumes

def vdir(i):
    return f"/srv/scale/{i}"


def make_image(i):
    size = "256M" if isinstance(i, int) and i < BUSY else "16M"
    sh(f"truncate -s {size} /srv/img/{i}.img && mkfs.ext4 -q -F -E lazy_itable_init=0,nodiscard /srv/img/{i}.img")


def mount_volume(i):
    root = vdir(i)
    os.makedirs(root, exist_ok=True)
    sh(f"mount -o loop /srv/img/{i}.img {root}")
    os.rmdir(f"{root}/lost+found")
    for d, mode in (("", 0o700), ("v000", 0o755), ("private", 0o700)):
        if d:
            os.mkdir(f"{root}/{d}")
        os.chmod(f"{root}/{d}", mode)
    for name, data in ((".glidenfs-key", os.urandom(32)), (".glidenfs-epoch", b"GNFSNEW1")):
        with open(f"{root}/private/{name}", "wb") as f:
            f.write(data)
        os.chmod(f"{root}/private/{name}", 0o600)
        os.chown(f"{root}/private/{name}", 4294967294, 4294967294)
    os.chown(f"{root}/private", 4294967294, 4294967294)


HAVE = 0


def volumes(upto):
    global HAVE
    if upto <= HAVE:
        return
    t = time.time()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(make_image, range(HAVE, upto)))
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(mount_volume, range(HAVE, upto)))
    say(f"volumes: {upto - HAVE} made and mounted in {time.time() - t:.0f} s (total {upto})")
    HAVE = upto


# ---------------------------------------------------------------- memory

MEMKEYS = ["MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "AnonPages", "Shmem", "Slab",
           "SReclaimable", "SUnreclaim", "KernelStack", "PageTables", "Percpu", "VmallocUsed", "SecPageTables"]


def meminfo():
    d = dict(re.findall(r"^(\w+):\s+(\d+)", read("/proc/meminfo"), re.M))
    return {k: int(d.get(k, 0)) for k in MEMKEYS}  # KiB


def slabs():
    out = {}
    for line in read("/proc/slabinfo").splitlines()[2:]:
        f = line.split()
        # name active num objsize objperslab pagesperslab
        out[f[0]] = int(f[14]) * int(f[5]) * 4  # num_slabs * pages * 4 KiB
    return out


def settle():
    sh("sync")
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")
    time.sleep(8)


def snap():
    settle()
    return {"mem": meminfo(), "slab": slabs()}


def used(m):
    return m["MemTotal"] - m["MemAvailable"]


def unreclaimable(m):
    """Everything that cannot be given back: what is not free, less the page cache."""
    return m["MemTotal"] - m["MemFree"] - m["Buffers"] - m["Cached"] - m["SReclaimable"] + m["Shmem"]


def diff(tag, a, b, per):
    am, bm = a["mem"], b["mem"]
    rows = {"used (total-available)": used(bm) - used(am), "not free, less cache": unreclaimable(bm) - unreclaimable(am)}
    for k in ["AnonPages", "PageTables", "KernelStack", "SUnreclaim", "SReclaimable", "Percpu", "VmallocUsed", "Cached", "Buffers", "Shmem"]:
        rows[k] = bm[k] - am[k]
    say(f"MEM {tag} (N={per}): " + "; ".join(f"{k} {v / 1024:.1f} MiB ({v / per:.1f} KiB/vol)" for k, v in rows.items()))
    slab = sorted(((b["slab"].get(k, 0) - a["slab"].get(k, 0), k) for k in b["slab"]), reverse=True)[:14]
    say(f"SLAB {tag} top growth KiB/vol: " + ", ".join(f"{k} {v / per:.1f}" for v, k in slab if v > 0))


def pids():
    out = []
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            exe = os.readlink(f"/proc/{p}/exe")
            if "glidenfs" not in exe:
                continue
            words = read(f"/proc/{p}/cmdline").split("\0")
        except OSError:
            continue
        if "--open" in words:
            kind = "open helper"
        elif "--handed-over" in words:
            kind = "supervisor"
        elif "--in-room" in words:
            kind = "export (in room)"
        elif "--export-child" in words:
            kind = "export-child (outer)"
        else:
            kind = "other " + " ".join(words[:3])
        out.append((int(p), kind))
    return out


def processes(per):
    groups = {}
    for p, kind in pids():
        try:
            roll = dict(re.findall(r"^(\w+):\s+(\d+) kB", read(f"/proc/{p}/smaps_rollup"), re.M))
            status = dict(re.findall(r"^(\w+):\s+(\d+)", read(f"/proc/{p}/status"), re.M))
            fds = len(os.listdir(f"/proc/{p}/fd"))
        except OSError:
            continue
        g = groups.setdefault(kind, {"n": 0, "pids": [], "Rss": 0, "Pss": 0, "private": 0, "shared": 0, "pte": 0, "threads": 0, "fds": 0, "vol_ctx": 0})
        g["n"] += 1
        g["pids"].append(p)
        g["Rss"] += int(roll.get("Rss", 0))
        g["Pss"] += int(roll.get("Pss", 0))
        g["private"] += int(roll.get("Private_Clean", 0)) + int(roll.get("Private_Dirty", 0))
        g["shared"] += int(roll.get("Shared_Clean", 0)) + int(roll.get("Shared_Dirty", 0))
        g["pte"] += int(status.get("VmPTE", 0))
        g["threads"] += int(status.get("Threads", 0))
        g["fds"] += fds
    total = {k: sum(g[k] for g in groups.values()) for k in ["n", "Rss", "Pss", "private", "shared", "pte", "threads", "fds"]}
    for kind, g in sorted(groups.items()):
        n = g["n"]
        say(f"PROC {kind}: n={n} each: rss {g['Rss'] / n:.0f} pss {g['Pss'] / n:.0f} private {g['private'] / n:.0f} shared {g['shared'] / n:.0f} pte {g['pte'] / n:.0f} KiB;"
            f" threads {g['threads'] / n:.1f} fds {g['fds'] / n:.1f} | totals: private {g['private'] / 1024:.1f} MiB pss {g['Pss'] / 1024:.1f} MiB pte {g['pte'] / 1024:.1f} MiB")
    say(f"PROC TOTAL (N={per}): processes {total['n']} threads {total['threads']} fds {total['fds']} private {total['private'] / 1024:.1f} MiB ({total['private'] / per:.1f} KiB/vol)"
        f" pss {total['Pss'] / 1024:.1f} MiB ({total['Pss'] / per:.1f}/vol) page tables {total['pte'] / 1024:.1f} MiB ({total['pte'] / per:.1f}/vol)")
    for kind, g in sorted(groups.items()):
        areas = {}
        sample = g["pids"][:20]
        for p in sample:
            key = None
            try:
                text = read(f"/proc/{p}/smaps")
            except OSError:
                continue
            for line in text.splitlines():
                f = line.split()
                if not f:
                    continue
                if "-" in f[0] and not f[0].endswith(":"):
                    lo, hi = (int(x, 16) for x in f[0].split("-"))
                    path = f[5] if len(f) > 5 else ""
                    if path.startswith("/"):
                        key = "program" if "glidenfs" in path or "exe" in path else "libraries"
                    elif path:
                        key = path
                    else:
                        key = "anon 2 MiB areas (thread stacks)" if 1900 <= (hi - lo) // 1024 <= 2100 else "anon other"
                elif f[0] in ("Private_Dirty:", "Private_Clean:"):
                    areas[key] = areas.get(key, 0) + int(f[1])
        if sample:
            say(f"AREAS {kind} private KiB per process: " + ", ".join(f"{k} {v / len(sample):.0f}" for k, v in sorted(areas.items(), key=lambda x: -x[1])))


def cgstat():
    d = dict(line.split() for line in read(f"{CG}/memory.stat").splitlines())
    keys = ["anon", "file", "kernel", "kernel_stack", "pagetables", "percpu", "sock", "slab", "slab_reclaimable", "slab_unreclaimable", "vmalloc"]
    return {k: int(d.get(k, 0)) for k in keys}


def cpu():
    lines = read("/proc/stat").splitlines()
    f = [int(x) for x in lines[0].split()[1:9]]
    ctxt = int(next(l for l in lines if l.startswith("ctxt")).split()[1])
    return (sum(f) - f[3] - f[4]) / 100, ctxt


def cgcpu():
    return int(dict(l.split() for l in read(f"{CG}/cpu.stat").splitlines())["usage_usec"]) / 1e6


def cpu_window(seconds, ours):
    b, c = cpu()
    u = cgcpu() if ours else 0
    t = time.time()
    time.sleep(seconds)
    w = time.time() - t
    b2, c2 = cpu()
    u2 = cgcpu() if ours else 0
    return (b2 - b) / w, (u2 - u) / w, (c2 - c) / w


# ---------------------------------------------------------------- server

class Server:
    def __init__(self, n, base_build, tag):
        self.n, self.base, self.tag, self.buf, self.ends = n, base_build, tag, b"", []
        bins = BASEBIN if base_build else HEAD
        for b in ("glidenfs", "glidenfs-prepare"):
            sh(f"install -m755 {bins}/{b} /usr/local/bin/{b}")

    def export(self, i, spare=False):
        port = SPARE_PORT if spare else PORT0 + i
        slot = self.n + 2 if spare else i
        base = 268435456 + slot * 1048577 if self.base else SHARED
        if self.base and base + 1048577 >= 2**32:
            raise RuntimeError("no id block left")
        return ["--export", IP, str(port), vdir("spare" if spare else i), IP, str(base), "--any-port"]

    def prepare(self):
        head = ["/usr/local/bin/glidenfs-prepare", "--user", "5000:5000"]
        if self.base:
            head += ["--window", "1048576"]
        return head + ["--cgroup", CG]

    def start(self):
        os.makedirs(f"{CG}/supervisor", exist_ok=True)
        cmd = self.prepare()
        for i in range(self.n):
            cmd += self.export(i)
        cmd += ["--", "/usr/local/bin/glidenfs", "--cgroup", CG, str(1 << 30), "1280", "--launcher", str(self.n + 4), "--recovery", "--attested"]
        self.sock, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.err = open(f"{OUT}/{self.tag}.err", "a")

        def join():
            with open(f"{CG}/supervisor/cgroup.procs", "w") as f:
                f.write("0")

        self.t0 = time.time()
        self.p = subprocess.Popen(cmd, stdin=theirs, stdout=theirs, stderr=self.err, preexec_fn=join, start_new_session=True)
        theirs.close()
        ready = 0
        while True:
            line = self.line(1800)
            if line == "READY":
                break
            if line is None or not line.startswith("READY "):
                raise RuntimeError(f"start: {line!r} after {ready} READY; rc {self.p.poll()}; {self.tail()}")
            ready += 1
        took = time.time() - self.t0
        if ready != self.n:
            raise RuntimeError(f"start: {ready} of {self.n} exports ready; {self.tail()}")
        return took

    def tail(self):
        return read(f"{OUT}/{self.tag}.err")[-2000:]

    def line(self, timeout=120):
        end = time.time() + timeout
        while True:
            while b"\n" not in self.buf:
                if not select.select([self.sock], [], [], max(0, end - time.time()))[0]:
                    return None
                got = self.sock.recv(65536)
                if not got:
                    return None
                self.buf += got
            line, self.buf = self.buf.split(b"\n", 1)
            line = line.decode()
            if not line.startswith(("BUSY ", "IDLE ")):
                return line

    def add_cycle(self):
        add = self.prepare() + ["--add"] + self.export(0, spare=True)
        t = time.time()
        p = subprocess.run(add, stdin=self.sock.fileno(), capture_output=True, text=True, timeout=120)
        sent = time.time() - t
        if p.returncode:
            raise RuntimeError(f"add: {p.stderr[-600:]}")
        got = self.line()
        took = time.time() - t
        if got != f"READY {IP} {SPARE_PORT}":
            raise RuntimeError(f"add: {got!r} {self.tail()}")
        self.sock.sendall(f"STOP {IP} {SPARE_PORT}\n".encode())
        got = self.line()
        if not got or not got.startswith("STOPPED "):
            raise RuntimeError(f"stop: {got!r} {self.tail()}")
        return took * 1000, sent * 1000

    def stop(self):
        t = time.time()
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        while self.p.poll() is None:
            # Its lines must be taken, or it blocks on the socket.
            if select.select([self.sock], [], [], 0.05)[0]:
                self.sock.recv(65536)
            if time.time() - t > 600:
                say("stop: not ended after 600 s, killing the unit")
                sh(f"echo 1 >{CG}/cgroup.kill", check=False)
                self.p.wait(60)
        rc = self.p.returncode
        while "populated 1" in read(f"{CG}/cgroup.events"):
            if time.time() - t > 700:
                sh(f"echo 1 >{CG}/cgroup.kill", check=False)
            time.sleep(0.05)
        self.sock.close()
        return time.time() - t, rc

    def clear_cgroups(self):
        for name in os.listdir(CG):
            d = f"{CG}/{name}"
            if os.path.isdir(d):
                try:
                    os.rmdir(d)
                except OSError as e:
                    say(f"rmdir {name}: {e}")
                    break


def null_call(port, timeout=30):
    """A new connection and one NFSv4 NULL; the answer's time in ms."""
    t = time.time()
    with socket.create_connection((IP, port), timeout) as s:
        body = struct.pack(">10I", 7, 0, 2, 100003, 4, 0, 0, 0, 0, 0)
        s.sendall(struct.pack(">I", 0x80000000 | len(body)) + body)
        got = b""
        while len(got) < 12:
            more = s.recv(64)
            if not more:
                raise RuntimeError(f"port {port}: closed")
            got += more
    return (time.time() - t) * 1000


def sweep(n):
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda i: null_call(PORT0 + i, 120), range(n)))


def mount_nfs(i, where):
    os.makedirs(where, exist_ok=True)
    t = time.time()
    sh(f"mount -t nfs4 -o vers=4.1,port={PORT0 + i},proto=tcp,sec=sys,hard,nosharecache,noresvport {IP}:/v000 {where}", timeout=200)
    os.stat(where)
    os.listdir(where)
    return (time.time() - t) * 1000


def umount(where):
    sh(f"umount {where}", check=False, timeout=60)


def probe(volumes_, label):
    nulls, mounts = [], []
    for i in volumes_:
        try:
            nulls.append(null_call(PORT0 + i))
            mounts.append(mount_nfs(i, f"/mnt/probe"))
            umount("/mnt/probe")
        except Exception as e:  # noqa: a failure is a result
            say(f"probe {label} volume {i}: {e}")
    say(f"PROBE {label}: n={len(nulls)} new connection+NULL p50 {pct(nulls, .5):.2f} p95 {pct(nulls, .95):.2f} ms; mount+stat+list p50 {pct(mounts, .5):.1f} p95 {pct(mounts, .95):.1f} ms")


CREATOR = r"""
import os,sys,time
d,secs=sys.argv[1],float(sys.argv[2]); os.makedirs(d,exist_ok=True)
lat=[]; n=0; end=time.time()+secs; data=b'x'*512
while time.time()<end:
    p=f'{d}/f{n%200}'
    try: os.unlink(p)
    except FileNotFoundError: pass
    t=time.monotonic()
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,data); os.close(fd)
    lat.append((time.monotonic()-t)*1000); n+=1
lat.sort(); print(n, lat[len(lat)//2], lat[int(len(lat)*.95)])
"""


def busy_run(label, during=None):
    mounts = [f"/mnt/b{i}" for i in range(BUSY)]
    for i, m in enumerate(mounts):
        mount_nfs(i, m)
    job = ["[global]", "ioengine=psync", "direct=1", "rw=randwrite", "bs=4k", "size=32M", "time_based=1", f"runtime={RUNTIME}"]
    for i, m in enumerate(mounts):
        job += [f"[w{i}]", f"directory={m}", "filename=fio.dat"]
    with open(f"{OUT}/busy.fio", "w") as f:
        f.write("\n".join(job) + "\n")
    # Lay the files out first, so that the window measures writes alone.
    sh(f"fio --create_only=1 {OUT}/busy.fio", timeout=300)
    b, c = cpu()
    t = time.time()
    fio = subprocess.Popen(["fio", "--output-format=json", f"--output={OUT}/fio-{label}.json", f"{OUT}/busy.fio"], stdout=subprocess.DEVNULL)
    creators = [subprocess.Popen(["python3", "-I", "-c", CREATOR, f"{m}/small", str(RUNTIME)], stdout=subprocess.PIPE, text=True) for m in mounts]
    if during:
        time.sleep(6)
        during()
    fio.wait(300)
    creates = [p.communicate(timeout=300)[0].split() for p in creators]
    b2, c2 = cpu()
    wall = time.time() - t
    jobs = json.loads(re.search(r"\{.*\}", read(f"{OUT}/fio-{label}.json"), re.S).group(0))["jobs"]
    iops = [j["write"]["iops"] for j in jobs]
    p95 = [j["write"]["clat_ns"]["percentile"]["95.000000"] / 1e6 for j in jobs]
    p50 = [j["write"]["clat_ns"]["percentile"]["50.000000"] / 1e6 for j in jobs]
    n = [int(x[0]) for x in creates if x]
    say(f"BUSY {label}: 4k randwrite total {sum(iops):.0f} IOPS (per volume {min(iops):.0f}..{max(iops):.0f}), p50 median {pct(p50, .5):.2f} ms, p95 median {pct(p95, .5):.2f} worst {max(p95):.2f} ms;"
        f" small files total {sum(n) / RUNTIME:.0f} creates/s, p50 median {pct([float(x[1]) for x in creates if x], .5):.2f} ms p95 median {pct([float(x[2]) for x in creates if x], .5):.2f}"
        f" worst {max(float(x[2]) for x in creates if x):.2f} ms; machine CPU {(b2 - b) / wall:.2f} cores (client, server and kernel together)")
    for m in mounts:
        umount(m)


# ---------------------------------------------------------------- per-user counts

COUNTS = ('tracepoint:syscalls:sys_enter_write,tracepoint:syscalls:sys_enter_sendmsg { $u = curtask->cred->user; $id = $u->uid.val;'
          ' if ($id >= 5000) { @pipe_pages[$id] = max($u->pipe_bufs.counter); @fds_in_flight[$id] = max($u->unix_inflight);'
          ' @epoll_watches[$id] = max($u->epoll_watches.count); } }')


class Counts:
    def __init__(self, tag):
        self.path = f"{OUT}/counts-{tag}.txt"
        self.p = subprocess.Popen(["bpftrace", "-q", "-e", COUNTS], stdout=open(self.path, "w"), stderr=subprocess.STDOUT)
        time.sleep(4)

    def done(self, tag, shared_build):
        self.p.send_signal(signal.SIGINT)
        try:
            self.p.wait(60)
        except subprocess.TimeoutExpired:
            self.p.kill()
        text = read(self.path)
        found = re.findall(r"@(\w+)\[(\d+)\]: (-?\d+)", text)
        if not found:
            say(f"COUNTS {tag}: none read: {text[-400:]}")
            return
        for name in ("pipe_pages", "epoll_watches", "fds_in_flight"):
            rows = {int(u): int(v) for k, u, v in found if k == name}
            say(f"COUNTS {tag}: {name}: highest seen, shared export uid {rows.get(SHARED, 0) if shared_build else 'n/a'}, supervisor/helper uid 5000 {rows.get(5000, 0)},"
                f" most of any one uid {max(rows.values(), default=0)}")


# ---------------------------------------------------------------- phases

def phase(n, base_build):
    tag = f"{'base' if base_build else 'head'}-{n}"
    say(f"===== {tag} =====")
    counts = Counts(tag)
    had, pre = HAVE, snap()
    volumes(max(n, BUSY))
    before = snap()
    if HAVE > had:
        diff(f"{tag} mounted file systems (ext4+loop), this step", pre, before, HAVE - had)
    if ZERO:
        diff(f"{tag} mounted file systems (ext4+loop), against none", ZERO, before, HAVE)
    quiet = cpu_window(10, False)
    say(f"CPU {tag} without server: machine {quiet[0]:.3f} cores, {quiet[2]:.0f} switches/s")
    s = Server(n, base_build, tag)
    try:
        took = s.start()
        say(f"START {tag}: all {n} READY in {took:.1f} s")
        t = time.time()
        sweep(n)
        say(f"START {tag}: every volume answered NULL by {time.time() - s.t0:.1f} s (sweep {time.time() - t:.1f} s)")
        time.sleep(20)
        up = snap()
        diff(f"{tag} server", before, up, n)
        say(f"CGROUP {tag}: " + "; ".join(f"{k} {v / 1048576:.1f} MiB ({v / 1024 / n:.1f} KiB/vol)" for k, v in cgstat().items()))
        w = cpu_window(60, True)
        say(f"CPU {tag} idle 60 s: machine {w[0]:.3f} cores (without server {quiet[0]:.3f}), server's cgroup {w[1]:.3f} cores, {w[2]:.0f} switches/s")
        processes(n)
        say(f"SYSTEM {tag}: open files {read('/proc/sys/fs/file-nr').split()[0]}, tasks on machine {read('/proc/loadavg').split()[3].split('/')[1]}")
        adds, sends = [], []
        for k in range(ADDS):
            a, b = s.add_cycle()
            adds.append(a)
            sends.append(b)
        say(f"ADD {tag}: ADD->READY n={ADDS} p50 {pct(adds, .5):.1f} p95 {pct(adds, .95):.1f} ms (of which glidenfs-prepare p50 {pct(sends, .5):.1f} p95 {pct(sends, .95):.1f} ms)")
        if base_build:
            return
        idle = list(range(BUSY, n))
        random.seed(n)
        random.shuffle(idle)
        if len(idle) >= 2 * PROBES:
            probe(idle[:PROBES], f"{tag} idle volume, server quiet")
        busy_run(tag, (lambda: probe(idle[PROBES:2 * PROBES], f"{tag} idle volume, 16 busy")) if len(idle) >= 2 * PROBES else None)
        counts.done(f"{tag} start, idle, adds and 16 busy", not base_build)
        counts = None
        took, rc = s.stop()
        say(f"STOP {tag}: server gone in {took:.1f} s (exit {rc})")
        if n > BUSY:
            settle()
            s = Server(n, base_build, tag)
            took = s.start()
            sweep(n)
            say(f"RESTART {tag}: all READY in {took:.1f} s; every volume answered in {time.time() - s.t0:.1f} s")
    finally:
        if counts:
            counts.done(tag, not base_build)
        took, rc = s.stop()
        say(f"STOP {tag}: {took:.1f} s (exit {rc})")
        errors = read(f"{OUT}/{tag}.err").splitlines()
        say(f"STDERR {tag}: {len(errors)} lines" + ("; first: " + " | ".join(errors[:4])[:900] if errors else ""))
        s.clear_cgroups()
        sh("rm -rf /var/lib/glidenfs")


def unit_costs():
    """What one of each kernel object costs, 200 at a time."""
    code = "import os,signal,sys;os.unshare(int(sys.argv[1])) if int(sys.argv[1]) else None;print(flush=True);signal.pause()"

    def forked(flag):
        kids = []
        for _ in range(200):
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:
                if flag:
                    os.unshare(flag)
                os.write(w, b"k")
                signal.pause()
                os._exit(0)
            os.read(r, 1)
            os.close(r), os.close(w)
            kids.append(pid)
        return kids

    def end(kids):
        for k in kids:
            os.kill(k, signal.SIGKILL)
            os.waitpid(k, 0)
        time.sleep(3)

    def cost(a, b):
        return (unreclaimable(b["mem"]) - unreclaimable(a["mem"])) / 200

    a = snap()
    plain = forked(0)
    b = snap()
    base = cost(a, b)
    end(plain)
    say(f"UNIT forked process (baseline): {base:.1f} KiB")
    for name, flag in [("network namespace", os.CLONE_NEWNET), ("ipc namespace", os.CLONE_NEWIPC), ("uts namespace", os.CLONE_NEWUTS), ("mount namespace (host table copied)", os.CLONE_NEWNS)]:
        a = snap()
        kids = forked(flag)
        b = snap()
        say(f"UNIT {name}: {cost(a, b) - base:.1f} KiB above a forked process")
        end(kids)
    sh(f"mkdir -p /sys/fs/cgroup/unit; echo '+memory +pids +cpu +io' >/sys/fs/cgroup/unit/cgroup.subtree_control")
    a = snap()
    for i in range(200):
        os.mkdir(f"/sys/fs/cgroup/unit/{i}")
    b = snap()
    say(f"UNIT empty cgroup with cpu+io+memory+pids: {cost(a, b):.1f} KiB")
    for i in range(200):
        os.rmdir(f"/sys/fs/cgroup/unit/{i}")
    os.rmdir("/sys/fs/cgroup/unit")


ZERO = None


def main():
    global ZERO
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (1048576, 1048576))
    os.makedirs(OUT, exist_ok=True)
    os.makedirs("/srv/img", exist_ok=True)
    os.makedirs("/srv/scale", exist_ok=True)
    os.chmod("/srv", 0o755), os.chmod("/srv/scale", 0o755)
    sh("sysctl -qw net.core.wmem_max=134217728 net.core.somaxconn=4096")
    sh("echo '+cpu +io +memory +pids' >/sys/fs/cgroup/cgroup.subtree_control")
    os.makedirs(CG, exist_ok=True)
    sh("modprobe nfsv4; modprobe loop", check=False)
    say("OBJECTS " + sh("grep -E '^(task_struct|signal_cache|sighand_cache|mm_struct|files_cache|net_namespace) ' /proc/slabinfo | awk '{print $1\"=\"$4}'").replace("\n", " "))
    say("MACHINE " + sh("uname -r; nproc; grep MemTotal /proc/meminfo").replace("\n", " / "))
    say("LIMITS " + sh("cd /proc/sys; for f in kernel/pid_max kernel/threads-max fs/nr_open fs/file-max fs/mount-max fs/pipe-user-pages-soft fs/pipe-user-pages-hard fs/epoll/max_user_watches"
                        " user/max_user_namespaces user/max_net_namespaces user/max_mnt_namespaces vm/max_map_count net/core/wmem_max; do printf '%s=%s; ' $f \"$(cat $f)\"; done"))
    unit_costs()
    ZERO = snap()
    make_image("spare")
    mount_volume("spare")
    for label, n, base_build in [("base", 256, True), ("head", BUSY, False)] + [("head", n, False) for n in SIZES]:
        try:
            if base_build and SIZES[0] < 256:
                n = SIZES[0]
            phase(n, base_build)
        except Exception as e:  # noqa: what failed is the result
            say(f"FAILED {label}-{n}: {e}")
            traceback.print_exc()
            say("dmesg: " + sh("dmesg | grep -iE 'oom|fail|error|limit|fork' | tail -8", check=False))
            if n != BUSY and not base_build:
                break
    say("DONE")


if __name__ == "__main__":
    main()
