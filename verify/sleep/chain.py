#!/usr/bin/env python3
"""THROWAWAY: how long the first call to a sleeping volume takes. usage (root, throwaway machine only): chain.py smoke|full <dir>

<dir> holds bin/glidefs-linux-ublk-amd64, bin/glidenfs, bin/glidenfs-prepare, kit/{firecracker,vmlinux-x86_64}, guest/, out/.
The launcher below does what a real one would: it keeps each volume's listening socket, starts one `glidenfs --launcher`,
attaches and mounts, LISTEN, ADD, and on a sleep STOP, unmount, drain, release. A sandbox is a Firecracker guest with a hard
NFSv4.1 mount that is paused while its volume sleeps. Every number is a JSON line on stdout and in out/raw.jsonl.
"""
import collections, http.client, json, os, re, resource, secrets, select, shutil, signal, socket, subprocess, sys, time
import urllib.error, urllib.request

MODE, DIR = sys.argv[1], sys.argv[2]
SMOKE = MODE == "smoke"
N = 1 if SMOKE else 32
BIG = N  # index of the big volume
BIG_FILES, BIG_GIB = (2000, 1) if SMOKE else (100_000, 5)
BIG_N = 2 if SMOKE else 32
ROUNDS = 2 if SMOKE else 20
HOLD_LONG = 100 if SMOKE else 200
OUT, BIN, KIT = f"{DIR}/out", f"{DIR}/bin", f"{DIR}/kit"
WORK = "/srv/sl"  # every parent of a volume root is root's and writable by no one else
CG = "/sys/fs/cgroup/gnfs-sleep"
API = "http://127.0.0.1:9113"
KEY, KEYSECRET = "benchkey", "benchsecret0123456789"
S3LOG = f"{WORK}/s3.access.log"
HOST = "10.50.0.1"
USER = 5000
SIZE_GB = 1024
FILES = 300  # files in each small volume, a fresh one per sample
MEM = str(1 << 30)

def rec(kind, **kw):
    line = json.dumps(dict(t=time.strftime("%H:%M:%SZ", time.gmtime()), kind=kind, **kw))
    print(line, flush=True)
    with open(f"{OUT}/raw.jsonl", "a") as f:
        f.write(line + "\n")

def sh(*a, check=True):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(a)}: {p.returncode} {p.stdout.strip()} {p.stderr.strip()}")
    return p.stdout

def read(p):
    with open(p) as f:
        return f.read()

def now():
    return time.monotonic()

# ---------------------------------------------------------------- object store and GlideFS
def api(method, path, body=None, timeout=600):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            b = r.read()
            return r.status, json.loads(b) if b.strip().startswith((b"{", b"[")) else b.decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def must(method, path, body=None):
    st, b = api(method, path, body)
    if st not in (200, 201):
        raise RuntimeError(f"{method} {path}: {st} {b}")
    return b

class GlideFS:
    """One GlideFS over `cache`, settings as the lab node with one ublk queue per device."""
    def __init__(self):
        self.proc, self.cache, self.generation = None, None, 0

    def start(self):
        self.generation += 1
        self.cache = f"{WORK}/cache{self.generation}"
        os.makedirs(f"{self.cache}/tmp")
        cfg = f"{WORK}/glidefs.toml"
        with open(cfg, "w") as f:
            f.write(f'[cache]\ndir = "{self.cache}"\ndisk_size_gb = 30\nmemory_size_gb = 1.0\nssd_cache_size_gb = 10\n\n'
                    f'[storage]\nurl = "s3://glide/data"\n\n[aws]\nendpoint = "http://127.0.0.1:7070"\nallow_http = "true"\nregion = "us-east-1"\n'
                    f'access_key_id = "{KEY}"\nsecret_access_key = "{KEYSECRET}"\n\n[servers.nbd]\nmax_s3_uploads = 16\n'
                    f'api_address = "127.0.0.1:9113"\n\n[servers.ublk]\nnr_queues = 1\n')
        env = dict(os.environ, TMPDIR=f"{self.cache}/tmp", RUST_LOG="warn", NO_COLOR="1")
        log = open(f"{OUT}/glidefs.log", "a")
        self.proc = subprocess.Popen([f"{BIN}/glidefs-linux-ublk-amd64", "run", "-c", cfg], stdout=log, stderr=log, env=env)
        end = now() + 120
        while now() < end:
            try:
                if api("GET", "/health", timeout=2)[0] == 200:
                    return
            except Exception:
                pass
            if self.proc.poll() is not None:
                break
            time.sleep(0.02)
        raise RuntimeError("glidefs not ready: " + read(f"{OUT}/glidefs.log")[-3000:])

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(300)

    def restart_empty(self):
        """What a node with no local cache of these volumes has: every export released, the cache directory gone."""
        old = self.cache
        self.stop()
        shutil.rmtree(old)
        self.start()

gfs = GlideFS()

def info(name):
    b = must("GET", "/api/exports")
    return next(e for e in b["exports"] if e["name"] == name)

def s3_mark():
    return os.path.getsize(S3LOG)

def s3_since(mark):
    with open(S3LOG, "rb") as f:
        f.seek(mark)
        data = f.read().decode(errors="replace")
    ops = collections.Counter()
    for line in data.splitlines():
        m = re.search(r" s3_(\w+) ", line)
        ops[m[1] if m else "?"] += 1
    return dict(ops)

def make_blank():
    """The base every volume is a fork of: ext4 as the 1t tier of Beyond's blanks, but with 0.01 % kept back
    (that script says -m 0, which glidenfs refuses)."""
    st, b = api("PUT", "/api/exports/blank?intent=create&holder=1:1&class=instance", dict(size_gb=SIZE_GB, transport="ublk"))
    assert st in (200, 201), (st, b)
    i = info("blank")
    sh("mkfs.ext4", "-F", "-q", "-L", "vol-1t", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard,stride=32,stripe_width=32",
       "-m", "0.01", "-O", "sparse_super", "-i", "65536", i["device"])
    q = f"?pool={i['pool']}&inc={i['inc']}"
    b = must("POST", f"/api/exports/blank/snapshot{q}", {})
    must("POST", f"/api/exports/blank/promote-base{q}", dict(base_name="volume-blank-1t", sequence=b["sequence"]))
    must("DELETE", f"/api/exports/blank{q}")

# ---------------------------------------------------------------- the launcher
class Volume:
    def __init__(self, index):
        self.i, self.name, self.port = index, f"vol{index}", 2100 + index
        self.peer = f"10.50.0.{10 + index}"
        self.root = f"{WORK}/vol/{index}"
        self.base = 200_000_000 + index * (1 << 22)
        self.pool = self.inc = self.device = self.token = None
        self.state = "new"  # asleep: nothing but the socket; resting: stopped, disk attached; awake
        self.idle_since = None
        os.makedirs(self.root)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, self.port))
        self.sock.listen(4096)

    def q(self):
        return f"pool={self.pool}&inc={self.inc}&holder=1:1&class=instance"

    def create(self):
        must("PUT", f"/api/exports/{self.name}?intent=create&holder=1:1&class=instance",
             dict(size_gb=SIZE_GB, transport="ublk", ublk_queues=1, **{"from": "image:volume-blank-1t"}))
        i = info(self.name)
        self.pool, self.inc, self.device = i["pool"], i["inc"], i["device"]

    def attach(self):
        """Never `intent=create`: a volume that exists is never made blank."""
        must("PUT", f"/api/exports/{self.name}?intent=attach&{self.q()}", dict(size_gb=SIZE_GB, transport="ublk", ublk_queues=1))
        self.device = info(self.name)["device"]

    def mount(self):
        sh("mount", self.device, self.root)

    def init_layout(self):
        os.chmod(self.root, 0o700)
        shutil.rmtree(f"{self.root}/lost+found")
        for d, mode in (("v000", 0o755), ("private", 0o700)):
            os.mkdir(f"{self.root}/{d}")
            os.chmod(f"{self.root}/{d}", mode)
        for n, content in ((".glidenfs-key", secrets.token_bytes(32)), (".glidenfs-epoch", b"GNFSNEW1")):
            fd = os.open(f"{self.root}/private/{n}", os.O_WRONLY | os.O_CREAT, 0o600)
            os.write(fd, content)
            os.close(fd)
        sh("chown", "-R", "4294967294:4294967294", f"{self.root}/private")

    def fill(self, files, gib):
        """Written by the host's root: the server maps id 0 of the disk to id 0 of the client."""
        v = f"{self.root}/v000"
        os.mkdir(f"{v}/files")
        for n in range(files):
            d = f"{v}/files/d{n // 1000}" if files > 1000 else f"{v}/files"
            if files > 1000 and n % 1000 == 0:
                os.mkdir(d)
            with open(f"{d}/f{n}", "wb") as f:
                f.write(b"x" * 64)
        if gib:
            os.mkdir(f"{v}/data")
            for g in range(gib * 10):
                with open(f"{v}/data/{g}", "wb") as f:
                    for _ in range(100):
                        f.write(os.urandom(1 << 20))

class Server:
    """One `glidenfs --launcher` as an ordinary user in its cgroup; its stdin is a socket, its stdout is read here."""
    def __init__(self, slots):
        with open("/sys/fs/cgroup/cgroup.subtree_control", "w") as f:
            f.write("+cpu +io +memory +pids")
        os.makedirs(CG, exist_ok=True)
        for f in ("", "/cgroup.procs", "/cgroup.subtree_control", "/cgroup.threads"):
            os.chown(CG + f, USER, USER)
        self.sock, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        def enter():
            with open(f"{CG}/cgroup.procs", "w") as f:
                f.write("0")
            os.setgroups([])
            os.setgid(USER)
            os.setuid(USER)
        self.log = f"{OUT}/glidenfs.log"
        self.proc = subprocess.Popen([f"{BIN}/glidenfs", "--cgroup", CG, MEM, "2048", "--launcher", str(slots), "--recovery", "--attested"],
                                     stdin=theirs, stdout=subprocess.PIPE, stderr=open(self.log, "a"), preexec_fn=enter)
        theirs.close()
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.buffer = b""
        self.lines = []  # (time read, text), answers not yet taken

    def fileno(self):
        return self.proc.stdout.fileno()

    def drain(self):
        while True:
            try:
                got = os.read(self.fileno(), 65536)
            except BlockingIOError:
                return
            if not got:
                raise RuntimeError("the server ended: " + read(self.log)[-3000:])
            self.buffer += got
            *whole, self.buffer = self.buffer.split(b"\n")
            self.lines += [(now(), line.decode()) for line in whole]

class Launcher:
    def __init__(self, volumes, slots):
        self.volumes = volumes
        self.server = Server(slots)
        self.by_port = {v.port: v for v in volumes}
        self.words = []  # (time, word, volume)
        self.guests = {}  # index -> Guest
        self.hold = None  # sleep a volume this long after IDLE; None: only when told
        self.sleeps = []
        self.woken = []

    def take(self):
        """BUSY and IDLE go to the volume; the rest waits for whoever asked."""
        self.server.drain()
        rest = []
        for at, line in self.server.lines:
            word = line.split(" ")
            if word[0] in ("IDLE", "BUSY"):
                v = self.by_port[int(word[2])]
                v.idle_since = at if word[0] == "IDLE" else None
                self.words.append((at, word[0], v.i))
            elif line != "READY":
                rest.append((at, line))
        self.server.lines = rest

    def answer(self, prefix, v, limit=120):
        end = now() + limit
        want = f"{prefix} {HOST} {v.port}"
        while True:
            self.take()
            for k, (at, line) in enumerate(self.server.lines):
                if line.startswith("REFUSED"):
                    raise RuntimeError(f"{line}: {read(self.server.log)[-3000:]}")
                if line == want or line.startswith(want + " "):
                    del self.server.lines[k]
                    return at, line
            if now() > end:
                raise RuntimeError(f"no {want}: {self.server.lines} {read(self.server.log)[-3000:]}")
            select.select([self.server], [], [], 0.5)

    def listen_add(self, v, token):
        """LISTEN before every ADD, then `glidenfs-prepare --add`. Returns when prepare has sent it."""
        socket.send_fds(self.server.sock, [f"LISTEN {HOST} {v.port}\n".encode()], [v.sock.fileno()])
        args = [f"{BIN}/glidenfs-prepare", "--user", f"{USER}:{USER}", "--claims", f"{WORK}/claims", "--cgroup", CG, "--add",
                "--export", HOST, str(v.port), v.root, f"{HOST},{v.peer}", str(v.base)]
        if token:
            args += ["--resume", token]
        p = subprocess.run(args, stdin=self.server.sock.fileno(), capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"prepare {v.name}: {p.stderr}")

    def start(self, v):
        self.listen_add(v, None)
        v.ready_at, _ = self.answer("READY", v)
        v.state = "awake"

    def wake(self, v):
        """A call is waiting on the socket. Returns the time of each step."""
        steps = dict(vol=v.i, was=v.state, called=now())
        mark = s3_mark()
        if v.state == "asleep":
            v.attach()
            steps["attached"] = now()
            steps["s3_attach"] = s3_since(mark)
            v.mount()
        else:
            steps["attached"] = now()
        steps["mounted"] = now()
        self.listen_add(v, v.token)
        steps["added"] = now()
        steps["ready"], _ = self.answer("READY", v)
        steps["s3_to_ready"] = s3_since(mark)
        v.state, v.idle_since = "awake", None
        self.woken.append(steps)
        return steps

    def stop(self, v):
        self.server.sock.sendall(f"STOP {HOST} {v.port}\n".encode())
        _, line = self.answer("STOPPED", v)
        word = line.split(" ")
        if word[3] != "clean" or len(word) != 5:
            raise RuntimeError(f"{v.name} did not stop clean with a token: {line}: {read(self.server.log)[-3000:]}")
        v.token, v.state, v.idle_since = word[4], "resting", None

    def release(self, v):
        """Unmount, have GlideFS upload everything, release the disk (never a purge)."""
        t = now()
        sh("umount", v.root)
        unmounted = now()
        must("POST", f"/api/exports/{v.name}/drain?{v.q()}")
        drained = now()
        must("DELETE", f"/api/exports/{v.name}?{v.q()}")
        v.state = "asleep"
        return dict(unmount=unmounted - t, drain=drained - unmounted, delete=now() - drained)

    def sleep(self, v):
        t, mark = now(), s3_mark()
        self.stop(v)
        stopped_at = now()
        steps = self.release(v)
        steps.update(vol=v.i, stop=stopped_at - t, total=now() - t, s3=s3_since(mark), at=t, wall=time.time())
        self.sleeps.append(steps)
        return steps

    def pump(self, until, limit=300):
        """The launcher's loop: the server's words, a call on a sleeping volume's socket, the guests' replies, the hold time."""
        end = now() + limit
        while not until():
            if now() > end:
                raise RuntimeError(f"timed out; states {[v.state for v in self.volumes]} {read(self.server.log)[-2000:]}")
            socks = {v.sock: v for v in self.volumes if v.state in ("asleep", "resting")}
            guests = {g.sock: g for g in self.guests.values()}
            ready, _, _ = select.select([self.server, *socks, *guests], [], [], 0.05)
            for r in ready:
                if r in socks:
                    self.wake(socks[r])
                elif r in guests:
                    guests[r].take()
            self.take()
            if self.hold is not None:
                for v in self.volumes:
                    if v.state == "awake" and v.idle_since and now() - v.idle_since >= self.hold:
                        self.sleep(v)

# ---------------------------------------------------------------- the sandboxes
class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)

class Guest:
    def __init__(self, v):
        self.v = v
        i = v.i
        sh("ip", "tuntap", "add", f"tap{i}", "mode", "tap")
        sh("ip", "link", "set", f"tap{i}", "master", "br0", "up")
        cfg = {"boot-source": {"kernel_image_path": f"{KIT}/vmlinux-x86_64",
                   "boot_args": "console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda ro init=/init.sh quiet "
                                f"port={v.port} id={i} ip={v.peer}::{HOST}:255.255.255.0:vm{i}:eth0:off"},
               "drives": [{"drive_id": "root", "path_on_host": f"{WORK}/base.img", "is_root_device": True, "is_read_only": True}],
               "network-interfaces": [{"iface_id": "eth0", "host_dev_name": f"tap{i}", "guest_mac": "52:54:00:00:00:%02x" % (i + 1)}],
               "machine-config": {"vcpu_count": 1, "mem_size_mib": 192}}
        with open(f"{WORK}/vm{i}.json", "w") as f:
            json.dump(cfg, f)
        self.api_path = f"{WORK}/fc{i}.sock"
        self.proc = subprocess.Popen([f"{KIT}/firecracker", "--api-sock", self.api_path, "--config-file", f"{WORK}/vm{i}.json"],
                                     stdin=subprocess.DEVNULL, stdout=open(f"{OUT}/vm{i}.console", "w"), stderr=subprocess.STDOUT)
        self.sock, self.buffer, self.replies, self.paused = None, b"", [], False

    def take(self):
        got = self.sock.recv(65536)
        if not got:
            raise RuntimeError(f"guest {self.v.i} is gone: " + read(f"{OUT}/vm{self.v.i}.console")[-2000:])
        self.buffer += got
        *whole, self.buffer = self.buffer.split(b"\n")
        self.replies += [(now(), line.decode()) for line in whole]

    def state(self, state):
        c = UnixHTTP(self.api_path)
        c.request("PATCH", "/vm", json.dumps({"state": state}), {"content-type": "application/json"})
        r = c.getresponse()
        r.read()
        assert r.status == 204, r.status
        c.close()
        self.paused = state == "Paused"

    def send(self, command):
        self.sock.sendall((command + "\n").encode())

def ask(launcher, guest, command, limit=300):
    guest.send(command)
    launcher.pump(lambda: guest.replies, limit)
    at, line = guest.replies.pop(0)
    word = line.split(" ", 2)
    if word[0] != "OK":
        raise RuntimeError(f"guest {guest.v.i} {command}: {line}")
    return at, float(word[1]), word[2] if len(word) > 2 else ""

def boot(launcher, volumes, control):
    for v in volumes:
        launcher.guests_pending[v.i] = Guest(v)
    control.settimeout(600)
    end = now() + 600
    while launcher.guests_pending:
        if now() > end:
            raise RuntimeError(f"guests never came: {list(launcher.guests_pending)}; " +
                               read(f"{OUT}/vm{next(iter(launcher.guests_pending))}.console")[-3000:])
        ready, _, _ = select.select([control, *[v.sock for v in volumes if v.state != "awake"]], [], [], 0.2)
        for r in ready:
            if r is control:
                c, _ = control.accept()
                c.settimeout(60)
                line = b""
                while not line.endswith(b"\n"):
                    got = c.recv(100)
                    assert got, "a guest hung up"
                    line += got
                g = launcher.guests_pending.pop(int(line.split()[1]))
                g.sock = c
                launcher.guests[g.v.i] = g
            else:
                launcher.wake(next(v for v in volumes if v.sock is r))
        launcher.take()

# ---------------------------------------------------------------- one sample: the first call after a sleep
def first_call(L, v, phase, path):
    """Resume the sandbox and have it stat a file it has never looked up. Every time is measured from the resume."""
    g = L.guests[v.i]
    assert g.paused
    L.woken.clear()
    mark = s3_mark()
    was = v.state
    t0 = now()
    g.state("Resumed")
    resumed = now()
    at, guest_stat, _ = ask(L, g, f"stat {path}")
    assert len(L.woken) == 1 and L.woken[0]["vol"] == v.i, L.woken
    s = L.woken[0]
    ms = lambda a, b: round((b - a) * 1000, 2)
    rec("call", phase=phase, vol=v.i, was=was, total=ms(t0, at), resume_api=ms(t0, resumed), reconnect=ms(t0, s["called"]),
        attach=ms(s["called"], s["attached"]), mount=ms(s["attached"], s["mounted"]), prepare=ms(s["mounted"], s["added"]),
        ready=ms(s["added"], s["ready"]), recover_and_stat=ms(s["ready"], at), from_call=ms(s["called"], at),
        s3_attach=s.get("s3_attach", {}), guest_stat=round(guest_stat * 1000, 2), s3_to_ready=s["s3_to_ready"], s3_to_reply=s3_since(mark))
    L.woken.clear()

def sandboxes_sleep(L, volumes):
    for v in volumes:
        g = L.guests[v.i]
        if not g.paused:
            ask(L, g, "drop")  # sync and empty the guest's caches, so the next stat has to ask the server
            g.state("Paused")

# ---------------------------------------------------------------- memory
def kernel_sample():
    sh("sync")
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")
    time.sleep(2)
    m = {k: int(x) for k, x in re.findall(r"^(\S+?):\s+(\d+)", read("/proc/meminfo"), re.M)}
    return {k: m[k] for k in ("Slab", "SReclaimable", "SUnreclaim", "PageTables", "KernelStack", "AnonPages")}

def cgroup_pids(root):
    """The server, its export processes and their open helpers: everything under its cgroup."""
    return [int(p) for d, _, files in os.walk(root) if "cgroup.procs" in files for p in read(f"{d}/cgroup.procs").split()]

def pss(pid):
    r = {k: int(x) for k, x in re.findall(r"^(\S+?):\s+(\d+)", read(f"/proc/{pid}/smaps_rollup"), re.M)}
    return r["Pss_Anon"]

def memory(L, label):
    kernel = kernel_sample()
    nfs = cgroup_pids(CG)
    stat = dict(line.split() for line in read(f"{CG}/memory.stat").splitlines())
    rec("memory", label=label, glidefs_anon_kib=pss(gfs.proc.pid), glidefs_fds=len(os.listdir(f"/proc/{gfs.proc.pid}/fd")),
        glidenfs_anon_kib=sum(pss(p) for p in nfs), glidenfs_processes=len(nfs),
        supervisor_fds=len(os.listdir(f"/proc/{L.server.proc.pid}/fd")), kernel_kib=kernel,
        cgroup_kib={k: int(stat[k]) // 1024 for k in ("anon", "kernel", "pagetables", "slab", "sock")},
        ext4_mounts=sum(line.split()[1].startswith(f"{WORK}/vol/") for line in read("/proc/mounts").splitlines()))

def touch(v, n):
    fd = os.open(f"{v.root}/v000/round", os.O_WRONLY | os.O_CREAT, 0o644)
    os.pwrite(fd, b"%4096d" % n, 0)
    os.fsync(fd)
    os.close(fd)

def call(L, v):
    """A caller that never becomes a client."""
    with socket.create_connection((HOST, v.port)):
        L.pump(lambda: v.state == "awake")

def memory_phases(L, small):
    # A GlideFS that has held no volume yet, so what it keeps after a release is seen against that.
    for v in small:
        L.sleep(v)
    gfs.restart_empty()
    time.sleep(10)
    memory(L, "none-attached")
    for v in small:
        call(L, v)
        touch(v, 0)
    L.woken.clear()
    time.sleep(20)
    memory(L, "awake-first")
    s3 = []
    for r in range(1, ROUNDS + 1):
        t = now()
        L.sleeps.clear()
        for v in small:
            L.sleep(v)
        slept = now() - t
        s3.append([s["s3"] for s in L.sleeps])
        if r in (1, ROUNDS):
            memory(L, f"asleep-{r}")
            time.sleep(10 if SMOKE else 60)
            memory(L, f"asleep-{r}-settled")
        t = now()
        L.woken.clear()
        for v in small:
            call(L, v)
            touch(v, r)
        wakes = [{k: round((w[b] - w[a]) * 1000, 2) for k, a, b in
                  (("attach", "called", "attached"), ("mount", "attached", "mounted"), ("prepare", "mounted", "added"), ("ready", "added", "ready"))}
                 for w in L.woken]
        rec("round", r=r, sleep_all_s=round(slept, 2), wake_all_s=round(now() - t, 2),
            sleeps=[{k: round(s[k] * 1000, 2) for k in ("stop", "unmount", "drain", "delete", "total")} for s in L.sleeps],
            wakes=wakes, s3_sleep=s3[-1], s3_wake=[w["s3_to_ready"] for w in L.woken])
        L.woken.clear()
        if r in (1, ROUNDS):
            memory(L, f"awake-again-{r}")

# ---------------------------------------------------------------- the phases with sandboxes
def capture(path):
    p = subprocess.Popen(["tcpdump", "-i", "br0", "-nn", "-U", "-w", path, "tcp and not port 9000"], stderr=subprocess.DEVNULL)
    time.sleep(1)
    return p

def packets_after_sleep(path, sleeps, t_paused):
    """What the server's side sent each sleeping sandbox: everything after the pause, and what left from STOP on."""
    out = sh("tcpdump", "-nn", "-tt", "-r", path)
    seen = collections.defaultdict(list)
    for line in out.splitlines():
        m = re.match(r"(\d+\.\d+) IP (\S+)\.(\d+) > (\S+?)\.(\d+): Flags \[([^\]]*)\]", line)
        if m and m[2] == HOST:
            seen[int(m[3])].append((float(m[1]), m[6]))
    for s in sleeps:
        v = s["vol"]
        got = [(round(t - t_paused[v], 1), f) for t, f in seen[2100 + v] if t > t_paused[v]]
        rec("packets", vol=v, stop_after_pause_s=round(s["wall"] - t_paused[v], 1), sent_to_sandbox_s_flags=got,
            at_or_after_stop=[(a, f) for a, f in got if a >= s["wall"] - t_paused[v]])

def probe_locks(v):
    """Another client (the host's) asks for the two locks the sandbox holds."""
    mnt = f"{WORK}/probe"
    os.makedirs(mnt, exist_ok=True)
    sh("mount", "-t", "nfs4", "-o", f"vers=4.1,proto=tcp,sec=sys,soft,port={v.port}", f"{HOST}:/v000", mnt)
    out = {}
    for name, how in (("held", "flock"), ("second", "lockf")):
        code = (f"import fcntl,os,sys\nfd=os.open({mnt + '/' + name!r},os.O_RDWR)\n"
                f"try: fcntl.{how}(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept OSError: sys.exit(0)\nsys.exit(3)")
        rc = subprocess.run(["python3", "-c", code], timeout=120).returncode
        out[how] = {0: "refused", 3: "GIVEN"}.get(rc, f"error {rc}")
    sh("umount", mnt)
    return out

def true_idle(L, small, phase, hold, dump):
    """Every sandbox sleeps; each volume sleeps `hold` s after the server said IDLE; then one sandbox wakes at a time."""
    for v in small:
        ask(L, L.guests[v.i], "check")
    pcap = capture(f"{OUT}/{phase}.pcap") if dump else None
    t_paused = {}
    for v in small:
        ask(L, L.guests[v.i], "drop")
        L.guests[v.i].state("Paused")
        t_paused[v.i] = time.time()
    began = now()
    L.words.clear()
    L.sleeps.clear()
    L.hold = hold
    L.pump(lambda: all(v.state == "asleep" for v in small), 600 + hold)
    L.hold = None
    rec("idle", phase=phase, hold_s=hold, seconds_from_pause_to_idle=[round(at - began, 1) for at, w, _ in L.words if w == "IDLE"],
        sleeps=[{k: round(s[k] * 1000, 2) for k in ("stop", "unmount", "drain", "delete", "total")} | {"s3": s["s3"]} for s in L.sleeps])
    sleeps = list(L.sleeps)
    time.sleep(5)
    if pcap:
        pcap.terminate()
        pcap.wait()
        packets_after_sleep(f"{OUT}/{phase}.pcap", sleeps, t_paused)
    for v in small:
        first_call(L, v, phase, f"/mnt/s/files/f{fresh(phase)}")
        # The open file and both locks are still good, and nobody else can take them.
        _, _, said = ask(L, L.guests[v.i], "check")
        rec("locks", phase=phase, vol=v.i, holder=said, rival=probe_locks(v))

FRESH = collections.defaultdict(lambda: len(FRESH) * (FILES // 8))
def fresh(phase):
    """A file of this phase no earlier phase looked up."""
    return FRESH[phase] + 7

def only_process(L, small):
    sandboxes_sleep(L, small)
    for v in small:
        L.stop(v)
    for v in small:
        first_call(L, v, "process-only", f"/mnt/s/files/f{fresh('process-only')}")

def cold(L, v, phase, path):
    """Before the sample every volume is released and GlideFS is started anew with an empty cache directory."""
    for u in L.volumes:
        g = L.guests[u.i]
        if u is v or u.state != "asleep":
            if not g.paused:
                ask(L, g, "drop")
                g.state("Paused")
        if u.state != "asleep":
            L.sleep(u)
    gfs.restart_empty()
    first_call(L, v, phase, path)

def big_warm(L, v):
    for n in range(BIG_N):
        sandboxes_sleep(L, [v])
        if v.state != "asleep":
            s = L.sleep(v)
            rec("big_sleep", ms={k: round(s[k] * 1000, 2) for k in ("stop", "unmount", "drain", "delete", "total")}, s3=s["s3"])
        first_call(L, v, "big-warm", big_path(n))

def big_path(n):
    f = (n * 3001 + 17) % BIG_FILES
    return f"/mnt/s/files/d{f // 1000}/f{f}"

def mount_profile(L, v):
    """Where the time of one warm ext4 mount goes: the kernel's function graph of ext4_fill_super, two levels deep."""
    trace = "/sys/kernel/tracing"
    def put(name, value):
        with open(f"{trace}/{name}", "w") as f:
            f.write(value)
    if v.state != "asleep":
        L.sleep(v)
    v.attach()
    put("set_graph_function", "ext4_fill_super")
    put("max_graph_depth", "3")
    put("current_tracer", "function_graph")
    t = now()
    v.mount()
    took = now() - t
    put("current_tracer", "nop")
    lines = read(f"{trace}/trace").splitlines()
    with open(f"{OUT}/mount-{v.i}.trace", "w") as f:
        f.write("\n".join(lines))
    slow = [x.split(")", 1)[1].rstrip() for x in lines if (m := re.search(r"([\d.]+) us", x)) and float(m[1]) > 3000]
    rec("mount_profile", vol=v.i, mount_ms=round(took * 1000, 2), over_3ms=slow[-40:])
    v.state = "resting"

def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (1 << 19, 1 << 19))
    for d in (f"{WORK}/vol", f"{WORK}/claims", f"{WORK}/s3/glide", OUT):
        os.makedirs(d, exist_ok=True)
    sh("modprobe", "ublk_drv", "ublks_max=1024")
    sh("ip", "link", "add", "br0", "type", "bridge")
    sh("ip", "addr", "add", f"{HOST}/24", "dev", "br0")
    sh("ip", "link", "set", "br0", "up")
    rec("host", uname=os.uname().release, cpus=os.cpu_count(), mem_kib=int(re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo"))[1]),
        glidefs=sh(f"{BIN}/glidefs-linux-ublk-amd64", "--version").strip(), mode=MODE, volumes=N)
    gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7070", "--access", KEY, "--secret", KEYSECRET, "--access-log", S3LOG,
                           "posix", f"{WORK}/s3"], stdout=open(f"{OUT}/versitygw.log", "w"), stderr=subprocess.STDOUT)
    L = None
    try:
        time.sleep(2)
        assert gw.poll() is None
        gfs.start()
        make_blank()
        volumes = [Volume(i) for i in range(N + 1)]
        small, big = volumes[:N], volumes[BIG]
        L = Launcher(volumes, 64)
        L.guests_pending = {}
        for v in volumes:
            v.create()
            v.mount()
            v.init_layout()
            if v is big:
                t = now()
                v.fill(BIG_FILES, BIG_GIB)
                sh("sync", "-f", v.root)
                wrote = now() - t
                t = now()
                must("POST", f"/api/exports/{v.name}/drain?{v.q()}")
                rec("big_filled", files=BIG_FILES, gib=BIG_GIB, write_s=round(wrote, 1), drain_s=round(now() - t, 1))
            else:
                v.fill(FILES, 0)
            L.start(v)
        L.pump(lambda: all(v.idle_since for v in volumes), 30)
        rec("never_had_a_client", says="IDLE", seconds_after_its_ready=[round(v.idle_since - v.ready_at, 2) for v in volumes])
        L.sleep(big)
        memory_phases(L, small)

        control = socket.create_server((HOST, 9000), backlog=128)
        boot(L, volumes, control)
        L.pump(lambda: all(v.state == "awake" for v in volumes), 120)
        for v in volumes:
            ask(L, L.guests[v.i], "prep")
        g = L.guests[BIG]
        ask(L, g, "drop")
        g.state("Paused")
        L.sleep(big)

        true_idle(L, small, "idle-warm-1", HOLD_LONG, True)
        if not SMOKE:
            true_idle(L, small, "idle-warm-2", 5, False)
        only_process(L, small)

        big_warm(L, big)
        for n in range(1 if SMOKE else 32):
            cold(L, big, "big-cold", big_path(BIG_N + n))
        for v in small:
            cold(L, v, "cold", f"/mnt/s/files/f{FILES - 1 - v.i}")
        for g in L.guests.values():
            if not g.paused:
                g.state("Paused")
        for n in range(3):
            mount_profile(L, small[0])
        rec("done")
    finally:
        for g in [*(L.guests.values() if L else []), *(getattr(L, "guests_pending", {}).values() if L else [])]:
            g.proc.kill()
        if L:
            L.server.proc.kill()
        if gfs.proc and gfs.proc.poll() is None:
            gfs.proc.kill()
        gw.kill()

main()
