"""The machine the exam runs on: object store, GlideFS, volumes on ext4 on ublk, the launcher, sandboxes and callers.
Root, on a throwaway machine only. <dir> holds bin/{glidefs,glidenfs,launcher[-PLANT]},
kit/{firecracker,vmlinux-x86_64} and out/."""
import ast, base64, collections, fcntl, json, os, re, resource, secrets, select, shutil, signal, socket, struct, subprocess, sys, threading, time
import hashlib, http.client, traceback, urllib.error, urllib.request

WORK = "/srv/sl"                # every parent of a volume root is root's and writable by no one else
DURABLE = f"{WORK}/durable"     # GlideFS's cache and the launcher's state: the part a power cut may damage
IDS = "268435456"                # the host ids of every server and volume
KEY, KEYSECRET = "benchkey", "benchsecret0123456789"
S3LOG = f"{WORK}/s3.access.log"
HOST = "10.50.0.1"
API = f"http://{HOST}:9113"       # GlideFS, on an address a launcher in another network namespace reaches too
STRANGER = "10.50.3.250"         # a caller no grant names
SIZE_GB = 1024


class Fail(AssertionError):
    pass


def check(held, what):
    if not held:
        raise Fail(what)


def sh(*a, check=True, timeout=600):
    p = subprocess.run(a, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(a)}: {p.returncode} {p.stdout.strip()} {p.stderr.strip()}")
    return p.stdout


def read(p):
    with open(p) as f:
        return f.read()


def wait_for(until, limit, what, every=0.05):
    end = time.monotonic() + limit
    while True:
        got = until()
        if got:
            return got
        if time.monotonic() > end:
            raise Fail(f"timed out after {limit} s: {what}")
        time.sleep(every)


FAILED = []


def result(b, case, name, held, compared):
    line = f"RESULT {case} {name} {'PASS' if held else 'FAIL'} {compared}"
    b.rec("result", case=case, name=name, passed=bool(held), compared=compared)
    with open(f"{b.out}/results", "a") as f:
        f.write(line + "\n")
    if not held:
        FAILED.append(line)


def attempt(b, case, name, compared, body):
    try:
        extra = body()
        result(b, case, name, True, compared + (f" ({extra})" if extra else ""))
        return True
    except Exception as e:  # one case failing must not hide the others
        b.rec("error", case=case, name=name, error=repr(e), trace=traceback.format_exc()[-3000:])
        result(b, case, name, False, f"{compared}: {e!r:.600}")
        return False


class Async:
    def __init__(self, f, *a, **kw):
        self.value, self.error = None, None

        def run():
            try:
                self.value = f(*a, **kw)
            except BaseException as e:
                self.error = e
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def done(self):
        return not self.thread.is_alive()

    def join(self, limit=600):
        self.thread.join(limit)
        check(not self.thread.is_alive(), f"no answer in {limit} s")
        if self.error:
            raise self.error
        return self.value


def digest(bytes_):
    return hashlib.sha256(bytes_).hexdigest()


def sha(path):
    with open(path, "rb") as f:
        return digest(f.read())


def serving(b, L, volumes, limit=600):
    """Every volume has been served once, so what follows starts from a known state."""
    for v in volumes:
        L.wait(v, r"-> Awake", 0, limit)


def ungate(L, point, v):
    """Let `v` alone pass `point`: the file stays, naming the others or nobody."""
    path = f"{L.state}/gates/{point}"
    left = [name for name in read(path).split() if name != v.name]
    with open(path + ".new", "w") as f:
        f.write("".join(name + "\n" for name in left) or "-\n")
    os.rename(path + ".new", path)


class Bench:
    def __init__(self, directory):
        self.dir = directory
        self.out, self.bin, self.kit = f"{directory}/out{os.environ.get('SLEEP_LABEL', '')}", f"{directory}/bin", f"{directory}/kit"
        self.gfs = self.gw = None
        self.guests, self.launchers, self.volumes, self.others = [], [], [], []
        self.control = None

    def rec(self, kind, **kw):
        line = json.dumps(dict(t=time.strftime("%H:%M:%SZ", time.gmtime()), kind=kind, **kw), default=str)
        print(line, flush=True)
        with open(f"{self.out}/raw.jsonl", "a") as f:
            f.write(line + "\n")

    # ------------------------------------------------------------ the machine
    def setup(self, cut):
        """`cut`: GlideFS's cache and the launcher's state go on a device a power cut can take writes from. It costs time
        on every flush, so numbers are taken without it."""
        # GlideFS and the servers hold descriptors per volume: as under their units.
        _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
        for d in (f"{WORK}/vol", f"{WORK}/s3/glide", DURABLE, self.out):
            os.makedirs(d, exist_ok=True)
        sh("modprobe", "ublk_drv", "ublks_max=1024")
        sh("ip", "link", "add", "br0", "type", "bridge")
        for a in (HOST, STRANGER):
            sh("ip", "addr", "add", f"{a}/16", "dev", "br0")
        sh("ip", "link", "set", "br0", "up")
        if cut:
            sh("modprobe", "dm-flakey")
            sh("truncate", "-s", "40G", f"{WORK}/durable.img")
            self.loop = sh("losetup", "--find", "--show", f"{WORK}/durable.img").strip()
            self.sectors = int(sh("blockdev", "--getsz", self.loop))
            sh("dmsetup", "create", "durable", "--table", f"0 {self.sectors} flakey {self.loop} 0 1 0")
            sh("mkfs.ext4", "-q", "-F", "/dev/mapper/durable")
            sh("mount", "/dev/mapper/durable", DURABLE)
        self.start_s3()
        self.gfs = GlideFS(self)
        self.gfs.start()
        self.gfs.make_blank()
        self.control = socket.create_server((HOST, 9000), backlog=1024)

    def start_s3(self):
        """versitygw, and in front of it the conditional DELETE it lacks (s3cond.py)."""
        log = open(f"{self.out}/versitygw.log", "a")
        self.gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7071", "--access", KEY, "--secret", KEYSECRET,
                                    "--access-log", S3LOG, "posix", f"{WORK}/s3"], stdout=log, stderr=subprocess.STDOUT)
        front = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s3cond.py")
        self.front = subprocess.Popen([sys.executable, "-I", front, "7070", "7071", f"{WORK}/s3"], stdout=log, stderr=subprocess.STDOUT)
        time.sleep(1)
        check(self.gw.poll() is None and self.front.poll() is None, "versitygw did not start")

    def s3_down(self):
        """Away: the port answers nothing, the objects stay."""
        for p in (self.front, self.gw):
            p.kill()
            p.wait()

    def s3_up(self):
        self.start_s3()

    def s3_mark(self):
        return os.path.getsize(S3LOG)

    def s3_since(self, mark):
        with open(S3LOG, "rb") as f:
            f.seek(mark)
            data = f.read().decode(errors="replace")
        ops = collections.Counter()
        for line in data.splitlines():
            m = re.search(r" s3_(\w+) ", line)
            ops[m[1] if m else "?"] += 1
        return dict(ops)

    def put_away(self):
        """Between cases: no volume stays mounted or attached."""
        alive = self.gfs.proc.poll() is None
        for v in self.volumes:
            sh("umount", "-l", v.root, check=False)
            if alive and v.pool and v.attached():
                api("DELETE", f"/api/exports/{v.name}?{v.q()}")

    def teardown(self):
        for g in self.guests:
            g.kill()
        for l in self.launchers:
            l.kill()
        kill_servers()
        for g in self.others:
            g.kill()
        if self.gfs:
            self.gfs.kill()
        if self.gw:
            self.front.kill()
            self.gw.kill()

    def power_cut(self):
        """Everything volatile is lost: from the reload on, the durable file system writes nothing, every process dies, and
        what was only in the page cache never reaches the disk. Then the machine comes up again."""
        sh("dmsetup", "suspend", "--noflush", "--nolockfs", "durable")
        sh("dmsetup", "load", "durable", "--table", f"0 {self.sectors} flakey {self.loop} 0 0 1000 1 drop_writes")
        sh("dmsetup", "resume", "durable")
        for v in self.volumes:
            v.shut_down()
        for l in self.launchers:  # held, so that none starts the next server
            l.freeze()
        kill_servers()
        for l in self.launchers:
            l.kill()
        for v in self.volumes:  # while GlideFS answers: even a shut down file system touches its device to unmount
            sh("umount", "-l", v.root, check=False)
        self.gfs.kill()
        time.sleep(2)
        sh("umount", DURABLE)
        sh("dmsetup", "suspend", "durable")
        sh("dmsetup", "load", "durable", "--table", f"0 {self.sectors} flakey {self.loop} 0 1 0")
        sh("dmsetup", "resume", "durable")
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3")
        sh("mount", "/dev/mapper/durable", DURABLE)  # the journal replays
        self.gfs.start()

    # ------------------------------------------------------------ volumes
    def volume(self, *, guest=False, attach=True, files=0, extra=()):
        v = Volume(self, len(self.volumes), extra)
        self.volumes.append(v)
        v.create()
        v.mount()
        v.init_layout()
        v.fill(files)
        os.sync()
        if not attach:
            v.release()
        if guest:
            v.guest = Guest(self, v)
            self.guests.append(v.guest)
        return v

    def boot(self, volumes, launcher):
        """Start the sandboxes of `volumes`; each mounts its volume, which the launcher serves."""
        waiting = {v.i: v.guest for v in volumes}
        for g in waiting.values():
            g.boot()
        self.control.settimeout(0.2)
        def one():
            try:
                c, _ = self.control.accept()
            except TimeoutError:
                return not waiting
            c.settimeout(600)
            line = b""
            while not line.endswith(b"\n"):
                got = c.recv(100)
                check(got, "a guest hung up")
                line += got
            g = waiting.pop(int(line.split()[1]))
            g.sock = c
            return not waiting
        wait_for(one, 600, f"guests {list(waiting)} never came", every=0)

    def launcher(self, volumes, hold_ms=2000, plant=None, flags=("--recovery", "--attested"), name=None, binary="glidenfs", **where):
        name = name or f"state{len(self.launchers)}"
        l = Launcher(self, volumes, hold_ms, plant, flags, f"{DURABLE}/{name}", binary, **where)
        self.launchers.append(l)
        l.start()
        return l


def cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().split(b"\0")
    except OSError:
        return []


def server_pids(state=DURABLE):
    """The launchers' servers, or those of the launcher whose state directory is `state`."""
    prefix, found = f"{state}/".encode(), []
    for d in os.listdir("/proc"):
        if d.isdigit():
            a = cmdline(int(d))
            if len(a) > 2 and a[1] == b"--control" and a[2].startswith(prefix):
                found.append(int(d))
    return found


def kill_servers():
    for pid in server_pids():
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


# ---------------------------------------------------------------- GlideFS, settings as the lab node, one ublk queue a device
class GlideFS:
    def __init__(self, bench, suffix="", port=9113):
        self.bench, self.proc, self.cache = bench, None, f"{DURABLE}/cache{suffix}"
        self.suffix, self.port, self.url = suffix, port, f"http://{HOST}:{port}"
        self.memory_gb = 1.0

    def start(self):
        os.makedirs(f"{self.cache}/tmp", exist_ok=True)
        cfg = f"{WORK}/glidefs{self.suffix}.toml"
        with open(cfg, "w") as f:
            f.write(f'[cache]\ndir = "{self.cache}"\ndisk_size_gb = 30\nmemory_size_gb = {self.memory_gb}\nssd_cache_size_gb = 10\n\n'
                    f'[storage]\nurl = "s3://glide/data"\n\n[aws]\nendpoint = "http://127.0.0.1:7070"\nallow_http = "true"\n'
                    f'region = "us-east-1"\naccess_key_id = "{KEY}"\nsecret_access_key = "{KEYSECRET}"\n\n'
                    f'[servers.nbd]\nmax_s3_uploads = 16\napi_address = "{HOST}:{self.port}"\n\n[servers.ublk]\nnr_queues = 1\n')
        env = dict(os.environ, TMPDIR=f"{self.cache}/tmp", RUST_LOG="warn", NO_COLOR="1")
        log = open(f"{self.bench.out}/glidefs{self.suffix}.log", "a")
        self.proc = subprocess.Popen([f"{self.bench.bin}/glidefs", "run", "-c", cfg], stdout=log, stderr=log, env=env)

        def healthy():
            check(self.proc.poll() is None, "glidefs ended: " + read(f"{self.bench.out}/glidefs{self.suffix}.log")[-3000:])
            try:
                return api("GET", "/health", timeout=2, base=self.url)[0] == 200
            except OSError:
                return False
        wait_for(healthy, 120, "glidefs not ready")

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(300)

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    def restart_empty(self):
        """What a node with no local cache of these volumes has: every export released, the cache directory gone."""
        self.stop()
        shutil.rmtree(self.cache)
        self.start()

    def exports(self):
        return {e["name"]: e for e in must("GET", "/api/exports", base=self.url)["exports"]}

    def make_blank(self):
        """ext4 as the 1t tier of Beyond's blanks, but with 0.01 % kept back (glidenfs refuses -m 0)."""
        must("PUT", "/api/exports/blank?intent=create&holder=1:1&class=instance", dict(size_gb=SIZE_GB, transport="ublk"))
        i = self.exports()["blank"]
        sh("mkfs.ext4", "-F", "-q", "-L", "vol-1t", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard,stride=32,stripe_width=32",
           "-m", "0.01", "-O", "sparse_super", "-i", "65536", i["device"])
        q = f"?pool={i['pool']}&inc={i['inc']}"
        b = must("POST", f"/api/exports/blank/snapshot{q}", {})
        must("POST", f"/api/exports/blank/promote-base{q}", dict(base_name="volume-blank-1t", sequence=b["sequence"]))
        must("DELETE", f"/api/exports/blank{q}")


def api(method, path, body=None, timeout=600, base=API):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            b = r.read()
            return r.status, json.loads(b) if b.strip().startswith((b"{", b"[")) else b.decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def must(method, path, body=None, base=API):
    st, b = api(method, path, body, base=base)
    check(st in (200, 201), f"{method} {path}: {st} {b}")
    return b


class Volume:
    def __init__(self, bench, index, extra):
        self.bench, self.i, self.name, self.port = bench, index, f"vol{index}", 2100 + index
        self.peer = f"10.50.{index // 200}.{10 + index % 200}"
        self.root = f"{WORK}/vol/{index}"
        self.extra = list(extra)
        self.grant = [HOST, self.peer]
        self.pool = self.inc = self.guest = None
        self.generation = 1
        self.server = HOST  # the address its clients use
        os.makedirs(self.root)

    def q(self):
        return f"pool={self.pool}&inc={self.inc}&holder=1:1&class=instance"

    def create(self):
        must("PUT", f"/api/exports/{self.name}?intent=create&holder=1:1&class=instance",
             dict(size_gb=SIZE_GB, transport="ublk", ublk_queues=1, **{"from": "image:volume-blank-1t"}))
        i = self.bench.gfs.exports()[self.name]
        self.pool, self.inc = i["pool"], i["inc"]

    def mount(self):
        sh("mount", self.bench.gfs.exports()[self.name]["device"], self.root)

    def release(self):
        sh("umount", self.root)
        must("POST", f"/api/exports/{self.name}/drain?{self.q()}")
        must("DELETE", f"/api/exports/{self.name}?{self.q()}")

    def shut_down(self):
        if os.path.ismount(self.root):
            shut_down_fs(self.root)

    def attached(self):
        return self.name in self.bench.gfs.exports()

    def init_layout(self):
        os.chmod(self.root, 0o700)
        shutil.rmtree(f"{self.root}/lost+found")
        for d, mode in (("v000", 0o755), ("private", 0o700)):
            os.mkdir(f"{self.root}/{d}")
            os.chmod(f"{self.root}/{d}", mode)
        os.chmod(f"{self.root}/v000", 0o777)
        for n, content in ((".glidenfs-key", secrets.token_bytes(32)), (".glidenfs-epoch", b"GNFSNEW1")):
            fd = os.open(f"{self.root}/private/{n}", os.O_WRONLY | os.O_CREAT, 0o600)
            os.write(fd, content)
            os.close(fd)
        sh("chown", "-R", "4294967294:4294967294", f"{self.root}/private")

    def fill(self, files):
        if files:
            os.mkdir(f"{self.root}/v000/files", 0o777)
            for n in range(files):
                with open(f"{self.root}/v000/files/f{n}", "wb") as f:
                    f.write(b"x" * 64)

    def line(self, suffix=""):
        return (f"{self.name} {self.port} {self.root}{suffix} {self.pool} {self.inc} {self.generation} "
                f"{','.join(self.grant)} {' '.join(self.extra)}").rstrip()


# ---------------------------------------------------------------- the launcher, as its caller sees it
class Launcher:
    def __init__(self, bench, volumes, hold_ms, plant, flags, state, binary, address=HOST, api=API, netns=None,
                 suffix="", tokens=None):
        """`suffix`: where this server mounts the volumes. `tokens`: what another server handed it, as if it had kept it."""
        self.binary = binary
        self.address, self.api, self.netns, self.suffix, self.tokens = address, api, netns, suffix, tokens or {}
        self.bench, self.volumes, self.hold_ms, self.plant, self.flags, self.state = bench, volumes, hold_ms, plant, flags, state
        self.proc, self.lines = None, []  # (microseconds, volume, text)

    def write_volumes(self):
        with open(f"{self.state}/volumes.new", "w") as f:
            f.write("".join(v.line(self.suffix) + "\n" for v in self.volumes))
        os.rename(f"{self.state}/volumes.new", f"{self.state}/volumes")

    def start(self):
        os.makedirs(f"{self.state}/gates", exist_ok=True)
        self.write_volumes()
        os.makedirs(f"{self.state}/kept", exist_ok=True)
        for name, token in self.tokens.items():
            with open(f"{self.state}/kept/{name}", "w") as f:
                f.write(token)
        self.tokens = {}
        for v in self.volumes:
            os.makedirs(v.root + self.suffix, exist_ok=True)
        enter = ["nsenter", f"--net=/run/netns/{self.netns}"] if self.netns else []
        binary = f"{self.bench.bin}/launcher" + (f"-{self.plant}" if self.plant else "")
        self.proc = subprocess.Popen([*enter, binary, "--state", self.state, "--address", self.address, "--api", self.api,
                                      "--glidenfs", f"{self.bench.bin}/{self.binary}", "--ids", IDS,
                                      "--hold-ms", str(self.hold_ms),
                                      "--", *self.flags],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=open(f"{self.bench.out}/launcher.err", "a"),
                                     text=True)
        threading.Thread(target=self.follow, args=(self.proc,), daemon=True).start()

    def keep_log(self):
        """The servers' stderr goes where the other logs are."""
        log = f"{self.state}/glidenfs.log"
        if os.path.exists(log):
            shutil.copy(log, f"{self.bench.out}/glidenfs-{os.path.basename(self.state)}.log")

    def follow(self, proc):
        with open(f"{self.bench.out}/launcher.log", "a") as log:
            for line in proc.stdout:
                log.write(line)
                log.flush()
                t, vol, text = line.rstrip("\n").split(" ", 2)
                self.lines.append((int(t), vol, text))

    def mark(self):
        return len(self.lines)

    def seen(self, v, pattern, since=0):
        for t, vol, text in self.lines[since:]:
            if vol in (v.name, "-") and re.search(pattern, text):
                return (t, text)
        return None

    def wait(self, v, pattern, since=0, limit=400):
        def found():
            if self.proc.poll() is not None:
                raise Fail("the launcher ended: " + read(f"{self.bench.out}/launcher.log")[-3000:])
            return self.seen(v, pattern, since)
        return wait_for(found, limit, f"{v.name} never said {pattern!r}; last: {[x[2] for x in self.lines if x[1] == v.name][-4:]}", every=0.02)

    def phase(self, v):
        for _, vol, text in reversed(self.lines):
            if vol == v.name:
                m = re.search(r"-> (\w+)", text) or re.search(r"^recover .*?token=\w+ (\w+)", text)
                if m:
                    return m[1]
        return None

    def wait_phase(self, v, name, limit=400):
        return wait_for(lambda: self.phase(v) == name, limit, f"{v.name} not {name}: {self.phase(v)}", every=0.02)

    # gates: see launcher/src/gate.rs
    def gate(self, point, *volumes):
        for v in volumes:
            try:
                os.unlink(f"{self.state}/gates/{point}.at.{v.name}")
            except FileNotFoundError:
                pass
        with open(f"{self.state}/gates/{point}", "a") as f:
            f.write("".join(v.name + "\n" for v in volumes))

    def open_gate(self, point):
        try:
            os.unlink(f"{self.state}/gates/{point}")
        except FileNotFoundError:
            pass

    def busy(self, v, limit=400):
        """Until the server has said that `v`'s client is connected: before that an export counts as idle."""
        def now():
            for _, vol, text in reversed(self.lines):
                if vol == v.name and "->" in text:
                    return "-> Awake { idle_since: None }" in text
            return False
        wait_for(now, limit, f"{v.name} never busy ({self.phase(v)})")

    def arrived(self, point, v, limit=400):
        wait_for(lambda: os.path.exists(f"{self.state}/gates/{point}.at.{v.name}"), limit, f"{v.name} never reached {point} ({self.phase(v)})")

    def open_all(self):
        for f in os.listdir(f"{self.state}/gates"):
            if ".at." not in f:
                self.open_gate(f)

    def update(self):
        open(f"{self.state}/gates/update", "w").close()

    def freeze(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGSTOP)

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    def kept(self, v):
        try:
            return read(f"{self.state}/kept/{v.name}")
        except FileNotFoundError:
            return None


# ---------------------------------------------------------------- sandboxes: Firecracker guests with a hard NFSv4.1 mount
class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


class Guest:
    def __init__(self, bench, v):
        self.bench, self.v, self.sock, self.proc, self.paused, self.buffer = bench, v, None, None, False, b""

    def boot(self):
        i, v = self.v.i, self.v
        sh("ip", "tuntap", "add", f"tap{i}", "mode", "tap")
        sh("ip", "link", "set", f"tap{i}", "master", "br0", "up")
        cfg = {"boot-source": {"kernel_image_path": f"{self.bench.kit}/vmlinux-x86_64",
                               "boot_args": "console=ttyS0 reboot=k panic=-1 pci=off root=/dev/vda ro init=/init.sh quiet "
                                            f"srv={v.server} port={v.port} id={i} ip={v.peer}::{HOST}:255.255.0.0:vm{i}:eth0:off"},
               "drives": [{"drive_id": "root", "path_on_host": f"{WORK}/base.img", "is_root_device": True, "is_read_only": True}],
               "network-interfaces": [{"iface_id": "eth0", "host_dev_name": f"tap{i}", "guest_mac": "52:54:00:%02x:%02x:%02x" % (0, i // 256, i % 256)}],
               "machine-config": {"vcpu_count": 1, "mem_size_mib": 192}}
        with open(f"{WORK}/vm{i}.json", "w") as f:
            json.dump(cfg, f)
        self.api_path = f"{WORK}/fc{i}.sock"
        self.proc = subprocess.Popen([f"{self.bench.kit}/firecracker", "--api-sock", self.api_path, "--config-file", f"{WORK}/vm{i}.json"],
                                     stdin=subprocess.DEVNULL, stdout=open(f"{self.bench.out}/vm{i}.console", "w"), stderr=subprocess.STDOUT)

    def state(self, state):
        c = UnixHTTP(self.api_path)
        c.request("PATCH", "/vm", json.dumps({"state": state}), {"content-type": "application/json"})
        r = c.getresponse()
        r.read()
        check(r.status == 204, f"firecracker {state}: {r.status}")
        c.close()
        self.paused = state == "Paused"

    def pause(self):
        """Empty its caches first, so the next look has to ask the server."""
        if not self.paused:
            self.run("os.sync(); open('/proc/sys/vm/drop_caches','w').write('3')", pre="import os")
            self.state("Paused")

    def resume(self):
        if self.paused:
            self.state("Resumed")

    def send(self, code):
        self.sock.sendall(base64.b64encode(code.encode()) + b"\n")

    def pending(self):
        ready, _, _ = select.select([self.sock], [], [], 0)
        return not ready and b"\n" not in self.buffer

    def receive(self, limit=600):
        self.sock.settimeout(limit)
        while b"\n" not in self.buffer:
            try:
                got = self.sock.recv(65536)
            except TimeoutError:
                raise Fail(f"guest {self.v.i} did not answer in {limit} s")
            check(got, f"guest {self.v.i} is gone: " + read(f"{self.bench.out}/vm{self.v.i}.console")[-2000:])
            self.buffer += got
        line, self.buffer = self.buffer.split(b"\n", 1)
        word, said = line.decode().split(" ", 1)
        said = base64.b64decode(said).decode()
        check(word == "OK", f"guest {self.v.i}: {said}")
        return ast.literal_eval(said)

    def run(self, code, pre="import os, fcntl, hashlib, errno, threading, time, subprocess", limit=600):
        self.send(f"{pre}\n{code}")
        return self.receive(limit)

    def kill(self):
        if self.proc:
            self.proc.kill()
            self.proc = None


# ---------------------------------------------------------------- callers from the host
def null_call(port, source=None, limit=200, server=HOST):
    """One NFSv4 NULL call on one connection: True if that connection is answered, False if it is closed or refused.
    A caller that never becomes a client."""
    s = socket.socket()
    s.settimeout(limit)
    try:
        if source:
            s.bind((source, 0))
        s.connect((server, port))
        body = struct.pack(">IIIIIIIIII", 0x1234, 0, 2, 100003, 4, 0, 0, 0, 0, 0)
        s.sendall(struct.pack(">I", 0x80000000 | len(body)) + body)
        got = b""
        while len(got) < 8:
            more = s.recv(64)
            if not more:
                return False
            got += more
        return struct.unpack(">I", got[4:8])[0] == 0x1234
    except (ConnectionError, TimeoutError):
        return False
    finally:
        s.close()


def shut_down_fs(path):
    """EXT4_IOC_SHUTDOWN without a log flush: from here the file system writes nothing, so what is only in its page
    cache is lost, and unmounting it needs no disk."""
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, 0x8004587D, struct.pack("I", 2))
    finally:
        os.close(fd)


class Mount:
    """The host's own kernel client, a second client of a volume."""
    def __init__(self, bench, v, name="probe", opts="soft,timeo=600,retrans=2"):
        self.path = f"{WORK}/{name}{v.i}"
        os.makedirs(self.path, exist_ok=True)
        sh("mount", "-t", "nfs4", "-o", f"vers=4.1,proto=tcp,sec=sys,{opts},port={v.port}", f"{v.server}:/v000", self.path, timeout=600)

    def umount(self):
        sh("umount", self.path)

    def try_lock(self, name, how="flock", limit=30):
        """'GIVEN', 'refused', or 'waiting' (the server answers neither within `limit`, as in a grace period).
        A given lock is let go of at once: `hold_lock` keeps it."""
        answer, holder = self.hold_lock(name, how, limit)
        if holder:
            holder.communicate(timeout=limit)
        return answer

    def hold_lock(self, name, how="flock", limit=30):
        """As `try_lock`, with the process that holds a given lock until its stdin is closed (else None)."""
        code = (f"import fcntl,os,sys\nfd=os.open({self.path + '/' + name!r},os.O_RDWR)\n"
                f"try: fcntl.{how}(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept OSError: sys.exit(3)\n"
                "print(flush=True)\nsys.stdin.read()")
        p = subprocess.Popen(["python3", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        if not select.select([p.stdout], [], [], limit)[0]:
            p.kill()
            p.communicate()
            return "waiting", None
        if p.stdout.readline():
            return "GIVEN", p
        rc = p.wait()
        p.communicate()
        return "refused" if rc == 3 else f"error {rc}", None
