#!/usr/bin/env python3
"""Root, throwaway machine, binaries in /usr/local/bin. 256 real volumes on one
server, each its own ext4: what an idle and a busy one cost, and what four
neighbours see while one volume is filled to its limits. Kernel mounts.

  scale.py MEMORY_BYTES [fill | idle | capped | writes | restart]
    fill    (default) 256 volumes; volume 0 to every limit beside four others
    idle    256 volumes, mounted, nothing done: memory alone
    capped  5 volumes with too little memory for volume 0's opens: it alone is
            killed by its cgroup
    writes  5 volumes, 4 GiB written to volume 0: more than its memory
    restart 5 volumes, volume 0's process killed with COUNT (default 130,000) files open
"""
import errno, fcntl, glob, os, random, resource, socket, struct, subprocess, sys, threading, time

from many import PORT, Server, ip, sh, volumes

MEMORY = int(sys.argv[1]) if len(sys.argv) > 1 else 1 << 30
MODE = sys.argv[2] if len(sys.argv) > 2 else "fill"
# Files made before the server starts, so that reaching the open limit does
# not wait for 131,000 durable creates.
MADE = 135_000
CG = "/sys/fs/cgroup/system.slice/gnfs-many.service"
X, NEIGHBOURS = 0, (1, 2, 3, 4)
SOURCES = [f"10.99.0.{n}" for n in range(1, 41)]
OFD_SETLK = 37


def mount(i):
    # A run that died leaves a mount whose server is gone.
    subprocess.run(["umount", "-f", "-l", f"/mnt/s{i}"], capture_output=True)
    os.makedirs(f"/mnt/s{i}", exist_ok=True)
    sh(f"timeout 120 mount -t nfs4 -o vers=4.1,port={PORT + i},proto=tcp,sec=sys,hard {ip}:/v000 /mnt/s{i}")
    return f"/mnt/s{i}"


def work(root, stop, samples, errors):
    """One program doing ordinary things: a sample is one round of them."""
    data = os.urandom(16384)
    n = 0
    try:
        os.makedirs(f"{root}/w", exist_ok=True)
        while not stop.is_set():
            t = time.monotonic()
            p = f"{root}/w/f{n % 64}"
            with open(p, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            with open(p, "r+b") as f:
                assert f.read() == data
                fcntl.lockf(f, fcntl.LOCK_EX)
                fcntl.lockf(f, fcntl.LOCK_UN)
            os.rename(p, p + ".r")
            os.stat(p + ".r")
            os.unlink(p + ".r")
            samples.append(time.monotonic() - t)
            n += 1
    except OSError as e:
        errors.append(f"{root}: {e}")


class Load:
    def __init__(self, roots):
        self.stop, self.samples, self.errors = threading.Event(), [], []
        self.threads = [threading.Thread(target=work, args=(r, self.stop, self.samples, self.errors), daemon=True) for r in roots]
        self.t0 = time.monotonic()
        for t in self.threads:
            t.start()

    def end(self, tag):
        took = time.monotonic() - self.t0
        self.stop.set()
        for t in self.threads:
            t.join(120)
        hung = sum(t.is_alive() for t in self.threads)
        v = sorted(self.samples) or [0]
        at = lambda p: v[min(len(v) - 1, int(p * len(v)))] * 1000
        print(f"{tag}: {len(self.samples)} rounds in {took:.1f} s, p50 {at(.5):.1f} ms p95 {at(.95):.1f} ms p99 {at(.99):.1f} ms max {v[-1] * 1000:.0f} ms;"
              f" errors {self.errors[:3]} hung {hung}", flush=True)


def beside(tag, roots, fill, least=8):
    """Run `fill` while the neighbours work, for at least `least` seconds."""
    load = Load(roots)
    t = time.monotonic()
    said = fill()
    fill_s = time.monotonic() - t
    time.sleep(max(0, least - fill_s))
    print(f"{tag}: {said} ({fill_s:.1f} s)", flush=True)
    load.end(f"  neighbours during {tag}")


def cell(i):
    return f"{CG}/export-{268435456 + i * 1048577}"


def number(path):
    try:
        return int(open(path).read())
    except OSError:
        return 0


def memory(tag):
    cells = [d for d in glob.glob(f"{CG}/export-*") if not d.endswith(".open")]
    own = sorted(number(f"{d}/memory.current") for d in cells)
    helpers = sorted(number(f"{d}.open/memory.current") for d in cells)
    avail = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
    print(f"memory {tag}: {len(own)} exports, each p50 {own[len(own) // 2] >> 10} KiB max {own[-1] >> 10} KiB; helper p50 {helpers[len(helpers) // 2] >> 10} KiB;"
          f" all exports {sum(own) >> 20} MiB, helpers {sum(helpers) >> 20} MiB; MemAvailable {avail >> 10} MiB", flush=True)


def peak(i):
    d = cell(i)
    events = dict(l.split() for l in open(f"{d}/memory.events"))
    print(f"  volume {i}: memory.current {number(d + '/memory.current') >> 20} MiB, peak {number(d + '/memory.peak') >> 20} MiB,"
          f" threads {number(d + '/pids.current')} (peak {number(d + '/pids.peak')}), oom_kill {events.get('oom_kill')}", flush=True)


def code(e):
    return errno.errorcode.get(e.errno, e.errno)


held = []


def opens(root):
    def fill():
        for n in range(MADE):
            try:
                held.append(os.open(f"{root}/o/{n}", os.O_RDWR))
            except OSError as e:
                again = []
                for k in range(1, 4):
                    try:
                        held.append(os.open(f"{root}/o/{MADE - k}", os.O_RDWR))
                        again.append("opened")
                    except OSError as r:
                        again.append(code(r))
                return f"{n} files held open, then {code(e)} ({e.strerror}), then {again}"
        return f"{MADE} files held open, no refusal"

    return fill


def locks(root, count):
    def fill():
        path = f"{root}/locked"
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o644))
        times = []
        for n in range(count):
            try:
                fd = os.open(path, os.O_RDWR)
                held.append(fd)
                t = time.monotonic()
                # An open-file-description lock: each is an owner of its own.
                fcntl.fcntl(fd, OFD_SETLK, struct.pack("hhqqi4x", fcntl.F_RDLCK, 0, n * 2, 1, 0))
                times.append(time.monotonic() - t)
            except OSError as e:
                return f"{n} lock owners, then {code(e)}"
        mid = lambda v: sorted(v)[len(v) // 2] * 1000
        return f"{count} lock owners on one file, LOCK p50 first 1000 {mid(times[:1000]):.2f} ms, last 1000 {mid(times[-1000:]):.2f} ms"

    return fill


def release():
    for fd in held:
        os.close(fd)
    held.clear()
    return "closed"


def connections(i):
    socks = []

    def fill():
        # An attested export takes reserved source ports alone.
        for source in SOURCES:
            for port in range(600, 632):
                s = socket.socket()
                s.settimeout(5)
                try:
                    s.bind((source, port))
                    s.connect((ip, PORT + i))
                    socks.append(s)
                except OSError:
                    s.close()
        time.sleep(1)
        open_ = 0
        for s in socks:
            s.setblocking(False)
            try:
                open_ += s.recv(1) != b""
            except BlockingIOError:
                open_ += 1
            except OSError:
                pass
        return f"{len(socks)} connections tried from {len(SOURCES)} addresses, {open_} held open beside the mount"

    return fill, socks


def writes(root, f=None):
    def fill():
        block, t = os.urandom(1 << 20), time.monotonic()
        with f or open(f"{root}/big", "wb") as out:
            for _ in range(1024):
                out.write(block)
            out.flush()
            os.fsync(out.fileno())
        return f"1 GiB written and fsynced at {1024 / (time.monotonic() - t):.0f} MiB/s"

    return fill


def premade():
    """Volume X's files, written to its file system before it is served."""
    root = f"/srv/many/e{X}/v000/o"
    os.makedirs(root)
    for n in range(MADE):
        os.close(os.open(f"{root}/{n}", os.O_CREAT, 0o666))
    os.chmod(root, 0o777)
    os.sync()


def said():
    lines = sh("journalctl -u gnfs-many --since -30min -o cat").splitlines()
    seen = {}
    for line in lines:
        key = "".join(c for c in line if not c.isdigit())
        seen.setdefault(key, [line, 0])[1] += 1
    for line, n in list(seen.values())[:30]:
        print(f"  server ({n}x): {line[:200]}")


def serve(count):
    """`count` volumes, mounted, on one server of 256 slots."""
    volumes(count=count, size="64M", sizes={X: "8G"})
    if MODE != "idle":
        premade()
    # A volume's device keeps no second copy in the page cache, as a real disk
    # does not; a loop over a buffered image would, charged to the export.
    sh("for d in $(losetup -nO NAME); do losetup --direct-io=on $d; done")
    print("loop direct io:", sorted(set(sh("losetup -nO DIO").split())), flush=True)
    ids = list(range(count))
    s = Server(ids, memory=MEMORY, peers={X: ",".join([ip] + SOURCES)})
    took, ready = s.ready(count)
    print(f"{ready} volumes ready in {took:.1f} s, memory.max {MEMORY >> 20} MiB each", flush=True)
    time.sleep(5)
    memory("idle, never mounted")
    roots = [mount(i) for i in ids]
    time.sleep(5)
    memory("mounted, idle")
    return s, ids, roots


def finish(s, ids):
    said()
    for i in ids:
        subprocess.run(["umount", "-f", "-l", f"/mnt/s{i}"])
    half, last, dirty = s.stop_all(ids)
    print(f"stop all: {last:.1f} s, not clean: {dirty[:3]}", flush=True)
    s.close()


def capped():
    s, ids, roots = serve(5)
    near = [roots[i] for i in NEIGHBOURS]
    beside("nothing (baseline)", near, lambda: "quiet", 20)
    fill = subprocess.Popen([sys.executable, "-u", "-c", f"import scale; print(scale.opens({roots[X]!r})(), flush=True)"])

    def killed():
        for _ in range(600):
            events = open(f"{cell(X)}/memory.events").read()
            if "oom_kill 0" not in events:
                return "volume 0 was killed for memory"
            if fill.poll() is not None:
                return "the fill ended and volume 0 was not killed"
            time.sleep(0.2)
        return "not killed within 120 s"

    beside("opens past the memory limit", near, killed, 20)
    peak(X)
    fill.kill()
    for i in NEIGHBOURS:
        peak(i)
    subprocess.run(["umount", "-f", "-l", f"/mnt/s{X}"])
    finish(s, ids)


def written(s, ids, roots):
    def fill():
        try:
            done = subprocess.run(["timeout", "-s", "KILL", "120", "dd", "if=/dev/urandom", f"of={roots[X]}/big", "bs=1M", "count=4096", "conv=fsync"], capture_output=True, text=True)
            return f"4 GiB: rc {done.returncode} {done.stderr.strip().splitlines()[-1:]}"
        except OSError as e:
            return f"4 GiB: {code(e)}"

    beside("4 GiB of writes", [roots[i] for i in NEIGHBOURS], fill)
    peak(X)

    def scattered():
        """4 KiB pieces all over a 2 GiB file, which the client commits when
        it pleases."""
        rand, t, n = random.Random(1), time.monotonic(), 0
        with open(f"{roots[X]}/scattered", "wb") as out:
            out.truncate(2 << 30)
            block = os.urandom(4096)
            while time.monotonic() - t < 40:
                os.pwrite(out.fileno(), block, rand.randrange(1 << 19) * 4096)
                n += 1
            os.fsync(out.fileno())
        return f"{n} scattered writes of 4 KiB, {n * 4096 >> 20} MiB"

    beside("scattered writes", [roots[i] for i in NEIGHBOURS], scattered)
    peak(X)


def opened_on_client(root):
    """OPENs and errors the kernel client has seen on this mount."""
    text = open("/proc/self/mountstats").read().split(f"mounted on {root} ")[1].split("\ndevice ")[0]
    ops = {l.split(":")[0].strip(): l.split()[1:] for l in text.splitlines() if ":" in l}
    return {k: ops[k][0] for k in ("OPEN", "OPEN_NOATTR", "TEST_STATEID", "RECLAIM_COMPLETE") if k in ops}


def restarted(s, ids, roots):
    near = [roots[i] for i in NEIGHBOURS]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 130_000
    for n in range(count):
        held.append(os.open(f"{roots[X]}/o/{n}", os.O_RDWR))
    peak(X)
    victim = int(open(f"{cell(X)}/cgroup.procs").readline())
    print("  client before the kill:", opened_on_client(roots[X]), flush=True)

    def killed():
        os.kill(victim, 9)
        # Past the grace period, every held file must work again.
        check = subprocess.Popen(["timeout", "-s", "KILL", "420", "sh", "-c", f"sleep 2; echo after > {roots[X]}/after && sync {roots[X]}/after"])
        t = time.monotonic()
        rc = check.wait(450)
        print("  client after:", opened_on_client(roots[X]), flush=True)
        return f"a new file after the kill: rc {rc} in {time.monotonic() - t:.0f} s"

    beside(f"volume 0 killed with {count} files open", near, killed)
    helper = dict(l.split() for l in open(f"{cell(X)}.open/memory.events"))
    print(f"  helper: oom_kill {helper.get('oom_kill')}, peak {number(cell(X) + '.open/memory.peak') >> 20} MiB", flush=True)
    peak(X)


def alone(body):
    def run():
        s, ids, roots = serve(5)
        body(s, ids, roots)
        said()
        # A file held on a mount whose server is gone is never closed.
        release()
        for i in ids:
            subprocess.run(["timeout", "30", "umount", "-f", "-l", f"/mnt/s{i}"])
        sh("systemctl kill -s KILL gnfs-many")

    return run


def rate(s, ids, roots):
    """A write stream's speed as each limit is filled, one after another."""
    # Opened first: a full open table takes no new file.
    files = [open(f"{roots[X]}/r{n}", "wb") for n in range(5)]

    def write(tag):
        ops = lambda: [int(v) for v in open("/proc/self/mountstats").read().split(f"mounted on {roots[X]} ")[1].split("\ndevice ")[0].split("\t       WRITE:")[1].splitlines()[0].split()]
        high = lambda: dict(l.split() for l in open(f"{cell(X)}/memory.events"))["high"]
        stalled = lambda: int(open(f"{cell(X)}/memory.pressure").read().split("full")[1].split("total=")[1]) / 1e6
        if len(sys.argv) > 3:
            open(f"{cell(X)}/memory.high", "w").write(sys.argv[3])
        before, h, p = ops(), high(), stalled()
        t = time.monotonic()
        with files.pop() as out:
            for _ in range(256):
                out.write(os.urandom(1 << 20))
                if time.monotonic() - t > 40:
                    break
            out.flush()
            os.fsync(out.fileno())
        took, after = time.monotonic() - t, ops()
        n = max(1, after[0] - before[0])
        print(f"{tag}: {(after[3] - before[3]) / 2**20 / took:.0f} MiB/s, {n} WRITEs, queue {(after[5] - before[5]) / n:.1f} ms, RTT {(after[6] - before[6]) / n:.1f} ms; memory.high events {h} -> {high()},"
              f" memory {number(cell(X) + '/memory.current') >> 20} MiB, stalled for memory {stalled() - p:.1f} s", flush=True)
        stat = dict(l.split() for l in open(f"{cell(X)}/memory.stat"))
        print("  ", {k: int(stat[k]) >> 20 for k in ("anon", "file", "kernel", "sock", "file_dirty", "file_writeback")}, flush=True)
        print("  ", sh(f"ss -tn state established '( sport = :{PORT + X} )' | grep -v 10.99 | head -4"), flush=True)

    write("nothing held")
    print(locks(roots[X], 20_000)(), flush=True)
    write("20,000 lock owners")
    print(opens(roots[X])(), flush=True)
    write("opens to the limit")
    wire, socks = connections(X)
    print(wire(), flush=True)
    write("connections to the limit")
    for sock in socks:
        sock.close()
    write("connections closed")


def idle():
    s, ids, _ = serve(256)
    finish(s, ids)


def fill():
    s, ids, roots = serve(256)
    load = Load(roots)
    time.sleep(30)
    memory("256 busy")
    load.end("all 256 busy, one program each")

    near = [roots[i] for i in NEIGHBOURS]
    beside("nothing (baseline)", near, lambda: "quiet", 20)

    # Every limit at once: what is opened first is inside the limit.
    big = open(f"{roots[X]}/big", "wb")
    wire, socks = connections(X)
    beside("20,000 lock owners", near, locks(roots[X], 20_000))
    beside("opens to the limit", near, opens(roots[X]))
    peak(X)
    beside("connections to the limit", near, wire)
    peak(X)
    beside("1 GiB of writes with everything else held", near, writes(roots[X], big))
    peak(X)
    memory("volume 0 full")
    for sock in socks:
        sock.close()
    beside("closing it all", near, release)
    finish(s, ids)


def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (500_000, 500_000))
    sh("sysctl -qw fs.file-max=2000000 fs.nr_open=1000000")
    sh("modprobe dummy; ip link show gnfsd >/dev/null 2>&1 || ip link add gnfsd type dummy; ip link set gnfsd up")
    for source in SOURCES:
        sh(f"ip addr replace {source}/32 dev gnfsd")
    {"fill": fill, "idle": idle, "capped": capped, "writes": alone(written), "restart": alone(restarted), "rate": alone(rate)}[MODE]()
    print("SCALE: DONE", flush=True)


if __name__ == "__main__":
    main()
