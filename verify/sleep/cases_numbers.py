"""11: numbers. Every time is from the resume of a paused guest to the reply of its first look at a file it has never
seen, after its volume slept by the core's own rule (lease lapse, then the hold time). Without the power-cut device."""
import os, statistics, subprocess, time
from bench import CG, HOST, USER, Mount, attempt, check, serving

FILES = 300


def pct(xs):
    s = sorted(xs)
    at = lambda q: round(s[min(len(s) - 1, int(q * len(s)))], 1)
    return f"p50 {at(.5)} p95 {at(.95)} p99 {at(.99)} max {round(s[-1], 1)} n={len(s)}"


def sample(b, L, v, phase, n):
    mark, s3 = L.mark(), b.s3_mark()
    t0 = time.monotonic_ns() / 1000
    v.guest.resume()
    v.guest.run(f"os.stat('/mnt/s/files/f{n}')")
    at = time.monotonic_ns() / 1000
    steps = {}
    for t, vol, text in L.lines[mark:]:
        if vol != v.name:
            continue
        for key, mark_of in (("called", "Called ->"), ("attached", "Attached {"), ("added", "added"), ("ready", "Ready ->")):
            if text.startswith(mark_of):
                steps.setdefault(key, t)
    ms = lambda a, z: (z - a) / 1000
    row = dict(vol=v.i, phase=phase, total=ms(t0, at), s3=b.s3_since(s3))
    if len(steps) == 4:
        row.update(reconnect=ms(t0, steps["called"]), attach_mount=ms(steps["called"], steps["attached"]),
                   add=ms(steps["attached"], steps["added"]), ready=ms(steps["added"], steps["ready"]), reply=ms(steps["ready"], at))
    b.rec("call", **row)
    return row


def numbers(b, plant, cycles, count=32, cold=32):
    vols = [b.volume(guest=True, files=FILES) for _ in range(count)]
    L = b.launcher(vols, plant=plant)
    serving(b, L, vols)
    b.boot(vols, L)

    def asleep():
        for v in vols:
            L.wait_phase(v, "Asleep", 600)

    def rows():
        warm, s3_sleep = [], []
        for round_ in range(2):
            s3 = b.s3_mark()
            for v in vols:
                v.guest.pause()
            asleep()
            s3_sleep.append({k: round(n / count, 1) for k, n in b.s3_since(s3).items()})
            for v in vols:
                warm.append(sample(b, L, v, "warm", 10 + round_))
        report("warm", warm)
        b.rec("s3_per_sleep", rounds=s3_sleep)
        cold_rows = []
        for i in range(cold):
            v = vols[i % count]
            for u in vols:
                u.guest.pause()
            asleep()
            b.gfs.restart_empty()
            cold_rows.append(sample(b, L, v, "cold", 100 + i))
        report("cold", cold_rows)
        return ""

    def report(phase, rows_):
        keys = [k for k in ("total", "reconnect", "attach_mount", "add", "ready", "reply") if all(k in r for r in rows_)]
        b.rec("numbers", phase=phase, **{k: pct([r[k] for r in rows_]) for k in keys})
        s3 = {}
        for r in rows_:
            for k, n in r["s3"].items():
                s3.setdefault(k, []).append(n)
        b.rec("s3_per_wake", phase=phase, median={k: statistics.median(n) for k, n in s3.items()})
    attempt(b, "numbers", "first-call", f"first call after sleep, {count} volumes x 2 warm and {cold} with an emptied GlideFS cache", rows)


def awake(b, plant, cycles, rounds=5, ops=2000):
    """The awake path under a launcher against the same server started from a command line: the sleep code is not in it."""
    v = b.volume()
    command = f"{b.out}/awake.log"

    def measure():
        m = Mount(b, v, "perf", "hard")
        t = time.monotonic()
        for n in range(ops):
            fd = os.open(f"{m.path}/a{n % 100}", os.O_WRONLY | os.O_CREAT, 0o644)
            os.write(fd, b"x" * 4096)
            os.fsync(fd)
            os.close(fd)
            os.stat(f"{m.path}/a{n % 100}")
        took = time.monotonic() - t
        m.umount()
        return ops / took

    def run():
        got = {"launcher": [], "command-line": []}
        for r in range(rounds):
            L = b.launcher([v], hold_ms=10**9, plant=plant, name=f"awake{r}")
            serving(b, L, [v])
            got["launcher"].append(measure())
            L.kill()
            time.sleep(3)
            # As under the launcher, the server starts inside its own cgroup.
            join = ["sh", "-c", f"echo $$ > {CG}/supervisor/cgroup.procs && exec \"$@\"", "sh"]
            server = subprocess.Popen([*join, f"{b.bin}/glidenfs-prepare", "--user", f"{USER}:{USER}", "--claims", f"{b.out}/claims{r}", "--cgroup", CG,
                                       "--export", HOST, str(v.port), v.root, ",".join(v.grant), str(v.base), "--", f"{b.bin}/glidenfs", "--cgroup", CG,
                                       str(1 << 30), "2048", "--recovery", "--attested"], stdout=subprocess.PIPE, stderr=open(command, "a"), text=True)
            check(server.stdout.readline().strip().startswith("READY"), "the command-line server never got ready")
            got["command-line"].append(measure())
            server.terminate()
            server.wait(60)
            time.sleep(3)
        a, c = statistics.median(got["launcher"]), statistics.median(got["command-line"])
        b.rec("awake", **{k: [round(x) for x in xs] for k, xs in got.items()})
        check(a >= 0.95 * c, f"launcher {a:.0f} ops/s, command line {c:.0f}")
        return f"create+write+fsync+stat ops/s: under the launcher {a:.0f}, from a command line {c:.0f}"
    attempt(b, "numbers", "awake-path", "throughput of an awake volume served by the launcher is within 5 % of the same server alone", run)
