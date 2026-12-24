#!/usr/bin/env python3
"""What one GlideFS disk costs a server. usage: run.py smoke|full|rest|sizes <glidefs> <out>   (root, throwaway machine only)

Every number is appended to <out>/raw.jsonl and printed, so a lost machine still leaves the log.
"""
import collections, glob, json, os, re, resource, shutil, signal, subprocess, sys, threading, time, urllib.error, urllib.request

MODE, BIN, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
SMOKE = MODE == "smoke"
# "rest": the counts the first full run did not reach (it ran under the default 1024 open files), then the sizes axis
COUNTS = [0, 8] if SMOKE else [32, 128, 256] if MODE == "rest" else [0, 1, 32, 128, 256]
IDLE_S, LIGHT_S, BUSY_S = (60, 60, 40) if SMOKE else (300, 240, 90)
GIB_LEVELS = [1] if SMOKE else [1, 10, 50]
SIZE_GB = 1024  # beyond compute/instd/src/volume/manager.rs:73 DEFAULT_VOLUME_SIZE_GB
WORK, API = "/work/gm", "http://127.0.0.1:9113"
KEY, SECRET = "benchkey", "benchsecret0123456789"
S3LOG = f"{WORK}/s3.access.log"
daemon = None
generation = 0

def now():
    return time.strftime("%H:%M:%SZ", time.gmtime())

def rec(kind, **kw):
    line = json.dumps(dict(t=now(), kind=kind, **kw))
    print(line, flush=True)
    with open(f"{OUT}/raw.jsonl", "a") as f:
        f.write(line + "\n")

def sh(*a, check=True):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(a)}: {p.returncode} {p.stderr.strip()}")
    return p.stdout

def read(p):
    with open(p) as f:
        return f.read()

# ---------------------------------------------------------------- GlideFS and its API
def api(method, path, body=None, timeout=600):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            b = r.read()
            return r.status, json.loads(b) if b.strip().startswith((b"{", b"[")) else b.decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def start(tag, disk_gb, mem_gb, ssd_gb, nr_queues=4):
    """A fresh GlideFS with an empty cache directory. Settings as the lab node (/etc/glidefs/glidefs.toml), sizes as given."""
    global daemon, generation
    generation += 1
    cache = f"{WORK}/cache{generation}"
    os.makedirs(cache)
    cfg = f"{WORK}/glidefs.toml"
    with open(cfg, "w") as f:
        f.write(f'[cache]\ndir = "{cache}"\ndisk_size_gb = {disk_gb}\nmemory_size_gb = {mem_gb}\nssd_cache_size_gb = {ssd_gb}\n\n'
                f'[storage]\nurl = "s3://glide/data"\n\n[aws]\nendpoint = "http://127.0.0.1:7070"\nallow_http = "true"\nregion = "us-east-1"\n'
                f'access_key_id = "{KEY}"\nsecret_access_key = "{SECRET}"\n\n[servers.nbd]\nmax_s3_uploads = 16\napi_address = "127.0.0.1:9113"\n\n'
                f'[servers.ublk]\nnr_queues = {nr_queues}\n')
    log = open(f"{OUT}/glidefs-{tag}.log", "a")
    os.makedirs(f"{cache}/tmp")
    env = dict(os.environ, TMPDIR=f"{cache}/tmp", RUST_LOG="warn", NO_COLOR="1", _RJEM_MALLOC_CONF="stats_print:true,stats_print_opts:ax" +
               (",stats_interval:8388608,stats_interval_opts:ax" if tag.startswith("s") else ""))
    daemon = subprocess.Popen([BIN, "run", "-c", cfg], stdout=log, stderr=log, env=env)
    for _ in range(600):
        try:
            if api("GET", "/health", timeout=2)[0] == 200:
                return cache
        except Exception:
            pass
        if daemon.poll() is not None:
            raise RuntimeError("glidefs exited: " + read(f"{OUT}/glidefs-{tag}.log")[-3000:])
        time.sleep(0.1)
    raise RuntimeError("glidefs not ready")

def stop(cache):
    daemon.send_signal(signal.SIGTERM)  # jemalloc prints its statistics on the way out
    try:
        daemon.wait(300)
    except subprocess.TimeoutExpired:
        rec("stop_timeout")
        daemon.kill()
        daemon.wait()
    shutil.rmtree(cache, ignore_errors=True)

def info(name):
    st, b = api("GET", "/api/exports")
    assert st == 200, (st, b)
    return next(e for e in b["exports"] if e["name"] == name)

def create(name, src=None, size_gb=SIZE_GB):
    body = dict(size_gb=size_gb, transport="ublk")
    if src:
        body["from"] = src
    st, b = api("PUT", f"/api/exports/{name}?intent=create&holder=1:1&class=instance", body)
    if st not in (200, 201):
        raise RuntimeError(f"create {name}: {st} {b}")
    return (b.get("device") if isinstance(b, dict) else None) or info(name)["device"]

def on_export(method, name, suffix="", body=None, extra=""):
    i = info(name)
    return api(method, f"/api/exports/{name}{suffix}?pool={i['pool']}&inc={i['inc']}{extra}", body)

def make_blank():
    """The blank volume every volume is a fork of, formatted as packer/scripts/build-volume-blanks.sh formats the 1t tier."""
    cache = start("blank", 40, 0.25, 2)
    dev = create("blank")
    t = time.monotonic()
    sh("mkfs.ext4", "-F", "-q", "-L", "vol-1t", "-U", "00000000-0000-0000-0000-000000000000", "-E",
       "lazy_itable_init=0,lazy_journal_init=0,nodiscard,stride=32,stripe_width=32", "-m", "0", "-O", "sparse_super", "-i", "65536", dev)
    os.makedirs(f"{WORK}/blankmnt", exist_ok=True)
    sh("mount", dev, f"{WORK}/blankmnt")
    with open(f"{WORK}/blankmnt/small", "w") as f:
        f.write("s" * 1024)
    with open(f"{WORK}/blankmnt/four", "wb") as f:
        f.write(b"f" * 4096)
    sh("umount", f"{WORK}/blankmnt")
    st, b = on_export("POST", "blank", "/snapshot", {})
    assert st == 200 and b.get("snapshot_persisted"), (st, b)
    st, b = on_export("POST", "blank", "/promote-base", {"base_name": "volume-blank-1t", "sequence": b["sequence"]})
    assert st == 200, (st, b)
    rec("blank", mkfs_and_snapshot_s=round(time.monotonic() - t, 1), driver=info("blank")["transport"], device=dev)
    st, b = on_export("DELETE", "blank")
    assert st == 200, (st, b)
    stop(cache)

# ---------------------------------------------------------------- measuring
def kv(path):
    return {m[1]: int(m[2]) for m in re.finditer(r"^(\S+?):\s+(\d+)", read(path), re.M)}

def proc_sample():
    p = daemon.pid
    r = kv(f"/proc/{p}/smaps_rollup")
    tasks = glob.glob(f"/proc/{p}/task/*")
    names = collections.Counter()
    for t in tasks:
        try:
            names[re.sub(r"[-_]?\d+$", "", read(t + "/comm").strip())] += 1
        except OSError:
            pass
    return dict(pss_kib=r["Pss"], pss_anon_kib=r["Pss_Anon"], pss_file_kib=r["Pss_File"], pss_shmem_kib=r.get("Pss_Shmem", 0),
                threads=len(tasks), fds=len(os.listdir(f"/proc/{p}/fd")), thread_names=dict(names))

KERNEL = ["Slab", "SReclaimable", "SUnreclaim", "KernelStack", "PageTables", "Percpu", "VmallocUsed", "MemAvailable"]

def kernel_sample(label):
    sh("sync")
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")
    time.sleep(2)
    m = kv("/proc/meminfo")
    out = {k: m.get(k, 0) for k in KERNEL}
    # Pages the kernel holds that no other line counts: ublk command buffers, io_uring rings, tag sets, vmalloc.
    out["other"] = m["MemTotal"] - sum(m.get(k, 0) for k in
        ["MemFree", "Buffers", "Cached", "SReclaimable", "SUnreclaim", "AnonPages", "KernelStack", "PageTables", "Percpu"])
    shutil.copy("/proc/slabinfo", f"{OUT}/slabinfo-{label}")
    return out

def cpu_sample():
    """(process CPU seconds, process context switches, system busy seconds, system context switches)"""
    p = daemon.pid
    hz = os.sysconf("SC_CLK_TCK")
    f = read(f"/proc/{p}/stat").rsplit(")", 1)[1].split()
    ctx = {}
    for t in glob.glob(f"/proc/{p}/task/*/status"):
        try:
            ctx[t] = sum(int(x) for x in re.findall(r"ctxt_switches:\s+(\d+)", read(t)))
        except OSError:
            pass
    stat = read("/proc/stat")
    cpu = [int(x) for x in stat.split("\n")[0].split()[1:9]]
    return ((int(f[11]) + int(f[12])) / hz, ctx, (sum(cpu) - cpu[3] - cpu[4]) / hz, int(re.search(r"^ctxt (\d+)", stat, re.M)[1]))

def cpu_over(seconds, during=None):
    a, t = cpu_sample(), time.monotonic()
    end = t + seconds
    while time.monotonic() < end:
        time.sleep(min(5, max(0.1, end - time.monotonic())))
        if during:
            during()
    b, d = cpu_sample(), time.monotonic() - t
    return dict(cores=round((b[0] - a[0]) / d, 4), switches_per_s=round(sum(v - a[1].get(k, 0) for k, v in b[1].items()) / d, 1),
                system_cores=round((b[2] - a[2]) / d, 4), system_switches_per_s=round((b[3] - a[3]) / d, 1))

def disk_kib(cache):
    parts = collections.Counter()
    for root, _, files in os.walk(cache):
        for n in files:
            try:
                st = os.stat(os.path.join(root, n))
            except OSError:
                continue
            key = "foyer" if "foyer" in root else "pack_index" if "pack" in root else (n.rsplit(".", 1)[-1] if "." in n else n)
            parts[key] += st.st_blocks // 2
    return dict(total=sum(parts.values()), **parts)

def s3_mark():
    return os.path.getsize(S3LOG) if os.path.exists(S3LOG) else 0

def s3_since(mark, label):
    with open(S3LOG, "rb") as f:
        f.seek(mark)
        data = f.read().decode(errors="replace")
    with open(f"{OUT}/s3-{label}.log", "w") as f:
        f.write(data[:2_000_000])
    ops = collections.Counter()
    for line in data.splitlines():
        m = re.search(r" s3_(\w+) ", line)
        ops[m[1] if m else "?"] += 1
    return dict(total=sum(ops.values()), ops=dict(ops))

# ---------------------------------------------------------------- load
def light_load(mounts, stop_at, counts):
    def one(i, m):
        fd = os.open(f"{m}/four", os.O_RDWR)
        next_at = time.monotonic() + i / len(mounts)
        while next_at < stop_at:
            time.sleep(max(0, next_at - time.monotonic()))
            os.pwrite(fd, os.urandom(4096), 0)
            os.fsync(fd)
            read(f"{m}/small")
            counts[i] += 1
            next_at += 1
        os.close(fd)
    ts = [threading.Thread(target=one, args=(i, m), daemon=True) for i, m in enumerate(mounts)]
    for t in ts:
        t.start()
    return ts

def busy_load(mounts, seconds, label):
    """16 random writers with fsync on each of the first 8 volumes."""
    return [subprocess.Popen(["fio", "--name=w", f"--filename={m}/busy", "--size=512m", "--rw=randwrite", "--bs=4k", "--ioengine=psync",
                              "--fsync=1", "--numjobs=16", "--time_based", f"--runtime={seconds}", "--group_reporting", "--output-format=json",
                              f"--output={OUT}/fio-{label}-{i}.json"], stdout=subprocess.DEVNULL) for i, m in enumerate(mounts[:8])]

def peak_tracker(peak):
    def f():
        s = proc_sample()
        for k in ("pss_kib", "pss_anon_kib", "threads", "fds"):
            peak[k] = max(peak.get(k, 0), s[k])
    return f

# ---------------------------------------------------------------- the runs
def scale(n):
    cache = start(f"n{n}", 20, 1.0, 10)  # memory_size_gb 1 as the lab node
    names = [f"v{generation}-{i}" for i in range(n)]
    before = kernel_sample(f"n{n}-nodev")
    t = time.monotonic()
    devs = [create(x, "image:volume-blank-1t") for x in names]
    rec("created", n=n, seconds=round(time.monotonic() - t, 1), proc=proc_sample(), kernel_before=before,
        kernel_unmounted=kernel_sample(f"n{n}-unmounted"))
    mounts = []
    for i, d in enumerate(devs):
        m = f"{WORK}/mnt/{generation}-{i}"
        os.makedirs(m)
        sh("mount", d, m)
        mounts.append(m)
    sh("sync")

    # idle
    time.sleep(min(60, IDLE_S - 60) if IDLE_S > 60 else 0)
    mark, t = s3_mark(), time.monotonic()
    time.sleep(max(0, IDLE_S - 120))
    cpu = cpu_over(60)
    window = time.monotonic() - t
    rec("idle", n=n, proc=proc_sample(), cpu=cpu, disk_kib=disk_kib(cache), s3=s3_since(mark, f"n{n}-idle"), s3_window_s=round(window, 1),
        kernel=kernel_sample(f"n{n}-idle"), proc_after_drop=proc_sample())
    shutil.copy(f"/proc/{daemon.pid}/smaps", f"{OUT}/smaps-n{n}-idle")

    if n:
        # light
        counts = [0] * n
        ts = light_load(mounts, time.monotonic() + LIGHT_S, counts)
        time.sleep(LIGHT_S / 4)
        mark, t = s3_mark(), time.monotonic()
        peak = {}
        cpu = cpu_over(LIGHT_S * 3 / 4 - 5, peak_tracker(peak))
        window = time.monotonic() - t
        s = proc_sample()
        s3 = s3_since(mark, f"n{n}-light")
        for th in ts:
            th.join(120)
        rec("light", n=n, proc=s, peak=peak, cpu=cpu, disk_kib=disk_kib(cache), s3=s3, s3_window_s=round(window, 1),
            writes_per_volume_s=round(sum(counts) / n / LIGHT_S, 3), kernel=kernel_sample(f"n{n}-light"))

        # busy
        mark = s3_mark()
        ps = busy_load(mounts, BUSY_S, f"n{n}")
        time.sleep(15)
        peak = {}
        cpu = cpu_over(BUSY_S - 25, peak_tracker(peak))
        s, disk = proc_sample(), disk_kib(cache)
        for p in ps:
            assert p.wait(600) == 0, "fio failed"
        iops = [json.loads(re.search(r"\{.*\}", read(f), re.S)[0])["jobs"][0]["write"]["iops"] for f in glob.glob(f"{OUT}/fio-n{n}-*.json")]
        rec("busy", n=n, active=min(8, n), write_fsync_iops=round(sum(iops)), proc=s, peak=peak, cpu=cpu, disk_kib=disk,
            s3=s3_since(mark, f"n{n}-busy"), kernel=kernel_sample(f"n{n}-busy"))
        time.sleep(30)
        rec("after_busy", n=n, proc=proc_sample(), disk_kib=disk_kib(cache))

    for m in mounts:
        sh("umount", m)
    for x in names:
        st, b = on_export("DELETE", x, extra="&purge=true")
        if st != 200:
            rec("purge_failed", name=x, status=st, body=str(b))
    stop(cache)

def write_gib(mnt, first, last):
    """Files of 1 GiB. Every 4 KiB block starts with 16 random bytes: unique (no dedup), and small in the store."""
    buf = bytearray(1 << 20)
    for g in range(first, last):
        fd = os.open(f"{mnt}/g{g}", os.O_WRONLY | os.O_CREAT, 0o600)
        for _ in range(1024):
            r = os.urandom(16 * 256)
            for j in range(256):
                buf[j * 4096:j * 4096 + 16] = r[j * 16:j * 16 + 16]
            assert os.write(fd, buf) == len(buf)
        os.fsync(fd)
        os.close(fd)
        if (g + 1) % 5 == 0:  # keep the local dirty set inside the root disk
            on_export("POST", "big", "/drain")

def per_gib():
    # The clean cache is made small so that growth is block state, not data kept in RAM.
    cache = start("gib", 60, 0.0625, 1)
    dev = create("big", "image:volume-blank-1t")
    mnt = f"{WORK}/mnt/big"
    os.makedirs(mnt)
    sh("mount", dev, mnt)
    time.sleep(30)
    have = 0
    for gib in [0] + GIB_LEVELS:
        t = time.monotonic()
        write_gib(mnt, have, gib)
        have = gib
        sh("sync", "-f", mnt)
        wrote = time.monotonic() - t
        dirty = dict(proc=proc_sample(), disk_kib=disk_kib(cache))
        t = time.monotonic()
        st, b = on_export("POST", "big", "/drain")
        drain = time.monotonic() - t
        time.sleep(30 if SMOKE else 90)
        rec("gib", gib=gib, write_s=round(wrote, 1), drain_status=st, drain_s=round(drain, 1), before_drain=dirty, proc=proc_sample(),
            disk_kib=disk_kib(cache), df_kib_free=shutil.disk_usage(WORK).free // 1024, kernel=kernel_sample(f"gib{gib}"))
        shutil.copy(f"/proc/{daemon.pid}/smaps", f"{OUT}/smaps-gib{gib}")
    sh("umount", mnt)
    stop(cache)

# packer/scripts/build-volume-blanks.sh ALL_TIERS: size in GiB -> inode ratio
TIERS = {16: ("16g", 16384), 128: ("128g", 32768), 1024: ("1t", 65536)}

def make_tier(size):
    label, ratio = TIERS[size]
    cache = start(f"blank{size}", 40, 0.25, 2)
    name = f"blank{size}"
    dev = create(name, size_gb=size)
    sh("mkfs.ext4", "-F", "-q", "-L", f"vol-{label}", "-U", "00000000-0000-0000-0000-000000000000", "-E",
       "lazy_itable_init=0,lazy_journal_init=0,nodiscard,stride=32,stripe_width=32", "-m", "0", "-O", "sparse_super", "-i", str(ratio), dev)
    st, b = on_export("POST", name, "/snapshot", {})
    assert st == 200 and b.get("snapshot_persisted"), (st, b)
    st, b = on_export("POST", name, "/promote-base", {"base_name": f"volume-blank-{label}", "sequence": b["sequence"]})
    assert st == 200, (st, b)
    st, b = on_export("DELETE", name)
    assert st == 200, (st, b)
    stop(cache)

def one_size(n, size, queues):
    """n idle devices of one size: what is per declared size, per queue, or fixed."""
    tag = f"s{size}-n{n}-q{queues}"
    cache = start(tag, 20, 1.0, 10, queues)
    names = [f"w{generation}-{i}" for i in range(n)]
    k0 = kernel_sample(f"{tag}-nodev")
    devs = [create(x, f"image:volume-blank-{TIERS[size][0]}", size) for x in names]
    unmounted = dict(proc=proc_sample(), kernel=kernel_sample(f"{tag}-unmounted"))
    mounts = []
    for i, d in enumerate(devs):
        m = f"{WORK}/mnt/{generation}-{i}"
        os.makedirs(m)
        sh("mount", d, m)
        mounts.append(m)
    sh("sync")
    time.sleep(150)
    rec("size", n=n, size_gib=size, queues=queues, proc=proc_sample(), unmounted=unmounted, kernel_before=k0, kernel=kernel_sample(f"{tag}-idle"))
    shutil.copy(f"/proc/{daemon.pid}/smaps", f"{OUT}/smaps-{tag}")
    shutil.copy(f"{OUT}/glidefs-{tag}.log", f"{OUT}/live-{tag}.log")  # the allocator's last table with the devices attached
    if (n, size, queues) == (32, 1024, 4):
        given_back(names, mounts, cache)
        mounts, names = [], []
    for m in mounts:
        sh("umount", m)
    for x in names:
        on_export("DELETE", x, extra="&purge=true")
    stop(cache)

# ---------------------------------------------------------------- what a release gives back
def given_back(names, mounts, cache):
    """Memory with 32 attached, then with all of them released."""
    time.sleep(60)
    held = dict(proc=proc_sample(), kernel=kernel_sample("held"))
    for name, mnt in zip(names, mounts):
        sh("umount", mnt)
        i = info(name)
        assert api("POST", f"/api/exports/{name}/drain?pool={i['pool']}&inc={i['inc']}")[0] == 200
        assert api("DELETE", f"/api/exports/{name}?pool={i['pool']}&inc={i['inc']}")[0] == 200
    time.sleep(90)
    rec("given_back", n=len(names), held=held, released=dict(proc=proc_sample(), kernel=kernel_sample("released")), disk_kib=disk_kib(cache))
    shutil.copy(f"/proc/{daemon.pid}/smaps", f"{OUT}/smaps-released")

def sizes():
    for size in TIERS:
        make_tier(size)
    for n, size, queues in [(0, 1024, 4), (32, 16, 4), (32, 128, 4), (32, 1024, 4), (32, 1024, 1), (0, 1024, 1)]:
        one_size(n, size, queues)

def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (1 << 20, 1 << 20))  # as the production unit's LimitNOFILE
    os.makedirs(f"{WORK}/mnt", exist_ok=True)
    os.makedirs(f"{WORK}/s3/glide", exist_ok=True)
    rec("host", uname=os.uname().release, cpus=os.cpu_count(), mem_kib=kv("/proc/meminfo")["MemTotal"], glidefs=sh(BIN, "--version").strip(),
        root=sh("df", "-h", WORK).split("\n")[1])
    sh("modprobe", "ublk_drv", "ublks_max=1024")
    gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7070", "--access", KEY, "--secret", SECRET, "--access-log", S3LOG, "posix", f"{WORK}/s3"],
                          stdout=open(f"{OUT}/versitygw.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(2)
    assert gw.poll() is None, read(f"{OUT}/versitygw.log")
    try:
        if MODE == "sizes":  # its own machine: each blank base is promoted into an empty store
            sizes()
        else:
            make_blank()
            for n in COUNTS:
                scale(n)
            per_gib()
        rec("done")
    finally:
        if daemon and daemon.poll() is None:
            daemon.kill()
        gw.terminate()

main()
