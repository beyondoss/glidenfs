#!/usr/bin/env python3
"""THROWAWAY, after chain.py's full run: what it left open. usage (root, throwaway machine only): extra.py extra <dir>

1. Does what GlideFS keeps after a release stop growing? 60 rounds of 32 volumes with its memory cache cut to 64 MiB.
2. How many S3 round trips is a wake and a sleep, one after another? The same with 20 ms added to each.
3. Where does the warm ext4 mount go, and which volume layout shortens it?
"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain  # noqa: E402  (the launcher, the volumes, GlideFS)
from chain import API, CG, HOST, KEY, KEYSECRET, OUT, S3LOG, WORK, gfs, must, now, read, rec, sh  # noqa: E402

ROUNDS, DELAY_MS, N = 60, 10, 32

def steps(w):
    return {k: round((w[b] - w[a]) * 1000, 2) for k, a, b in (("attach", "called", "attached"), ("mount", "attached", "mounted"),
            ("prepare", "mounted", "added"), ("ready", "added", "ready"), ("total", "called", "ready"))}

def wake(L, v):
    L.woken.clear()
    chain.call(L, v)
    w = L.woken.pop()
    time.sleep(0.2)  # the caller's connection is accepted and closed before anything stops the volume
    return w

def growth(L, volumes):
    for v in volumes:
        chain.call(L, v)
        time.sleep(0.05)
    for v in volumes:
        L.sleep(v)
    gfs.memory_gb = 0.0625
    gfs.restart_empty()
    chain.memory(L, "g-none")
    for r in range(1, ROUNDS + 1):
        for v in volumes:
            chain.call(L, v)
            chain.touch(v, r)
        if r == 1 or r % 5 == 0:
            chain.memory(L, f"g-awake-{r}")
        time.sleep(0.2)
        for v in volumes:
            L.sleep(v)
        if r == 1 or r % 5 == 0:
            chain.memory(L, f"g-asleep-{r}")
    time.sleep(300)
    chain.memory(L, "g-asleep-5-minutes")
    _, body = chain.api("GET", "/metrics")
    with open(f"{OUT}/glidefs-metrics.txt", "w") as f:
        f.write(str(body))

def netem(on):
    sh("tc", "qdisc", "del", "dev", "lo", "root", check=False)
    if on:
        sh("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "4", "priomap", *["0"] * 16)
        sh("tc", "qdisc", "add", "dev", "lo", "parent", "1:4", "handle", "40:", "netem", "delay", f"{DELAY_MS}ms")
        for side in ("dport", "sport"):
            sh("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "u32", "match", "ip", side, "7070", "0xffff",
               "flowid", "1:4")

def round_trips(L, volumes):
    """Every volume asleep. Each sample is one wake and the sleep after it; `cold` starts GlideFS with no cache first."""
    for cache in ("warm", "cold"):
        for delayed in (False, True):
            for n in range(10):
                v = volumes[n]
                if cache == "cold":
                    gfs.restart_empty()
                netem(delayed)
                mark = chain.s3_mark()
                w = wake(L, v)
                up = chain.s3_since(mark)
                chain.touch(v, n)
                s = L.sleep(v)
                netem(False)
                rec("trip", cache=cache, added_rtt_ms=2 * DELAY_MS if delayed else 0, wake_ms=steps(w), s3_wake=up, s3_sleep=s["s3"],
                    sleep_ms={k: round(s[k] * 1000, 2) for k in ("stop", "unmount", "drain", "delete", "total")})

def traced_mount(device, where, graph):
    """Mount, and with `graph` the kernel's function graph of ext4_fill_super, read before the tracer is changed."""
    trace = "/sys/kernel/tracing"
    def put(name, value):
        with open(f"{trace}/{name}", "w") as f:
            f.write(value)
    if graph:
        put("set_graph_function", "ext4_fill_super")
        put("max_graph_depth", "3")
        put("current_tracer", "function_graph")
        put("tracing_on", "1")
    t = now()
    sh("mount", device, where)
    took = now() - t
    out = ""
    if graph:
        put("tracing_on", "0")
        out = read(f"{trace}/trace")
        put("current_tracer", "nop")
        put("tracing_on", "1")
    return took * 1000, out

# name -> (size in GiB, mkfs words)
LAYOUTS = {"1t": (1024, ["-i", "65536"]), "128g": (128, ["-i", "32768"]), "16g": (16, ["-i", "16384"]),
           "1t-journal16m": (1024, ["-i", "65536", "-J", "size=16"]), "1t-few-inodes": (1024, ["-i", "1048576"]),
           "1t-bigalloc64k": (1024, ["-i", "65536", "-O", "bigalloc", "-C", "65536"])}

def layouts():
    """One volume of each layout, attached anew before each of 10 timed mounts; an 11th mount is traced."""
    for name, (size, words) in LAYOUTS.items():
        export = f"l-{name}"
        body = dict(size_gb=size, transport="ublk", ublk_queues=1)
        must("PUT", f"/api/exports/{export}?intent=create&holder=1:1&class=instance", body)
        i = chain.info(export)
        q = f"pool={i['pool']}&inc={i['inc']}&holder=1:1&class=instance"
        sh("mkfs.ext4", "-F", "-q", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", "-m", "0.01", *words, i["device"])
        must("POST", f"/api/exports/{export}/drain?{q}")
        took, where = [], f"{WORK}/{export}"
        os.makedirs(where)
        for n in range(11):
            must("DELETE", f"/api/exports/{export}?{q}")
            must("PUT", f"/api/exports/{export}?intent=attach&{q}", body)
            ms, graph = traced_mount(chain.info(export)["device"], where, n == 10)
            if n < 10:
                took.append(round(ms, 2))
            sh("umount", where)
        with open(f"{OUT}/mount-{name}.trace", "w") as f:
            f.write(graph)
        rec("layout", name=name, size_gib=size, mkfs=words, mount_ms=took)
        must("DELETE", f"/api/exports/{export}?{q}")

def run():
    for d in (f"{WORK}/vol", f"{WORK}/claims", f"{WORK}/s3/glide", OUT):
        os.makedirs(d, exist_ok=True)
    sh("modprobe", "ublk_drv", "ublks_max=1024")
    sh("modprobe", "sch_netem")
    sh("ip", "link", "add", "br0", "type", "bridge")
    sh("ip", "addr", "add", f"{HOST}/24", "dev", "br0")
    sh("ip", "link", "set", "br0", "up")
    gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7070", "--access", KEY, "--secret", KEYSECRET, "--access-log", S3LOG,
                           "posix", f"{WORK}/s3"], stdout=open(f"{OUT}/versitygw.log", "w"), stderr=subprocess.STDOUT)
    L = None
    try:
        time.sleep(2)
        gfs.start()
        chain.make_blank()
        volumes = [chain.Volume(i) for i in range(N)]
        L = chain.Launcher(volumes, 64)
        for v in volumes:
            v.create()
            v.mount()
            v.init_layout()
            L.start(v)
        for v in volumes:
            L.sleep(v)
        round_trips(L, volumes)
        layouts()
        growth(L, volumes)
        rec("done")
    finally:
        netem(False)
        if L:
            L.server.proc.kill()
        if gfs.proc and gfs.proc.poll() is None:
            gfs.proc.kill()
        gw.kill()

run()
