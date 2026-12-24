#!/usr/bin/env python3
"""THROWAWAY: the first call against what ships, and every storage request of a wake. usage (root, throwaway machine only):
GNFS_REAL=BUCKET,TABLE,POOL real.py real <dir>. The machine's instance role gives the credentials; BUCKET/POOL/ and the table's
POOL/ items are the caller's to delete.

1. local: versitygw with 20 ms added to each round trip, heads in it. One warm and one cache-dropped wake, every request in order.
2. real: S3 (HTTPS) and DynamoDB heads. 32 warm and 32 cache-dropped first calls, one after another, from a paused guest.
3. real, S3 over HTTP so that it can be read: two wakes of each, every request with its real time (DynamoDB's by connection).
4. real: one S3 GET and one DynamoDB GetItem, 100 times each.
"""
import json, os, re, socket, subprocess, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain  # noqa: E402
from chain import HOST, KEY, KEYSECRET, OUT, S3LOG, WORK, gfs, now, rec, sh  # noqa: E402

BUCKET, TABLE, POOL = os.environ["GNFS_REAL"].split(",")
REGION = "us-west-2"
N = 32
EPOCH = time.time() - time.monotonic()

def real_storage(endpoint=None):
    http = f'endpoint = "{endpoint}"\nallow_http = "true"\n' if endpoint else ""
    return (f'[storage]\nurl = "s3://{BUCKET}/{POOL}"\n\n[aws]\nregion = "{REGION}"\n{http}\n'
            f'[metastore]\nbackend = "dynamodb"\ntable = "{TABLE}"\npool = "{POOL}"\nregion = "{REGION}"\n\n')

def imds(path, method="GET", headers={}):
    with urllib.request.urlopen(urllib.request.Request(f"http://169.254.169.254/latest/{path}", method=method, headers=headers),
                                timeout=2) as r:
        return r.read().decode()

def role_ready():
    """The role is attached to the machine after it starts."""
    end = now() + 420
    while now() < end:
        try:
            token = {"X-aws-ec2-metadata-token": imds("api/token", "PUT", {"X-aws-ec2-metadata-token-ttl-seconds": "600"})}
            name = imds("meta-data/iam/security-credentials/", headers=token)
            assert imds("meta-data/placement/region", headers=token) == REGION
            return name
        except Exception as e:
            last = e
            time.sleep(3)
    raise RuntimeError(f"no instance role: {last!r}")

# ---------------------------------------------------------------- the requests of one wake, off the wire
class Capture:
    def __init__(self, interface, filt):
        self.path = f"{WORK}/capture.pcap"
        self.proc = subprocess.Popen(["tcpdump", "-i", interface, "-s", "0", "-U", "-Z", "root", "-w", self.path, filt],
                                     stderr=subprocess.DEVNULL)
        time.sleep(1)

    def stop(self):
        """Packets with payload; the file is deleted: over real S3 its headers carry the role's session token."""
        time.sleep(1)
        self.proc.terminate()
        self.proc.wait()
        out = subprocess.run(["tcpdump", "-nn", "-tt", "-A", "-r", self.path], capture_output=True, text=True, errors="replace").stdout
        os.unlink(self.path)
        packets, cur = [], None
        head = re.compile(r"^(\d+\.\d+) IP (\S+)\.(\d+) > (\S+)\.(\d+): .*length (\d+)")
        for line in out.splitlines():
            m = head.match(line)
            if m:
                cur = dict(t=float(m[1]), src=m[2], sport=int(m[3]), dst=m[4], dport=int(m[5]), n=int(m[6]), text=[])
                packets.append(cur)
            elif cur:
                cur["text"].append(line)
        return [p for p in packets if p["n"]]

REQUEST = re.compile(r"(GET|PUT|HEAD|DELETE|POST) (/\S*) HTTP/1\.1")

def http_requests(packets, server_port):
    """Plaintext requests (method, path, range), each with the first status line that comes back on its connection."""
    open_by_conn, done = {}, []
    for p in packets:
        text = "\n".join(p["text"])
        if p["dport"] == server_port and (m := REQUEST.search(text)):
            r = dict(start=p["t"], conn=p["sport"], method=m[1], path=m[2].split("X-Amz")[0], end=None, status=None, bytes_back=0)
            if rng := re.search(r"(?i)^range: (bytes=[0-9-]+)", text, re.M):
                r["range"] = rng[1]
            open_by_conn[(p["dst"], p["sport"])] = r
            done.append(r)
        elif p["sport"] == server_port and (r := open_by_conn.get((p["src"], p["dport"]))):
            if r["status"] is None and (m := re.search(r"HTTP/1\.1 (\d+)", text)):
                r["status"] = int(m[1])
            r["end"] = p["t"]
            r["bytes_back"] += p["n"]
    return done

def tls_exchanges(packets, peers):
    """DynamoDB cannot be read: one entry per burst a connection sends and the answer to it."""
    out, last = [], {}
    for p in packets:
        if p["dport"] == 443 and p["dst"] in peers:
            x = last.get(p["sport"])
            if x is None or x["end"]:
                x = last[p["sport"]] = dict(start=p["t"], conn=p["sport"], end=None, method="TLS", path="dynamodb", up=0, down=0)
                out.append(x)
            x["up"] += p["n"]
        elif p["sport"] == 443 and p["src"] in peers and (x := last.get(p["dport"])):
            x["end"] = p["t"]
            x["down"] += p["n"]
    return out

def glidefs_peers():
    out = sh("ss", "-Htnp", "state", "established", "( dport = :443 )")
    return {line.split()[3].rsplit(":", 1)[0] for line in out.splitlines() if f"pid={gfs.proc.pid}," in line}

# ---------------------------------------------------------------- one sample
def put_to_sleep(L, v):
    g = L.guests[v.i]
    if not g.paused:
        chain.ask(L, g, "drop")
        g.state("Paused")
    if v.state != "asleep":
        L.sleep(v)

def sample(L, v, phase, cold, path, capture=None):
    """One first call to a sleeping volume. With `capture`, every storage request from the resume to a second after the answer."""
    put_to_sleep(L, v)
    if cold:
        gfs.restart_empty()
    steps = {}
    real_wake = L.wake
    def keep(u):
        s = real_wake(u)
        steps.update(s)
        return s
    L.wake = keep
    cap = Capture(*capture) if capture else None
    started = time.time()
    chain.first_call(L, v, phase, path)
    answered = time.time()
    L.wake = real_wake
    if cap:
        peers = glidefs_peers() if capture[0] != "lo" else set()
        packets = cap.stop()
        requests = http_requests(packets, 7070 if capture[0] == "lo" else 80) + tls_exchanges(packets, peers)
        marks = {k: steps[k] + EPOCH for k in ("called", "attached", "mounted", "added", "ready")}
        rec("requests", phase=phase, started=started, answered=answered, marks=marks, peers=sorted(peers),
            requests=sorted(requests, key=lambda r: r["start"]))

# ---------------------------------------------------------------- a volume and its guest
def make_volume(L, v):
    v.create()
    v.mount()
    v.init_layout()
    v.fill(150, 0)
    L.start(v)

def give_guest(L, v, control):
    chain.boot(L, [v], control)
    L.pump(lambda: v.state == "awake", 120)

def history(L, v):
    """A volume that has slept a few times, as the measured ones have."""
    for n in range(3):
        put_to_sleep(L, v)
        chain.call(L, v)
        chain.touch(v, n)

def netem(on):
    sh("tc", "qdisc", "del", "dev", "lo", "root", check=False)
    if on:
        sh("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "4", "priomap", *["0"] * 16)
        sh("tc", "qdisc", "add", "dev", "lo", "parent", "1:4", "handle", "40:", "netem", "delay", "10ms")
        for side in ("dport", "sport"):
            sh("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "u32", "match", "ip", side, "7070", "0xffff",
               "flowid", "1:4")

def latency():
    """One GET and one head read from this machine on a warm connection, to recompute a wake for another distance."""
    import boto3
    s3, ddb = boto3.client("s3", region_name=REGION), boto3.client("dynamodb", region_name=REGION)
    key, pk = f"{POOL}/probe", {"pk": {"S": f"{POOL}/probe"}}
    s3.put_object(Bucket=BUCKET, Key=key, Body=os.urandom(65536))
    ddb.put_item(TableName=TABLE, Item={**pk, "v": {"B": os.urandom(512)}})
    def timed(fn):
        fn()
        times = []
        for _ in range(100):
            t = now()
            fn()
            times.append(round((now() - t) * 1000, 2))
        return times
    rec("latency", region=REGION,
        s3_get_4k=timed(lambda: s3.get_object(Bucket=BUCKET, Key=key, Range="bytes=0-4095")["Body"].read()),
        s3_get_64k=timed(lambda: s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()),
        ddb_get=timed(lambda: ddb.get_item(TableName=TABLE, Key=pk, ConsistentRead=True)))
    s3.delete_object(Bucket=BUCKET, Key=key)
    ddb.delete_item(TableName=TABLE, Key=pk)

def run():
    for d in (f"{WORK}/vol", f"{WORK}/claims", f"{WORK}/s3/glide", OUT):
        os.makedirs(d, exist_ok=True)
    sh("modprobe", "ublk_drv", "ublks_max=1024")
    sh("modprobe", "sch_netem")
    sh("ip", "link", "add", "br0", "type", "bridge")
    sh("ip", "addr", "add", f"{HOST}/24", "dev", "br0")
    sh("ip", "link", "set", "br0", "up")
    outward = re.search(r" dev (\S+)", sh("ip", "route", "show", "default"))[1]
    rec("host", uname=os.uname().release, cpus=os.cpu_count(), glidefs=sh(f"{chain.BIN}/glidefs-linux-ublk-amd64", "--version").strip(),
        bucket=BUCKET, table=TABLE, pool=POOL)
    gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7070", "--access", KEY, "--secret", KEYSECRET, "--access-log", S3LOG,
                           "posix", f"{WORK}/s3"], stdout=open(f"{OUT}/versitygw.log", "w"), stderr=subprocess.STDOUT)
    L = None
    try:
        time.sleep(2)
        local, real = chain.Volume(0), chain.Volume(1)
        L = chain.Launcher([local, real], 8)
        L.guests_pending = {}
        control = socket.create_server((HOST, 9000))

        gfs.start()
        chain.make_blank()
        make_volume(L, local)
        give_guest(L, local, control)
        history(L, local)
        netem(True)
        for cold in (False, True):
            name = "local-cold" if cold else "local-warm"
            sample(L, local, name, cold, f"/mnt/s/files/f{10 + cold}", capture=("lo", "tcp port 7070"))
        netem(False)
        put_to_sleep(L, local)
        gfs.stop()
        rec("local_done")

        rec("role", name=role_ready())
        os.unlink(S3LOG)  # from here nothing writes it
        gfs.storage = real_storage()
        with open(f"{WORK}/pair.toml", "w") as f:
            f.write(f'[cache]\ndir = "{WORK}/pair-cache"\ndisk_size_gb = 1\nmemory_size_gb = 0.1\n\n' + gfs.storage)
        sh(f"{chain.BIN}/glidefs-linux-ublk-amd64", "metastore", "pair", "-c", f"{WORK}/pair.toml")
        gfs.start()
        chain.make_blank()
        make_volume(L, real)
        give_guest(L, real, control)
        history(L, real)
        for n in range(N):
            sample(L, real, "real-warm", False, f"/mnt/s/files/f{20 + n}")
        for n in range(N):
            sample(L, real, "real-cold", True, f"/mnt/s/files/f{60 + n}")

        put_to_sleep(L, real)
        gfs.stop()
        gfs.storage = real_storage(f"http://s3.{REGION}.amazonaws.com")
        gfs.start()
        put_to_sleep(L, real)
        chain.call(L, real)  # the first warm sample needs a warm cache
        for n in range(4):
            cold = n >= 2
            name = "wire-cold" if cold else "wire-warm"
            sample(L, real, name, cold, f"/mnt/s/files/f{100 + n}", capture=(outward, "tcp port 80 or tcp port 443"))
        put_to_sleep(L, real)
        latency()
        rec("done")
    finally:
        netem(False)
        if L:
            for g in [*L.guests.values(), *L.guests_pending.values()]:
                g.proc.kill()
            L.server.proc.kill()
        if gfs.proc and gfs.proc.poll() is None:
            gfs.proc.kill()
        gw.kill()

run()
