#!/usr/bin/env python3
"""Root, throwaway machine. many.py [CYCLES], binaries in /usr/local/bin: 256 exports with real owners handed over at once under one delegated unit."""
import os, re, select, socket, subprocess, sys, time

ip = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
CYCLES = int(sys.argv[1]) if len(sys.argv) > 1 else 200
BASE, WINDOW, PORT = 268435456, 1048576, 20000


def sh(c):
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    assert r.returncode == 0, (c, r.stderr)
    return r.stdout


def volumes(count=257, size="16M", sizes={}):
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ext4root.sh")
    sh(f"sh {root} -u /srv/many")
    sh("rm -rf /srv/many /var/lib/glidenfs; mkdir -p /srv/many; chmod 755 /srv /srv/many")
    for i in range(count):
        sh(f"r=/srv/many/e{i}; sh {root} $r {sizes.get(i, size)} && mkdir -p $r/v000 $r/private; chmod 700 $r $r/private; chmod 755 $r/v000; head -c 32 /dev/urandom >$r/private/.glidenfs-key;"
           f" printf GNFSNEW1 >$r/private/.glidenfs-epoch; chmod 600 $r/private/.glidenfs-key $r/private/.glidenfs-epoch; chown -R 4294967294:4294967294 $r/private")


def exports(ids, peers={}):
    return " ".join(f"--export {ip} {PORT + i} /srv/many/e{i} {peers.get(i, ip)} {BASE + i * (WINDOW + 1)}" for i in ids)


def tree():
    """pid -> (cmdline, fds, threads, pss KiB) of every glidenfs process."""
    out = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                c = open(f"/proc/{p}/cmdline", "rb").read()
                if b"glidenfs" not in c.split(b"\0")[0]:
                    continue
                fds = len(os.listdir(f"/proc/{p}/fd"))
                threads = len(os.listdir(f"/proc/{p}/task"))
                pss = int(next(l for l in open(f"/proc/{p}/smaps_rollup") if l.startswith("Pss:")).split()[1])
            except (OSError, StopIteration):
                continue
            out[int(p)] = (c.replace(b"\0", b" ")[:100].decode(), fds, threads, pss)
    return out


def measure(tag):
    t = tree()
    sup = [v for v in t.values() if "--handed-over" in v[0]]
    kids = [v for v in t.values() if "--export-child" in v[0]]
    cg = int(open("/sys/fs/cgroup/system.slice/gnfs-many.service/memory.current").read())
    avail = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
    print(f"{tag}: processes {len(sup)}+{len(kids)} supervisor fds {sup[0][1]} threads {sup[0][2]} pss {sup[0][3] // 1024} MiB;"
          f" export fds median {sorted(k[1] for k in kids)[len(kids) // 2]} max {max(k[1] for k in kids)} total {sum(k[1] for k in kids)};"
          f" threads total {sum(k[2] for k in kids)}; export pss total {sum(k[3] for k in kids) // 1024} MiB; cgroup {cg >> 20} MiB; MemAvailable {avail // 1024} MiB;"
          f" system fds {open('/proc/sys/fs/file-nr').read().split()[0]}", flush=True)


class Server:
    def __init__(self, ids, extra="", memory=536870912, peers={}):
        sh("systemctl stop gnfs-many 2>/dev/null; systemctl reset-failed gnfs-many 2>/dev/null; rm -f /run/many.sock; true")
        with open("/usr/local/bin/many-start.sh", "w") as f:
            f.write(f"#!/bin/sh\ncg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)\nexec /usr/local/bin/glidenfs-prepare --user 5000:5000 --cgroup \"$cg\" {exports(ids, peers)} -- "
                    f"/usr/local/bin/glidenfs --cgroup \"$cg\" {memory} 1280 --launcher 256 --recovery --attested\n")
        os.chmod("/usr/local/bin/many-start.sh", 0o755)
        self.listen = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listen.bind("/run/many.sock")
        self.listen.listen(1)
        relay = ("import os,socket;s=socket.socket(socket.AF_UNIX);s.connect('/run/many.sock');os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);"
                 "os.execv('/usr/local/bin/many-start.sh',['many-start.sh'])")
        self.t0 = time.time()
        sh(f"systemd-run --quiet --unit=gnfs-many -p Delegate=yes -p KillMode=control-group {extra} /usr/bin/python3 -c \"{relay}\"")
        self.sock, _ = self.listen.accept()
        self.buf = b""
        self.states = []

    def line(self, timeout=120):
        while True:
            while b"\n" not in self.buf:
                if not select.select([self.sock], [], [], timeout)[0]:
                    return None
                got = self.sock.recv(65536)
                if not got:
                    return None
                self.buf += got
            l, self.buf = self.buf.split(b"\n", 1)
            l = l.decode()
            if not l.startswith(("BUSY ", "IDLE ")):
                # A clean stop that saved state says `clean TOKEN`.
                return re.sub(r"^(STOPPED \S+ \S+ clean) [0-9a-f]{64}$", r"\1", l)

    def journal(self):
        return sh("journalctl -u gnfs-many --since -5min -o cat | tail -15")

    def ready(self, n):
        ready = 0
        while True:
            l = self.line()
            assert l is not None, ("no READY", ready, self.journal())
            if l == "READY":
                return time.time() - self.t0, ready
            assert l.startswith("READY "), (l, self.journal())
            ready += 1

    def stop_all(self, ids):
        t = time.time()
        self.sock.sendall("".join(f"STOP {ip} {PORT + i}\n" for i in ids).encode())
        ends = []
        while len(ends) < len(ids):
            l = self.line()
            assert l is not None, ("STOP unanswered", len(ends), self.journal())
            if l.startswith("STOPPED "):
                ends.append((l, time.time() - t))
        dirty = [l for l, _ in ends if not l.endswith(" clean")]
        return ends[len(ends) // 2][1], ends[-1][1], dirty

    def close(self):
        self.sock.close()
        self.listen.close()
        for _ in range(600):
            if subprocess.run("systemctl is-active -q gnfs-many", shell=True).returncode:
                break
            time.sleep(0.1)
        os.remove("/run/many.sock")


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(p * len(v)))]


def main():
    volumes()
    all_ids = list(range(256))
    starts, stops = [], []
    for round_ in range(5):
        sh("sync; echo 3 >/proc/sys/vm/drop_caches")
        before = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
        s = Server(all_ids)
        took, ready = s.ready(256)
        starts.append(took)
        after = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
        print(f"start {round_}: {ready} READY lines, all ready in {took:.2f} s; host MemAvailable fell {(before - after) // 1024} MiB", flush=True)
        time.sleep(3)
        measure(f"idle {round_}")
        if round_ == 0:
            os.makedirs("/mnt/many", exist_ok=True)
            for i in (0, 128, 255):
                sh(f"mount -t nfs4 -o vers=4.1,port={PORT + i},proto=tcp,sec=sys,hard {ip}:/v000 /mnt/many && echo hello >/mnt/many/f && cat /mnt/many/f && umount /mnt/many")
            print("mounted, wrote, read exports 0 128 255", flush=True)
        half, last, dirty = s.stop_all(all_ids)
        stops.append(last)
        print(f"stop all {round_}: half in {half:.2f} s, all in {last:.2f} s, not clean: {dirty[:3]}", flush=True)
        assert not dirty
        s.close()
        assert not tree(), tree()
    print(f"start-all n=5 median {pct(starts, .5):.2f} max {max(starts):.2f}; stop-all median {pct(stops, .5):.2f} max {max(stops):.2f}", flush=True)

    s = Server(list(range(255)))
    s.ready(255)
    time.sleep(3)
    measure("255 running")
    CG = "/sys/fs/cgroup/system.slice/gnfs-many.service"
    add = ["/usr/local/bin/glidenfs-prepare", "--user", "5000:5000", "--cgroup", CG, "--add", *exports([255]).split()]
    ready_ms, stop_ms = [], []
    for n in range(CYCLES):
        t = time.time()
        p = subprocess.run(add, stdin=s.sock.fileno(), capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, p.stderr
        got = s.line()
        assert got == f"READY {ip} {PORT + 255}", (n, got, s.journal())
        ready_ms.append((time.time() - t) * 1000)
        t = time.time()
        s.sock.sendall(f"STOP {ip} {PORT + 255}\n".encode())
        got = s.line()
        assert got == f"STOPPED {ip} {PORT + 255} clean", (n, got, s.journal())
        stop_ms.append((time.time() - t) * 1000)
        if n in (0, 9, CYCLES - 1):
            measure(f"after cycle {n + 1}")
    print(f"add->READY n={CYCLES} p50 {pct(ready_ms, .5):.1f} ms p95 {pct(ready_ms, .95):.1f} ms; STOP->STOPPED p50 {pct(stop_ms, .5):.1f} p95 {pct(stop_ms, .95):.1f} ms", flush=True)
    # the 257th
    p = subprocess.run(add, stdin=s.sock.fileno(), capture_output=True, text=True, timeout=60)
    assert s.line() == f"READY {ip} {PORT + 255}"
    p = subprocess.run(["/usr/local/bin/glidenfs-prepare", "--user", "5000:5000", "--cgroup", CG, "--add", *exports([256]).split()], stdin=s.sock.fileno(), capture_output=True, text=True, timeout=60)
    got = s.line()
    print(f"the 257th: {got} (prepare rc {p.returncode})", flush=True)
    assert got and got.startswith("REFUSED ADD ") and got.endswith(" full")
    half, last, dirty = s.stop_all(all_ids)
    assert not dirty
    s.close()
    assert not tree()
    print("MANY: ALL PASS")


if __name__ == "__main__":
    main()
