#!/usr/bin/env python3
"""Root, throwaway machine. many.py [CYCLES], binaries in /usr/local/bin: 256 volumes with real owners added to one server."""
import os, signal, subprocess, sys, time

from killlib import Control, add, serving

ip = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
CYCLES = 200
PORT = 20000
BINARY, SOCKET, LOG = "/usr/local/bin/glidenfs", "/run/gnfs-many.sock", "/tmp/gnfs-many.err"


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


def words(i, peers={}):
    return f"{ip} {PORT + i} /srv/many/e{i} {peers.get(i, ip)}"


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
    servers = list(t.values())
    avail = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
    print(f"{tag}: processes {len(servers)} server fds {servers[0][1]} threads {servers[0][2]} pss {servers[0][3] // 1024} MiB;"
          f" MemAvailable {avail // 1024} MiB; system fds {open('/proc/sys/fs/file-nr').read().split()[0]}", flush=True)


class Server:
    def __init__(self, ids, peers={}):
        self.volumes = [words(i, peers) for i in ids]
        self.start()

    def start(self):
        t = time.time()
        self.proc = serving(BINARY, SOCKET, self.volumes, within=600, stderr=open(LOG, "a"))
        self.took = time.time() - t
        self.control = Control(SOCKET)

    def line(self, timeout=120):
        return self.control.until(lambda l: True, timeout)

    def journal(self):
        return sh(f"tail -n 15 {LOG}")

    def stop_all(self, ids):
        t = time.time()
        for i in ids:
            self.control.tell(f"STOP {ip} {PORT + i}")
        ends = []
        while len(ends) < len(ids):
            l = self.line()
            assert l is not None, ("STOP unanswered", len(ends), self.journal())
            if l.startswith("STOPPED "):
                ends.append((l, time.time() - t))
        dirty = [l for l, _ in ends if not l.endswith(" clean")]
        return ends[len(ends) // 2][1], ends[-1][1], dirty

    def kill(self):
        """Every volume stops at once."""
        self.proc.kill()
        self.proc.wait()
        self.control.close()

    def close(self):
        self.control.close()
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(120)


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(p * len(v)))]


def main():
    global CYCLES
    CYCLES = int(sys.argv[1]) if len(sys.argv) > 1 else CYCLES
    volumes()
    all_ids = list(range(256))
    starts, stops = [], []
    for round_ in range(5):
        sh("sync; echo 3 >/proc/sys/vm/drop_caches")
        before = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
        s = Server(all_ids)
        starts.append(s.took)
        after = int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1])
        print(f"start {round_}: 256 volumes added in {s.took:.2f} s; host MemAvailable fell {(before - after) // 1024} MiB", flush=True)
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
    time.sleep(3)
    measure("255 running")
    ready_ms, stop_ms = [], []
    for n in range(CYCLES):
        t = time.time()
        p = add(BINARY, SOCKET, words(255))
        assert p.returncode == 0, p.stderr
        got = s.line()
        assert got == f"READY {ip} {PORT + 255}", (n, got, s.journal())
        ready_ms.append((time.time() - t) * 1000)
        t = time.time()
        s.control.tell(f"STOP {ip} {PORT + 255}")
        got = s.line()
        assert got == f"STOPPED {ip} {PORT + 255} clean", (n, got, s.journal())
        stop_ms.append((time.time() - t) * 1000)
        if n in (0, 9, CYCLES - 1):
            measure(f"after cycle {n + 1}")
    print(f"add->READY n={CYCLES} p50 {pct(ready_ms, .5):.1f} ms p95 {pct(ready_ms, .95):.1f} ms; STOP->STOPPED p50 {pct(stop_ms, .5):.1f} p95 {pct(stop_ms, .95):.1f} ms", flush=True)
    half, last, dirty = s.stop_all(range(255))
    assert not dirty
    s.close()
    assert not tree()
    print("MANY: ALL PASS")


if __name__ == "__main__":
    main()
