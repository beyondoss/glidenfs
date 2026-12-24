#!/usr/bin/env python3
"""Root, throwaway machine, glidenfs and glidenfs-prepare in /usr/local/bin. Kill the export process of a restored copy at every system call while it discards the client records:
the supervisor must restart it, the records must be gone, the export must serve and stop clean."""
import os, signal, socket, subprocess, sys

from killlib import HERE, Lines, fail, gone, ip, processes, sh, volume

sh("umount -f -l /mnt/d")  # a hard mount an earlier failed run left would hang this one
a, _ = volume(1)
b, _ = volume(2)
sh("rm -rf /var/lib/glidenfs /srv/kill/copy")
os.makedirs("/sys/fs/cgroup/gnfs-discard", exist_ok=True)
prepare = ["/usr/local/bin/glidenfs-prepare", "--user", "5000:5000", "--cgroup", "/sys/fs/cgroup/gnfs-discard"]
serve = prepare + ["--export", ip, "20491", a, ip, "268435456", "--", "/usr/local/bin/glidenfs", "--launcher", "2", "--recovery", "--attested"]
add = prepare + ["--add", "--export", ip, "20493", b, ip, "271581187"]
ready_b = f"READY {ip} 20493"
record = f"{b}/private/.glidenfs-clients"


def start(tracer=()):
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    p = subprocess.Popen([*tracer, *serve], stdin=theirs, stdout=subprocess.PIPE, stderr=open("/tmp/discard.err", "w+"), start_new_session=True)
    theirs.close()
    said = Lines(p.stdout)
    assert said.until(lambda l: l == "READY"), open("/tmp/discard.err").read()[-2000:]
    return ours, p, said


def add_b(ours, extra=()):
    r = subprocess.run(add + list(extra), stdin=ours.fileno(), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def down(p):
    for pid, c in processes():
        if b"--handed-over" in c:
            os.kill(int(pid), signal.SIGTERM)
    p.wait(60)
    assert not gone(), processes()


# client records: a mounted client with a file held open when everything dies
ours, p, said = start()
add_b(ours)
assert said.until(lambda l: l == ready_b)
assert sh(f"mkdir -p /mnt/d && mount -t nfs4 -o vers=4.1,port=20493,proto=tcp,sec=sys,soft,timeo=10,retrans=1 {ip}:/v000 /mnt/d").returncode == 0
held = open("/mnt/d/held", "w")
held.write("x\n")
held.flush()
os.fsync(held.fileno())
for pid, c in processes():
    os.kill(int(pid), signal.SIGKILL)
p.wait(30)
sh("umount -f -l /mnt/d")
assert os.path.exists(record), "no client records to discard"
size = os.path.getsize(record)
open(record + ".tmp", "w").write("half a record")
sh(f"chown 4294967294:4294967294 {record}.tmp; chmod 600 {record}.tmp; cp -a {b}/private /srv/kill/copy")
try:
    held.close()
except OSError:
    pass  # its server is dead; a soft mount says so instead of waiting
print(f"client records {size} bytes")

n, killed_at, after_discard = 1, 0, 0
while True:
    sh(f"rm -rf {b}/private && cp -a /srv/kill/copy {b}/private")
    assert os.path.exists(record)
    ours, p, said = start(["python3", f"{HERE}/step.py", "--only", "--export-child,--restored", str(n), "--"])
    add_b(ours, ["--restored"])
    got = said.until(lambda l: l.startswith(("READY ", "REFUSED", "DOWN", "STOPPED")), 60)
    log = open("/tmp/discard.err").read()
    killed = [l for l in log.splitlines() if l.startswith("STEP killed")]
    if got != ready_b:
        fail(n, "not READY after the kill", f"{got} {killed} {log[-600:]}")
    if not killed:
        # READY came first: every call up to it has been killed at; a later kill would be of a serving export
        down(p)
        break
    # Both files are made again, holding nothing.
    if any(open(f, "rb").read() != b"GNFSNONE" for f in (record, record + ".tmp")):
        fail(n, "client records still there", str(killed))
    ours.sendall(f"STOP {ip} 20493\n".encode())
    got = said.until(lambda l: l.startswith("STOPPED "))
    if got in (f"STOPPED {ip} 20493 unclean crashed", f"STOPPED {ip} 20493 unclean failed"):
        # the kill came after READY was said: the export had served, and the server says it did not drain
        print(f"... step {n} was after READY: {got}", flush=True)
        down(p)
        break
    if got != f"STOPPED {ip} 20493 clean":
        fail(n, "STOP answered", str(got))
    down(p)
    killed_at += 1
    if n % 50 == 0:
        print(f"... step {n} {killed}", flush=True)
    n += 1
print(f"PASS discard: the export process killed at each of {killed_at} system calls before it served; every run ended READY with the records gone, and stopped clean")
