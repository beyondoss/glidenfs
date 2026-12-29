#!/usr/bin/env python3
"""Root, throwaway machine, glidenfs in /usr/local/bin. Kill the server at every system call while it adds a restored copy and discards its client records:
a new server given `restored` again must say READY, with the records gone, and the volume must stop clean."""
import os, signal, subprocess, sys

from killlib import HERE, IDS, Control, Lines, add, fail, gone, ip, processes, serving, sh, volume

sh("umount -f -l /mnt/d")  # a hard mount an earlier failed run left would hang this one
b, _ = volume(2)
sh("rm -rf /var/lib/glidenfs /srv/kill/copy")
BINARY, SOCKET, FLAG = "/usr/local/bin/glidenfs", "/run/gnfs-discard.sock", "/run/gnfs-discard.after"
words = f"{ip} 20493 {b} {ip}"
restored = f"{words} restored"
record = f"{b}/private/.glidenfs-clients"


def log():
    return open("/tmp/discard.err").read()


def down():
    for pid, c in processes():
        if b"--control" in c:
            os.kill(int(pid), signal.SIGTERM)


# client records: a mounted client with a file held open when everything dies
p = serving(BINARY, SOCKET, [words], stderr=open("/tmp/discard.err", "w"))
assert sh(f"mkdir -p /mnt/d && mount -t nfs4 -o vers=4.1,port=20493,proto=tcp,sec=sys,soft,timeo=10,retrans=1 {ip}:/v000 /mnt/d").returncode == 0
held = open("/mnt/d/held", "w")
held.write("x\n")
held.flush()
os.fsync(held.fileno())
p.kill()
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

n, killed_at = 1, 0
while True:
    sh(f"rm -rf {b}/private && cp -a /srv/kill/copy {b}/private")
    assert os.path.exists(record)
    if os.path.exists(FLAG):
        os.remove(FLAG)
    p = subprocess.Popen(["python3", f"{HERE}/step.py", "--after", FLAG, str(n), "--", BINARY, "--control", SOCKET, "--ids", IDS,
                          "--recovery", "--attested"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=open("/tmp/discard.err", "w"), start_new_session=True)
    assert Lines(p.stdout).until(lambda l: l == "READY"), log()[-2000:]
    open(FLAG, "w").close()
    r = add(BINARY, SOCKET, restored)
    killed = [l for l in log().splitlines() if l.startswith("STEP killed")]
    if r.returncode == 0:
        # READY came first: every call up to it has been killed at.
        down()
        p.wait(60)
        break
    if not killed:
        fail(n, "not READY and nothing killed", f"{r.stderr} {log()[-600:]}")
    p.wait(60)
    try:
        again = serving(BINARY, SOCKET, [restored], stderr=open("/tmp/discard.err", "a"))
    except RuntimeError as e:
        fail(n, "not READY after the kill", f"{e} {killed} {log()[-600:]}")
    # Both files are made again, holding nothing.
    if any(open(f, "rb").read() != b"GNFSNONE" for f in (record, record + ".tmp")):
        fail(n, "client records still there", str(killed))
    control = Control(SOCKET)
    control.tell(f"STOP {ip} 20493")
    got = control.until(lambda l: l.startswith("STOPPED "))
    if got != f"STOPPED {ip} 20493 clean":
        fail(n, "STOP answered", str(got))
    control.close()
    again.send_signal(signal.SIGTERM)
    again.wait(60)
    assert not gone(), processes()
    killed_at += 1
    if n % 50 == 0:
        print(f"... step {n} {killed}", flush=True)
    n += 1
if any(open(f, "rb").read() != b"GNFSNONE" for f in (record, record + ".tmp")):
    fail(n, "client records still there")
print(f"PASS discard: the server killed at each of {killed_at} system calls before the copy served; every new one said READY with the records gone, and stopped clean")
