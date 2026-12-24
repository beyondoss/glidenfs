#!/usr/bin/env python3
"""A launcher's part with owners on (design-launcher): start a server through
glidenfs-prepare on a socket, hand it a second volume with `prepare --add`,
stop that one and unmount it. Root, on a machine that is thrown away.

usage: launcher.py IP USER VOLUME_A MOUNTED_VOLUME_B
MOUNTED_VOLUME_B is a filesystem of its own, so that unmounting it shows the
server let go of everything.
"""
import os
import re
import select
import socket
import subprocess
import sys

ip, user, first, second = sys.argv[1:]
os.makedirs("/sys/fs/cgroup/gnfs-launcher", exist_ok=True)
PREPARE = ["/usr/local/bin/glidenfs-prepare", "--user", f"{user}:{user}", "--cgroup", "/sys/fs/cgroup/gnfs-launcher"]
SERVER = ["/usr/local/bin/glidenfs", "--launcher", "2", "--recovery", "--attested"]
failed = False


def check(name, ok, why=""):
    global failed
    print(f"{'PASS' if ok else 'FAIL'} {name}{'' if ok else ': ' + str(why)}", flush=True)
    failed |= not ok


def line():
    """The next line that is neither BUSY nor IDLE."""
    while True:
        said = next_line()
        if not said.startswith(("BUSY ", "IDLE ")):
            return said


def next_line():
    # Unbuffered: a line already read into a buffer would look like silence.
    said = bytearray()
    while not said.endswith(b"\n"):
        if not select.select([server.stdout], [], [], 60)[0]:
            return "(nothing in 60 s)"
        byte = os.read(server.stdout.fileno(), 1)
        if not byte:
            return "(the server closed its output)"
        said += byte
    # A clean stop that saved state says `clean TOKEN`: the checks read `clean`.
    return re.sub(r"^(STOPPED \S+ \S+ clean) [0-9a-f]{64}$", r"\1", said.decode().strip())


def expect(name, wanted):
    got = line()
    check(name, got == wanted, got)


def add(extra=()):
    return subprocess.run(
        PREPARE + ["--add", "--export", ip, "20493", second, ip, "271581187", *extra],
        stdin=ours.fileno(), capture_output=True, text=True, timeout=60)


def run(*command):
    done = subprocess.run(command, capture_output=True, text=True, timeout=120)
    return done.returncode == 0, done.stderr


ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
server = subprocess.Popen(
    PREPARE + ["--export", ip, "20491", first, ip, "268435456", "--", *SERVER],
    stdin=theirs, stdout=subprocess.PIPE)
theirs.close()
try:
    expect("launcher-ready-export", f"READY {ip} 20491")
    expect("launcher-ready", "READY")
    marker = os.path.join(second, "private/.glidenfs-revoked")
    open(marker, "w").close()
    refused = add()
    check("launcher-add-revoked-is-refused",
          refused.returncode != 0 and "revoked" in refused.stderr, refused.stderr)
    os.remove(marker)
    added = add()
    check("launcher-add-owners", added.returncode == 0, added.stderr)
    expect("launcher-added-export-ready", f"READY {ip} 20493")
    os.makedirs("/mnt/added", exist_ok=True)
    options = "vers=4.1,port=20493,proto=tcp,sec=sys,hard"
    check("launcher-mount-added", *run("mount", "-t", "nfs4", "-o", options, f"{ip}:/v000", "/mnt/added"))
    check("launcher-write-added", *run("sh", "-c", "echo kept > /mnt/added/kept && sync /mnt/added/kept"))
    check("launcher-client-unmount", *run("umount", "/mnt/added"))
    ours.sendall(f"STOP {ip} 20493\n".encode())
    expect("launcher-stopped-clean", f"STOPPED {ip} 20493 clean")
    check("launcher-volume-unmounts", *run("umount", second))
    check("launcher-volume-mounts-again", *run("mount", second))
    with open(os.path.join(second, "v000/kept")) as kept:
        check("launcher-data-is-on-the-volume", kept.read() == "kept\n")
    again = add(["--restored"])
    check("launcher-add-restored", again.returncode == 0, again.stderr)
    expect("launcher-restored-export-ready", f"READY {ip} 20493")
    ours.close()
    check("launcher-hang-up-ends-the-server", server.wait(timeout=60) != 0, server.returncode)
finally:
    if server.poll() is None:
        server.kill()
        server.wait()
sys.exit(1 if failed else 0)
