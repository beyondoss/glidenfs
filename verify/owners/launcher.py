#!/usr/bin/env python3
"""A launcher's part with owners on: start the server with one volume, add a
second while it runs, stop that one and unmount it, add it again as a restored
copy. Root, on a machine that is thrown away.

usage: launcher.py IP VOLUME_A MOUNTED_VOLUME_B
MOUNTED_VOLUME_B is a filesystem of its own, so that unmounting it shows the
server let go of everything.
"""
import os
import signal
import subprocess
import sys

from killlib import Control, add, serving

ip, first, second = sys.argv[1:]
BINARY, SOCKET = "/usr/local/bin/glidenfs", "/run/gnfs-launcher.sock"
failed = False


def check(name, ok, why=""):
    global failed
    print(f"{'PASS' if ok else 'FAIL'} {name}{'' if ok else ': ' + str(why)}", flush=True)
    failed |= not ok


def expect(name, wanted):
    got = control.until(lambda l: True, 60)
    check(name, got == wanted, got)


def add_second(extra=""):
    return add(BINARY, SOCKET, f"{ip} 20493 {second} {ip} {extra}")


def run(*command):
    done = subprocess.run(command, capture_output=True, text=True, timeout=120)
    return done.returncode == 0, done.stderr


server = serving(BINARY, SOCKET, [f"{ip} 20491 {first} {ip}"])
try:
    control = Control(SOCKET)
    added = add_second()
    check("launcher-add-owners", added.returncode == 0, added.stderr)
    expect("launcher-added-export-ready", f"READY {ip} 20493")
    os.makedirs("/mnt/added", exist_ok=True)
    options = "vers=4.1,port=20493,proto=tcp,sec=sys,hard"
    check("launcher-mount-added", *run("mount", "-t", "nfs4", "-o", options, f"{ip}:/v000", "/mnt/added"))
    check("launcher-write-added", *run("sh", "-c", "echo kept > /mnt/added/kept && sync /mnt/added/kept"))
    check("launcher-client-unmount", *run("umount", "/mnt/added"))
    control.tell(f"STOP {ip} 20493")
    expect("launcher-stopped-clean", f"STOPPED {ip} 20493 clean")
    check("launcher-volume-unmounts", *run("umount", second))
    check("launcher-volume-mounts-again", *run("mount", second))
    with open(os.path.join(second, "v000/kept")) as kept:
        check("launcher-data-is-on-the-volume", kept.read() == "kept\n")
    again = add_second("restored")
    check("launcher-add-restored", again.returncode == 0, again.stderr)
    expect("launcher-restored-export-ready", f"READY {ip} 20493")
    server.send_signal(signal.SIGTERM)
    check("launcher-sigterm-ends-the-server-clean", server.wait(timeout=60) == 0, server.returncode)
finally:
    if server.poll() is None:
        server.kill()
        server.wait()
sys.exit(1 if failed else 0)
