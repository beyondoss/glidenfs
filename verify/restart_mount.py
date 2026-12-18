"""Restart one disposable loopback server with two Linux guests still mounted."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
import time

from restart import prepare, require, running


class Guest:
    def __init__(self, name, process):
        self.name = name
        self.process = process
        self.pending = bytearray()

    def send(self, command):
        print(self.name, command, flush=True)
        self.process.stdin.write((command + "\n").encode())
        self.process.stdin.flush()

    def receive(self, line, seconds=15):
        limit = time.monotonic() + seconds
        while b"\n" not in self.pending:
            left = limit - time.monotonic()
            stream = self.process.stdout
            require(left > 0 and select.select([stream], [], [], left)[0],
                    f"{self.name} timed out waiting for {line}")
            part = os.read(stream.fileno(), 4096)
            require(part, f"{self.name} exited before {line}")
            self.pending.extend(part)
            require(len(self.pending) <= 8192, f"{self.name} oversized response")
        actual, _, self.pending = self.pending.partition(b"\n")
        return actual.rstrip(b"\r").decode()

    def expect(self, line, seconds=15):
        actual = self.receive(line, seconds)
        require(actual == line,
                f"{self.name} expected {line}, got {actual!r}")

    def step(self, command):
        self.send(command)
        self.expect("MOUNT OK " + command)

    def unmount(self):
        self.send("quit")
        require(self.process.wait(timeout=20) == 0, f"{self.name} unmount failed")


@contextmanager
def guest(name, port, probe, network):
    launcher = Path(__file__).with_name("client.sh")
    env = dict(os.environ, TMPDIR="/dev/shm", CACHE_PROFILE="normal", GLIDENFS_RESTART_NET=network)
    with subprocess.Popen(["bash", launcher, str(port), name, probe], env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          start_new_session=True) as process:
        try:
            client = Guest(name, process)
            client.expect("MOUNT READY", 45)
            yield client
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    raise


def prepare_clients(stack, port, probe, network=""):
    a = stack.enter_context(guest("client-a", port, probe, network))
    b = stack.enter_context(guest("client-b", port, probe, network))
    a.step("create")
    b.step("read-exclusive")
    a.step("hold-lock")
    b.step("conflict")
    return a, b


def recover(a, b, observe, inode, start):
    # Let both kernels initiate recovery before waiting for ordinary I/O.
    a.send("held-sync")
    b.send("conflict")
    a.expect("MOUNT OK held-sync", 125)
    b.expect("MOUNT OK conflict", 25)
    require(observe(b"client A recovery\n") == inode, "changed held inode")
    b.step("conflict")
    print(f"Recovered in {time.monotonic() - start:.3f}s", flush=True)
    a.step("unlock")
    b.step("acquire-write")
    require(observe(b"client B locked replacement\n") == inode, "changed handoff inode")
    a.step("reopen-check")
    a.unmount()
    b.unmount()


def verify(base, command, probe):
    ports = prepare(base, command)
    directory = base / "first/v000/d000"
    directory.mkdir()
    path = directory / "shared/first"

    def observe(expected):
        require(path.read_bytes() == expected, "wrong backing bytes")
        return path.stat().st_ino

    with ExitStack() as clients:
        with running(command, ports, crash=True):
            a, b = prepare_clients(clients, ports[0], probe)
            inode = observe(b"client A creation\n")
        start = time.monotonic()
        print("SIGKILL with A's lock held and both clients still mounted", flush=True)
        with running(command, ports):
            recover(a, b, observe, inode, start)
    print("PASS two Linux kernels, restart under lock, synced held write, conflict, handoff and unmount")


def glide_restart(binary, probe, backing, network):
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        port = endpoint.getsockname()[1]
    env = dict(os.environ, TMPDIR="/dev/shm", GLIDENFS_RESTART="1", GLIDENFS_RESTART_NET=network)
    command = ["bash", Path(__file__).with_name("linux.sh"), str(port), binary, *backing]
    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, start_new_session=True) as child:
        server = Guest("server", child)

        def observe(expected):
            child.send_signal(signal.SIGUSR1)
            fields = server.receive("OBSERVED FILE", 30).split()
            require(len(fields) == 5 and fields[:2] == ["OBSERVED", "FILE"]
                    and int(fields[3]) == len(expected)
                    and fields[4] == hashlib.sha256(expected).hexdigest(),
                    f"backing mismatch {fields!r}")
            print(" ".join(fields), flush=True)
            return int(fields[2])

        try:
            server.expect("READY", 100)
            with ExitStack() as clients:
                a, b = prepare_clients(clients, port, probe, network)
                inode = observe(b"client A creation\n")
                start = time.monotonic()
                child.send_signal(signal.SIGUSR2)
                server.expect("OBSERVED REMOUNT", 60)
                print(f"Remounted at {time.monotonic() - start:.3f}s", flush=True)
                server.expect("READY", 30)
                print(f"Replacement ready at {time.monotonic() - start:.3f}s", flush=True)
                require(observe(b"client A creation\n") == inode, "changed inode across remount")
                recover(a, b, observe, inode, start)
                child.send_signal(signal.SIGUSR2)
                server.expect("OBSERVED STOPPED", 35)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    raise
        require(child.returncode == 0, "server guest teardown failed")
    print("PASS GlideNFS SIGKILL, ext4 remount over live GlideFS, held write, lock handoff and backing bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--probe", type=Path, default=Path("target/debug/mount-probe"))
    parser.add_argument("--ephemeral", action="store_true", help="omit --recovery for a negative control")
    parser.add_argument("--direct", action="store_true", help="connect guest NICs over private Unix sockets")
    backing = parser.add_mutually_exclusive_group()
    backing.add_argument("--glidefs", type=Path, help="run a third guest with live GlideFS NBD")
    backing.add_argument("--persistent", type=Path, help="private NBD socket provisioned by persistent.sh")
    args = parser.parse_args()
    if args.direct and not (args.glidefs or args.persistent):
        parser.error("--direct requires --glidefs or --persistent")
    if (args.glidefs or args.persistent) and args.ephemeral:
        parser.error("GlideFS remount requires --recovery")
    binary = args.binary.resolve(strict=True)
    probe = args.probe.resolve(strict=True)
    command = [binary] if args.ephemeral else [binary, "--recovery"]
    for file in (binary, probe):
        print("SHA-256", hashlib.sha256(file.read_bytes()).hexdigest(), file, flush=True)
    try:
        if args.glidefs or args.persistent:
            storage = ["", args.persistent] if args.persistent else [args.glidefs.resolve(strict=True)]
            with ExitStack() as stack:
                network = stack.enter_context(tempfile.TemporaryDirectory(
                    dir="/dev/shm", prefix="glidenfs-link.")) if args.direct else ""
                glide_restart(binary, probe, storage, network)
        else:
            with tempfile.TemporaryDirectory(prefix="restart-mount.", dir="target") as private:
                verify(Path(private), command, probe)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"FAIL {error}") from error
