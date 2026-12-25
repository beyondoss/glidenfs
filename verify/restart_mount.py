"""Restart one disposable loopback server with two Linux guests still mounted."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import tempfile
import time

from restart import prepare, require, running


class Guest:
    def __init__(self, name, process, step_timeout=15):
        self.name = name
        self.process = process
        self.step_timeout = step_timeout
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
        start = time.monotonic()
        self.send(command)
        self.expect("MOUNT OK " + command, self.step_timeout)
        print(f"{self.name} {command} took {time.monotonic() - start:.3f}s", flush=True)

    def unmount(self):
        self.send("quit")
        require(self.process.wait(timeout=20) == 0, f"{self.name} unmount failed")


@contextmanager
def guest(name, port, probe, network, step_timeout, krb5i):
    launcher = Path(__file__).with_name("client.sh")
    env = dict(os.environ, TMPDIR="/dev/shm", CACHE_PROFILE="normal", GLIDENFS_RESTART_NET=network)
    args = ["krb5i", probe] if krb5i else [probe]
    with subprocess.Popen(["bash", launcher, str(port), name, *args], env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          start_new_session=True) as process:
        try:
            client = Guest(name, process, step_timeout)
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


def prepare_clients(stack, port, probe, network="", step_timeout=15, krb5i=False):
    a = stack.enter_context(guest("client-a", port, probe, network, step_timeout, krb5i))
    b = stack.enter_context(guest("client-b", port, probe, network, step_timeout, krb5i))
    a.step("create")
    b.step("read-exclusive")
    a.step("hold-lock")
    b.step("conflict")
    return a, b


def recover(a, b, observe, inode, start, preserve_marker=False):
    # Let both kernels initiate recovery before waiting for ordinary I/O.
    a.send("held-sync")
    b.send("conflict")
    a.expect("MOUNT OK held-sync", 125)
    b.expect("MOUNT OK conflict", 25)
    expected = b"client A recovery\n"
    if preserve_marker:
        expected += b"client A cutproof\n"
    require(observe(expected) == inode, "changed held inode")
    b.step("conflict")
    print(f"Recovered in {time.monotonic() - start:.3f}s", flush=True)
    a.step("unlock")
    b.step("acquire-append" if preserve_marker else "acquire-write")
    final = (expected if preserve_marker else b"") + b"client B locked replacement\n"
    require(observe(final) == inode, "changed handoff inode")
    a.step("check-appended" if preserve_marker else "reopen-check")
    a.unmount()
    b.unmount()


def eligible(snapshot):
    data = snapshot.read_bytes()
    require(len(data) == 80 + 2 * 65 and data.startswith(b"GNFSCL04"),
            "expected two recovery records")
    records = data[40:-40]
    first, second = records[:65], records[65:]
    require(first[:24] < second[:24] and first[32] == second[32] == 1,
            "expected distinct eligible client owners")
    return data


def verify(base, command, probe, krb5i=False):
    machine = "nfs/client-a.glidenfs.test@GLIDENFS.TEST" if krb5i else None
    ports = prepare(base, command, machine)
    # The kernels initiate their own GSS contexts without the wire clients.
    wire_ports = () if krb5i else ports
    snapshot = base / "first/.glidenfs-clients"
    directory = base / "first/v000/d000"
    directory.mkdir()
    path = directory / "shared/first"

    def observe(expected):
        require(path.read_bytes() == expected, "wrong backing bytes")
        return path.stat().st_ino

    with ExitStack() as clients:
        with running(command, wire_ports, crash=True):
            a, b = prepare_clients(clients, ports[0], probe, krb5i=krb5i)
            inode = observe(b"client A creation\n")
            if krb5i:
                before = eligible(snapshot)
        start = time.monotonic()
        print("SIGKILL with A's lock held and both clients still mounted", flush=True)
        if krb5i:
            require(eligible(snapshot) == before, "recovery snapshot changed at crash")
            print("Two eligible owners for one machine principal", flush=True)
        with running(command, wire_ports):
            recover(a, b, observe, inode, start)
    print("PASS two Linux kernels, restart under lock, synced held write, conflict, handoff and unmount")


def storage_command(command, response, timeout):
    # Separate inherited pipes keep diagnostics out of the storage control stream.
    os.write(3, command + b"\n")
    require(select.select([0], [], [], timeout)[0] and os.read(0, 128) == response + b"\n",
            f"storage failed to reach {response!r}")


def crash_both(a, server, network):
    storage_command(b"ARM", b"ARMED", 30)
    with (Path(network) / "nbd.trace").open("rb") as log:
        offset = log.seek(0, os.SEEK_END)
        a.send("cut-append")
        a.expect("MOUNT OK cut-append", a.step_timeout)
        start = time.monotonic()
        end = os.fstat(log.fileno()).st_size
        storage_command(b"CUT", b"SIGNALLED", 10)
        signalled = time.monotonic()
        server.process.send_signal(signal.SIGUSR2)
        server.expect("OBSERVED NFS_DEAD", 30)
        print(f"After receiving fsync ACK: storage SIGKILL sent by +{signalled-start:.6f}s, "
              f"NFS guest reaped at +{time.monotonic()-start:.6f}s", flush=True)
        trace = log.read(end - offset)
        with Path("first/marker.trace").open("xb") as evidence:
            evidence.write(trace)
    storage_command(b"NFS_DEAD", b"REPLAYED", 220)
    print(f"Storage ready at +{time.monotonic()-start:.3f}s", flush=True)
    server.send("resume")
    return start


def glide_restart(binary, probe, backing, network, crash_vm, step_timeout, crash_storage, krb5i):
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        port = endpoint.getsockname()[1]
    env = dict(os.environ, TMPDIR="/dev/shm", GLIDENFS_RESTART="1", GLIDENFS_RESTART_NET=network,
               GLIDENFS_SIGNED_RESTART="1" if krb5i else "0")
    command = ["bash", Path(__file__).with_name("linux.sh"), str(port), binary, *backing]
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE if crash_storage else subprocess.DEVNULL,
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
                a, b = prepare_clients(clients, port, probe, network, step_timeout, krb5i)
                inode = observe(b"client A creation\n")
                if crash_storage:
                    start = crash_both(a, server, network)
                else:
                    if crash_vm:
                        a.step("cut-sync")
                    start = time.monotonic()
                    child.send_signal(signal.SIGUSR2)
                server.expect("OBSERVED REBOOT" if crash_vm else "OBSERVED REMOUNT", 60)
                print(f"Remounted at {time.monotonic() - start:.3f}s", flush=True)
                server.expect("READY", 30)
                print(f"Replacement ready at {time.monotonic() - start:.3f}s", flush=True)
                expected = b"client A cutproof\n" if crash_vm else b"client A creation\n"
                if crash_storage:
                    expected = b"client A creation\n" + expected
                require(observe(expected) == inode, "changed inode across remount")
                recover(a, b, observe, inode, start, crash_storage)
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
    cut = "storage and NFS VMs" if crash_storage else "server VM" if crash_vm else "GlideNFS"
    print(f"PASS {cut} SIGKILL, ext4 remount, held write, lock handoff and backing bytes")


def terminate(_signum, _frame):
    # Unwind both client contexts and the server's finally block on parent abort.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(143)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--probe", type=Path, default=Path("target/debug/mount-probe"))
    parser.add_argument("--ephemeral", action="store_true", help="omit --recovery for a negative control")
    parser.add_argument("--krb5i", action="store_true", help="disposable Kerberos kernel clients")
    parser.add_argument("--direct", action="store_true", help="connect guest NICs over private Unix sockets")
    parser.add_argument("--crash-vm", action="store_true", help="kill the entire NFS guest before journal replay")
    parser.add_argument("--crash-storage", action="store_true", help="persistent.sh coordinates a storage VM cut too")
    parser.add_argument("--diagnose-io", action="store_true", help="diagnostic only, allow 90s per mounted step")
    backing = parser.add_mutually_exclusive_group()
    backing.add_argument("--glidefs", type=Path, help="run a third guest with live GlideFS NBD")
    backing.add_argument("--persistent", type=Path, help="private NBD socket provisioned by persistent.sh")
    args = parser.parse_args()
    if args.crash_vm and not args.direct:
        parser.error("--crash-vm requires --direct")
    os.environ["GLIDENFS_CRASH_VM"] = "1" if args.crash_vm else "0"
    os.environ["GLIDENFS_CRASH_STORAGE"] = "1" if args.crash_storage else "0"
    if args.crash_storage:
        if not args.crash_vm or not args.persistent:
            parser.error("--crash-storage requires --crash-vm and --persistent")
        try:
            if not all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 3)):
                parser.error("missing storage control pipes")
        except OSError:
            parser.error("missing storage control pipes")
    if args.diagnose_io:
        if not args.persistent:
            parser.error("--diagnose-io requires --persistent")
        print("DIAGNOSTIC ONLY: mounted step deadline 90s instead of 15s", flush=True)
    if args.direct and not (args.glidefs or args.persistent):
        parser.error("--direct requires --glidefs or --persistent")
    if (args.glidefs or args.persistent) and args.ephemeral:
        parser.error("GlideFS remount requires --recovery")
    binary = args.binary.resolve(strict=True)
    probe = args.probe.resolve(strict=True)
    command = [binary] if args.ephemeral else [binary, "--recovery"]
    if args.krb5i:
        if args.ephemeral or args.glidefs or not os.environ.get("GLIDENFS_GUEST_REALM"):
            parser.error("use kerberos.sh --restart-mount or --persistent-restart")
        command.extend(["--krb5i", "nfs/server.glidenfs.test@GLIDENFS.TEST"])
    for file in (binary, probe):
        print("SHA-256", hashlib.sha256(file.read_bytes()).hexdigest(), file, flush=True)
    try:
        if args.glidefs or args.persistent:
            storage = ["", args.persistent] if args.persistent else [args.glidefs.resolve(strict=True)]
            with ExitStack() as stack:
                network = stack.enter_context(tempfile.TemporaryDirectory(
                    dir="/dev/shm", prefix="glidenfs-link.")) if args.direct else ""
                glide_restart(binary, probe, storage, network, args.crash_vm,
                              90 if args.diagnose_io else 15, args.crash_storage, args.krb5i)
        else:
            with tempfile.TemporaryDirectory(prefix="restart-mount.", dir="target") as private:
                verify(Path(private), command, probe, args.krb5i)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"FAIL {error}") from error
