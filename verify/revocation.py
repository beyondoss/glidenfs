"""Observe grant cutoff across process crashes on two private ext4 exports."""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile

import gssapi

from krb5i import HOST, SERVICE, connect_context, header, require, words
from restart import Session, prepare


def expect(child, message):
    require(select.select([child.stdout], [], [], 10)[0], f"timeout waiting for {message}")
    actual = child.stdout.readline()
    require(actual == f"{message}\n".encode(), f"expected {message}, got {actual!r}")


@contextmanager
def server(args, *, umask=-1):
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0, umask=umask) as child:
        try:
            expect(child, "READY")
            yield child
            child.kill()
            require(child.wait(timeout=10) == -signal.SIGKILL, "unexpected exit")
        finally:
            if child.poll() is None:
                child.kill()


def revoke(child, port, result="REVOKED"):
    child.stdin.write(f"REVOKE {port}\n".encode())
    expect(child, f"{result} {port}")


def disabled(port):
    with socket.create_connection((HOST, port), 5) as sock:
        call = header(0, 0, b"") + words(0, 0)
        try:
            sock.sendall(words(0x80000000 | len(call)) + call)
            require(sock.recv(1) == b"", "revoked listener answered after restart")
        except (BrokenPipeError, ConnectionResetError):
            pass


def witness(root, port, cache, allowed=True):
    creds = gssapi.Credentials(usage="initiate", store={"ccache": os.environ[cache]})
    with socket.create_connection((HOST, port), 5) as sock:
        client = connect_context(sock, creds, allowed)
        if allowed:
            session = Session(client, b"restart1")
            session.complete()
            handle = session.lookup(b"v000", b"old", b"item")
            payload = os.urandom(32)
            session.write(handle, bytes(16), payload)
            session.observe(handle, payload)
            require((root / "v000/old/item").read_bytes() == payload, "missing stable write")


def verify(binary, base):
    args = [binary, "--recovery", "--krb5i", SERVICE, "--control-stdin"]
    a, b = prepare(base, args)
    first, second = base / "first", base / "second"
    alice, bob = "KRB5CCNAME", "GLIDENFS_BOB_CCACHE"
    with server(args) as child:
        witness(first, a, alice)
        witness(second, b, bob)
        (first / "v000").chmod(0o500)
        revoke(child, a)
    (first / "v000").chmod(0o700)
    # An intact launcher config must not re-grant access, even without the pipe.
    with server([*args[:4], *args[5:]]):
        disabled(a)
        witness(second, b, bob)
    with server(args) as child:
        disabled(a)
        revoke(child, a)
        revoke(child, a)
        witness(second, b, bob)
    # A retired export no longer needs its key, epoch or old catalog.
    (first / ".glidenfs-key").unlink()
    (first / ".glidenfs-epoch").unlink()
    # Change principal, listener order and port assignments.
    with server([*args[:4], HOST, str(a), second, args[-1], HOST, str(b), first, args[-1]]):
        disabled(b)
        witness(second, a, bob)
    for executable, flags in ((binary, ["--krb5i", SERVICE]), (binary, []), (sys.argv[2], [])):
        with server([executable, *flags, HOST, str(b), first, args[-1] if flags else HOST]):
            disabled(b)


def without_reclaim(binary, base):
    args = [binary, "--krb5i", SERVICE, "--control-stdin"]
    a, b = prepare(base, args)
    with server(args) as child:
        witness(base / "first", a, "KRB5CCNAME")
        revoke(child, a)
    with server([*args[:3], *args[4:]]):
        disabled(a)
        witness(base / "second", b, "GLIDENFS_BOB_CCACHE")
    require((base / "first/.glidenfs-revoked").read_bytes() == b"", "missing durable cutoff")


def faults(binary, base):
    args = [binary, "--recovery", "--krb5i", SERVICE, "--control-stdin"]
    a, b = prepare(base, args)
    first, second = base / "first", base / "second"
    with server(args) as child:
        first.chmod(0o500)
        try:
            revoke(child, a, "REVOKE_FAILED")
        finally:
            first.chmod(0o700)
        revoke(child, a, "REVOKE_FAILED")
        witness(first, a, "KRB5CCNAME", False)
        witness(second, b, "GLIDENFS_BOB_CCACHE")
        revoke(child, b)
    (first / ".glidenfs-revoked").symlink_to("missing")
    with server(args) as child:
        disabled(a)
        disabled(b)
        revoke(child, a, "REVOKE_FAILED")
        revoke(child, b)


def permissions(binary, base):
    args = [binary, "--recovery", "--krb5i", SERVICE, "--control-stdin"]
    a, _ = prepare(base, args)
    with server(args, umask=0o277) as child:
        for name in ("first", "second"):
            epoch = base / name / ".glidenfs-epoch"
            require(epoch.stat().st_mode & 0o7777 == 0o600, "wrong epoch mode under umask")
        revoke(child, a)
    with server(args) as child:
        disabled(a)
        revoke(child, a)


if __name__ == "__main__":
    require(os.geteuid() != 0, "permission failure check requires a non-root launcher")
    require(len(sys.argv) == 3, "expected Kerberos and default build paths")
    for case in (without_reclaim, permissions, verify, faults):
        with tempfile.TemporaryDirectory(dir="target") as folder:
            case(sys.argv[1], Path(folder))
    print("PASS signed revocation across SIGKILL, routing changes and marker errors")
