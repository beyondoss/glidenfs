"""Crash a disposable GlideNFS export with a live OPEN and LOCK.

This fixture checks its own contract for fileid (local inode), fixed channel
grants, no delegation, STALE on foreign handles and a stable server major ID.
These choices are not universal NFS requirements. No host mounts are made.
"""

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

from krb5i import HOST, SERVICE, Client, connect_context, exchange, header, opaque, require, words

STALE, DENIED, BADSESSION = 70, 10010, 10052
GRACE, NO_GRACE = 10013, 10033
AUTH_SYS = words(0) + opaque(b"restart") + words(1000, 1000, 0)
REGION = words(0, 3, 0, 11)  # offset 3, length 11
OWNER = opaque(b"writer")
LOCKER = opaque(b"writer-lock")


def put(handle):
    return words(22) + opaque(handle)


def rpc(sock, *ops, status=0):
    if isinstance(sock, Client):
        return sock.call(*ops, status=status)
    body = words(0, 1, len(ops)) + b"".join(ops)
    result = exchange(sock, header(1, 1, AUTH_SYS) + words(0, 0) + body)
    result.expect(0, 0, 0, 0)  # ACCEPTED, empty AUTH_NONE verifier, SUCCESS
    actual = result.word()
    require(actual == status, f"NFS status {actual}, expected {status}")
    result.expect(0, len(ops))
    return result


class Session:
    def __init__(self, sock, verifier, owner=b"client"):
        self.sock = sock
        result = rpc(sock, words(42) + verifier + opaque(owner) + words(0, 0, 0))
        result.expect(42, 0)
        self.client = result.take(8)
        first = result.word()
        result.expect(0x10000, 0)  # non-pNFS, SP4_NONE
        self.minor = result.take(8)
        self.major, self.scope = result.opaque(), result.opaque()
        require(self.major and self.scope, "empty server owner or scope")
        result.expect(0)
        result.end()
        fore = words(0, 65536, 65536, 2128, 8, 2, 0)
        back = words(0, 4096, 4096, 0, 2, 1, 0)
        result = rpc(sock, words(43) + self.client + words(first, 0) + fore + back + words(0, 1, 0))
        result.expect(43, 0)
        self.id = result.take(16)
        result.expect(first, 0)
        require(result.take(56) == fore + back, "unexpected channel negotiation")
        result.end()
        self.seq = 0

    def sequence(self):
        self.seq += 1
        return words(53) + self.id + words(self.seq, 0, 1, 1)

    def request(self, *ops, status=0):
        result = rpc(self.sock, self.sequence(), *ops, status=status)
        result.expect(53, 0)
        require(result.take(16) == self.id, "unexpected session")
        result.expect(self.seq, 0, 1, 1)
        result.word()  # SEQUENCE status flags
        return result

    def complete(self):
        result = self.request(words(58, 0))
        result.expect(58, 0)
        result.end()

    def lookup(self, *components):
        lookups = [words(15) + opaque(part) for part in components]
        result = self.request(words(24), *lookups, words(10))
        result.expect(24, 0)
        for _ in lookups:
            result.expect(15, 0)
        result.expect(10, 0)
        handle = result.opaque()
        require(0 < len(handle) <= 128, "invalid GETFH length")
        result.end()
        return handle

    def check(self, handle, kind, fileid):
        attrs = (1 << 1) | (1 << 20)  # type and fileid
        result = self.request(put(handle), words(9, 1, attrs), words(10))
        result.expect(22, 0, 9, 0, 1, attrs)
        require(result.opaque() == words(kind) + fileid.to_bytes(8, "big"), "wrong object")
        result.expect(10, 0)
        require(result.opaque() == handle, "handle changed")
        result.end()

    def stale(self, handle):
        result = self.request(put(handle), status=STALE)
        result.expect(22, STALE)
        result.end()

    def rename(self, directory, old, new):
        result = self.request(put(directory), words(32), words(29) + opaque(old) + opaque(new))
        result.expect(22, 0, 32, 0, 29, 0)
        result.take(40)  # source and target change_info4
        result.end()

    def opening(self, reclaim, deny=0):
        claim = words(1, 0) if reclaim else words(4)  # CLAIM_PREVIOUS / CLAIM_FH
        return words(18, 0, 3, deny) + self.client + OWNER + words(0) + claim

    def refused(self, handle, operation, status):
        result = self.request(put(handle), operation, status=status)
        # Check the failing operation, not just the top-level status.
        result.expect(22, 0, int.from_bytes(operation[:4], "big"), status)
        result.end()

    def acquire(self, handle, reclaim, deny=0):
        result = self.request(put(handle), self.opening(reclaim, deny))
        result.expect(22, 0, 18, 0)
        state = result.take(16)
        result.take(20)
        require(not result.word() & 2, "unexpected OPEN_CONFIRM")
        result.take(result.word() * 4)
        result.expect(0)  # OPEN_DELEGATE_NONE
        result.end()
        lock = (words(12, 2, reclaim) + REGION + words(1, 0) + state
                + words(0) + self.client + LOCKER)
        result = self.request(put(handle), lock)
        result.expect(22, 0, 12, 0)
        lockid = result.take(16)
        result.end()
        return lockid

    def conflict(self, handle, owner=None):
        expected = DENIED if owner else 0
        test = words(13, 2) + REGION + self.client + opaque(b"observer")
        result = self.request(put(handle), test, status=expected)
        result.expect(22, 0, 13, expected)
        if expected == DENIED:
            require(result.take(16) == REGION, "wrong lock region")
            result.expect(2)
            # RFC 8881 §18.11.3 includes the actual conflicting client ID.
            require(result.take(8) == owner, "wrong lock client")
            require(result.opaque() == b"writer-lock", "wrong lock owner")
        result.end()

    def release(self, handle, lockid):
        result = self.request(put(handle), words(14, 2, 0) + lockid + REGION)
        result.expect(22, 0, 14, 0)
        result.take(16)
        result.end()

    def write(self, handle, lockid, payload):
        result = self.request(put(handle), words(38) + lockid + words(0, 0, 2) + opaque(payload))
        result.expect(22, 0, 38, 0, len(payload), 2)  # FILE_SYNC
        verifier = result.take(8)
        result.end()
        return verifier

    def observe(self, handle, payload):
        result = self.request(put(handle), words(25) + bytes(24) + words(4096), words(5, 0, 0, 0))
        result.expect(22, 0, 25, 0, 1)
        require(result.opaque() == payload, "wrong READ bytes after restart")
        result.expect(5, 0)
        verifier = result.take(8)
        result.end()
        return verifier


@contextmanager
def running(command, ports, *, crash=False):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as child:
        try:
            require(select.select([child.stdout], [], [], 15)[0] and
                    child.stdout.readline() == b"READY\n", "server did not become ready")
            with ExitStack() as stack:
                socks = [stack.enter_context(socket.create_connection((HOST, p), 10)) for p in ports]
                if "--krb5i" in command:
                    import gssapi

                    caches = ("KRB5CCNAME", "GLIDENFS_BOB_CCACHE")
                    credentials = [gssapi.Credentials(usage="initiate", store={"ccache": os.environ[c]})
                                   for c in caches]
                    for port, other in zip(ports, reversed(credentials), strict=True):
                        with socket.create_connection((HOST, port), 10) as denied:
                            connect_context(denied, other, False)
                    socks = [connect_context(s, c, True)
                             for s, c in zip(socks, credentials, strict=True)]
                yield socks
                if crash:
                    require(child.poll() is None, "server exited before crash point")
                    child.kill()
                    require(child.wait(timeout=10) == -signal.SIGKILL, "unexpected crash status")
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
        if not crash:
            require(child.returncode == 0, "unclean shutdown")


def prepare(base, command):
    ports = []
    with ExitStack() as stack:
        for name in ("first", "second"):
            root = base / name
            folder = root / "v000/old"
            folder.mkdir(parents=True)
            key = root / ".glidenfs-key"
            with key.open("xb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(os.urandom(32))
                f.flush()
                os.fsync(f.fileno())
            for file in ("item", "victim", "replacement"):
                (folder / file).write_bytes(os.urandom(32))
            sock = stack.enter_context(socket.socket())
            sock.bind((HOST, 0))
            ports.append(sock.getsockname()[1])
            user = "alice" if name == "first" else "bob"
            peer = f"{user}@GLIDENFS.TEST" if "--krb5i" in command else HOST
            command.extend([HOST, str(ports[-1]), root, peer])
    return ports


def verify(base, command, identity_only):
    ports = prepare(base, command)
    root, other = base / "first/v000", base / "second/v000"
    payload, verifier = os.urandom(32), os.urandom(8)
    witness = os.urandom(8)
    untouched = (other / "old/item").read_bytes()
    replacement = (root / "old/replacement").read_bytes()
    with running(command, ports, crash=True) as (sock, peer):
        before = Session(sock, verifier)
        before.complete()
        foreign = Session(peer, verifier)
        foreign.complete()
        pseudo = before.lookup()
        export = before.lookup(b"v000")
        folder = before.lookup(b"v000", b"old")
        item = before.lookup(b"v000", b"old", b"item")
        victim = before.lookup(b"v000", b"old", b"victim")
        handles = [pseudo, export, folder, item, victim]
        require(len(set(handles)) == len(handles), "duplicate filehandles")
        saved = [
            ("file", item, 1, (root / "old/item").stat().st_ino),
            ("directory", folder, 2, (root / "old").stat().st_ino),
            ("root", export, 2, root.stat().st_ino),
            ("pseudo", pseudo, 2, 1),
        ]
        for _, handle, kind, inode in saved:
            before.check(handle, kind, inode)
        original = before.observe(item, (root / "old/item").read_bytes())
        for handle in handles:
            foreign.stale(handle)
        lockid = before.acquire(item, False)
        observer = Session(sock, witness, b"second-client")
        observer.complete()
        observer.conflict(item, before.client)
        writeverf = before.write(item, lockid, payload)
        require(writeverf == original, "write verifier changed within one instance")
        before.rename(folder, b"replacement", b"victim")
        before.rename(export, b"old", b"new")
        before.stale(victim)
        print("KILL with live OPEN, verified lock conflict, FILE_SYNC and two renames", flush=True)

    def backing():
        require(not (root / "old").exists(), "old directory still present")
        require((root / "new/item").read_bytes() == payload, "lost FILE_SYNC data")
        require((root / "new/victim").read_bytes() == replacement and
                not (root / "new/replacement").exists(), "replacement rename lost")
        require((other / "old/item").read_bytes() == untouched, "other export changed")

    backing()
    with running(command, ports) as (sock, peer):
        result = rpc(sock, before.sequence(), status=BADSESSION)
        result.expect(53, BADSESSION)
        result.end()
        after = Session(sock, verifier)
        require(after.id != before.id, "session reused across restart")
        print("PASS old session rejected and backing bytes intact")
        # RFC 8881 §2.10.5 allows the minor ID to change across a restart.
        stable = (before.major, before.scope) == (after.major, after.scope)
        print("EXCHANGE_ID major owner and scope", "stable" if stable else "changed")
        # No LOOKUP after the crash until every saved PUTFH was checked.
        for label, handle, kind, inode in saved:
            try:
                after.check(handle, kind, inode)
            except ValueError as error:
                raise ValueError(f"saved {label} PUTFH/GETATTR/GETFH: {error}") from error
        after.stale(victim)
        require(stable, "server owner or scope changed")
        foreign = Session(peer, verifier)
        foreign.complete()
        for handle in handles:
            foreign.stale(handle)
        require(after.lookup(b"v000", b"new", b"item") == item, "rename changed handle")
        if not identity_only:
            try:
                recovered = after.acquire(item, True)
            except ValueError as error:
                raise ValueError(f"OPEN CLAIM_PREVIOUS / LOCK reclaim: {error}") from error
        after.complete()
        observer = Session(sock, witness, b"second-client")
        observer.complete()
        if not identity_only:
            observer.conflict(item, after.client)
            after.release(item, recovered)
            observer.conflict(item)
            print("PASS reclaimed OPEN and lock, competitor denied until LOCKU")
        # RFC 8881 §§18.3.3 and 18.32.3 cover verifier continuity.
        require(after.observe(item, payload) != writeverf, "write verifier unchanged")
        backing()
    print("PASS saved handles, stable scope, replacement STALE, export separation, READ and verifier")
    if identity_only:
        print("IDENTITY ONLY. Reclamation was not tested.")


def edge(base, command, case):
    ports = prepare(base, command)
    verifier, witness = os.urandom(8), os.urandom(8)
    with running(command, ports, crash=True) as (sock, _):
        writer = Session(sock, verifier)
        writer.complete()
        item = writer.lookup(b"v000", b"old", b"item")
        # DENY_READ makes both a read-sharing OPEN and anonymous READ
        # conflict with the prior reservation. RFC 8881 §8.4.2.1.
        writer.acquire(item, False, deny=1)
        if case == "completed":
            other = writer.lookup(b"v000", b"old", b"victim")
            second = Session(sock, witness, b"second-client")
            second.complete()
            second.acquire(other, False)

    restarted = time.monotonic()
    with running(command, ports, crash=case == "repeat") as (sock, _):
        if case == "changed-verifier":
            # A new incarnation must not displace the original in other cases.
            changed = bytes([verifier[0] ^ 1]) + verifier[1:]
            actor = Session(sock, changed)
            actor.refused(item, actor.opening(True, deny=1), NO_GRACE)
        elif case == "completed":
            actor = Session(sock, verifier)
            actor.complete()
            actor.refused(item, actor.opening(True, deny=1), NO_GRACE)
            # §18.51.3. The barrier applies to the completed client even
            # while another client is demonstrably eligible to reclaim.
            other_actor = Session(sock, witness, b"second-client")
            other_actor.acquire(other, True)
            other_actor.complete()
        else:
            actor = Session(sock, witness, b"second-client")
            if case == "unknown-owner":
                # §§15.1.9.3 and 8.4.3. No prior client record grants a role.
                actor.refused(item, actor.opening(True, deny=1), NO_GRACE)
            elif case == "repeat":
                # Stay within the prior 90-second lease. Do not request a
                # new lock or run any I/O before the second interruption.
                actor.check(item, 1, (base / "first/v000/old/item").stat().st_ino)
            else:
                # A per-session check alone cannot satisfy these conditions.
                actor.complete()
                if case == "read":
                    actor.refused(item, words(25) + bytes(24) + words(32), GRACE)
                else:
                    actor.refused(item, actor.opening(False), GRACE)
    if case == "repeat":
        # Crash during grace before the original client has even reconnected.
        # The second startup must still recognize the original incarnation.
        require(time.monotonic() - restarted < 90, "second crash outside lease window")
        with running(command, ports) as (sock, _):
            actor = Session(sock, verifier)
            require(actor.scope == writer.scope, "scope changed across two restarts")
            lockid = actor.acquire(item, True, deny=1)
            actor.complete()
            observer = Session(sock, witness, b"second-client")
            observer.complete()
            observer.conflict(item, actor.client)
            actor.release(item, lockid)
            observer.conflict(item)


def namespace(base, command):
    ports = prepare(base, command)
    root = base / "first/v000"
    original = root / "old"
    (original / "alias").hardlink_to(original / "item")
    (original / "symlink").symlink_to("item")
    os.mkfifo(original / "fifo")
    (original / "nested").mkdir()
    (original / "nested/data").write_bytes(os.urandom(33))
    verifier = os.urandom(8)
    with running(command, ports, crash=True) as (sock, _):
        actor = Session(sock, verifier)
        actor.complete()
        export = actor.lookup(b"v000")
        parent = actor.lookup(b"v000", b"old")
        child = actor.lookup(b"v000", b"old", b"nested")
        saved = []
        for name, kind in (("item", 1), ("nested/data", 1), ("symlink", 5), ("fifo", 7)):
            handle = actor.lookup(b"v000", b"old", *os.fsencode(name).split(b"/"))
            saved.append((handle, kind, (original / name).lstat().st_ino))
        require(saved[0][0] == actor.lookup(b"v000", b"old", b"alias"), "alias differs")
    with running(command, ports) as (sock, _):
        actor = Session(sock, verifier)
        actor.complete()
        # Move the ancestor before resolving any children on this server.
        actor.rename(export, b"old", b"moved")
        for args in saved:
            actor.check(*args)
        result = actor.request(put(child), words(16), words(10))
        result.expect(22, 0, 16, 0, 10, 0)
        require(result.opaque() == parent, "LOOKUPP returned wrong parent")
        result.end()
        require(actor.lookup(b"v000", b"moved", b"alias") == saved[0][0], "hardlink changed")
        inodes = {p.lstat().st_ino for p in root.rglob("*")}
        require(all(inode in inodes for _, _, inode in saved), "backing inode changed")
    print("PASS cold descendant after ancestor rename, LOOKUPP, hardlink, symlink and FIFO")


def expiry(base, command):
    """A missed grace period must remain missed after a second server crash."""
    ports = prepare(base, command)
    initial, successor = os.urandom(8), os.urandom(8)
    with running(command, ports, crash=True) as (sock, _):
        writer = Session(sock, initial)
        writer.complete()
        item = writer.lookup(b"v000", b"old", b"item")
        writer.acquire(item, False, deny=1)
    with running(command, ports, crash=True) as (sock, _):
        competitor = Session(sock, successor, b"successor")
        competitor.complete()
        competitor.refused(item, competitor.opening(False), GRACE)
        print("PASS early OPEN refused, waiting for real grace expiry", flush=True)
        time.sleep(92)
        # The competitor's first session can itself have expired.
        competitor = Session(sock, successor, b"successor")
        competitor.complete()
        competitor.acquire(item, False, deny=1)
        print("PASS successor obtained reservation and lock after grace", flush=True)
    with running(command, ports) as (sock, _):
        writer = Session(sock, initial)
        writer.refused(item, writer.opening(True, deny=1), NO_GRACE)
        writer.complete()
        competitor = Session(sock, successor, b"successor")
        lockid = competitor.acquire(item, True, deny=1)
        competitor.complete()
        writer.conflict(item, competitor.client)
        competitor.release(item, lockid)
        writer.conflict(item)
    print("PASS late reclaim rejected after second crash, successor retained lock")


def edges(base, command):
    failures = []
    for case in ("open", "read", "unknown-owner", "changed-verifier", "completed", "repeat"):
        try:
            edge(base / case, command.copy(), case)
        except (ValueError, OSError) as error:
            failures.append(case)
            print(f"FAIL {case}: {error}", flush=True)
        else:
            print("PASS", case, flush=True)
    require(not failures, f"restart cases failed: {', '.join(failures)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--krb5i", action="store_true", help="use two test realm identities and signed requests")
    parser.add_argument("--ephemeral", action="store_true", help="omit --recovery for a negative control")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--identity-only", action="store_true", help="skip the OPEN and LOCK reclaim gate")
    mode.add_argument("--edges", action="store_true", help="test grace, client eligibility and repeated crashes")
    mode.add_argument("--expiry", action="store_true", help="test an actual missed grace period and second crash")
    mode.add_argument("--namespace", action="store_true", help="exercise cold file handles after directory rename")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    print("Server SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest())
    command = [binary] if args.ephemeral else [binary, "--recovery"]
    if args.krb5i:
        command.extend(["--krb5i", SERVICE])
        print("Kerberos integrity, two grants, fresh contexts and cross-export refusal on each boot")
    try:
        with tempfile.TemporaryDirectory(prefix="restart.", dir="target") as private:
            if args.namespace:
                namespace(Path(private), command)
            elif args.expiry:
                expiry(Path(private), command)
            elif args.edges:
                edges(Path(private), command)
            else:
                verify(Path(private), command, args.identity_only)
    except (ValueError, OSError) as error:
        raise SystemExit(f"FAIL {error}") from error
