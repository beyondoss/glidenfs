"""Crash a disposable GlideNFS export with a live OPEN and LOCK.

This fixture checks its own contract for fileid (local inode), fixed channel
grants, no delegation, STALE on foreign handles and a stable server major ID.
These choices are not universal NFS requirements. No host mounts are made.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import subprocess
import tempfile
from threading import Barrier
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


def rpc(sock, *ops, status=0, capture=None):
    if isinstance(sock, Client):
        return sock.call(*ops, status=status)
    body = words(0, 1, len(ops)) + b"".join(ops)
    call = header(1, 1, AUTH_SYS) + words(0, 0) + body
    result = exchange(sock, call)
    if capture is not None:
        # exchange checked and consumed the XID and REPLY discriminator.
        reply = call[:4] + words(1) + result.data
        capture.extend(words(len(call)) + call + words(len(reply)) + reply)
    result.expect(0, 0, 0, 0)  # ACCEPTED, empty AUTH_NONE verifier, SUCCESS
    actual = result.word()
    require(actual == status, f"NFS status {actual}, expected {status}")
    result.expect(0, len(ops))
    return result


class Session:
    def __init__(self, sock, verifier, owner=b"client", *, capture=None, linux=False):
        self.sock = sock
        self.capture = capture
        result = rpc(sock, words(42) + verifier + opaque(owner) + words(0, 0, 0), capture=capture)
        result.expect(42, 0)
        self.client = result.take(8)
        first = result.word()
        result.expect(0x20001 if linux else 0x10000, 0)  # fixture roles, SP4_NONE
        self.minor = result.take(8)
        self.major, self.scope = result.opaque(), result.opaque()
        require(self.major and self.scope, "empty server owner or scope")
        result.expect(0)
        result.end()
        fore = words(0, 65536, 65536, 2128, 8, 2, 0)
        back = words(0, 4096, 4096, 0, 2, 1, 0)
        result = rpc(sock, words(43) + self.client + words(first, 0) + fore + back + words(0, 1, 0),
                     capture=capture)
        result.expect(43, 0)
        self.id = result.take(16)
        result.expect(first, 0)
        require(result.take(56) == fore + back, "unexpected channel negotiation")
        result.end()
        self.seq = 0

    def sequence(self, cache=True):
        self.seq += 1
        return words(53) + self.id + words(self.seq, 0, 1, cache)

    def request(self, *ops, status=0, cache=True):
        result = rpc(self.sock, self.sequence(cache), *ops, status=status, capture=self.capture)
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

    def change(self, handle):
        mask = 1 << 3
        result = self.request(put(handle), words(9, 1, mask))
        result.expect(22, 0, 9, 0, 1, mask, 8)
        value = result.take(8)
        result.end()
        return value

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

    def open_file(self, handle, reclaim, deny=0, *, return_recalled=False):
        result = self.request(put(handle), self.opening(reclaim, deny))
        result.expect(22, 0, 18, 0)
        state = result.take(16)
        result.take(20)
        require(not result.word() & 2, "unexpected OPEN_CONFIRM")
        result.take(result.word() * 4)
        delegation = result.word()
        if reclaim and return_recalled and delegation == 2:
            # RFC 8881 §18.16.3. Linux may grant a write delegation with
            # immediate recall. No data has been written under this grant.
            recalled = result.take(16)
            result.expect(1, 1)  # recall, NFS_LIMIT_SIZE
            result.take(8)  # limit
            result.take(12)  # permissions
            result.opaque()
            result.end()
            result = self.request(put(handle), words(8) + recalled)
            result.expect(22, 0, 8, 0)
        else:
            require(delegation == 0, "unexpected OPEN delegation")
        result.end()
        return state

    def acquire(self, handle, reclaim, deny=0):
        state = self.open_file(handle, reclaim, deny)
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

    def write(self, handle, lockid, payload, stability=2):
        operation = words(38) + lockid + words(0, 0, stability) + opaque(payload)
        result = self.request(put(handle), operation)
        # The loss experiment specifically requires UNSTABLE in the reply.
        # Stronger stability is legal but would invalidate that experiment.
        result.expect(22, 0, 38, 0, len(payload), stability)
        verifier = result.take(8)
        result.end()
        return verifier

    def commit(self, handle):
        result = self.request(put(handle), words(5, 0, 0, 0))
        result.expect(22, 0, 5, 0)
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
    with instance(command, ports, crash=crash) as (_, socks):
        yield socks


@contextmanager
def instance(command, ports, *, crash=False):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as child:
        try:
            require(select.select([child.stdout], [], [], 15)[0] and
                    child.stdout.readline() == b"READY\n", "server did not become ready")
            with ExitStack() as stack:
                socks = [stack.enter_context(socket.create_connection((HOST, p), 10)) for p in ports]
                if ports and "--krb5i" in command:
                    import gssapi

                    caches = ("KRB5CCNAME", "GLIDENFS_BOB_CCACHE")
                    credentials = [gssapi.Credentials(usage="initiate", store={"ccache": os.environ[c]})
                                   for c in caches]
                    for port, other in zip(ports, reversed(credentials), strict=True):
                        with socket.create_connection((HOST, port), 10) as denied:
                            connect_context(denied, other, False)
                    socks = [connect_context(s, c, True)
                             for s, c in zip(socks, credentials, strict=True)]
                yield child.pid, socks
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


def prepare(base, command, machine=None):
    ports = []
    with ExitStack() as stack:
        for name in (("first",) if machine else ("first", "second")):
            root = base / name
            folder = root / "v000/old"
            folder.mkdir(parents=True)
            state = [(".glidenfs-key", os.urandom(32))]
            if "--recovery" in command:
                state.append((".glidenfs-epoch", b"GNFSNEW1"))
            for filename, contents in state:
                with (root / filename).open("xb") as f:
                    os.fchmod(f.fileno(), 0o600)
                    f.write(contents)
                    f.flush()
                    os.fsync(f.fileno())
            for file in ("item", "victim", "replacement"):
                (folder / file).write_bytes(os.urandom(32))
            sock = stack.enter_context(socket.socket())
            sock.bind((HOST, 0))
            ports.append(sock.getsockname()[1])
            user = "alice" if name == "first" else "bob"
            peer = f"{user}@GLIDENFS.TEST" if "--krb5i" in command else HOST
            command.extend([HOST, str(ports[-1]), root, machine or peer])
    return ports


def verify(base, command, identity_only, previous=None):
    ports = prepare(base, command)
    root, other = base / "first/v000", base / "second/v000"
    payload, verifier = os.urandom(32), os.urandom(8)
    witness = os.urandom(8)
    untouched = (other / "old/item").read_bytes()
    replacement = (root / "old/replacement").read_bytes()
    original_server = [previous, *command[1:]] if previous else command
    with running(original_server, ports, crash=True) as (sock, peer):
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
    snapshot = base / "first/.glidenfs-clients"
    if previous:
        legacy = snapshot.read_bytes()
        require(legacy.startswith(b"GNFSCL01") and len(legacy) == 72,
                "expected one prior holder in a legacy snapshot")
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
        if previous:
            updated = snapshot.read_bytes()
            require(updated.startswith(b"GNFSCL02") and len(updated) == 106,
                    "upgrade did not publish two client records")
            records = [updated[8:41], updated[41:74]]
            require(legacy[8:40] + b"\x01" in records and sorted(r[-1] for r in records) == [0, 1],
                    "upgrade changed the prior holder or granted the observer reclaim rights")
            print("PASS legacy holder preserved and observer recorded as participant")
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
    if case in ("failed-truncate", "failed-create"):
        # Interrupt the durable promotion of a participant. An error reply
        # alone cannot tell us whether the server already changed the file.
        root = base / "first"
        folder = root / "v000/old"
        initial = (folder / "item").read_bytes()
        with running(command, ports, crash=True) as (sock, _):
            actor = Session(sock, verifier)
            actor.complete()
            directory = actor.lookup(b"v000", b"old")
            item = actor.lookup(b"v000", b"old", b"item")
            committed = (root / ".glidenfs-clients").read_bytes()
            staging = root / ".glidenfs-clients.tmp"
            staging.mkdir()
            common = words(18, 0, 3, 0) + actor.client + OWNER + words(1)
            if case == "failed-truncate":
                create = words(0, 1, 16, 8, 0, 0, 0) + opaque(b"item")
            else:
                create = words(1, 0, 0, 0) + opaque(b"new")
            actor.refused(directory, common + create, 5)
            require((folder / "item").read_bytes() == initial, "failed OPEN truncated item")
            require(not (folder / "new").exists(), "failed OPEN created new")
            require((root / ".glidenfs-clients").read_bytes() == committed, "snapshot changed")
            staging.rmdir()
            # Even after the fault clears, the uncertain writer must stay fenced.
            actor.refused(item, actor.opening(False), 5)
        with running(command, ports) as (sock, _):
            actor = Session(sock, verifier)
            actor.refused(item, actor.opening(True), NO_GRACE)
            actor.complete()
            actor.open_file(item, False)
        return
    with running(command, ports, crash=True) as (sock, _):
        writer = Session(sock, verifier)
        writer.complete()
        item = writer.lookup(b"v000", b"old", b"item")
        # DENY_READ makes both a read-sharing OPEN and anonymous READ
        # conflict with the prior reservation. RFC 8881 §8.4.2.1.
        writer.acquire(item, False, deny=1)
        if case == "participant":
            other = writer.lookup(b"v000", b"old", b"victim")
            second = Session(sock, witness, b"second-client")
            second.complete()
            # SHARE_DENIED must not turn a participant into a prior holder.
            second.refused(item, second.opening(False), 10015)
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
        elif case == "participant":
            actor = Session(sock, verifier)
            lockid = actor.acquire(item, True, deny=1)
            actor.complete()
            observer = Session(sock, witness, b"second-client")
            observer.refused(item, observer.opening(True), NO_GRACE)
            actor.refused(other, actor.opening(False), GRACE)
            observer.complete()
            actor.open_file(other, False)
            observer.conflict(item, actor.client)
            actor.release(item, lockid)
            observer.conflict(item)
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


def shared_opens(pid, sock, handle, leaf):
    """Check distinct NFS state while one data descriptor serves eight clients."""
    payload = leaf.read_bytes()
    expected = leaf.stat()

    def descriptors():
        count = 0
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if not os.path.samestat(expected, fd.stat()):
                    continue
                info = (fd.parent.parent / "fdinfo" / fd.name).read_text()
            except FileNotFoundError:
                continue
            flags, = (int(line.split()[1], 8) for line in info.splitlines()
                      if line.startswith("flags:"))
            if not flags & os.O_PATH:
                require(flags & os.O_ACCMODE == os.O_RDWR, "unexpected data access")
                count += 1
        return count

    clients = []
    require(descriptors() == 0, "unexpected data descriptor before OPEN")
    for i in range(8):
        client = Session(sock, os.urandom(8), f"shared-{i}".encode())
        client.complete()
        try:
            state = client.open_file(handle, False)
        except ValueError as error:
            raise ValueError(f"OPEN client {i + 1}: {error}") from error
        clients.append((client, state))
    require(len({state[4:] for _, state in clients}) == 8, "OPEN identity reused")
    require(descriptors() == 1, "compatible OPENs did not share one descriptor")
    first, _ = clients[0]
    _, foreign = clients[1]
    first.refused(handle, words(25) + foreign + words(0, 0, 32), 10025)  # NFS4ERR_BAD_STATEID
    for closed, (client, state) in enumerate(clients, 1):
        result = client.request(put(handle), words(25) + state + words(0, 0, 4096))
        result.expect(22, 0, 25, 0, 1)
        require(result.opaque() == payload, "OPEN read wrong bytes")
        result.end()
        result = client.request(put(handle), words(4, 0) + state)
        result.expect(22, 0, 4, 0)
        result.take(16)
        result.end()
        require(descriptors() == int(closed < len(clients)), "descriptor lifetime mismatch")
    print("PASS eight clients, one data descriptor, independent READ and CLOSE")


def deep(base, command):
    """Walk a tree deeper than the inherited descriptor limit."""
    ports = prepare(base, command)
    parent = base / "first/v000"
    for _ in range(128):
        (parent / "side").mkdir()
        parent /= "down"
        parent.mkdir()
    leaf = parent / "leaf"
    leaf.write_bytes(os.urandom(32))
    expected = leaf.stat().st_ino
    saved = None
    verifier = os.urandom(8)
    for boot in range(2):
        with instance(command, ports, crash=boot == 0) as (pid, (sock, _)):
            require(resource.prlimit(pid, resource.RLIMIT_NOFILE)[0] == 32, "unexpected FD limit")
            actor = Session(sock, verifier)
            actor.complete()
            if saved is not None:
                if "--recovery" in command:
                    actor.check(saved, 1, expected)
                else:
                    actor.stale(saved)
            handle = actor.lookup(b"v000")
            for component in [b"down"] * 128 + [b"leaf"]:
                result = actor.request(put(handle), words(15) + opaque(component), words(10))
                result.expect(22, 0, 15, 0, 10, 0)
                handle = result.opaque()
                result.end()
            actor.check(handle, 1, expected)
            if saved is not None and "--recovery" in command:
                require(saved == handle, "deep handle changed after restart")
            if boot == 1:
                shared_opens(pid, sock, handle, leaf)
            saved = handle
    print("PASS 128 levels, 32 FDs, SIGKILL, cold handle and repeat walk")


def churn(base, command):
    """Prove descriptor reclamation without expiring any live filehandle."""
    ports = prepare(base, command)
    root = base / "first/v000"
    other = base / "second/v000/old/item"
    untouched = other.read_bytes()
    old = root / "old"
    (old / "nested").mkdir()
    marker = os.urandom(32)
    (old / "original").write_bytes(marker)
    original = (old / "original").stat()
    (old / "decoy").write_bytes(os.urandom(32))
    decoy = (old / "decoy").stat()
    replacement = (old / "replacement").stat()
    # Walk a sibling so the moved directory gets no incidental cache hits.
    walk = root / "walk"
    walk.mkdir()
    inodes = {}
    for i in range(32768):
        path = walk / str(i)
        path.touch(exist_ok=False)
        inodes[os.fsencode(path.name)] = path.stat().st_ino

    recover = "--recovery" in command
    writer, witness, tenant = (os.urandom(8) for _ in range(3))
    with instance(command, ports, crash=recover) as (pid, (sock, peer)):
        require(resource.prlimit(pid, resource.RLIMIT_NOFILE)[0] == 4096, "unexpected FD limit")
        descriptors = Path(f"/proc/{pid}/fd")
        actor = Session(sock, writer)
        observer = Session(sock, witness, b"observer")
        neighbor = Session(peer, tenant)
        for client in (actor, observer, neighbor):
            client.complete()
        foreign = neighbor.lookup(b"v000", b"old", b"item")
        export = actor.lookup(b"v000")
        parent = actor.lookup(b"v000", b"old")
        nested = actor.lookup(b"v000", b"old", b"nested")
        saved = actor.lookup(b"v000", b"old", b"original")
        victim = actor.lookup(b"v000", b"old", b"victim")
        item = actor.lookup(b"v000", b"old", b"item")
        lockid = actor.acquire(item, False)
        observer.conflict(item, actor.client)

        before = actor.change(saved)
        result = actor.request(put(saved), words(32), put(nested), words(11) + opaque(b"alias"))
        result.expect(22, 0, 32, 0, 22, 0, 11, 0)
        result.take(20)
        result.end()
        result = actor.request(put(parent), words(28) + opaque(b"original"))
        result.expect(22, 0, 28, 0)
        result.take(20)
        result.end()
        actor.rename(parent, b"decoy", b"original")
        actor.rename(parent, b"replacement", b"victim")
        actor.rename(export, b"old", b"moved")
        moved = root / "moved"
        change, directory_change = actor.change(saved), actor.change(parent)
        require(change != before, "link changes did not advance change")
        actor.stale(victim)

        handles = {}
        for phase in ("LOOKUP", "PUTFH"):
            peak = 0
            for i, (name, inode) in enumerate(inodes.items()):
                try:
                    if phase == "LOOKUP":
                        handles[name] = actor.lookup(b"v000", b"walk", name)
                    else:
                        actor.check(handles[name], 1, inode)
                    if (i + 1) % 512 == 0:
                        peak = max(peak, len(list(descriptors.iterdir())))
                        observer.conflict(item, actor.client)
                        neighbor.observe(foreign, untouched)
                except (OSError, ValueError) as error:
                    count = len(list(descriptors.iterdir()))
                    raise ValueError(f"{phase} file {i + 1}, {count} server FDs, {error}") from error
            require(len(set(handles.values())) == len(inodes), "duplicate walk handles")
            # Verify actual eviction before PUTFH can bring the old descriptors back.
            resident = {(s.st_dev, s.st_ino) for s in map(Path.stat, descriptors.iterdir())}
            for path in (moved, moved / "nested", moved / "nested/alias"):
                st = path.stat()
                require((st.st_dev, st.st_ino) not in resident, f"{path.name} still pinned")
            if phase == "PUTFH":
                # READDIR must report the same change before GETATTR warms the alias.
                result = actor.request(put(nested), words(26, 0, 0, 0, 0, 512, 512, 1, 1 << 3))
                result.expect(22, 0, 26, 0)
                result.take(8)  # cookie verifier
                result.expect(1)
                result.take(8)  # entry cookie
                require(result.opaque() == b"alias", "wrong directory entry")
                result.expect(1, 1 << 3)
                require(result.opaque() == change, "READDIR change lost across eviction")
                result.expect(0, 1)  # no more entries, EOF
                result.end()
            actor.check(saved, 1, original.st_ino)
            actor.observe(saved, marker)
            require(actor.change(saved) == change, "file change lost across eviction")
            result = actor.request(put(nested), words(16), words(10))
            result.expect(22, 0, 16, 0, 10, 0)
            require(result.opaque() == parent, "wrong parent after eviction")
            result.end()
            require(actor.change(parent) == directory_change, "directory change lost across eviction")
            require(actor.lookup(b"v000", b"moved", b"nested", b"alias") == saved, "alias changed")
            actor.check(actor.lookup(b"v000", b"moved", b"original"), 1, decoy.st_ino)
            actor.check(actor.lookup(b"v000", b"moved", b"victim"), 1, replacement.st_ino)
            actor.stale(victim)
            actor.stale(foreign)
            neighbor.stale(saved)
            payload = os.urandom(32)
            writeverf = actor.write(item, lockid, payload)
            observer.conflict(item, actor.client)
            alias = moved / "nested/alias"
            require(alias.stat().st_ino == original.st_ino and alias.read_bytes() == marker,
                    "wrong backing alias")
            require((moved / "item").read_bytes() == payload, "held write lost")
            require(other.read_bytes() == untouched, "other export changed")
            print(f"{phase} {len(inodes)} files, sampled peak {peak} server FDs", flush=True)
        if not recover:
            actor.release(item, lockid)
            observer.conflict(item)
    if recover:
        with running(command, ports) as (sock, peer):
            after = Session(sock, writer)
            require((actor.major, actor.scope) == (after.major, after.scope), "owner changed")
            recovered = after.acquire(item, True)
            after.complete()
            observer = Session(sock, witness, b"observer")
            observer.complete()
            observer.conflict(item, after.client)
            neighbor = Session(peer, tenant)
            neighbor.complete()
            neighbor.observe(foreign, untouched)
            neighbor.stale(saved)
            after.stale(foreign)
            after.check(saved, 1, original.st_ino)
            after.observe(saved, marker)
            after.stale(victim)
            for name in (b"0", b"16384", b"32767"):
                after.check(handles[name], 1, inodes[name])
            after.release(item, recovered)
            observer.conflict(item)
            require(after.observe(item, payload) != writeverf, "write verifier unchanged")
            require((moved / "item").read_bytes() == payload, "backing data changed")
            print("PASS crash after eviction, saved handles, reclaim, lock handoff and verifier")
    print("PASS cold handles, change, lock, FILE_SYNC, alias, rename, LOOKUPP and export separation")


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


def unstable(base, command, record=None):
    """Inject lost uncommitted bytes on a disposable inode between server processes."""
    capture = bytearray() if record else None
    observations = {}

    def backing(stage):
        data = path.read_bytes()
        if record:
            observations[stage] = [path.stat().st_ino, hashlib.sha256(data).hexdigest()]
        return data

    ports = prepare(base, command)
    path = base / "first/v000/old/item"
    owner = os.urandom(8)
    stable, pending = os.urandom(32), os.urandom(32)
    with running(command, ports, crash=True) as (sock, _):
        client = Session(sock, owner, capture=capture)
        client.complete()
        item = client.lookup(b"v000", b"old", b"item")
        lock = client.acquire(item, False)
        first = client.write(item, lock, stable)
        require(backing("baseline") == stable, "FILE_SYNC baseline missing")
        old = client.write(item, lock, pending, stability=0)
        require(old == first and backing("pending") == pending, "missing unstable update")
        inode = path.stat().st_ino

    # SIGKILL leaves the host page cache intact. Deliberately model loss of
    # only the uncommitted overwrite. Keep the same inode and recovery files.
    with path.open("r+b", buffering=0) as file:
        require(file.write(stable) == len(stable), "short rollback")
        os.fsync(file.fileno())
    require(path.stat().st_ino == inode and backing("rollback") == stable, "rollback failed")
    with running(command, ports, crash=True) as (sock, _):
        client = Session(sock, owner, capture=capture)
        lock = client.acquire(item, True)
        client.complete()
        require(backing("before_commit") == stable, "unexpected bytes on reclaim")
        current = client.commit(item)
        require(current != old, "COMMIT left a lost write indistinguishable from stable data")
        require(client.observe(item, stable) == current, "verifier changed before retransmission")
        require(backing("before_resend") == stable, "unexpected bytes before retransmission")
        require(client.write(item, lock, pending) == current, "unstable server incarnation")
        require(backing("resent") == pending, "retransmission missing")
    with running(command, ports) as (sock, _):
        client = Session(sock, owner, capture=capture)
        lock = client.acquire(item, True)
        client.complete()
        # RFC 8881 §18.32.3 requires uniqueness across all three instances.
        final = client.observe(item, pending)
        require(final not in (old, current), "write verifier reused on second restart")
        client.release(item, lock)
    if record:
        require(backing("recovered") == pending, "unexpected bytes on final shutdown")
        with (record / "restart.wire").open("xb") as wire:
            wire.write(capture)
        with (record / "restart-observations.json").open("x") as report:
            json.dump({"server": hashlib.sha256(command[0].read_bytes()).hexdigest(),
                       "wire": hashlib.sha256(capture).hexdigest(), "backing": observations},
                      report, sort_keys=True)
            report.write("\n")
    print("PASS simulated UNSTABLE loss, COMMIT verifier change, FILE_SYNC retry and second restart")


def isolation(base, command):
    """Same client identifiers on two live exports, different recovery outcomes."""
    ports = prepare(base, command)
    roots = [base / name for name in ("first", "second")]
    paths = [root / "v000/old" for root in roots]
    owner, entrant = os.urandom(8), os.urandom(8)
    original = [os.urandom(32), os.urandom(32)]
    unchanged = (paths[0] / "victim").read_bytes()
    update, extra = os.urandom(32), os.urandom(32)
    items, victims = [], []
    with running(command, ports, crash=True) as socks:
        for sock, payload in zip(socks, original, strict=True):
            holder = Session(sock, owner)
            holder.complete()
            items.append(holder.lookup(b"v000", b"old", b"item"))
            victims.append(holder.lookup(b"v000", b"old", b"victim"))
            state = holder.acquire(items[-1], False)
            holder.write(items[-1], state, payload)
    require(items[0] != items[1] and victims[0] != victims[1], "handles shared across exports")

    with running(command, ports, crash=True) as (left, right):
        # The right export must release grace independently while the
        # left holder has not even reconnected.
        active = Session(right, owner)
        state = active.acquire(items[1], True)
        active.complete()
        active.write(items[1], state, update)
        holder = Session(left, owner)
        newcomer = Session(left, entrant, b"new")
        newcomer.complete()
        newcomer.refused(victims[0], newcomer.opening(False), GRACE)
        held = holder.acquire(items[0], True)
        holder.complete()
        other = Session(right, entrant, b"new")
        other.complete()
        committed = (roots[0] / ".glidenfs-clients").read_bytes()
        staging = roots[0] / ".glidenfs-clients.tmp"
        staging.mkdir()
        start = Barrier(2, timeout=10)

        def fail_first_open():
            start.wait()
            newcomer.refused(victims[0], newcomer.opening(False), 5)

        with ThreadPoolExecutor(max_workers=1) as pool:
            fault = pool.submit(fail_first_open)
            start.wait()
            new_state = other.acquire(victims[1], False)
            fault.result()
        staging.rmdir()
        require((roots[0] / ".glidenfs-clients").read_bytes() == committed,
                "failed enrollment changed the first export's snapshot")
        holder.refused(items[0], words(38) + held + words(0, 0, 2) + opaque(update), 5)
        other.write(victims[1], new_state, extra)
        other.conflict(items[1], active.client)
        active.conflict(victims[1], other.client)

    for path, saved, added in zip(paths, (original[0], update), (unchanged, extra), strict=True):
        require((path / "item").read_bytes() == saved and (path / "victim").read_bytes() == added,
                "wrong backing bytes before second restart")
    with running(command, ports) as socks:
        for i, sock in enumerate(socks):
            holder = Session(sock, owner)
            holder.stale(items[1 - i])
            held = holder.acquire(items[i], True)
            holder.complete()
            client = Session(sock, entrant, b"new")
            if i == 0:
                client.refused(victims[i], client.opening(True), NO_GRACE)
            else:
                renewed = client.acquire(victims[i], True)
            client.complete()
            client.conflict(items[i], holder.client)
            holder.release(items[i], held)
            client.conflict(items[i])
            if i == 1:
                holder.conflict(victims[i], client.client)
                client.release(victims[i], renewed)
            holder.conflict(victims[i])
    print("PASS independent grace, concurrent enrollment fault, fenced write and distinct lock recovery")


def enrollment(base, command):
    """One cold client at a time, same handle and export, no concurrent I/O."""
    ports = prepare(base, command)
    with running(command, ports) as (sock, _):
        results = []
        for i in range(64):
            client = Session(sock, os.urandom(8), f"enroll-{i}".encode())
            if i == 0:
                item = client.lookup(b"v000", b"old", b"item")
            start = time.perf_counter_ns()
            client.complete()
            completed = time.perf_counter_ns()
            first = client.open_file(item, False)
            opened = time.perf_counter_ns()
            again = client.open_file(item, False)
            end = time.perf_counter_ns()
            require(first[4:] == again[4:] and first != again, "unexpected OPEN state")
            results.append((completed - start, opened - completed, end - opened))
    for i, (completion, first, repeat) in enumerate(results):
        print(f"client={i} complete_ns={completion} first_ns={first} repeat_ns={repeat}")


def edges(base, command):
    failures = []
    for case in ("open", "read", "unknown-owner", "changed-verifier", "completed",
                 "participant", "repeat", "failed-truncate", "failed-create"):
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
    parser.add_argument("--record-unstable", type=Path, metavar="DIRECTORY",
                        help="save the AUTH_SYS restart exchanges and local backing observations")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--identity-only", action="store_true", help="skip the OPEN and LOCK reclaim gate")
    mode.add_argument("--edges", action="store_true", help="test grace, client eligibility and repeated crashes")
    mode.add_argument("--isolation", action="store_true", help="race two exports through an enrollment fault and restart")
    mode.add_argument("--unstable", action="store_true", help="model loss of an uncommitted overwrite and resend it")
    mode.add_argument("--enrollment", action="store_true", help="time global completion, first OPEN and repeated OPEN")
    mode.add_argument("--upgrade-from", type=Path, help="kill a trusted V1 server and recover its live lock on V2")
    mode.add_argument("--expiry", action="store_true", help="test an actual missed grace period and second crash")
    mode.add_argument("--namespace", action="store_true", help="exercise cold file handles after directory rename")
    mode.add_argument("--churn", action="store_true", help="exercise handle eviction under a 4096 FD limit")
    mode.add_argument("--deep", action="store_true", help="restart a 128-level tree under a 32 FD limit")
    args = parser.parse_args()
    if args.record_unstable and (not args.unstable or args.krb5i or args.ephemeral):
        parser.error("--record-unstable requires --unstable with AUTH_SYS and recovery")
    if args.upgrade_from:
        if args.ephemeral:
            parser.error("upgrade requires persistent recovery")
        args.upgrade_from = args.upgrade_from.resolve(strict=True)
        print("Previous SHA-256", hashlib.sha256(args.upgrade_from.read_bytes()).hexdigest())
    binary = args.binary.resolve(strict=True)
    print("Server SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest())
    command = [binary] if args.ephemeral else [binary, "--recovery"]
    if args.krb5i:
        command.extend(["--krb5i", SERVICE])
        print("Kerberos integrity, two grants, fresh contexts and cross-export refusal on each boot")
    try:
        scratch = None if (args.churn or args.deep) and args.ephemeral else "target"
        with tempfile.TemporaryDirectory(prefix="restart.", dir=scratch) as private:
            if args.deep:
                limits = resource.getrlimit(resource.RLIMIT_NOFILE)
                try:
                    resource.setrlimit(resource.RLIMIT_NOFILE, (32, limits[1]))
                    deep(Path(private), command)
                finally:
                    # Recursive cleanup can need one descriptor per level.
                    resource.setrlimit(resource.RLIMIT_NOFILE, limits)
            elif args.churn:
                # Set the inherited soft limit before the server sizes its descriptor budget.
                _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                resource.setrlimit(resource.RLIMIT_NOFILE, (4096, hard))
                churn(Path(private), command)
            elif args.namespace:
                namespace(Path(private), command)
            elif args.expiry:
                expiry(Path(private), command)
            elif args.isolation:
                isolation(Path(private), command)
            elif args.unstable:
                unstable(Path(private), command, args.record_unstable)
            elif args.enrollment:
                enrollment(Path(private), command)
            elif args.edges:
                edges(Path(private), command)
            else:
                verify(Path(private), command, args.identity_only, args.upgrade_from)
    except (ValueError, OSError) as error:
        raise SystemExit(f"FAIL {error}") from error
