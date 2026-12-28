"""One Linux client syncing two blocks across a disposable GlideNFS restart."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import tempfile
from threading import Event

from rpcwire import Xdr, require
from restart import instance, prepare
from restart_mount import guest, terminate

FIRST = b"client A creation\n"
BLOCKS = {0: b"9" * 65536, 65536: b"S" * 65536}
EXPECTED = b"".join(BLOCKS.values())


def operation(body):
    # Only the kernel's synchronous test path, SEQUENCE PUTFH WRITE/COMMIT.
    x = Xdr(body)
    xid = x.word()
    if x.word() != 0 or [x.word() for _ in range(4)] != [2, 100003, 4, 1]:
        return None
    for _ in range(2):
        x.word()
        x.opaque()
    x.opaque()
    if x.word() != 1 or x.word() < 3 or x.word() != 53:
        return None
    x.take(32)
    if x.word() != 22:
        return None
    handle = x.opaque()
    op = x.word()
    if op == 5:
        x.expect(0, 0, 0)  # COMMIT from offset zero through EOF
        return xid, op, handle, None
    if op != 38:
        return None
    x.take(16)
    offset = int.from_bytes(x.take(8), "big")
    requested = x.word()
    data = x.opaque()
    if data == FIRST:
        return None
    require(requested == 0, "expected UNSTABLE")
    require(BLOCKS.get(offset) == data, f"unexpected write offset={offset} size={len(data)}")
    print(f"WRITE offset={offset} requested={requested}", flush=True)
    return xid, op, handle, offset


def result(body, op):
    x = Xdr(body)
    x.word()
    x.expect(1, 0)
    x.word()
    x.opaque()
    x.expect(0)
    status = x.word()
    if status:
        require(op == 5 and status == 10052, f"unexpected status {status} on op {op}")
        x.opaque()
        x.expect(1, 53, 10052)
        x.end()
        print(f"operation={op} compound status={status}", flush=True)
        return None
    x.opaque()
    require(x.word() >= 3, "short operation list")
    x.expect(53, 0)
    x.take(36)
    x.expect(22, 0, op, 0)
    if op == 38:
        x.expect(65536)
        stability = x.word()
    else:
        stability = None
    return stability, x.take(8)


def read_record(stream):
    def read(size):
        data = bytearray()
        while len(data) < size:
            part = stream.recv(size - len(data))
            if not part:
                break
            data.extend(part)
        return bytes(data)

    header = read(4)
    if not header:
        return None
    require(len(header) == 4, "short RPC header")
    marker = int.from_bytes(header, "big")
    require(0x80000004 <= marker <= 0x80100000, "unexpected RPC framing")
    size = marker & 0x7fffffff
    body = read(size)
    require(len(body) == size, "short RPC body")
    return header, body


class Capture:
    """Keep the original single-fragment records in relay observation order."""

    def __init__(self):
        self.frames = bytearray()
        self.sources = []

    def append(self, source, frame):
        self.frames.extend(frame)
        self.sources.append(source)


def observe(client, port, stop, capture, before=None, delayed=None):
    # Only the local synthetic guest connects here. Never alter a record.
    # The first COMMIT is either held for the replacement or lost with
    # the old connection. In the latter case Linux must send it again.
    pending = {}
    written = {}
    handle = verifier = None
    if delayed is None:
        expected = [(38, 0), (38, 0)]
    else:
        expected = [(5, 10052), (5, 0), (38, 0), (38, 0), (5, 0)]
        frame, handle, xid = delayed
        if frame is not None:
            pending[xid] = (5, None)

    def complete():
        require(not pending and not expected and written == {0: 0, 65536: 0},
                f"incomplete sync, pending={pending} expected={expected} written={written}")
        require(verifier is not None, "missing write verifier")
        return verifier

    with socket.create_connection(("127.0.0.1", port), 5) as server:
        print(f"Connected new_boot={before is not None}", flush=True)
        for stream in (client, server):
            stream.settimeout(10)
            stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if before is not None and frame is not None:
            capture.append("R", frame)  # Release held request to the new process.
            server.sendall(frame)
        while not stop.is_set():
            for src in select.select([server, client], [], [], 0.2)[0]:
                record = read_record(src)
                if record is None:
                    require(before is not None, "connection closed before COMMIT")
                    return complete()
                header, body = record
                if src is client:
                    request = operation(body)
                    if request:
                        xid, op, fh, offset = request
                        require(handle is None or fh == handle, "filehandle changed during sync")
                        handle = fh
                        require(xid not in pending, "duplicate outstanding xid")
                        if op == 5 and before is None:
                            capture.append("H", header + body)  # Withheld from the old process.
                            print("First COMMIT reached the crash point", flush=True)
                            return (header + body, handle, xid), complete()
                        pending[xid] = (op, offset)
                    capture.append("C", header + body)
                    server.sendall(header + body)
                else:
                    tracked = pending.pop(int.from_bytes(body[:4], "big"), None)
                    if tracked:
                        op, offset = tracked
                        ack = result(body, op)
                        require(expected and expected.pop(0) == (op, 0 if ack else 10052),
                                f"unexpected reply during sync: op={op} ack={ack}")
                        if ack:
                            level, current = ack
                            require(verifier is None or current == verifier, "verifier changed on live server")
                            if before is not None:
                                require(current != before, "verifier unchanged on restart")
                            verifier = current
                            if op == 38:
                                require(offset not in written, "duplicate WRITE offset")
                                written[offset] = level
                            print(f"OK op={op} offset={offset} committed={level} new_boot={before is not None}", flush=True)
                    capture.append("S", header + body)
                    client.sendall(header + body)
    return complete()


def verify(base, binary, probe, disconnect, record=None):
    if record:
        record.mkdir(mode=0o700)
    before, after = Capture(), Capture()
    snapshots = {}
    # These are relay observations, not a guest clock or a storage barrier.
    def readback(step):
        boundary = [len(before.frames), len(after.frames)]
        with path.open("rb") as f:
            info = os.fstat(f.fileno())
            data = f.read()
        snapshots[step] = {"device": info.st_dev, "inode": info.st_ino, "boundary": boundary}
        if record:
            (record / step).write_bytes(data)
        return data

    # The probe writes two 64 KiB blocks, and each must be a WRITE of its own.
    os.environ.update(GLIDENFS_TRACE_RESTART="1", GLIDENFS_CLIENT_IOSIZE="65536",
                      GLIDENFS_VERIFY_RESEND="disconnect" if disconnect else "hold")
    command = [binary, "--recovery"]
    ports = prepare(base, command)
    folder = base / "first/v000/d000"
    folder.mkdir()
    path = folder / "shared/first"
    with (socket.socket() as listener, ExitStack() as sockets,
          ThreadPoolExecutor(max_workers=1) as pool, ExitStack() as clients):
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(45)
        stop = Event()
        clients.callback(stop.set)

        def accept():
            client = sockets.enter_context(listener.accept()[0])
            return client, observe(client, ports[0], stop, before)

        with instance(command, (), crash=True) as (first_pid, _):
            first = pool.submit(accept)
            a = clients.enter_context(guest("client-a", listener.getsockname()[1], probe, "", 20, False))
            a.step("create")
            a.step("hold-lock")
            require(readback("baseline") == FIRST, "stable baseline missing")
            ino = path.stat().st_ino
            a.send("sync-two-blocks")
            client, (delayed, old) = first.result(timeout=20)
            require(old is not None and readback("dirty") == EXPECTED, "unstable write not visible")
        connections = [client.getpeername()[1]]
        if disconnect:
            client.shutdown(socket.SHUT_RDWR)
            client.close()
            _, handle, xid = delayed
            delayed = None, handle, xid
            print("Closed first connection before COMMIT", flush=True)
        # The host page cache outlives a process. Restore the last stable
        # bytes on the same fixture inode to model loss of the dirty data.
        with path.open("wb") as f:
            f.write(FIRST)
            f.flush()
            os.fsync(f.fileno())
        require(path.stat().st_ino == ino and readback("rollback") == FIRST, "rollback failed")
        with instance(command, ()) as (second_pid, _):
            if disconnect:
                listener.settimeout(125)
                client = sockets.enter_context(listener.accept()[0])
                connections.append(client.getpeername()[1])
                print("Client reconnected", flush=True)
            second = pool.submit(observe, client, ports[0], stop, after, old, delayed)
            try:
                a.expect("MOUNT OK sync-two-blocks", 45)
            finally:
                if second.done():
                    second.result()
            require(path.stat().st_ino == ino and readback("synced") == EXPECTED,
                    "fsync succeeded without restoring the file")
            a.step("unlock")
            a.step("check-two-blocks")
            a.unmount()
            stop.set()
            second.result(timeout=10)
        if record:
            for name, capture in (("before", before), ("after", after)):
                (record / (name + ".wire")).write_bytes(capture.frames)
            details = {"pids": [first_pid, second_pid], "connections": connections,
                       "port": listener.getsockname()[1], "snapshots": snapshots,
                       "mode": os.environ["GLIDENFS_VERIFY_RESEND"],
                       "before": "".join(before.sources), "after": "".join(after.sources)}
            (record / "observations.json").write_text(json.dumps(details, sort_keys=True) + "\n")
    print("PASS Linux recovered both unstable blocks during fsync")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--disconnect", action="store_true", help="lose the first COMMIT and connection")
    parser.add_argument("--record", type=Path, help="new private directory for synthetic relay frames and readbacks")
    args = parser.parse_args()
    for p in (args.binary, args.probe):
        print("SHA-256", hashlib.sha256(p.read_bytes()).hexdigest(), p, flush=True)
    with tempfile.TemporaryDirectory(prefix="unstable.", dir="target") as root:
        verify(Path(root), args.binary.resolve(strict=True), args.probe.resolve(strict=True), args.disconnect, args.record)
