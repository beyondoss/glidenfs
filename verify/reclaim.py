"""One COMMIT after reclaim on an independently imaged, recovered GlideFS volume."""
from contextlib import contextmanager
from hashlib import file_digest, sha256
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

from restart import HOST, Session, put, require, words
from restart_mount import Guest


ROOT = Path(__file__).resolve().parents[1]
BASELINE, PENDING = b"A" * 4096, b"B" * 4096


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


class Service(Guest):
    def __init__(self, name, process, log):
        super().__init__(name, process)
        self.log = log

    def receive(self, line, seconds=15):
        actual = super().receive(line, seconds)
        print(actual, file=self.log, flush=True)
        return actual

    def until(self, marker, seconds):
        end = time.monotonic() + seconds
        while self.receive(marker, end - time.monotonic()) != marker:
            pass

    def observe(self, stage, *, request=True):
        if request:
            self.process.send_signal(signal.SIGUSR1)
        actual = self.receive(stage, 90)
        require(re.fullmatch(rf"OBSERVED {stage} [1-9]\d* 1048576 \d+ [a-f0-9]{{64}}", actual),
                f"bad {stage} observation {actual!r}")
        return actual.split()[2:]


@contextmanager
def service(directory, name, args, **options):
    env = {k: v for k, v in os.environ.items()
           if k == "GLIDENFS_PREPARE" or not k.startswith(("GLIDENFS_", "SUITE_"))}
    env.update(options, TMPDIR="/dev/shm")
    with (directory / f"{name}.log").open("x") as output, (directory / f"{name}.stderr").open("xb") as errors:
        with subprocess.Popen(["bash", *args], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=errors, start_new_session=True) as process:
            try:
                yield Service(name, process, output)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=60)


def commit(session, handle):
    result = session.request(put(handle), words(5, 0, 0, 0), words(10))
    result.expect(22, 0, 5, 0)
    verifier = result.take(8)
    result.expect(10, 0)
    require(result.opaque() == handle, "COMMIT changed filehandle")
    result.end()
    return verifier


def read(session, handle, state):
    result = session.request(put(handle), words(25) + state + words(0, 0, 4096), cache=False)
    result.expect(22, 0, 25, 0, 0)
    data = result.opaque()
    require(len(data) == 4096, "short READ")
    result.end()
    return data


def check_bytes(observation, block):
    require(observation[-1] == sha256(block + bytes(1048576 - 4096)).hexdigest(), "backing bytes")


def exercise(server, storage, port, owner, linux, first, second):
    server.expect("READY", 130)
    with socket.create_connection((HOST, port), timeout=15) as sock:
        initial = Session(sock, owner, capture=first, linux=linux)
        initial.complete()
        handle = initial.lookup(b"v000", b"d000", b"data")
        opened = initial.open_file(handle, False)
        old = initial.write(handle, opened, BASELINE)
        baseline = server.observe("BASELINE")
        check_bytes(baseline, BASELINE)
        storage.send("arm")
        storage.expect("ARMED")
        require(initial.write(handle, opened, PENDING, stability=0) == old, "pre-cut verifier")
        # No host logging, CLOSE, COMMIT or client disconnect before the cut.
        start = time.monotonic_ns()
        storage.process.stdin.write(b"crash\n")
        storage.process.stdin.flush()
        elapsed = time.monotonic_ns() - start
        storage.until("DEAD", 35)
        server.process.send_signal(signal.SIGUSR2)
        server.expect("OBSERVED NFS_DEAD", 35)

    storage.send("recover-reclaim")
    storage.until("REPLAYED", 210)
    server.send("resume")
    restored = server.observe("RECOVERED", request=False)
    require(restored[:2] == baseline[:2], "changed seed inode or size")
    server.expect("READY", 30)
    with socket.create_connection((HOST, port), timeout=15) as sock:
        current = Session(sock, owner, capture=second, linux=linux)
        require((initial.major, initial.scope) == (current.major, current.scope)
                and initial.id != current.id, "reboot identity")
        opened = current.open_file(handle, True, return_recalled=linux)
        current.complete()
        new = commit(current, handle)
        require(new != old, "unchanged verifier after possible loss")
        data = read(current, handle, opened)
        require(set(data) <= {65, 66}, "unexpected recovered bytes")
        check_bytes(restored, data)
        require(server.observe("CHECKED") == restored, "COMMIT changed recovered file")
        require(current.write(handle, opened, PENDING) == new and commit(current, handle) == new,
                "verifier changed during resend")
        require(read(current, handle, opened) == PENDING, "missing repaired bytes")
        final = server.observe("RESTORED")
        require(final[:2] == baseline[:2], "changed inode after resend")
        check_bytes(final, PENDING)
    server.process.send_signal(signal.SIGUSR2)
    server.expect("OBSERVED STOPPED", 45)
    return elapsed


def trial(directory, candidate, glide, owner):
    directory.mkdir(mode=0o700)
    first, second = bytearray(), bytearray()
    with service(directory, "storage", [ROOT / "verify/linux/persistent.sh", "minio", "nfs"],
                 GLIDENFS_STORAGE_VM="1", GLIDENFS_RECLAIM="1", GLIDEFS=str(glide)) as storage:
        line = storage.receive("Evidence")
        match = re.fullmatch(r"Evidence (.+) \(minio nfs\)", line)
        require(match, "missing storage directory")
        store = Path(match[1]).resolve(strict=True)
        require(store.parent == ROOT / "target" and re.fullmatch(r"persistent\.\w{8}", store.name),
                "unexpected storage directory")
        storage.until("READY", 180)
        with socket.socket() as endpoint:
            endpoint.bind((HOST, 0))
            port = endpoint.getsockname()[1]
        args = [ROOT / "verify/linux.sh", str(port), candidate or "", "", store / "first/state/nbd"]
        try:
            with service(directory, "server", args, GLIDENFS_RECLAIM="1") as server:
                elapsed = exercise(server, storage, port, owner, not candidate, first, second)
        finally:
            (directory / "before.wire").write_bytes(first)
            (directory / "after.wire").write_bytes(second)
        storage.send("restored")
        storage.until("RESTORED", 90)
        storage.until("replay multipart cleanup verified", 150)
        require(storage.process.wait(timeout=30) == 0, "storage shutdown")
    (directory / "manifest").write_text(f"owner={owner.hex()} validated_to_cut_request_ns={elapsed}\n")


def main(candidate, glide, root):
    server, storage = digest(candidate), digest(glide)
    root.mkdir(mode=0o700)
    owner = os.urandom(8)
    for peer, binary in (("linux", None), ("candidate", candidate)):
        print("Starting", peer, flush=True)
        trial(root / peer, binary, glide, owner)
        require((server, storage) == (digest(candidate), digest(glide)), "changed executable")
        print(peer, "PASS", flush=True)
    (root / "verdict").write_text(f"server={server} glidefs={storage}\n")


if __name__ == "__main__":
    os.umask(0o077)
    main(*(Path(p).resolve() for p in sys.argv[1:]))
