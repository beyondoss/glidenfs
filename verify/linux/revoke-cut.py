"""Cut the GlideFS VM on the controller reply, then inspect an independent replay."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import time


def check(ok, why):
    if not ok:
        raise ValueError(why)


@contextmanager
def running(args, *, storage=False):
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
    if storage:
        env.update({k: os.environ[k] for k in ("MINIO", "GLIDEFS", "MINIO_TEST_ADAPTER")
                    if k in os.environ})
        env.update(GLIDENFS_STORAGE_VM="1", GLIDEFS_HOLDER_API="1")
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0, env=env) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                if storage:
                    child.terminate()
                else:
                    child.kill()
                child.wait(timeout=90)


def until(child, event, seconds=90):
    deadline = time.monotonic() + seconds
    line = bytearray()
    lines = []
    while True:
        remaining = deadline - time.monotonic()
        check(remaining > 0 and select.select([child.stdout], [], [], remaining)[0],
              f"timeout awaiting {event}")
        byte = child.stdout.read(1)
        check(byte, f"EOF awaiting {event}")
        if byte != b"\n":
            line.extend(byte)
            check(len(line) <= 8192, "oversize console line")
            continue
        value = line.rstrip(b"\r").decode()
        if value == event:
            return lines
        print(value, flush=True)
        check(not value.startswith(("FAIL ", "REVOKE_FAILED", "Kernel panic")), value)
        lines.append(value)
        line.clear()


def vm(kernel, initrd, phase, device):
    return running(["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none",
                    "-monitor", "none", "-no-reboot", "-accel", "kvm", "-cpu", "host",
                    "-m", "256", "-smp", "2", "-serial", "stdio", "-nic", "none",
                    "-kernel", kernel, "-initrd", initrd,
                    "-append", f"console=ttyS0 panic=1 quiet revoke={phase}",
                    "-drive", f"file={device},format=raw,if=virtio,cache=none"])


def digests(lines):
    files = ("d000/data", "d000/.glidenfs-key", "second/.glidenfs-key")
    found = [line for line in lines if re.fullmatch(r"[a-f0-9]{64}  .+", line)]
    check([line[66:] for line in found] == list(files), "missing or duplicate seed digests")
    return {line[66:]: line[:64] for line in found}


def verify(kernel, initrd, mode):
    script = Path(__file__).with_name("persistent.sh")
    with running(["bash", script, "minio", mode], storage=True) as store:
        setup = until(store, "READY", 180)
        evidence = next(line for line in setup if line.startswith("Evidence "))
        root = Path(evidence.split()[1])
        check(root.parent == Path.cwd() / "target" and root.resolve() == root and
              re.fullmatch(r"persistent\.[a-zA-Z0-9]{8}", root.name), "unexpected storage path")
        sock = root / "first/state/nbd"
        check(sock.is_socket(), "missing local storage socket")
        with vm(kernel, initrd, "cut", f"nbd+unix:///fixture?socket={sock}") as guest:
            seed = until(guest, "SEED")
            before = digests(seed)
            check(seed.count("READY") == 1, "missing initial server readiness")
            store.stdin.write(b"arm\n")
            until(store, "ARMED")
            guest.stdin.write(b"go\n")
            receipt = "REVOKED 2049"
            until(guest, receipt)
            store.stdin.write(b"crash\n")
            print(f"Received {receipt}, requested storage cut", flush=True)
            killed = until(store, "DEAD")
            check("Storage QEMU exited 137 after SIGKILL" in killed, "storage cut missing")
            guest.kill()
            check(guest.wait(timeout=10) == -signal.SIGKILL, "server VM exited early")
        output, _ = store.communicate(b"recover\n", timeout=240)
        print(output.decode(), flush=True)
        check(store.returncode == 0, "storage recovery failed")

    def validate():
        subprocess.run(["sha256sum", "--check", "hashes"], cwd=root, check=True)

    validate()
    image = root / "replay.img"
    for name, expected in before.items():
        payload = subprocess.check_output(["debugfs", "-R", f"cat /{name}", image])
        check(hashlib.sha256(payload).hexdigest() == expected, f"changed {name}")
    entries = subprocess.check_output(["debugfs", "-R", "ls -p /d000", image], text=True)
    check(re.search(r"^/\d+/100600/1000/1000/\.glidenfs-revoked/0/$", entries, re.M),
          "missing or invalid marker on recovered volume")
    copy = root / "boot.img"
    shutil.copyfile(image, copy)
    with vm(kernel, initrd, "replay", copy) as restored:
        replay = until(restored, "VERIFIED")
        check(replay.count("READY") == 1 and digests(replay) == before, "different replay seed")
        check(restored.wait(timeout=15) == 0, "replay VM exited abnormally")
    validate()
    print(f"PASS {mode} revoked listener closed and independent listener active after VM cuts")


if __name__ == "__main__":
    verify(*sys.argv[1:])
