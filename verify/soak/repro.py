#!/usr/bin/env python3
"""Why a program can be told ESTALE for a folder another mount moved.

Two mounts of one export. Through A a folder is moved between two folders;
through B it is read at its new place, after B has looked at the old one. B's
kernel still has the folder at the old place and must move it in its cache; it
only tries for its rename lock (d_splice_alias, __d_unalias) and says ESTALE
if a rename between folders on mount B holds it. So: once with mount B quiet,
once with it renaming files elsewhere. The soak retries such a call and counts
it (`--estale stop` to have it fail there).

    sudo python3 -I verify/soak/repro.py GLIDENFS GLIDENFS_CLIENT WORKDIR [estale|appended]

`appended` is the other thing a soak stopped on: a record appended and closed
through A and not in B's next read.

GLIDENFS is built with --features fixture.
"""
import errno
import mmap
import os
import shutil
import socket
import subprocess
import sys
import threading
import time


def mounted(client, work, name, port, started, log):
    at, control = f"{work}/{name}", f"{work}/{name}.sock"
    os.makedirs(at)
    os.makedirs(f"{work}/{name}.ring")
    started.append(subprocess.Popen([client, "serve", control], stdout=log, stderr=log))
    for _ in range(100):
        if os.path.exists(control):
            break
        time.sleep(0.05)
    add = [client, "add", control, at, f"127.0.0.1:{port}", "v000", f"{work}/{name}.ring"]
    subprocess.run(add, check=True, timeout=30, stdout=log, stderr=log)


def refuses(path):
    try:
        os.stat(path)
    except OSError as error:
        if error.errno != errno.ESTALE:
            raise
        return 1
    return 0


def looks(a, b, rounds):
    refused = 0
    for _ in range(rounds):
        os.rename(f"{a}/one/d", f"{a}/two/d")
        refused += refuses(f"{b}/two/d/file")
        os.rename(f"{a}/two/d", f"{a}/one/d")
        refused += refuses(f"{b}/one/d/file")
        time.sleep(0.01)
    return refused


def appended(a, b, rounds, busy):
    """A appends a record and closes, then B reads the whole log: every
    record must be there. With `busy`, B also reads and appends meanwhile."""
    record = 64
    stop = threading.Event()

    def reads():
        while not stop.is_set():
            with open(f"{b}/log", "rb") as file:
                file.read()

    def appends(mount):
        while not stop.is_set():
            append(f"{mount}/log", b"o" * record)
            time.sleep(0.002)

    append(f"{a}/log", b"o" * record)
    os.stat(f"{b}/log")
    others = [threading.Thread(target=reads) for _ in range(3)] if busy else []
    others += [threading.Thread(target=appends, args=(m,)) for m in (a, b)] if busy else []
    for thread in others:
        thread.start()
    missed = 0
    try:
        for n in range(rounds):
            mine = f"{n:063}\n".encode()
            fd = os.open(f"{a}/log", os.O_WRONLY | os.O_APPEND)
            for _ in range(4):
                os.write(fd, b"p" * record)
            os.write(fd, mine)
            os.close(fd)
            with open(f"{b}/log", "rb") as file:
                seen = file.read()
            if mine not in seen:
                missed += 1
                if missed == 1:
                    with open(f"{a}/log", "rb") as file:
                        there = file.read()
                    time.sleep(1)
                    with open(f"{b}/log", "rb") as file:
                        later = file.read()
                    print(
                        f"  round {n}: B saw {len(seen)} bytes ({seen.count(0)} zeros), without it;"
                        f" A sees {len(there)} bytes, with it: {mine in there};"
                        f" B a second later: {len(later)} bytes, {later.count(0)} zeros,"
                        f" with it: {mine in later}"
                    )
    finally:
        stop.set()
        for thread in others:
            thread.join()
    time.sleep(3)
    with open(f"{a}/log", "rb") as file:
        there = file.read()
    with open(f"{b}/log", "rb") as file:
        seen = file.read()
    wrong = sum(x != y for x, y in zip(there, seen)) + abs(len(there) - len(seen))
    print(f"  all quiet for 3 s: {wrong} bytes of {len(there)} differ between A and B")
    return missed


def append(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        assert os.write(fd, data) == len(data)
    finally:
        os.close(fd)


def mapped(path, there, data):
    """Mapped writes of holes on the full volume. msync may fail; where it
    succeeds, the server must hold every byte."""
    fd = os.open(path, os.O_RDWR)
    os.ftruncate(fd, 29950 + len(data))
    lost = False
    with mmap.mmap(fd, 29950 + len(data)) as pages:
        pages[29950:] = data
        try:
            pages.flush()
            with open(there, "rb") as file:
                lost = file.read()[29950:] != data
        except OSError:
            pass
    try:
        os.close(fd)
    except OSError:
        pass
    return lost


def full(a, served, rounds, churn):
    """Appends of 60 KiB at an unaligned end to a volume with a few blocks
    free: the file must grow by the count told, and by nothing when refused."""
    import random

    rng = random.Random(1)
    hog = os.open(f"{served}/hog", os.O_WRONLY | os.O_CREAT, 0o644)
    path, there = f"{a}/log", f"{served}/log"
    stop = threading.Event()

    def fill():
        size = os.fstat(hog).st_size
        for step in (1 << 20, 4096):
            while True:
                try:
                    os.posix_fallocate(hog, size, step)
                except OSError:
                    break
                size += step
        return size

    def churns():
        while not stop.is_set():
            size = os.fstat(hog).st_size
            os.ftruncate(hog, max(0, size - 4096 * rng.randrange(1, 4)))
            time.sleep(0.001)
            fill()

    faults = {}
    thread = threading.Thread(target=churns)
    for n in range(rounds):
        kind = ("plain", "writev", "sync", "direct", "mapped")[n % 5]
        os.ftruncate(hog, 0)
        # A new file: a writeback error stays with the old one until a sync.
        if os.path.exists(path):
            os.unlink(path)
        with open(path, "wb") as file:
            file.write(b"s" * 29950)
        size = fill()
        os.ftruncate(hog, max(0, size - 4096 * rng.randrange(0, 20)))
        data = bytes(1 + (i // 512) % 250 for i in range(61133))
        flags = os.O_WRONLY | os.O_APPEND
        flags |= {"sync": os.O_SYNC, "direct": os.O_DIRECT}.get(kind, 0)
        fd = os.open(path, flags)
        if churn and not thread.is_alive():
            thread.start()
        said = []
        if kind == "mapped":
            os.close(fd)
            lost = mapped(path, there, data)
            if lost:
                faults[(kind, "lost")] = faults.get((kind, "lost"), 0) + 1
            continue
        try:
            sent = 0
            while sent < len(data):
                rest = data[sent:]
                if kind == "writev":
                    count = os.writev(fd, [rest[:5000], rest[5000:]])
                else:
                    count = os.write(fd, rest)
                said.append(count)
                sent += count
        except OSError as error:
            said.append(errno.errorcode[error.errno])
        os.close(fd)
        with open(there, "rb") as file:
            stored = file.read()[29950:]
        told = sum(c for c in said if isinstance(c, int))
        if stored != data[:told]:
            key = (kind, len(stored) - told > 0)
            faults[key] = faults.get(key, 0) + 1
            if faults[key] <= 2:
                print(f"  round {n} {kind}: told {said}, the file grew by {len(stored)}")
    stop.set()
    if thread.is_alive():
        thread.join()
    os.close(hog)
    os.unlink(f"{served}/hog")
    return faults


def main(server, client, work, what="estale"):
    shutil.rmtree(work, ignore_errors=True)
    volume = f"{work}/volume"
    served = f"{volume}/v000"
    # An export is served from a volume of its own.
    os.makedirs(volume)
    with open(f"{work}/volume.img", "wb") as image:
        image.truncate(256 << 20)
    subprocess.run(["mkfs.ext4", "-q", "-F", f"{work}/volume.img"], check=True)
    subprocess.run(["mount", "-o", "loop", f"{work}/volume.img", volume], check=True)
    for name, data in ((".glidenfs-key", os.urandom(32)), (".glidenfs-epoch", b"GNFSNEW1")):
        with open(os.open(f"{volume}/{name}", os.O_CREAT | os.O_WRONLY, 0o600), "wb") as file:
            file.write(data)
    for folder in ("one/d", "two", "busy/x", "busy/y"):
        os.makedirs(f"{served}/{folder}")
    open(f"{served}/one/d/file", "w").close()
    open(f"{served}/busy/x/f", "w").close()
    env = dict(os.environ, GLIDENFS_FIXTURE_AS_CLAIMED="1", GLIDENFS_FIXTURE_IDS="65536")
    log = open(f"{work}/log", "wb")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    control_path = f"{work}/control"
    mode = ["--control", control_path, "--memory", "256", "--recovery", "--attested"]
    started = [subprocess.Popen([server, *mode], env=env, stdout=subprocess.PIPE, stderr=log)]
    a, b = f"{work}/a", f"{work}/b"
    try:
        assert started[0].stdout.readline().strip() == b"READY"
        control = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        control.connect(control_path)
        control.send(f"ADD 127.0.0.1 {port} {volume} 127.0.0.1 direct".encode())
        control.settimeout(30)
        while (answer := control.recv(512)) != f"READY 127.0.0.1 {port}".encode():
            assert answer and not answer.startswith((b"REFUSED", b"DOWN")), answer
        mounted(client, work, "a", port, started, log)
        mounted(client, work, "b", port, started, log)
        if what == "appended":
            print(f"mount B quiet: {appended(a, b, 300, False)} of 300 reads missed a record")
            os.unlink(f"{a}/log")
            print(f"mount B busy: {appended(a, b, 1500, True)} of 1500 reads missed a record")
            return
        if what == "full":
            print(f"volume still: {full(a, served, 500, False)}")
            print(f"volume churning: {full(a, served, 500, True)}")
            return
        print(f"mount B quiet: {looks(a, b, 200)} of 400 looks refused")
        stop = threading.Event()

        def busy():
            while not stop.is_set():
                os.rename(f"{b}/busy/x/f", f"{b}/busy/y/f")
                os.rename(f"{b}/busy/y/f", f"{b}/busy/x/f")

        thread = threading.Thread(target=busy)
        thread.start()
        try:
            print(f"mount B renaming elsewhere: {looks(a, b, 200)} of 400 looks refused")
        finally:
            stop.set()
            thread.join()
    finally:
        for at in (a, b):
            subprocess.run(["umount", "-l", at], check=False)
        for process in reversed(started):
            process.kill()
            process.wait()
        subprocess.run(["umount", "-l", volume], check=False)


if __name__ == "__main__":
    main(*sys.argv[1:5])
