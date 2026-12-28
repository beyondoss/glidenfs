"""Byte-range locks and a shared mapping by many processes, then SQLite.
Each command prints what it saw and exits 1 if a lock let two in or a commit
was lost."""

import ctypes
import errno
import fcntl
import mmap
import os
import random
import resource
import struct
import subprocess
import sys
import threading
import time

GUARD, ALWAYS = 0, 100
# Longer than any take back and re-lend: a lock not to be had for this long is
# held by nobody who will let it go.
STUCK = 45.0


def take(fd, kind, start, length=1):
    try:
        fcntl.lockf(fd, kind | fcntl.LOCK_NB, length, start)
        return True
    except OSError as e:
        if e.errno in (errno.EAGAIN, errno.EACCES):
            return False
        raise


def held(path, shared=""):
    """Hold a lock until told to go: exclusive, or shared."""
    fd = os.open(path, os.O_RDWR)
    if not take(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX, GUARD):
        sys.exit("the first lock was refused")
    print("held", flush=True)
    sys.stdin.readline()


def tried(path):
    fd = os.open(path, os.O_RDWR)
    print("taken" if take(fd, fcntl.LOCK_EX, GUARD) else "refused", flush=True)


def ask(path):
    """What F_GETLK says is in the way of a write and of a read lock."""
    fd = os.open(path, os.O_RDWR)
    kinds = {fcntl.F_RDLCK: "read", fcntl.F_WRLCK: "write", fcntl.F_UNLCK: "free"}
    said = []
    for wanted in (fcntl.F_WRLCK, fcntl.F_RDLCK):
        flock = struct.pack("hhqqi4x", wanted, os.SEEK_SET, 0, 8, 0)
        kind, _, start, length, _ = struct.unpack("hhqqi4x", fcntl.fcntl(fd, fcntl.F_GETLK, flock))
        said.append(kinds[kind] if kind == fcntl.F_UNLCK else f"{kinds[kind]} {start} {length}")
    print(", ".join(said), flush=True)


def one(path, until, ready=None, gate=None):
    """As a SQLite connection in WAL: a shared lock held for life, and under
    it an exclusive one taken and let go around each change."""
    fd = os.open(path, os.O_RDWR)
    if gate is not None:
        os.write(ready, b"o")
        os.read(gate, 1)
    shared = time.monotonic() + STUCK
    while not take(fd, fcntl.LOCK_SH, ALWAYS):
        if time.monotonic() > shared:
            return 0, "stuck on the shared lock"
        time.sleep(0.005)
    page = mmap.mmap(fd, 4096)
    count, wanted, call, worst = 0, time.monotonic(), 0.0, 0.0

    def said():
        print(f"LOCKED worker {os.getpid()}: takes={count} longest_call={call:.2f}s longest_wait={worst:.2f}s", flush=True)

    while time.monotonic() < until:
        began = time.monotonic()
        got = take(fd, fcntl.LOCK_EX, GUARD)
        call = max(call, time.monotonic() - began)
        worst = max(worst, time.monotonic() - wanted)
        if not got:
            if time.monotonic() - wanted > STUCK:
                said()
                return count, "stuck"
            time.sleep(random.random() / 500)
            continue
        page[8:12] = struct.pack("I", os.getpid())
        (seen,) = struct.unpack("Q", page[:8])
        time.sleep(random.random() / 1000)
        if page[8:12] != struct.pack("I", os.getpid()):
            return count, "two held the exclusive lock"
        page[:8] = struct.pack("Q", seen + 1)
        count += 1
        fcntl.lockf(fd, fcntl.LOCK_UN, 1, GUARD)
        wanted = time.monotonic()
        time.sleep(random.random() / 500)
    said()
    return count, ""


def workers(number, work):
    pipes = []
    for i in range(number):
        r, w = os.pipe()
        if os.fork() == 0:
            os.close(r)
            try:
                count, wrong = work(i)
            except Exception as e:  # reported by the parent
                count, wrong = 0, repr(e)
            os.write(w, f"{count} {wrong}".encode())
            os._exit(0)
        os.close(w)
        pipes.append(r)
    return pipes


def gathered(pipes):
    total, wrong = 0, []
    for r in pipes:
        said = os.read(r, 4096).decode()
        count, _, why = said.partition(" ")
        total += int(count or 0)
        if why or not said:
            wrong.append(why or "died")
        os.close(r)
    while True:
        try:
            os.wait()
        except ChildProcessError:
            return total, wrong


def storm(path, seconds, number):
    """A first wave opens now and locks, with a second that opens then, when a
    line says so."""
    until = time.monotonic() + float(seconds)
    opened, ready = os.pipe()
    gate, go = os.pipe()
    first = workers(int(number), lambda _: one(path, until, ready, gate))
    for _ in range(int(number)):
        os.read(opened, 1)
    print("started", flush=True)
    sys.stdin.readline()
    second = workers(int(number), lambda _: one(path, until, ready, gate))
    for _ in range(int(number)):
        os.read(opened, 1)
    os.write(go, b"g" * 2 * int(number))
    total, wrong = gathered(first + second)
    with open(path, "rb") as f:
        (counted,) = struct.unpack("Q", f.read(8))
    fd = os.open(path, os.O_RDWR)
    end = time.monotonic() + STUCK
    orphan = False
    while not take(fd, fcntl.LOCK_EX, 0, 4096):
        if time.monotonic() > end:
            orphan = True
            break
        time.sleep(0.05)
    print(f"LOCKED storm: changes={total} counted={counted} orphan={orphan} wrong={sorted(set(wrong))}")
    sys.exit(1 if wrong or orphan or counted != total or not total else 0)


def writer(path, w, until, reconnect):
    import sqlite3

    c, seq, turns = None, 0, 0
    while time.monotonic() < until:
        try:
            if c is None:
                c = sqlite3.connect(path, timeout=60, isolation_level=None)
                c.execute("PRAGMA synchronous=FULL")
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT INTO t VALUES (?,?,randomblob(?))", (w, seq, random.randrange(100, 3000)))
            c.execute("COMMIT")
        except sqlite3.Error as e:
            if "locked" in str(e) or "busy" in str(e):
                c = None
                continue
            return seq, repr(e)
        seq += 1
        turns += 1
        if reconnect and turns % reconnect == 0:
            c.close()
            c = None
    return seq, ""


def sqlite(path, seconds, number, reconnect):
    import sqlite3

    c = sqlite3.connect(path, timeout=60, isolation_level=None)
    c.execute("PRAGMA journal_mode=wal")
    c.execute("CREATE TABLE t(w INT, seq INT, pad BLOB)")
    c.close()
    began = time.monotonic()
    until = began + float(seconds)
    pipes = workers(int(number), lambda w: writer(path, w, until, int(reconnect)))
    print("started", flush=True)
    acked, wrong = gathered(pipes)
    took = time.monotonic() - began
    bad = []
    try:
        c = sqlite3.connect(path, timeout=60, isolation_level=None)
        check = [r[0] for r in c.execute("PRAGMA integrity_check")]
        (rows,) = c.execute("SELECT count(*) FROM t").fetchone()
    except sqlite3.Error as e:
        check, rows = [repr(e)], -1
    if check != ["ok"]:
        bad.append(check[:3])
    print(
        f"LOCKED sqlite: writers={number} commits={acked} per_second={acked / took:.0f} rows={rows} "
        f"integrity={check[:1]} wrong={sorted(set(wrong))[:4]}"
    )
    sys.exit(1 if bad or wrong or rows != acked or not acked else 0)


def told(wrong):
    for line in wrong:
        print(f"LOCKED {line}", flush=True)
    sys.exit(1 if wrong else 0)


def same(wrong, what, got, want):
    if got != want:
        wrong.append(f"{what}: {got!r}, want {want!r}")


def mapped(mine, theirs, server):
    """What another wrote under a lock is read through a mapping made before
    it, once locked; what is written to the mapping is at the server before
    anybody else has the lock."""
    a = os.open(mine, os.O_RDWR)
    b = os.open(theirs, os.O_RDWR)
    pages = mmap.mmap(a, 0)

    def at_server(at, count):
        with open(server, "rb") as file:
            file.seek(at)
            return file.read(count)

    wrong = []
    # Both pages are in this kernel before the other writes.
    same(wrong, "first", pages[0:1] + pages[4096:4097], b"11")
    for name, lock, at in (("fcntl", fcntl.lockf, 0), ("flock", fcntl.flock, 4096)):
        lock(b, fcntl.LOCK_EX)
        os.pwrite(b, b"2", at)
        lock(b, fcntl.LOCK_UN)
        lock(a, fcntl.LOCK_EX)
        same(wrong, f"{name}: the mapping under the lock", pages[at : at + 1], b"2")
        pages[at + 10 : at + 16] = b"mapped"
        lock(a, fcntl.LOCK_UN)
        same(wrong, f"{name}: the server after the unlock", at_server(at + 10, 6), b"mapped")
        lock(b, fcntl.LOCK_EX)
        same(wrong, f"{name}: the next holder", os.pread(b, 6, at + 10), b"mapped")
        lock(b, fcntl.LOCK_UN)
    told(wrong)


def flight(mine, theirs, server, keep, said):
    """An unlock waits for a mapped write the kernel is already writing back:
    the server has it as soon as the unlock returns. The write is kept from the
    server, by the relay, until the mount says the unlock waits for it."""
    a = os.open(mine, os.O_RDWR)
    b = os.open(theirs, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    length = len(pages)
    start = ctypes.CDLL(None, use_errno=True).sync_file_range
    start.argtypes = [ctypes.c_int, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint]
    marker = b"a write kept back;"
    written = (marker * length)[:length]

    def at_server():
        with open(server, "rb") as file:
            return file.read()

    def waits_said():
        with open(said, "rb") as file:
            return file.read().count(b"writes are still out")

    wrong = []
    fcntl.lockf(a, fcntl.LOCK_EX)
    with open(keep + ".new", "wb") as file:
        file.write(marker)
    os.rename(keep + ".new", keep)
    try:
        before = waits_said()
        pages[:] = written
        # SYNC_FILE_RANGE_WRITE: begun, not waited for.
        same(wrong, "writeback begun", start(a, 0, 0, 2), 0)
        unlock = threading.Thread(target=fcntl.lockf, args=(a, fcntl.LOCK_UN), daemon=True)
        unlock.start()
        end = time.monotonic() + STUCK
        while unlock.is_alive() and waits_said() == before:
            if time.monotonic() > end:
                wrong.append("the unlock neither returned nor said it waits")
                break
            unlock.join(0.05)
        if not unlock.is_alive():
            lacks = at_server() != written
            wrong.append(f"the unlock returned with the write kept back, the server lacks it: {lacks}")
    finally:
        os.remove(keep)
    unlock.join()
    same(wrong, "the server has the write after the unlock", at_server() == written, True)
    fcntl.lockf(b, fcntl.LOCK_EX)
    same(wrong, "the next holder", os.pread(b, length, 0) == written, True)
    fcntl.lockf(b, fcntl.LOCK_UN)
    told(wrong)


def unflushed(mine, theirs):
    """What is written to a mapping under a lock of a lent file is read by the
    next holder in another sandbox."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    wrong = []
    fcntl.lockf(a, fcntl.LOCK_EX)
    pages[10:16] = b"mapped"
    fcntl.lockf(a, fcntl.LOCK_UN)
    # Only now: the other's open is what takes the file back.
    b = os.open(theirs, os.O_RDWR)
    fcntl.lockf(b, fcntl.LOCK_SH)
    same(wrong, "the next holder", os.pread(b, 6, 10), b"mapped")
    fcntl.lockf(b, fcntl.LOCK_UN)
    told(wrong)


def recalled(mine, theirs):
    """What is only in a mapping of a lent file, with no lock and the file
    closed, is written before the file is given back."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    os.close(a)
    pages[10:16] = b"mapped"
    b = os.open(theirs, os.O_RDONLY)
    wrong = []
    same(wrong, "the other sandbox", os.pread(b, 6, 10), b"mapped")
    told(wrong)


def moved(mine, to, theirs):
    """A rename that takes a lent file out of its folder gives the folder back
    only once what is only in a mapping is written, though the kernel holds the
    file's inode lock all along."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    pages[10:16] = b"mapped"
    os.rename(mine, to)
    b = os.open(theirs, os.O_RDONLY)
    wrong = []
    same(wrong, "the other sandbox", os.pread(b, 6, 10), b"mapped")
    told(wrong)


def room(mine, theirs):
    """A call the grant has no room for gives it back only once what is only
    in a mapping is written."""
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    # A grant holds 1024 opens: the last of these is one too many.
    held = [os.open(mine, os.O_RDONLY) for _ in range(1023)]
    pages[10:16] = b"mapped"
    held.append(os.open(mine, os.O_RDONLY))
    b = os.open(theirs, os.O_RDONLY)
    wrong = []
    same(wrong, "the other sandbox", os.pread(b, 6, 10), b"mapped")
    told(wrong)


def shortened(mine, theirs, linked):
    """A change of length that goes past the grant, of a file with a name
    outside it, gives it back only once what is only in a mapping is written."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    pages[10:16] = b"mapped"
    os.truncate(linked, 1)
    b = os.open(theirs, os.O_RDONLY)
    wrong = []
    same(wrong, "the other sandbox", os.pread(b, 6, 10), b"mapped")
    told(wrong)


def stored(mine):
    """Map a file and, told to, store into the mapping; then wait to be told
    to go."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    print("mapped", flush=True)
    sys.stdin.readline()
    pages[10:16] = b"mapped"
    print("stored", flush=True)
    sys.stdin.readline()


def withheld(mine, theirs, root):
    """While the writes cannot be waited for, a lent file is not given back:
    the other sandbox waits, and never reads old bytes."""
    a = os.open(mine, os.O_RDWR)
    pages = mmap.mmap(a, 0)
    pages[10:16] = b"mapped"
    # Over the mount: its folder is not to be had, so no writeback starts.
    subprocess.run(["mount", "-t", "tmpfs", "none", root], check=True)
    read = "import os,sys; os.write(1, os.pread(os.open(sys.argv[1], 0), 6, 10))"
    reader = subprocess.Popen(["python3", "-I", "-c", read, theirs], stdout=subprocess.PIPE)
    wrong = []
    try:
        early = reader.communicate(timeout=20)[0]
        wrong.append(f"read with writes still out: {early!r}")
    except subprocess.TimeoutExpired:
        pass
    finally:
        subprocess.run(["umount", root], check=True)
    if not wrong:
        same(wrong, "the other sandbox", reader.communicate(timeout=60)[0], b"mapped")
    told(wrong)


def appended(mine, theirs, server):
    """O_APPEND under a lock, after another sandbox made the file longer: the
    position and the end are right, not only the bytes."""
    a = os.open(mine, os.O_RDWR | os.O_APPEND)
    os.pread(a, 5000, 0)
    with open(theirs, "ab") as other:
        other.write(b"b" * 5000)
    wrong = []
    fcntl.lockf(a, fcntl.LOCK_EX)
    os.write(a, b"c" * 100)
    at = os.lseek(a, 0, os.SEEK_CUR)
    end = os.lseek(a, 0, os.SEEK_END)
    fcntl.lockf(a, fcntl.LOCK_UN)
    same(wrong, "position and end", (at, end), (10100, 10100))
    with open(server, "rb") as file:
        same(wrong, "the server", file.read(), b"x" * 5000 + b"b" * 5000 + b"c" * 100)
    told(wrong)


def closed(path):
    """A lock that ends with its file description is gone once `close` returns:
    OFD and `flock`, asked about and taken at once through another."""
    other = os.open(path, os.O_RDWR)

    def flock(kind):
        return struct.pack("hhqqi4x", kind, os.SEEK_SET, 0, 10, 0)

    wrong = []
    for round in range(200):
        kind = (fcntl.F_RDLCK, fcntl.F_WRLCK)[round % 2]
        fd = os.open(path, os.O_RDWR)
        fcntl.fcntl(fd, fcntl.F_OFD_SETLK, flock(kind))
        os.close(fd)
        said = fcntl.fcntl(other, fcntl.F_OFD_GETLK, flock(fcntl.F_WRLCK))
        same(wrong, f"asked, round {round}", struct.unpack("hhqqi4x", said)[0], fcntl.F_UNLCK)
        fd = os.open(path, os.O_RDWR)
        fcntl.fcntl(fd, fcntl.F_OFD_SETLK, flock(kind))
        os.close(fd)
        try:
            fcntl.fcntl(other, fcntl.F_OFD_SETLK, flock(fcntl.F_WRLCK))
            fcntl.fcntl(other, fcntl.F_OFD_SETLK, flock(fcntl.F_UNLCK))
        except BlockingIOError:
            wrong.append(f"OFD refused, round {round}")
        fd = os.open(path, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.close(fd)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(other, fcntl.LOCK_UN)
        except BlockingIOError:
            wrong.append(f"flock refused, round {round}")
        if wrong:
            break
    told(wrong)


def records(path):
    """Record locks as Linux keeps them: F_GETLK names the process and the
    joined run, two processes waiting for each other get EDEADLK, and no
    close fails for locks another thread's close already let go."""
    wrong = []
    fd = os.open(path, os.O_RDWR)

    def lock(on, how, kind, start, length):
        flock = struct.pack("hhqqi4x", kind, os.SEEK_SET, start, length, 0)
        return struct.unpack("hhqqi4x", fcntl.fcntl(on, how, flock))

    def child(work):
        pid = os.fork()
        if pid == 0:
            os._exit(work())
        return pid

    second = os.open(path, os.O_RDWR)
    lock(fd, fcntl.F_SETLK, fcntl.F_WRLCK, 10, 5)
    lock(second, fcntl.F_SETLK, fcntl.F_WRLCK, 15, 5)
    lock(fd, fcntl.F_SETLK, fcntl.F_RDLCK, 1, 5)
    holder = os.getpid()

    def asks():
        got = [lock(fd, fcntl.F_GETLK, fcntl.F_WRLCK, at, 0) for at in (0, 6)]
        said = [(kind, start, length, pid) for kind, _, start, length, pid in got]
        want = [(fcntl.F_RDLCK, 1, 5, holder), (fcntl.F_WRLCK, 10, 10, holder)]
        if said != want:
            print(f"LOCKED in the way: {said}, want {want}", flush=True)
        return said != want

    same(wrong, "the asker", os.waitpid(child(asks), 0)[1], 0)
    lock(fd, fcntl.F_SETLK, fcntl.F_UNLCK, 0, 0)

    ready, go = os.pipe(), os.pipe()
    lock(fd, fcntl.F_SETLK, fcntl.F_WRLCK, 100, 1)

    def waits():
        lock(fd, fcntl.F_SETLK, fcntl.F_WRLCK, 101, 1)
        os.write(ready[1], b"r")
        try:
            lock(fd, fcntl.F_SETLKW, fcntl.F_WRLCK, 100, 1)
        except OSError as e:
            return 2 if e.errno == errno.EDEADLK else 1
        return 0

    other = child(waits)
    os.read(ready[0], 1)
    time.sleep(1.0)
    refused = False
    try:
        lock(fd, fcntl.F_SETLKW, fcntl.F_WRLCK, 101, 1)
    except OSError as e:
        same(wrong, "the circle", e.errno, errno.EDEADLK)
        refused = True
    lock(fd, fcntl.F_SETLK, fcntl.F_UNLCK, 0, 0)
    ended = os.waitpid(other, 0)[1] >> 8
    # One of the two is refused, whichever closed the circle.
    same(wrong, "refused once", (refused, ended) in ((True, 0), (False, 2)), True)
    os.close(second)
    os.close(fd)

    failed = []

    def turns(at):
        for _ in range(100):
            try:
                mine = os.open(path, os.O_RDWR)
                lock(mine, fcntl.F_SETLKW, fcntl.F_WRLCK, at, 8)
                os.close(mine)
            except OSError as e:
                failed.append(e)
                return

    threads = [threading.Thread(target=turns, args=(at * 4,)) for at in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    same(wrong, "closes", [str(e) for e in failed], [])
    told(wrong)


def uncut(path, theirs):
    """A lock is had, and another sandbox sees it, though another open's record
    of its owner cannot be cut: the mount has no record left for the second
    half of the range that is cut in two."""
    first, second = os.open(path, os.O_RDWR), os.open(path, os.O_RDWR)
    fcntl.lockf(first, fcntl.LOCK_EX | fcntl.LOCK_NB, 100, 0)

    # Records until there is none: the mount has 16,384, a few hundred a file.
    others = [os.open(f"{path}.{n}", os.O_RDWR | os.O_CREAT, 0o600) for n in range(80)]
    last, full = None, False
    for fd in others:
        for at in range(0, 512, 2):
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, at)
            except OSError as e:
                if e.errno != errno.ENOLCK:
                    raise
                full = True
                break
            last = fd, at
        if full:
            break
    if not full:
        sys.exit("the table of lock records did not fill")
    # One record free: the new lock takes it, and the cut needs two.
    fcntl.lockf(last[0], fcntl.LOCK_UN, 1, last[1])
    wrong = []
    try:
        fcntl.lockf(second, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 50)
    except OSError as e:
        wrong.append(f"a lock that is had was refused: {e}")
    for fd in others:
        os.close(fd)
    b = os.open(theirs, os.O_RDWR)
    flock = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 50, 1, 0)
    kind = struct.unpack("hhqqi4x", fcntl.fcntl(b, fcntl.F_GETLK, flock))[0]
    same(wrong, "the other sandbox", kind, fcntl.F_WRLCK)
    told(wrong)


commands = {
    "uncut": uncut,
    "records": records,
    "closed": closed,
    "held": held,
    "ask": ask,
    "try": tried,
    "storm": storm,
    "sqlite": sqlite,
    "mapped": mapped,
    "flight": flight,
    "unflushed": unflushed,
    "recalled": recalled,
    "moved": moved,
    "withheld": withheld,
    "room": room,
    "shortened": shortened,
    "stored": stored,
    "appended": appended,
}
commands[sys.argv[1]](*sys.argv[2:])
