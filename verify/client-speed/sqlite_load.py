#!/usr/bin/env python3
"""Processes on one client writing and reading one SQLite database, each commit
acknowledged in a file on local disk, with writers killed -9 in the middle of a
transaction.

    sqlite_load.py init  DB wal|delete
    sqlite_load.py run   DB DIR SECONDS FIRST WRITERS READERS [RESTART...]
    sqlite_load.py check DB DIR...              (every run's DIR)
    sqlite_load.py bench DB SECONDS WRITERS     commits per second
    sqlite_load.py shell DB                     one connection, a statement a line

RESTART is run once, half way. With BREAK=uncommitted writer FIRST commits one
of its rows that should be rolled back, to show the readers can see it."""
import os
import random
import signal
import sqlite3
import subprocess
import sys
import time


def connect(db):
    c = sqlite3.connect(db, timeout=120, isolation_level=None)
    c.execute("PRAGMA synchronous=FULL")
    return c


def note(path, line):
    if path.endswith(("errors", "violations")):
        line = f"{time.time():.1f} {line}"
    with open(path, "a") as f:
        f.write(line + "\n")


def busy(e):
    return "locked" in str(e) or "busy" in str(e)


def insert(c, w, seq, doomed, size):
    for half in (0, 1):
        c.execute("INSERT INTO t VALUES (?,?,?,?,randomblob(?))", (w, seq, half, doomed, size))


def writer(db, out, w, first, stop):
    rnd = random.Random()
    c, turn = None, 0
    while not os.path.exists(stop):
        try:
            if c is None:
                c = connect(db)
                seq = c.execute("SELECT coalesce(max(seq),0) FROM t WHERE w=?", (w,)).fetchone()[0]
            turn += 1
            seq += 1
            c.execute("BEGIN IMMEDIATE")
            if w == first and turn % 40 == 5:
                # Large enough to spill: uncommitted pages reach the server.
                c.execute("PRAGMA cache_size=5")
                insert(c, w, seq, 1, 300000)
                open(f"{out}/inside", "w").write(str(os.getpid()))
                time.sleep(1)
                if os.environ.get("BREAK") == "uncommitted":
                    c.execute("COMMIT")
                else:
                    c.execute("ROLLBACK")
                os.unlink(f"{out}/inside")
                c.execute("PRAGMA cache_size=-2000")
                continue
            doomed = rnd.random() < 0.1
            insert(c, w, seq, int(doomed), rnd.randrange(100, 6000))
            if doomed:
                c.execute("ROLLBACK")
                continue
            c.execute("COMMIT")
            note(f"{out}/acked.{w}", f"{w} {seq} {time.time():.3f}")
            time.sleep(rnd.random() / 50)
        except sqlite3.Error as e:
            if not busy(e):
                note(f"{out}/errors", f"writer {w}: {e!r}")
            c = None
            time.sleep(0.2)


def reader(db, out, r, stop):
    c, seen = None, 0
    while not os.path.exists(stop):
        try:
            c = c or connect(db)
            c.execute("BEGIN")
            doomed = c.execute("SELECT count(*) FROM t WHERE doomed=1").fetchone()[0]
            torn = c.execute("SELECT count(*) FROM (SELECT 1 FROM t GROUP BY w,seq HAVING count(*)!=2)").fetchone()[0]
            rows = c.execute("SELECT count(*) FROM t").fetchone()[0]
            c.execute("COMMIT")
            if doomed or torn or rows < seen:
                note(f"{out}/violations", f"reader {r}: uncommitted={doomed} torn={torn} rows={rows} after {seen}")
            seen = max(seen, rows)
            note(f"{out}/reads.{r}", str(rows))
            time.sleep(0.05)
        except sqlite3.Error as e:
            if not busy(e):
                note(f"{out}/errors", f"reader {r}: {e!r}")
            c = None
            time.sleep(0.2)


def run(db, out, seconds, first, writers, readers, restart):
    os.makedirs(out, exist_ok=True)
    stop = f"{out}/stop"

    def child(*role):
        return subprocess.Popen([sys.executable, "-I", __file__, *role])

    def start_writer(w):
        return child("writer", db, out, str(w), str(first), stop)

    procs = {w: start_writer(w) for w in range(first, first + writers)}
    others = [child("reader", db, out, str(first + r), stop) for r in range(readers)]
    begin, kills, mid, restarted = time.time(), 0, 0, None
    due = seconds / 8
    while (now := time.time() - begin) < seconds:
        if restart and restarted is None and now > seconds / 2:
            restarted = subprocess.Popen(restart)
            note(f"{out}/restart", f"{time.time():.3f}")
        if now > due:
            # Writer FIRST is killed inside its large transaction, then another
            # wherever it happens to be.
            if os.path.exists(f"{out}/inside") and procs[first].poll() is None:
                procs[first].send_signal(signal.SIGKILL)
                procs[first].wait()
                os.unlink(f"{out}/inside")
                procs[first] = start_writer(first)
                w = random.choice([w for w in procs if w != first])
                procs[w].send_signal(signal.SIGKILL)
                procs[w].wait()
                procs[w] = start_writer(w)
                kills += 2
                mid += 1
                due = now + seconds / 8
        time.sleep(0.02)
    open(stop, "w").close()
    hung = 0
    for p in [*procs.values(), *others]:
        try:
            p.wait(timeout=240)
        except subprocess.TimeoutExpired:
            p.kill()
            hung += 1
    rc = restarted.wait() if restarted else 0
    print(f"kills={kills} inside_a_transaction={mid} restart={rc if restart else '-'} hung={hung}")
    return 1 if hung or rc or not mid else 0


def check(db, dirs):
    c = connect(db)
    bad = []
    integrity = [r[0] for r in c.execute("PRAGMA integrity_check")]
    if integrity != ["ok"]:
        bad.append(f"integrity: {integrity[:3]}")
    rows = {}
    for w, seq, half, doomed in c.execute("SELECT w,seq,half,doomed FROM t"):
        rows.setdefault((w, seq), []).append(doomed)
    acked, times = [], []
    errors, violations, reads = [], [], 0
    for d in dirs:
        for name in os.listdir(d):
            lines = open(f"{d}/{name}").read().splitlines()
            if name.startswith("acked."):
                acked += [tuple(map(int, x.split()[:2])) for x in lines]
                times += [float(x.split()[2]) for x in lines]
            elif name == "restart":
                print(f"server restarted at {lines[0]}")
            elif name == "errors":
                errors += lines
            elif name == "violations":
                violations += lines
            elif name.startswith("reads."):
                reads += len(lines)
    lost = [k for k in acked if len(rows.get(k, [])) != 2]
    doomed = [k for k, v in rows.items() if any(v)]
    torn = [k for k, v in rows.items() if len(v) != 2]
    times.sort()
    stall = max((b - a for a, b in zip(times, times[1:])), default=0)
    print(f"acknowledged={len(acked)} lost={len(lost)} uncommitted_present={len(doomed)} torn={len(torn)} "
          f"reads={reads} violations={len(violations)} errors={len(errors)} longest_pause={stall:.1f}s")
    for x in bad + violations[:3] + errors[:3]:
        print(x)
    return 1 if bad or lost or doomed or torn or violations or errors or not acked or not reads else 0


def bench(db, seconds, writers):
    def one(w):
        c, n, end = connect(db), 0, time.time() + seconds
        while time.time() < end:
            c.execute("BEGIN IMMEDIATE")
            insert(c, w, n, 0, 200)
            c.execute("COMMIT")
            n += 1
        return n

    pipes = []
    for w in range(writers):
        r, wr = os.pipe()
        if os.fork() == 0:
            os.write(wr, str(one(w)).encode())
            os._exit(0)
        os.close(wr)
        pipes.append(r)
    total = sum(int(os.read(r, 32)) for r in pipes)
    for _ in pipes:
        os.wait()
    print(f"writers={writers} commits={total} per_second={total / seconds:.0f}")


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "init":
        c = connect(args[0])
        c.execute(f"PRAGMA journal_mode={args[1]}")
        c.execute("CREATE TABLE t(w INT, seq INT, half INT, doomed INT, pad BLOB)")
        c.execute("CREATE INDEX i ON t(w, seq)")
    elif cmd == "writer":
        writer(args[0], args[1], int(args[2]), int(args[3]), args[4])
    elif cmd == "reader":
        reader(args[0], args[1], int(args[2]), args[3])
    elif cmd == "run":
        db, out, seconds, first, writers, readers = args[:6]
        return run(db, out, float(seconds), int(first), int(writers), int(readers), args[6:])
    elif cmd == "check":
        return check(args[0], args[1:])
    elif cmd == "shell":
        c = sqlite3.connect(args[0], timeout=1, isolation_level=None)
        for line in sys.stdin:
            try:
                print(c.execute(line).fetchall(), flush=True)
            except sqlite3.Error as e:
                print(e, flush=True)
    elif cmd == "bench":
        bench(args[0], float(args[1]), int(args[2]))
    return 0


sys.exit(main())
