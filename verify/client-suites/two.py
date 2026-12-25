#!/usr/bin/env python3
"""two.py DIR a|b: two mounts at work in one folder at once, one run of this on
each, with the same DIR (their own mount of it). Everything a program can rely
on across two NFS clients is checked: a name made and a file closed on one is
there, whole, on the other; O_EXCL has one winner; a locked counter and locked
appends lose nothing; SQLite keeps every commit."""
import fcntl
import hashlib
import os
import sqlite3
import sys
import time

top, me = sys.argv[1], sys.argv[2]
other = {"a": "b", "b": "a"}[me]
N, M = 150, 300
wrong = []
began = time.monotonic()


def p(*names):
    return os.path.join(top, *names)


def say(what):
    print(f"{time.monotonic() - began:8.2f} {me}: {what}", flush=True)


def bad(what):
    wrong.append(what)
    say("WRONG " + what)


def body(who, i):
    seed = f"{who}-{i}".encode()
    return hashlib.sha256(seed).digest() * (1 + (i * 37) % 700)


def publish(name, data):
    with open(p(name), "wb") as f:
        f.write(data)


def wait(name, limit=600):
    until = time.monotonic() + limit
    while True:
        try:
            os.stat(p(name))
            return
        except FileNotFoundError:
            if time.monotonic() > until:
                say(f"no {name} after {limit}s")
                sys.exit(2)
            time.sleep(0.05)


def meet(step):
    publish(f".{step}-{me}", b"x")
    wait(f".{step}-{other}")
    say(step)


os.makedirs(p("files"), exist_ok=True)
os.makedirs(p("race"), exist_ok=True)
meet("start")

# Each makes, rewrites, renames and removes its own, and reads the other's as
# soon as the other says a batch is closed.
for i in range(N):
    with open(p("files", f"{me}-{i}.tmp"), "wb") as f:
        f.write(body(me, i))
    os.rename(p("files", f"{me}-{i}.tmp"), p("files", f"{me}-{i}"))
    if i % 7 == 3:
        with open(p("files", f"{me}-{i}"), "r+b") as f:
            f.truncate(10)
    if i % 11 == 5:
        os.unlink(p("files", f"{me}-{i}"))
    if i % 25 == 24:
        publish(f".batch{i}-{me}", b"x")
        wait(f".batch{i}-{other}")
        for j in range(i - 24, i + 1):
            name = p("files", f"{other}-{j}")
            want = None if j % 11 == 5 else body(other, j)[: 10 if j % 7 == 3 else None]
            try:
                with open(name, "rb") as f:
                    got = f.read()
            except FileNotFoundError:
                got = None
            except OSError as e:
                bad(f"read {other}-{j}: {e}")
                continue
            if got != want:
                bad(f"{other}-{j}: {None if got is None else len(got)} bytes, want {None if want is None else len(want)}")
meet("own-files")

listing = sorted(os.listdir(p("files")))
want = sorted(f"{w}-{i}" for w in "ab" for i in range(N) if i % 11 != 5)
if listing != want:
    bad(f"listing: {sorted(set(listing) ^ set(want))[:10]}")

won = []
for i in range(N):
    try:
        fd = os.open(p("race", str(i)), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        os.write(fd, me.encode())
        os.close(fd)
        won.append(i)
    except FileExistsError:
        pass
    except OSError as e:
        bad(f"O_EXCL {i}: {e}")
publish(f"won-{me}", " ".join(map(str, won)).encode())
meet("race")
wait(f"won-{other}")
theirs = [int(x) for x in open(p(f"won-{other}")).read().split()]
if sorted(won + theirs) != list(range(N)):
    bad(f"O_EXCL winners: {len(won)} + {len(theirs)} of {N}, both {sorted(set(won) & set(theirs))[:5]}")
say(f"O_EXCL won {len(won)}")

if me == "a":
    publish("counter", b"0\n")
    publish("appends", b"")
meet("counter-made")
for i in range(M):
    try:
        with open(p("counter"), "r+b", buffering=0) as f:
            fcntl.lockf(f, fcntl.LOCK_EX)
            n = int(f.read().split()[0])
            f.seek(0)
            f.write(f"{n + 1}\n".encode())
            os.fsync(f.fileno())
            fcntl.lockf(f, fcntl.LOCK_UN)
        with open(p("appends"), "ab", buffering=0) as f:
            fcntl.lockf(f, fcntl.LOCK_EX)
            f.write(f"{me} {i:06d} {'.' * 80}\n".encode())
            os.fsync(f.fileno())
            fcntl.lockf(f, fcntl.LOCK_UN)
    except (OSError, ValueError, IndexError) as e:
        bad(f"locked step {i}: {e!r}")
meet("counter")
n = int(open(p("counter")).read().split()[0])
if n != 2 * M:
    bad(f"counter {n}, want {2 * M}")
lines = open(p("appends"), "rb").read().split(b"\n")
got = sorted(line[:8] for line in lines if line)
if got != sorted(f"{w} {i:06d}".encode() for w in "ab" for i in range(M)):
    bad(f"appends: {len(got)} records of {2 * M}, {len(set(got))} distinct")

if me == "a":
    db = sqlite3.connect(p("db"), timeout=60)
    db.execute("pragma journal_mode=delete")
    db.execute("create table t(who text, i int)")
    db.commit()
    db.close()
meet("db-made")
done = 0
db = sqlite3.connect(p("db"), timeout=120)
for i in range(M):
    try:
        with db:
            db.execute("insert into t values(?,?)", (me, i))
        done += 1
    except sqlite3.Error as e:
        bad(f"sqlite {i}: {e}")
        break
db.close()
say(f"sqlite commits {done}")
meet("sqlite")
db = sqlite3.connect(p("db"), timeout=120)
rows = db.execute("select who, count(*), count(distinct i) from t group by who order by who").fetchall()
check = db.execute("pragma integrity_check").fetchone()[0]
db.close()
if rows != [("a", M, M), ("b", M, M)] or check != "ok":
    bad(f"sqlite rows {rows} {check}")

meet("end")
say(f"wrong={len(wrong)}")
sys.exit(1 if wrong else 0)
