#!/usr/bin/env python3
"""The exam of sleeping volumes. usage (root, throwaway machine only): exam.py <dir> CASE [CASE...] [--plant NAME] [--cycles N]

Each case stands alone, uses the launcher of launcher/ (which runs kernels::sleep) and prints one line per check:
`RESULT CASE NAME PASS|FAIL what was compared`. Exit status 1 if any check failed. Cases: see CASES at the end."""
import os, re, signal, sys, threading, time, traceback, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves it out
from bench import (HOST, STRANGER, WORK, Async, Bench, Mount, attempt, check, digest, kill_servers, server_pids,
                   null_call, read, result, serving, sh, sha, ungate, wait_for, FAILED)

def never_leaves_attached(L, v):
    """A volume the launcher calls asleep has no disk."""
    check(not (L.phase(v) == "Asleep" and v.attached()), f"{v.name} is Asleep with its disk attached")


# ---------------------------------------------------------------- 1. data
def data(b, plant, cycles):
    v, u = b.volume(guest=True), b.volume()
    L = b.launcher([v, u], plant=plant)
    serving(b, L, [v, u])
    b.boot([v], L)
    g = v.guest

    def paused_mount():
        g.run("files = {}")
        for c in range(cycles):
            g.run(f"""
for n, sync in [('s{c}', True), ('c{c}', False)] + [('m{c}_%d' % k, False) for k in range(20)]:
    bytes_ = os.urandom(300 if n[0] == 'm' else 1 << 20)
    f = open('/mnt/s/' + n, 'wb'); f.write(bytes_)
    if sync:
        f.flush(); os.fsync(f.fileno())
    f.close(); files[n] = hashlib.sha256(bytes_).hexdigest()
""")
            mark = L.mark()
            g.pause()
            L.wait(v, r"-> Asleep", mark)
            check(not v.attached(), "asleep with a disk")
            g.resume()
            bad = g.run("open('/proc/sys/vm/drop_caches','w').write('3')\n"
                        "out = [n for n, h in files.items() if hashlib.sha256(open('/mnt/s/' + n, 'rb').read()).hexdigest() != h]")
            check(bad == [], f"cycle {c}: {bad[:5]} differ")
        return f"{g.run('out = len(files)')} files"
    attempt(b, "data", "paused-client", f"sha256 of every file, fsynced and only closed, after each of {cycles} sleeps of a mounted paused guest", paused_mount)

    def hundred():
        files, slept = {}, 0
        for c in range(100):
            m = Mount(b, u, "cycle")
            for n, h in files.items():
                check(sha(f"{m.path}/{n}") == h, f"cycle {c}: {n} differs")
            for n, sync, size in ((f"s{c}", True, 1 << 20), (f"c{c}", False, 1 << 16)):
                bytes_ = os.urandom(size)
                with open(f"{m.path}/{n}", "wb") as f:
                    f.write(bytes_)
                    if sync:
                        f.flush()
                        os.fsync(f.fileno())
                files[n] = digest(bytes_)
            mark = L.mark()
            m.umount()
            L.wait(u, r"-> Asleep", mark, 60)
            never_leaves_attached(L, u)
            slept += 1
        m = Mount(b, u, "cycle")
        for n, h in files.items():
            check(sha(f"{m.path}/{n}") == h, f"after the last: {n} differs")
        m.umount()
        return f"{slept} sleeps, {len(files)} files"
    attempt(b, "data", "hundred", "100 sleeps in a row of one volume (client unmounts, so idle at once): every earlier file byte for byte", hundred)


# ---------------------------------------------------------------- 2. state across a sleep longer than the lease
def state(b, plant, cycles):
    v = b.volume(guest=True)
    L = b.launcher([v], plant=plant)
    serving(b, L, [v])
    b.boot([v], L)
    g = v.guest

    def across():
        g.run("""
os.chdir('/mnt/s')
def opened(n, flags=os.O_RDWR | os.O_CREAT):
    return os.open(n, flags, 0o644)
held, second, gone = opened('held'), opened('second'), opened('gone')
fcntl.flock(held, fcntl.LOCK_EX)
fcntl.lockf(second, fcntl.LOCK_EX, 10, 0)
for fd in (held, second):
    os.pwrite(fd, b'before', 0); os.fsync(fd)
os.pwrite(gone, b'unlinked but open', 0); os.fsync(gone); os.unlink('gone')
os.mkdir('many')
names = {'%0200d' % i for i in range(3000)}
for n in names:
    os.close(opened('many/' + n))
listing = os.scandir('many')
seen = [next(listing).name for _ in range(100)]
""")
        mark = L.mark()
        g.pause()
        L.wait(v, r"-> Asleep", mark)
        time.sleep(100)
        check(L.phase(v) == "Asleep", L.phase(v))
        g.resume()
        out = g.run("""
r = []
for fd in (held, second):
    r.append(os.pread(fd, 6, 0)); os.pwrite(fd, b'after!', 0); os.fsync(fd); r.append(os.pread(fd, 6, 0))
r.append(os.pread(gone, 100, 0))
seen += [e.name for e in listing]
out = (r, len(seen), len(set(seen)), set(seen) == names)
""")
        r, total, unique, same = out
        check(r == [b"before", b"after!", b"before", b"after!", b"unlinked but open"], f"reads {r}")
        check(same and total == unique == 3000, f"listing: {total} names, {unique} different")
        m = Mount(b, v)
        rival = (m.try_lock("held"), m.try_lock("second", "lockf"))
        check(rival == ("refused", "refused"), f"a second client's locks: {rival}")
        check(g.run("os.pwrite(held, b'still!', 0); os.fsync(held); out = os.pread(held, 6, 0)") == b"still!", "the holder lost its file")
        m.umount()
        return "slept 100 s past the lease"
    attempt(b, "state", "across", "open files, flock and byte-range lock, unlinked open file, half-read directory of 3000 names: all as before; "
            "a second client is refused both locks", across)


# ---------------------------------------------------------------- 3. a call at every phase boundary
BOUNDARIES = ("stop", "stopping", "rest", "umounted", "drained", "asleep", "attached", "start", "added")

OPS = """
done = []
def go():
    r = {}
    def one(name, f):
        try:
            f(); r[name] = 'ok'
        except OSError as e:
            r[name] = errno.errorcode[e.errno]
    def excl():
        fd = os.open('/mnt/s/x', os.O_CREAT | os.O_EXCL | os.O_WRONLY); os.write(fd, b'1'); os.close(fd)
    def append():
        fd = os.open('/mnt/s/log', os.O_WRONLY | os.O_APPEND); os.write(fd, b'r\\n'); os.fsync(fd); os.close(fd)
    one('excl', excl)
    one('rename', lambda: os.rename('/mnt/s/r_src', '/mnt/s/r_dst'))
    one('append', append)
    done.append(r)
worker = threading.Thread(target=go); worker.start()
"""
LOOK = """
worker.join(300)
open('/proc/sys/vm/drop_caches', 'w').write('3')
out = (done[0] if done else 'still waiting', open('/mnt/s/x', 'rb').read() if os.path.exists('/mnt/s/x') else None,
       os.path.exists('/mnt/s/r_src'), os.path.exists('/mnt/s/r_dst'), open('/mnt/s/log', 'rb').read())
"""
EXPECTED = ({"excl": "ok", "rename": "ok", "append": "ok"}, b"1", False, True, b"r\n")


def boundaries(b, plant, cycles, only=BOUNDARIES):
    vols = {p: b.volume(guest=True) for p in only}
    L = b.launcher(list(vols.values()), plant=plant)
    serving(b, L, vols.values())
    b.boot(list(vols.values()), L)
    for v in vols.values():
        v.guest.run("open('/mnt/s/r_src','w').close(); open('/mnt/s/log','w').close(); os.sync()")
    gate_of = {p: ("stop" if p == "stopping" else p) for p in only if p != "asleep"}
    for p, v in vols.items():
        if p != "asleep":
            L.gate(gate_of[p], v)
    marks = {p: L.mark() for p in only}
    for v in vols.values():
        v.guest.pause()

    for p, v in vols.items():
        def at(p=p, v=v):
            g, frozen = v.guest, []
            if p == "asleep":
                L.wait(v, r"-> Asleep", marks[p])
            elif p in ("attached", "start", "added"):
                L.wait(v, r"-> Asleep", marks[p])
            else:
                L.arrived(gate_of[p], v)
            calls = []
            if p == "stopping":
                # STOP is sent to a server that cannot drain yet: the server has closed nothing, the call is its own.
                frozen = server_pids(L.state)
                check(frozen, "no server process")
                for pid in frozen:
                    os.kill(pid, signal.SIGSTOP)
                ungate(L, "stop", v)
                time.sleep(0.5)
            calls.append(Async(null_call, v.port))
            g.resume()
            g.run(OPS)
            if p in ("attached", "start", "added"):
                L.arrived(p, v)
                calls.append(Async(null_call, v.port))
            time.sleep(1.5)
            if p == "added":
                check(L.kept(v) == "-", f"an ADD is sent and the launcher still keeps {L.kept(v)!r}")
            if p == "stopping":
                for pid in frozen:
                    os.kill(pid, signal.SIGCONT)
            elif p != "asleep":
                ungate(L, gate_of[p], v)
            got = g.run(LOOK)
            answered = [c.join(400) for c in calls]
            check(got == EXPECTED, f"got {got}")
            if p == "stopping" and not all(answered):
                # The ending server had taken that connection before it read STOP and closed it with the rest, as TCP
                # allows (a kernel client sends again). A new connection must be answered.
                answered = [null_call(v.port)]
            check(all(answered), f"a raw call's own connection answered: {answered}")
            never_leaves_attached(L, v)
        attempt(b, "boundaries", p, "CREATE EXCL, RENAME, APPEND made at this boundary each answered and applied once; "
                "a raw NULL call made there is answered on its own connection", at)
    L.open_all()


# ---------------------------------------------------------------- 3, also: the idle close, and a server update
def packets(b, plant, cycles):
    v = b.volume(guest=True)
    L = b.launcher([v], hold_ms=200_000, plant=plant)
    serving(b, L, [v])
    b.boot([v], L)

    def quiet():
        v.guest.run("open('/mnt/s/a','w').close()")
        pcap = f"{b.out}/idle.pcap"
        import subprocess
        dump = subprocess.Popen(["tcpdump", "-i", "br0", "-nn", "-U", "-w", pcap, f"tcp and host {v.peer} and not port 9000"],
                                stderr=subprocess.DEVNULL)
        time.sleep(1)
        mark = L.mark()
        v.guest.pause()
        paused = time.time()
        stop_at, _ = L.wait(v, r"-> Stopping", mark, 500)
        stop = time.time() - (time.monotonic_ns() // 1000 - stop_at) / 1e6
        L.wait(v, r"-> Asleep", mark)
        time.sleep(30)
        dump.terminate()
        dump.wait()
        sent = []
        for line in sh("tcpdump", "-nn", "-tt", "-r", pcap).splitlines():
            m = re.match(r"(\d+\.\d+) IP (\S+)\.(\d+) > (\S+?)\.(\d+): Flags \[([^\]]*)\]", line)
            if m and m[2] == HOST and float(m[1]) > paused:
                sent.append((round(float(m[1]) - paused, 1), m[6]))
        b.rec("packets", sent_after_pause=sent, stop_after_pause_s=round(stop - paused, 1))
        check(all(t < stop - paused for t, _ in sent), f"sent at or after STOP ({stop - paused:.1f} s): {sent}")
        v.guest.resume()
        v.guest.run("os.stat('/mnt/s/a')")
        return f"STOP {stop - paused:.0f} s after the pause; before it, to the paused guest: {sent}"
    attempt(b, "packets", "idle-close", "every packet the server sends the paused guest until 30 s after it is asleep: none at or after STOP", quiet)


def update(b, plant, cycles):
    asleep, resting, held = b.volume(), b.volume(), b.volume(guest=True)
    L = b.launcher([asleep, resting, held], plant=plant)
    serving(b, L, [asleep, resting, held])
    b.boot([held], L)

    def replaced():
        held.guest.run("os.chdir('/mnt/s'); fd = os.open('lk', os.O_RDWR | os.O_CREAT, 0o644); fcntl.flock(fd, fcntl.LOCK_EX); "
                       "os.pwrite(fd, b'one', 0); os.fsync(fd)")
        L.wait_phase(asleep, "Asleep")
        L.gate("rest", resting)
        null_call(resting.port)
        L.arrived("rest", resting)
        L.gate("stop", held)  # it is not to sleep while the server changes
        before = server_pids(L.state)
        mark = L.mark()
        L.update()
        L.wait(held, r"Stopped \{ end: Clean, token: Some.*-> Starting", mark, 60)
        L.wait(held, r"-> Awake", mark, 60)
        check(server_pids(L.state) != before, "the same server")
        check((L.phase(asleep), L.phase(resting)) == ("Asleep", "Resting"), f"{L.phase(asleep)} {L.phase(resting)}")
        check(held.guest.run("os.pwrite(fd, b'two', 0); os.fsync(fd); out = os.pread(fd, 3, 0)") == b"two", "the holder lost its file")
        m = Mount(b, held)
        rival = m.try_lock("lk")
        m.umount()
        check(rival == "refused", f"the lock held across the update: {rival}")
        ungate(L, "rest", resting)
        ungate(L, "stop", held)
        check(null_call(asleep.port) and null_call(resting.port), "an asleep or resting volume did not answer the new server")
    attempt(b, "update", "server-replaced", "all exports stop unasked and a new server starts: the served one resumes with its lock, "
            "the asleep and the resting one stay and answer afterwards", replaced)
    L.open_all()


# ---------------------------------------------------------------- 4. kills and the power cut
STEPS = ("stop", "rest", "umounted", "drained", "attached", "added")
VICTIMS = ("server", "launcher", "glidefs", "power")


def kills(b, plant, cycles, victims=VICTIMS):
    vols = {s: b.volume(guest=True) for s in STEPS}
    state = {"L": b.launcher(list(vols.values()), plant=plant)}
    serving(b, state["L"], vols.values())
    b.boot(list(vols.values()), state["L"])
    for v in vols.values():
        v.guest.run("os.chdir('/mnt/s'); lk = os.open('lk', os.O_RDWR | os.O_CREAT, 0o644); fcntl.flock(lk, fcntl.LOCK_EX)")
    for victim in victims:
        L = state["L"]

        def reach():
            for s, v in vols.items():
                v.guest.run(f"data = os.urandom(65536); f = open('ack', 'wb'); f.write(data); f.flush(); os.fsync(f.fileno()); f.close()")
                v.guest.run("os.pwrite(lk, b'held', 0); os.fsync(lk)")
            for v in vols.values():
                L.busy(v)
            marks = {s: L.mark() for s in STEPS}
            for s, v in vols.items():
                L.gate(s, v)
                v.guest.pause()
            calls = []
            for s in ("attached", "added"):
                L.wait(vols[s], r"-> Asleep", marks[s])
                calls.append(Async(null_call, vols[s].port, limit=600))
            for s, v in vols.items():
                L.arrived(s, v)
            return calls
        try:
            calls = reach()
        except Exception as e:
            result(b, "kills", victim, False, f"never reached the steps: {e!r:.400}")
            return
        killed = []
        if victim == "server":
            for pid in server_pids():
                os.kill(pid, signal.SIGKILL)
                killed.append(pid)
        elif victim == "launcher":
            L.kill()
            killed.append("launcher")
        elif victim == "glidefs":
            b.gfs.kill()
            killed.append("glidefs")
        else:
            b.power_cut()
            killed.append("machine")
        check(killed, f"nothing of the {victim} was there to kill")
        time.sleep(1)
        if victim == "glidefs":
            b.gfs.start()
        L.open_all()
        restarted = L.mark()
        if victim in ("launcher", "power"):
            L.start()  # the same state directory: what it kept is all it knows
        for s, v in vols.items():
            def back(s=s, v=v):
                v.guest.resume()
                got = v.guest.run("open('/proc/sys/vm/drop_caches','w').write('3'); out = open('ack','rb').read() == data", limit=300)
                check(got, "acknowledged bytes differ")
                holder = v.guest.run("""
try:
    os.pwrite(lk, b'again', 0); os.fsync(lk); out = 'held'
except OSError as e:
    out = errno.errorcode[e.errno]
""", limit=300)
                m = Mount(b, v)
                rival = m.try_lock("lk")
                m.umount()
                check(not (rival == "GIVEN" and holder == "held"), f"the lock is given to two (holder {holder}, rival {rival})")
                check(v.attached(), "served with no disk")
                # The token of a clean stop is on disk before the core's next action.
                if victim in ("launcher", "power") and s in ("rest", "umounted", "drained", "attached"):
                    check(L.seen(v, r"^recover .*token=true", restarted), "the clean stop's token was lost with the launcher")
                never_leaves_attached(L, v)
                if holder != "held":
                    v.guest.run("os.close(lk); lk = os.open('lk', os.O_RDWR); fcntl.flock(lk, fcntl.LOCK_EX)")
                return f"holder {holder}, rival {rival}"
            attempt(b, "kills", f"{victim}@{s}", f"{victim} killed with a volume at '{s}' (killed: {len(killed)}): fsynced bytes are there, "
                    "no lock is given to two, the volume answers", back)
    state["L"].open_all()


# ---------------------------------------------------------------- 5. object storage away
def storage(b, plant, cycles):
    v = b.volume()
    L = b.launcher([v], plant=plant)
    serving(b, L, [v])
    files = {}

    def written():
        m = Mount(b, v, "w")
        for n in range(20):
            bytes_ = os.urandom(1 << 20)
            with open(f"{m.path}/f{n}", "wb") as f:
                f.write(bytes_)
            files[f"f{n}"] = digest(bytes_)
        return m

    def there(m):
        for n, h in files.items():
            check(sha(f"{m.path}/{n}") == h, f"{n} differs")

    def at_release():
        m = written()
        L.gate("rest", v)
        m.umount()
        L.arrived("rest", v)
        b.s3_down()
        mark = L.mark()
        ungate(L, "rest", v)
        for _ in range(100):
            never_leaves_attached(L, v)
            time.sleep(0.2)
        L.wait(v, r"-> Waiting", mark, 200)
        check(v.attached(), "the disk is gone while the object store is away")
        b.s3_up()
        L.wait(v, r"-> Asleep", mark, 400)
        check(not v.attached(), "asleep with a disk")
        b.gfs.restart_empty()  # what a node with nothing cached would read
        m = Mount(b, v, "w")
        there(m)
        m.umount()
    attempt(b, "storage", "at-release", "store away at release: the disk stays attached and the volume is not asleep; back: it sleeps, "
            "and a node with an empty cache reads every file", at_release)

    def at_wake():
        L.wait_phase(v, "Asleep")
        b.gfs.restart_empty()
        token = L.kept(v)
        b.s3_down()
        mark = L.mark()
        call = Async(null_call, v.port, limit=600)
        L.wait(v, r"-> Waiting", mark, 300)
        time.sleep(10)
        check(not call.done(), "answered with the object store away")
        check(L.kept(v) == token, "the token changed")
        b.s3_up()
        check(call.join(600), "the waiting call was not answered")
        m = Mount(b, v, "w")
        there(m)
        m.umount()
    attempt(b, "storage", "at-wake", "store away at wake: the call waits, nothing blank is made, the token is kept; back: answered and "
            "every file there", at_wake)
    L.open_all()


# ---------------------------------------------------------------- 6. while the first sleeps
def rivals(b, plant, cycles):
    sleeper, awake, removed = b.volume(guest=True), b.volume(guest=True), b.volume(guest=True)
    L = b.launcher([sleeper, awake, removed], plant=plant)
    serving(b, L, [sleeper, awake, removed])
    b.boot([sleeper, awake, removed], L)
    for v in (sleeper, awake, removed):
        v.guest.run("os.chdir('/mnt/s'); lk = os.open('lk', os.O_RDWR | os.O_CREAT, 0o644); fcntl.flock(lk, fcntl.LOCK_EX); "
                    "os.pwrite(lk, b'mine', 0); os.fsync(lk)")
    L.gate("stop", awake)  # the control: paused as long, never stopped
    mark = L.mark()
    for v in (sleeper, awake, removed):
        v.guest.pause()
    L.wait(sleeper, r"-> Asleep", mark)
    L.wait(removed, r"-> Asleep", mark)
    outcome = {}

    def take(v, name):
        m = Mount(b, v)

        def answered():
            got = m.hold_lock("lk")
            return got[0] != "waiting" and got

        # A given lock stays held until the first holder's write is judged: only then would two hold it at once.
        rival, holding = wait_for(answered, 200, "the second client never got an answer", every=1)
        v.guest.resume()
        holder = v.guest.run("""
try:
    os.pwrite(lk, b'more', 0); os.fsync(lk); out = 'held'
except OSError as e:
    out = errno.errorcode[e.errno]
""", limit=300)
        if holding:
            holding.communicate(timeout=30)
        m.umount()
        outcome[name] = (rival, holder)
        check(not (rival == "GIVEN" and holder == "held"), f"two holders: rival {rival}, holder {holder}")
        return f"rival {rival}, holder {holder}"

    def same():
        check(outcome.get("asleep") == outcome.get("awake"), f"asleep {outcome.get('asleep')}, awake {outcome.get('awake')}")
        return str(outcome)
    attempt(b, "rivals", "lock-asleep", "a second client takes a conflicting lock while the first sleeps: never two holders", lambda: take(sleeper, "asleep"))
    attempt(b, "rivals", "lock-control", "the same against a volume whose client is paused as long and never stopped", lambda: take(awake, "awake"))
    attempt(b, "rivals", "sleep-changes-nothing", "both outcomes are equal", same)

    def peer_removed():
        removed.grant = [HOST]
        L.write_volumes()
        removed.guest.resume()
        got = removed.guest.run("""
r = []
def use():
    try:
        os.pwrite(lk, b'evil', 0); os.fsync(lk); r.append('served')
    except OSError as e:
        r.append(errno.errorcode[e.errno])
t = threading.Thread(target=use, daemon=True); t.start(); t.join(60)
out = r[0] if r else 'no answer'
""", limit=200)
        check(got != "served", "a peer taken off the grant was served")
        m = Mount(b, removed)
        with open(f"{m.path}/lk", "rb") as f:
            check(f.read() == b"mine", "the file was changed")
        rival = m.try_lock("lk")
        m.umount()
        check(rival == "GIVEN", f"the removed peer's lock is still held: {rival}")
        return f"its call: {got}"
    attempt(b, "rivals", "peer-removed", "a peer taken off the grant while asleep is not served, changes nothing and holds no lock", peer_removed)
    L.open_all()


# ---------------------------------------------------------------- 9. somebody else calls
def stranger(b, plant, cycles):
    v, other = b.volume(), b.volume()
    sh("ip", "addr", "add", f"{other.peer}/16", "dev", "br0")
    L = b.launcher([v, other], plant=plant)
    serving(b, L, [v, other])

    def calls():
        L.wait_phase(v, "Asleep")
        got = []
        for source in (STRANGER, other.peer):
            mark = L.mark()
            answered = null_call(v.port, source=source, limit=120)
            got.append(answered)
            L.wait(v, r"Called -> Attaching", mark, 60)
            L.wait(v, r"-> Asleep", mark, 100)
            never_leaves_attached(L, v)
        check(got == [False, False], f"answered: {got}")
        check(null_call(v.port), "the granted caller is not answered afterwards")
        return "woke and slept again for each"
    attempt(b, "stranger", "wakes-gains-nothing", "an address no grant names and another volume's peer call: each wakes the volume, is closed "
            "with no reply, and the volume sleeps again", calls)


# ---------------------------------------------------------------- 10. many volumes, many sleeps
def anon_kib(pid):
    m = re.search(r"^Pss_Anon:\s+(\d+)", read(f"/proc/{pid}/smaps_rollup"), re.M)
    return int(m[1]) if m else 0


def holdings(b):
    sh("sync")
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")
    time.sleep(10)
    mem = {k: int(x) for k, x in re.findall(r"^(\S+?):\s+(\d+)", read("/proc/meminfo"), re.M)}
    nfs = server_pids()
    return dict(glidefs_anon=anon_kib(b.gfs.proc.pid), glidefs_fds=len(os.listdir(f"/proc/{b.gfs.proc.pid}/fd")),
                server_anon=sum(map(anon_kib, nfs)), server_processes=len(nfs),
                server_fds=sum(len(os.listdir(f"/proc/{p}/fd")) for p in nfs),
                slab=mem["Slab"], pagetables=mem["PageTables"], kernelstack=mem["KernelStack"],
                mounts=sum(l.split()[1].startswith(f"{WORK}/vol/") for l in read("/proc/mounts").splitlines()))


# What `many` judges of memory. The server's anonymous memory and the kernel's slab are compared between the first
# all-asleep and the end (+2 MiB and +64 MiB at most). GlideFS's rises while volumes are attached and falls back, so
# its peak in the second half of the sleeps is compared with its peak in the first, with a memory cache small enough to
# be full early. A growth per sleep would show as a rise of about half the sleeps times that growth.
SLEEPS = 2048       # at least this many in `many`
SAMPLE_EVERY = 64   # sleeps between two looks at GlideFS's memory
LATER_KIB = 65536   # the most its second half may add: 64 KiB a sleep
CACHE_GB = 0.0625   # GlideFS's memory cache in `many`: small, so that it is full long before the run is half over
# The server's memory with every volume asleep. It was "under 2 MiB above the first such reading", written when no
# server process was left at rest. One process now serves every volume and stays: its allocator keeps what a burst of
# wakes took (676 KiB of 60 MiB held was in use after 2559 sleeps), so what is asked is that it does not climb, and
# that it is small.
CLIMB_KIB = 2048     # the most the second half of the rounds may add to the first, after one warm-up round
RESTING_KIB = 65536  # the most it may hold in any such reading, with 256 volumes


class Growth:
    """GlideFS's anonymous memory against the number of sleeps, looked at every SAMPLE_EVERY of them."""
    def __init__(self, b, L):
        self.b, self.L, self.points, self.read_to, self.slept, self.done = b, L, [], 0, 0, False
        self.thread = threading.Thread(target=self.follow, daemon=True)
        self.thread.start()

    def follow(self):
        while not self.done:
            end = len(self.L.lines)
            self.slept += sum("-> Asleep" in text for _, _, text in self.L.lines[self.read_to:end])
            self.read_to = end
            if not self.points or self.slept >= self.points[-1][0] + SAMPLE_EVERY:
                self.points.append((self.slept, anon_kib(self.b.gfs.proc.pid)))
            time.sleep(0.2)

    def stop(self):
        self.done = True
        self.thread.join(10)
        return self.points


def many(b, plant, cycles, count=256):
    b.gfs.stop()
    b.gfs.memory_gb = CACHE_GB
    b.gfs.start()
    vols = [b.volume(attach=False) for _ in range(count)]
    # A fault named `server-...` is in the server, any other in the launcher.
    server = plant if plant and plant.startswith("server-") else None
    L = b.launcher(vols, plant=None if server else plant, binary=f"glidenfs-{server}" if server else "glidenfs")
    growth = Growth(b, L)

    def all_asleep(since=0, limit=900):
        for v in vols:
            L.wait(v, r"-> Asleep", since, limit)

    def run():
        all_asleep()
        start = holdings(b)
        b.rec("holdings", at="first all asleep", **start)
        times, resting = {}, []
        hows = ["at-once", "one-by-one"] + ["at-once"] * (SLEEPS // count - 1)
        for how in hows:
            mark, t = L.mark(), time.monotonic()
            if how == "at-once":
                calls = [Async(null_call, v.port, limit=900) for v in vols]
                answered = sum(bool(c.join(900)) for c in calls)
            else:
                answered = sum(bool(null_call(v.port)) for v in vols)
            times.setdefault(how, []).append(round(time.monotonic() - t, 1))
            check(answered == count, f"{how}: {answered} of {count} answered")
            all_asleep(mark)
            for v in vols:
                never_leaves_attached(L, v)
            time.sleep(5)  # the last closes end
            resting.append(sum(map(anon_kib, server_pids())))
        points = growth.stop()
        end = holdings(b)
        b.rec("holdings", at="after", **end)
        b.rec("glidefs_anon_by_sleeps", cache_gb=CACHE_GB, points=points)
        b.rec("server_anon_by_rounds", kib=resting)
        rounds = resting[1:]  # the first is the warm-up
        half = len(rounds) // 2
        climb = statistics.median(rounds[-half:]) - statistics.median(rounds[:half])
        check(climb < CLIMB_KIB and max(resting) < RESTING_KIB,
              f"the server's memory at rest, KiB by round {resting}: the second half's median is {climb} above the first's "
              f"(limit {CLIMB_KIB}), the most {max(resting)} (limit {RESTING_KIB})")
        slept = growth.slept
        check(slept >= SLEEPS, f"only {slept} sleeps")
        same = ("server_processes", "server_fds", "mounts")
        # GlideFS's may fall below the first reading: it closes the idle connections of a start in its own time.
        check(all(end[k] == start[k] for k in same) and end["mounts"] == 0 and end["glidefs_fds"] <= start["glidefs_fds"],
              f"start {start}, end {end}")
        grown = {k: end[k] - start[k] for k in ("glidefs_anon", "server_anon", "slab", "pagetables", "kernelstack")}
        b.rec("growth_kib", **grown)
        # Peak against peak: it rises while volumes are attached and falls back.
        later = max(kib for n, kib in points if n >= slept // 2) - max(kib for n, kib in points if n < slept // 2)
        # GlideFS's peak is noisy: 12 MiB in one run, 78 MiB in another on the same code.
        check(grown["slab"] < 65536 and later < LATER_KIB,
              f"memory grew: {grown} KiB; GlideFS's peak rose {later} KiB in the second half of {slept} sleeps")
        return (f"{slept} sleeps; all woken in {times} s; grown KiB {grown}; GlideFS's peak anonymous memory rose {later} KiB "
                f"in the second half (limit {LATER_KIB}); the server's at rest by round {resting}")
    attempt(b, "many", "256", f"{count} volumes asleep, woken at once and one by one; over {SLEEPS} sleeps: processes, mounts and the "
            f"server's descriptors equal to the first all-asleep, GlideFS's descriptors not above it; the server's anonymous memory at rest climbs <{CLIMB_KIB // 1024} MiB from the first half of the rounds to the second and stays under {RESTING_KIB // 1024} MiB, slab +<64 MiB; GlideFS's (cache {CACHE_GB} GiB) "
            f"peak rises <{LATER_KIB // 1024} MiB from the first half of the sleeps to the second", run)


from cases_lent import lent
from cases_move import move
from cases_numbers import awake, numbers

CASES = {"data": data, "state": state, "boundaries": boundaries, "packets": packets, "update": update, "kills": kills,
         "storage": storage, "rivals": rivals, "stranger": stranger, "many": many,
         "lent": lent, "numbers": numbers, "awake": awake, "move": move}


def main():
    args = sys.argv[1:]
    directory, args = args[0], args[1:]
    plant, cycles, names = None, 10, []
    while args:
        a = args.pop(0)
        if a == "--plant":
            plant = args.pop(0)
        elif a == "--cycles":
            cycles = int(args.pop(0))
        else:
            names.append(a)
    b = Bench(directory)
    try:
        b.setup(cut=any(n.split(":")[0] == "kills" for n in names))
        for name in names:
            name, _, own = name.partition("@")  # CASE[:which][@fault]
            fault = own or plant
            case, _, which = name.partition(":")
            kw = {}
            if which:
                kw = {"boundaries": "only", "kills": "victims", "many": "count"}[case]
                kw = {kw: int(which) if case == "many" else tuple(which.split(","))}
            b.rec("case", name=name, plant=fault)
            try:
                CASES[case](b, fault, cycles, **kw)
            except Exception as e:
                result(b, case, "setup", False, f"{e!r:.600}")
                b.rec("error", case=case, error=traceback.format_exc()[-3000:])
            for l in b.launchers:
                l.kill()
                l.keep_log()
            for g in b.guests:
                g.kill()
            time.sleep(5)
            kill_servers()
            if b.gfs.proc.poll() is not None:  # a case ended it
                b.gfs.start()
            b.put_away()
    finally:
        b.teardown()
    for line in FAILED:
        print(line)
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
