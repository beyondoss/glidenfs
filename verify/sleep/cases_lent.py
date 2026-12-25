"""7: lent folders. The holder is this repository's own client (br_mount, FUSE) in a paused guest; the server lends.
Each variant runs against a volume that sleeps and against a control served throughout, paused as long: sleeping
must change nothing."""
import os, re, signal, time
from bench import CG, HOST, Fail, Mount, attempt, check, cgroup_pids, cmdline, serving, wait_for

HOLDER = """
import subprocess
os.makedirs('/mnt/o', exist_ok=True); os.makedirs('/run/ring', exist_ok=True)
mounted = subprocess.Popen(['/br_mount', '/mnt/o', '/run/ring/r', '10.50.0.1:%d', 'v000'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open('/run/br.log', 'w'))
for _ in range(600):
    if os.path.ismount('/mnt/o'): break
    time.sleep(0.05)
os.makedirs('/mnt/o/d', exist_ok=True); os.chmod('/mnt/o/d', 0o777)
def put(name, data, sync=False):
    fd = os.open('/mnt/o/d/' + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644); os.write(fd, data)
    if sync: os.fsync(fd)
    os.close(fd)
def synced(name):
    try:
        fd = os.open('/mnt/o/d/' + name, os.O_RDONLY); os.fsync(fd); os.close(fd); return 'ok'
    except OSError as e:
        return errno.errorcode[e.errno]
out = os.path.ismount('/mnt/o')
"""
NAMES = ["u%d" % i for i in range(20)]


def export_pids(v):
    return [p for p in cgroup_pids(f"{CG}/export-{v.base}") if b"--open" not in cmdline(p)]


def stopped(v, on):
    for pid in export_pids(v):
        os.kill(pid, signal.SIGSTOP if on else signal.SIGCONT)


def alone(g, v):
    """Whether the folder is lent: a file is made while the server cannot answer."""
    stopped(v, True)
    g.send("t = threading.Thread(target=lambda: put('probe', b'p'), daemon=True); t.start(); t.join(2); out = not t.is_alive()")
    held = g.receive(20)
    stopped(v, False)
    if not held:
        g.run("t.join(60)")
    return held


def borrow(g, v):
    def lent():
        g.run("put('warm', b'w', True)")
        return alone(g, v)
    wait_for(lent, 200, "the folder was never lent", every=1)


def holds(log):
    """The grant the holder's client says it still has: the last one lent and not asked back since, or None."""
    held = None
    for number, back in re.findall(r"lent: grant (\d+)( is asked back)?$", log, re.M):
        held = number if not back else None if number == held else held
    return held


def borrowed_again(g):
    """After the wake the folder is lent again, or refused and plain NFS. A synced write works either way. The client is
    asked for its own word: stopping the server to see would end the connection the grant is lent over."""
    def again():
        g.run("put('again', b'a', True)")
        return holds(g.run("out = open('/run/br.log').read()"))
    try:
        wait_for(again, 90, "lent again", every=5)  # past the server's cool-off and the client's own wait
        grant = "lent again"
    except Fail:
        grant = "plain NFS"
    g.run("put('mine', b'm', True)")
    return grant


def lent(b, plant, cycles):
    variants = [(unsent, first, sleeps) for unsent in (False, True) for first in ("holder", "rival") for sleeps in (True, False)]
    vols = {k: b.volume(guest=True) for k in variants}
    L = b.launcher(list(vols.values()), plant=plant, flags=("--recovery", "--attested", "--owners"))
    serving(b, L, vols.values())
    b.boot(list(vols.values()), L)
    outcomes, held = {}, set()  # a variant whose setup failed is red once, not awaited
    for (unsent, first, sleeps), v in vols.items():
        v.guest.run(HOLDER % v.port)
        if not sleeps:
            L.gate("stop", v)
    for key, v in vols.items():
        unsent, first, sleeps = key

        def hold(key=key, v=v, unsent=unsent):
            g = v.guest
            borrow(g, v)
            if unsent:
                stopped(v, True)
                g.send(f"for n in {NAMES!r}: put(n, n.encode())")
                g.receive(30)
                g.pause()
                stopped(v, False)
            else:
                g.run(f"for n in {NAMES!r}: put(n, n.encode(), True)")
                g.pause()
            held.add(key)
        attempt(b, "lent", "borrowed-%s-%s-%s" % ("unsent" if unsent else "sent", first, "sleep" if sleeps else "awake"),
                "the holder was lent the folder and %s" % ("wrote without the server" if unsent else "sent everything"), hold)
    mark = L.mark()
    for key, v in vols.items():
        if key in held and key[2]:
            L.wait_phase(v, "Asleep", 600)
    time.sleep(100)  # past the lease, on every volume, slept or not
    for key, v in vols.items():
        if key not in held:
            continue
        unsent, first, sleeps = key
        name = "%s-%s-%s" % ("unsent" if unsent else "sent", first, "sleep" if sleeps else "awake")

        def back(v=v, unsent=unsent, first=first):
            g = v.guest
            rival = None

            def look():
                m = Mount(b, v, "rival", "soft,timeo=1200,retrans=3")
                seen = sorted(n for n in os.listdir(f"{m.path}/d") if n.startswith("u"))
                for n in seen:
                    with open(f"{m.path}/d/{n}", "rb") as f:
                        check(f.read() in (n.encode(), b""), f"{n} holds other bytes")
                m.umount()
                return seen
            if first == "rival":
                rival = look()
            g.resume()
            said = g.run(f"put('after', b'after'); out = (synced('after'), sorted(n for n in os.listdir('/mnt/o/d') if n.startswith('u')))", limit=300)
            if rival is None:
                time.sleep(5)
                rival = look()
            fsync, holder = said
            missing = [n for n in NAMES if n not in rival]
            if not unsent:
                check(not missing and len(holder) == 20, f"sent changes lost: {missing}, holder {len(holder)}")
            elif missing:
                # Never synced, so it may be lost, but only with the holder told.
                lost = g.run("out = open('/run/br.log').read()[-3000:]")
                check("LOST" in lost or "lost" in lost or fsync != "ok", f"lost without a word: {missing}; fsync {fsync}; log {lost[-500:]!r}")
            grant = borrowed_again(g)
            m = Mount(b, v, "last", "soft,timeo=1200,retrans=3")
            made = os.listdir(f"{m.path}/d")
            m.umount()
            b.rec("holder_log", name=str((unsent, first, key_sleeps)), log=g.run("out = open('/run/br.log').read()[-3000:]"))
            check("again" in made and "mine" in made, f"{grant}, but a rival does not see what was synced after: {sorted(made)}")
            outcomes[(unsent, first, key_sleeps)] = (len(missing), fsync, grant)
            return f"rival sees {len(rival)}/20, holder fsync {fsync}, then {grant}"
        key_sleeps = sleeps
        attempt(b, "lent", name, "nothing that was sent is lost; unsent changes are applied, or lost with the holder told", back)

    def same():
        both = {o[:2] for o in outcomes if o[:2] + (not o[2],) in outcomes}  # a variant not set up is already red
        differ = {k: (outcomes[k + (True,)], outcomes[k + (False,)]) for k in both if outcomes[k + (True,)] != outcomes[k + (False,)]}
        check(outcomes and not differ, f"asleep and awake differ: {differ}")
        return str(outcomes)
    attempt(b, "lent", "sleep-changes-nothing", "each variant ends the same whether the volume slept or not", same)
    L.open_all()
