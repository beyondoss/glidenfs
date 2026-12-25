"""12: a planned move. The volume sleeps on one server and wakes on another: two launchers in two network namespaces,
each with its own GlideFS, state and server; the service address moves between them. The second is given the volume's
name (with the control plane's facts of its disk: pool, incarnation, a newer placement generation) and, if the first
could say it, the token. Nothing in the server or the core is for this."""
import os, subprocess, time
from bench import CG2, HOST, GlideFS, Mount, attempt, check, read, serving, sh, wait_for


def namespace(name, address):
    link = f"v{name}"
    sh("ip", "netns", "add", name)
    sh("ip", "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", name)
    sh("ip", "link", "set", link, "master", "br0", "up")
    sh("ip", "-n", name, "addr", "add", f"{address}/16", "dev", "eth0")
    for dev in ("lo", "eth0"):
        sh("ip", "-n", name, "link", "set", dev, "up")
    # An address kept on lo (the server that was left) is not answered for on the wire.
    inside(name, "sysctl", "-qw", "net.ipv4.conf.all.arp_ignore=1")


def inside(name, *a, **kw):
    return sh("nsenter", f"--net=/run/netns/{name}", *a, **kw)


def give(service, to):
    sh("ip", "-n", to, "addr", "add", f"{service}/16", "dev", "eth0")
    inside(to, "arping", "-q", "-c", "3", "-U", "-I", "eth0", service)


def take(service, old, new):
    """Off the old server's wire (it keeps it to itself, so that it can still be asked), onto the new one's."""
    sh("ip", "-n", old, "addr", "del", f"{service}/16", "dev", "eth0")
    sh("ip", "-n", old, "addr", "add", f"{service}/32", "dev", "lo")
    # Moving an address moves the traffic: a client that still has the old link address is not heard there.
    inside(old, "iptables", "-I", "INPUT", "-i", "eth0", "-d", service, "-j", "DROP")
    give(service, new)


HOLDER = """
os.chdir('/mnt/s')
def opened(n, flags=os.O_RDWR | os.O_CREAT):
    return os.open(n, flags, 0o644)
held, second, gone = opened('held'), opened('second'), opened('gone')
fcntl.flock(held, fcntl.LOCK_EX)
fcntl.lockf(second, fcntl.LOCK_EX, 10, 0)
for fd in (held, second):
    os.pwrite(fd, b'before', 0); os.fsync(fd)
os.pwrite(gone, b'unlinked but open', 0); os.fsync(gone); os.unlink('gone')
data = os.urandom(1 << 20)
f = open('acked', 'wb'); f.write(data); f.flush(); os.fsync(f.fileno()); f.close()
"""
STILL = """
r = []
for fd in (held, second):
    r.append(os.pread(fd, 6, 0)); os.pwrite(fd, b'after!', 0); os.fsync(fd)
r.append(os.pread(gone, 100, 0))
open('/proc/sys/vm/drop_caches', 'w').write('3')
out = (r, open('/mnt/s/acked', 'rb').read() == data)
"""


def still(b, v):
    reads, data = v.guest.run(STILL, limit=400)
    check(reads == [b"before", b"before", b"unlinked but open"] and data, f"reads {reads}, fsynced file equal: {data}")
    m = Mount(b, v, "rival")
    rival = (m.try_lock("held"), m.try_lock("second", "lockf"))
    m.umount()
    check(rival == ("refused", "refused"), f"a second client's locks: {rival}")


def asks(service, v, limit):
    """A call made to the old server, from inside its namespace: whether it was answered."""
    code = f"import sys; sys.path.insert(0, {os.path.dirname(os.path.abspath(__file__))!r}); from bench import null_call; " \
           f"sys.exit(0 if null_call({v.port}, server={service!r}, limit={limit}) else 3)"
    return subprocess.run(["nsenter", f"--net=/run/netns/{v.old}", "python3", "-I", "-c", code]).returncode == 0


def move(b, plant, cycles):
    other = GlideFS(b, "-b", 9114)
    other.start()
    b.others.append(other)
    where = dict(api=other.url, cgroup=CG2, suffix="-b")

    def pair(n, v):
        v.old, v.new, v.server = f"old{n}", f"new{n}", f"10.50.6.{n}"
        namespace(v.old, f"10.50.5.{2 * n + 1}")
        namespace(v.new, f"10.50.5.{2 * n + 2}")
        give(v.server, v.old)

    def start_old(v):
        a = b.launcher([v], plant=plant, address=v.server, netns=v.old)
        serving(b, a, [v])
        b.boot([v], a)
        v.guest.run(HOLDER)
        mark = a.mark()
        v.guest.pause()
        a.wait(v, r"-> Asleep", mark)
        check(not v.attached(), "asleep with a disk")
        return a

    v = b.volume(guest=True)
    pair(1, v)

    def with_token():
        a = start_old(v)
        token = a.kept(v)
        check(token and token != "-", f"the first server keeps {token!r}")
        take(v.server, v.old, v.new)
        v.generation = 2
        new = b.launcher([v], plant=plant, address=v.server, netns=v.new, tokens={v.name: token}, **where)
        new.wait(v, r"recover attached=false token=true Asleep", 0, 30)
        before = a.mark()
        v.guest.resume()
        still(b, v)
        check(new.seen(v, r"-> Starting \{ token: Some"), "the second server did not use the token")
        check(a.seen(v, r"Called", before) is None, "the first server was asked")

        # The first server is wrongly asked, while the second serves and again while it sleeps.
        def refused(when):
            mark = a.mark()
            check(not asks(v.server, v, 40), f"the first server answered ({when})")
            a.wait(v, r"disk attach=true failed", mark, 60)
            check(a.seen(v, r"added", mark) is None, "the first server added the export")
            check(v.name not in b.gfs.exports(), f"both have the disk ({when})")
            return a.seen(v, r"disk attach=true failed", mark)[1]
        why = refused("serving")
        check(v.guest.run("os.pwrite(held, b'still!', 0); os.fsync(held); out = os.pread(held, 6, 0)") == b"still!", "the holder lost its file")
        mark = new.mark()
        v.guest.pause()
        new.wait(v, r"-> Asleep", mark)
        refused("asleep")
        v.guest.resume()
        check(v.guest.run("out = os.pread(held, 6, 0)") == b"still!", "not served after the wrong ask")
        a.kill()
        new.kill()
        return f"the first server's attach is refused: {why[-200:]}"
    attempt(b, "move", "with-token", "asleep on one server, awake on another with an empty GlideFS cache and only token and name: locks, "
            "opens, unlinked file and fsynced file as before, a second client refused; the first server, asked anyway, cannot attach", with_token)

    w = b.volume(guest=True)
    pair(2, w)

    def dead():
        a = start_old(w)
        a.kill()
        b.gfs.kill()  # the machine is gone: its server, its GlideFS and all it cached
        sh("ip", "-n", w.old, "link", "set", "eth0", "down")
        take(w.server, w.old, w.new)
        w.generation = 2
        new = b.launcher([w], plant=plant, address=w.server, netns=w.new, **where)
        new.wait(w, r"recover attached=false token=false", 0, 30)
        new.wait(w, r"-> Awake", 0, 200)
        started = time.monotonic()
        w.guest.resume()
        still(b, w)
        check(new.seen(w, r"-> Starting \{ token: None"), "started with a token nobody gave")
        new.kill()
        return f"no token: served again after {time.monotonic() - started:.0f} s (grace)"
    attempt(b, "move", "old-dead", "the old server is gone with its GlideFS cache, no token: locks reclaimed in grace, every fsynced byte "
            "there, a second client refused", dead)
