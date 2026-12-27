#!/usr/bin/env python3
"""A volume its clients filled, through a real Linux NFSv4.1 mount: the server
still starts, old clients reclaim, a new client gets in, a delete makes room
for a write and a clean stop is clean; no client can use what the server keeps.

    full.py blocks|inodes [--nfsd|--owner]

Root, throwaway machine, glidenfs and glidenfs-prepare in /usr/local/bin.
`blocks` leaves no free block, `inodes` no free inode. With `--nfsd` the same
volume is served by Linux nfsd and only the calls on a full volume run, to
compare their answers (lines that begin `CALL`). With `--owner` the server
serves the ownership program and a scripted holder has a folder lent when the
volume fills: what it has goes on working, over a restart too, with no new
block, inode or name for the server's own files, and no new owner gets in."""
import errno, fcntl, json, os, re, signal, socket, subprocess, sys, time

import holder
import killlib
import nfs
from killlib import USER, Lines, ip, processes, sh

mode, served_by_nfsd, owned = sys.argv[1], "--nfsd" in sys.argv, "--owner" in sys.argv
room = sys.argv[sys.argv.index("--room") + 1] if "--room" in sys.argv else None
owned = owned or room is not None
assert mode in ("blocks", "inodes")
killlib.TOKEN = re.compile(r"(?!)()")  # this check reads the token a clean stop says
ROOT, IMG, MNT, PORT, BASE = f"/srv/full/{mode}", f"/srv/full-{mode}.img", "/mnt/full", 20491, 268435456
SHARE_DENIED, CLIENT = 10015, 1000
failed = False


def check(name, ok, why=""):
    global failed
    failed = failed or not ok
    print(f"{'PASS' if ok else 'FAIL'} full-{mode}-{name}" + ("" if ok else f": {why}"), flush=True)
    return ok


def stop_here(name, why):
    check(name, False, why)
    for pid, _ in processes():
        os.kill(int(pid), signal.SIGKILL)
    # A hard mount of a dead server would hold this script at exit: fail its calls.
    for line in open("/proc/self/mountinfo"):
        words = line.split()
        if words[4] == MNT:
            sh(f"echo 1 >/sys/fs/nfs/{words[2]}/shutdown")
    sh(f"umount -f -l {MNT}")
    try:
        print(open("/tmp/full.err").read()[-3000:])
    except OSError:
        pass
    sys.exit(1)


def must(command):
    done = sh(command)
    assert done.returncode == 0, (command, done.stderr)


def volume():
    sh(f"umount -f -l {MNT}; umount -l {ROOT}; rm -rf {ROOT} {IMG} /var/lib/glidenfs")
    size, inodes = ("256M", "") if mode == "blocks" else ("64M", "-N 2048")
    if owned:  # a grant sets 200 MiB and 20,000 inodes aside
        size, inodes = "768M", "" if mode == "blocks" else "-N 40000"
    if room:  # one client's grants keep at most half of what is free: a whole share for each
        size, inodes = "2G" if room == "two" else "1G", "-N 60000"
    must(f"mkdir -p {ROOT} {MNT} && chmod 755 /srv /srv/full && truncate -s {size} {IMG} && mkfs.ext4 -q -F {inodes} {IMG}"
         f" && mount -o loop {IMG} {ROOT} && rmdir {ROOT}/lost+found && mkdir {ROOT}/v000 {ROOT}/private"
         f" && chmod 700 {ROOT} {ROOT}/private && chmod 755 {ROOT}/v000"
         f" && head -c 32 /dev/urandom >{ROOT}/private/.glidenfs-key && printf GNFSNEW1 >{ROOT}/private/.glidenfs-epoch"
         f" && chmod 600 {ROOT}/private/.glidenfs-key {ROOT}/private/.glidenfs-epoch && chown -R 4294967294:4294967294 {ROOT}/private")


def free():
    s = os.statvfs(ROOT)
    return f"bfree={s.f_bfree} bavail={s.f_bavail} ffree={s.f_ffree}"


def as_user(uid, work):
    """`work()` in a child as `uid`, and what it returns."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.setgroups([])
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            out = ["ok", work()]
        except OSError as e:
            out = [errno.errorcode.get(e.errno, str(e.errno)), None]
        os.write(w, json.dumps(out).encode())
        os._exit(0)
    os.close(w)
    said = b""
    while part := os.read(r, 65536):
        said += part
    os.close(r)
    os.waitpid(pid, 0)
    return json.loads(said)


def put(path, size, flags=os.O_CREAT | os.O_EXCL):
    fd = os.open(path, os.O_WRONLY | os.O_SYNC | flags, 0o644)
    try:
        assert os.write(fd, b"p" * size) == size
    finally:
        os.close(fd)


def fill():
    """Until the volume has nothing left to give: no block, or no inode."""
    made = 0
    if mode == "inodes":
        while True:
            try:
                os.close(os.open(f"{MNT}/work/i{made:05}-{time.time_ns()}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
                made += 1
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
                return made
    fd = os.open(f"{MNT}/work/fill-{time.time_ns()}", os.O_WRONLY | os.O_CREAT | os.O_SYNC, 0o644)
    for size in (1 << 20, 4096):
        while True:
            try:
                n = os.write(fd, b"f" * size)
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
                break
            made += n
    try:
        os.close(fd)
    except OSError as e:
        if e.errno != errno.ENOSPC:
            raise
    return made


MiB = 1 << 20
CHUNK = MiB // 2
LEASE = 90
USERS = nfs.cred(CLIENT, CLIENT)


class Filled:
    """A holder of `work/lent` on a volume that its clients then fill, through
    NFS only unless a case says otherwise."""

    def __init__(self):
        must(f"mkdir -p {ROOT}/v000/work/lent {ROOT}/v000/work/two {ROOT}/v000/filler && chmod 777 {ROOT}/v000/work {ROOT}/v000/work/lent {ROOT}/v000/work/two {ROOT}/v000/filler")
        self.ours, self.server, _ = start()  # closing `ours` stops the server
        self.a = holder.Holder(PORT, bytes(range(16)), b"room-a")
        assert patiently(self.a.hello)[0] == "unknown"
        self.b = newcomer("room-b")
        # What a plain client has open in `work` keeps every grant below it.
        must(f"echo in-use >{ROOT}/v000/work/in-use")
        assert open_as(self.b, "in-use", 1, 0) == nfs.OK
        lent = handle_of(self.a, "work/lent")
        self.folder, self.grant = holder.held(lent), patiently(lambda: self.a.grant(lent))
        if self.grant is None:
            stop_here("grant", "a grant on an empty volume was refused")
        self.seq, self.numbers = 0, 0
        self.grants, self.promise = [self.grant], None

    def give_back(self):
        """What the holder does when asked back: it logs what its grants let it
        answer alone, from the room kept for that, and gives them back."""
        promise, self.promise = self.promise, None
        promise()
        for grant in self.grants:
            patiently(lambda: self.a.release(grant))

    def number(self):
        self.numbers += 1
        return self.numbers

    def plain(self, client, ops):
        """One COMPOUND of `client`, past a busy server: status and reader."""
        until = time.time() + 30
        while True:
            st, r = client.call(USERS, ops)
            if st not in (holder.DELAY, holder.GRACE) or time.time() > until:
                return st, r
            if st == holder.DELAY and self.promise and self.a.asked_back():
                self.give_back()
                until = time.time() + 30
            time.sleep(0.05)

    def new_file(self, client, name):
        opening = nfs.opening(name, 3, create=0, clientid=client.clientid)
        return self.plain(client, nfs.walk("work") + [opening])[0]

    def fill_blocks(self, client, name):
        """Plain writes until NFS4ERR_NOSPC: the bytes written."""
        st = self.new_file(client, name)
        assert st == nfs.OK, f"OPEN {st}"
        fh, written = handle_of(client, f"work/{name}"), 0
        for size in (CHUNK, 4096):
            while (st := self.plain(client, [nfs.putfh(fh), nfs.write(nfs.ANON, b"f" * size, written)])[0]) == nfs.OK:
                written += size
            assert st == errno.ENOSPC, f"WRITE {st}"
        return written

    def fill_inodes(self, client):
        """Plain symlinks until NFS4ERR_NOSPC: how many were made."""
        made = 0
        while (st := self.plain(client, nfs.walk("work") + [nfs.symlink(f"own{made}", "in-use")])[0]) == nfs.OK:
            made += 1
        assert st == errno.ENOSPC, f"CREATE {st}"
        return made

    def log(self, change, grant=None):
        """The next change of the log. False: postponed for 5 s, or refused."""
        until = time.time() + 5
        while True:
            try:
                what, made = self.a.apply(grant or self.grant, self.seq + 1, change)
                assert what == "taken", what
                self.seq += 1
                return made
            except holder.Refused as e:
                if e.status != holder.DELAY or time.time() > until:
                    self.said = str(e)
                    return False
                time.sleep(0.02)

    def made(self, kind, folder=None, grant=None):
        number = self.number()
        change = holder.create(folder or self.folder, b"n%d" % number, number, kind, 0o777, CLIENT)
        made = self.log(change, grant)
        return holder.held(made[number]) if made is not False else False

    def data(self, blocks, folder=None, grant=None):
        """Aligned writes of `blocks` blocks into new files: how many blocks
        the server took."""
        done = 0
        while done < blocks:
            file = self.made("file", folder, grant)
            if file is False:
                break
            for offset in range(0, 64 * MiB, CHUNK):
                size = min(CHUNK, (blocks - done) * 4096)
                if size == 0:
                    break
                if self.log(holder.write(file, offset, b"d" * size), grant) is False:
                    return done
                done += size // 4096
        return done


def said(name, taken, of, extra=""):
    s = os.statvfs(ROOT)
    check(name, taken >= of, f"{taken} of {of} taken, then {extra}; bavail={s.f_bavail} ffree={s.f_ffree}")
    print(f"ROOM {mode} {name}: {taken} of {of}, bavail={s.f_bavail} bfree={s.f_bfree} ffree={s.f_ffree}", flush=True)


def filled_behind_the_back(v):
    """Only a writer on the server's own disk leaves a logged change no room.
    Somebody who keeps asking goes on within two leases all the same, and the
    owner is told off by name."""
    file = v.made("file")
    assert file, v.said
    filler = os.open(f"{ROOT}/v000/filler", os.O_DIRECTORY)
    print(f"ROOM filled behind the back: {as_user(CLIENT, lambda: fill_disk(filler))} {free()}", flush=True)
    os.close(filler)
    stuck = holder.write(file, 0, b"d" * CHUNK)
    check("outside-postponed", v.log(stuck) is False, "the write was taken")
    remove = nfs.walk("work/lent") + [nfs.remove("n1")]
    began, again, served = time.time(), 0, None
    while time.time() - began < 2 * LEASE + 60:
        if v.b.call(USERS, remove)[0] == nfs.OK:
            served = time.time() - began
            break
        if time.time() > again:
            # The holder lives: it renews its lease and sends the change again.
            v.a.call(nfs.ROOT, [])
            try:
                v.a.apply(v.grant, v.seq + 1, stuck)
            except holder.Refused as e:
                v.said = str(e)
            again = time.time() + 5
        time.sleep(1)
    check("outside-rm-goes-on", served is not None and served <= 2 * LEASE + 15, f"served after {served}")
    lines = [line.rstrip() for line in open("/tmp/full.err") if "overdue" in line]
    check("outside-said", any("errno 28" in line for line in lines), f"{lines}")
    print(f"ROOM rm served after {served and round(served)} s; holder told: {v.said}", flush=True)
    for line in lines:
        print("  server:", line[:300])


def with_room(case):
    """What a grant lets its holder answer alone is what the server then takes,
    however its clients filled the volume."""
    blocks, entries = 200 * MiB // 4096, 20_000
    v = Filled()
    v.said = "nothing"
    def own_files():
        taken = next((n for n in range(entries) if v.made("file") is False), entries)
        said("own-files", taken, entries, v.said)

    def folders():
        taken = next((n for n in range(entries - 500) if v.made("dir") is False), entries - 500)
        said("folders", taken, entries - 500, v.said)
        said("folders-then-data", v.data(blocks), blocks, v.said)

    # The server asks every grant back once only what is kept for them is in a
    # plain request's way: the holder's promise is checked then, and the plain
    # writer goes on to NFS4ERR_NOSPC.
    if case == "own" and mode == "inodes":
        v.promise = own_files
        print(f"ROOM a made {v.fill_inodes(v.a)} files", flush=True)
    elif case == "own":
        v.promise = lambda: said("own-inside", v.data(blocks), blocks, v.said)
        print(f"ROOM a wrote {v.fill_blocks(v.a, 'big') // MiB} MiB outside its folder", flush=True)
        # Its own delete, on the volume it filled, is served at once.
        before = time.time()
        st, _ = v.plain(v.a, nfs.walk("work") + [nfs.remove("big")])
        check("own-remove", st == nfs.OK and time.time() - before < 2, f"{st} after {time.time() - before:.1f}s")
    elif case == "other":
        v.promise = lambda: said("other-data", v.data(blocks), blocks, v.said)
        print(f"ROOM b wrote {v.fill_blocks(v.b, 'big') // MiB} MiB", flush=True)
    elif case == "folders":
        v.promise = folders
        print(f"ROOM b wrote {v.fill_blocks(v.b, 'big') // MiB} MiB", flush=True)
    elif case == "two":
        two = handle_of(v.a, "work/two")
        second = patiently(lambda: v.a.grant(two))
        assert second is not None, "no second grant"
        v.grants.append(second)

        def both():
            said("two-first", v.data(blocks), blocks, v.said)
            said("two-second", v.data(blocks, holder.held(two), second), blocks, v.said)

        v.promise = both
        print(f"ROOM b wrote {v.fill_blocks(v.b, 'big') // MiB} MiB", flush=True)
    elif case == "outside":
        filled_behind_the_back(v)
    else:
        sys.exit(f"no case {case}")
    check("asked-back", v.promise is None, "the volume was filled and no grant was asked back")
    for pid, _ in processes():
        os.kill(int(pid), signal.SIGKILL)
    v.server.wait(30)
    sh(f"umount -l {ROOT}")
    for line in open("/tmp/full.err"):
        if "postponed" in line or "overdue" in line or "ended" in line:
            print("  server:", line.rstrip()[:200])
            break
    print(f"{'FAIL' if failed else 'PASS'} full-{mode}-room-{case}", flush=True)
    sys.exit(1 if failed else 0)


def calls():
    """What each call answers on the full volume, and whether a delete makes room."""
    w = f"{MNT}/work"
    some = next((n for n in sorted(os.listdir(w)) if n.startswith("i0")), None)
    table = [
        ("stat", lambda: os.stat(f"{w}/victim").st_size > 0),
        ("readdir", lambda: len(os.listdir(w)) > 0),
        ("read", lambda: len(open(f"{w}/victim", "rb").read(64)) == 64),
        ("statvfs", lambda: os.statvfs(w).f_bavail if mode == "blocks" else os.statvfs(w).f_ffree),
        ("create", lambda: os.close(os.open(f"{w}/new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))),
        ("mkdir", lambda: os.mkdir(f"{w}/newdir")),
        ("write-new", lambda: put(f"{w}/small", 4096, os.O_CREAT)),
        ("overwrite", lambda: put(f"{w}/victim", 4096, 0)),
        ("rename", lambda: os.rename(f"{w}/victim", f"{w}/victim2")),
        ("chmod", lambda: os.chmod(f"{w}/victim2", 0o600)),
    ]
    for name, call in table:
        try:
            said = call()
        except OSError as e:
            said = errno.errorcode[e.errno]
        print(f"CALL {mode} {name}: {said if said is not None else 'ok'}", flush=True)
    # A delete makes room. The server may take a moment to let the file go.
    gone = f"{w}/victim2" if mode == "blocks" else f"{w}/{some}"
    try:
        os.unlink(gone)
        print(f"CALL {mode} unlink: ok", flush=True)
    except OSError as e:
        print(f"CALL {mode} unlink: {errno.errorcode[e.errno]}", flush=True)
        return False
    started, last = time.time(), None
    while time.time() - started < 30:
        try:
            put(f"{w}/after-{time.time_ns()}", 256 << 10 if mode == "blocks" else 0)
            print(f"CALL {mode} write-after-unlink: ok in {time.time() - started:.1f}s", flush=True)
            return True
        except OSError as e:
            last = errno.errorcode[e.errno]
            time.sleep(0.5)
    print(f"CALL {mode} write-after-unlink: {last}", flush=True)
    return False


def seed():
    os.mkdir(f"{MNT}/work")
    os.chmod(f"{MNT}/work", 0o777)


def mount(options):
    must(f"mount -t nfs4 -o {options},proto=tcp,sec=sys,hard {ip}:/v000 {MNT}")


volume()
if served_by_nfsd:
    must("systemctl start nfs-server")
    must(f"exportfs -i -o rw,no_subtree_check,no_root_squash,fsid=0 '*:{ROOT}'")
    # nfsd's pseudo root is the volume, so the tree is at /v000 there too.
    mount("vers=4.1")
    seed()
    assert as_user(CLIENT, lambda: put(f"{MNT}/work/victim", 1 << 20))[0] == "ok"
    # Not root: nfsd's root is the host's and would spend the reserve.
    print(f"nfsd filled by uid {CLIENT}: {as_user(CLIENT, fill)} volume {free()}", flush=True)
    as_user(CLIENT, calls)
    sh(f"umount -f -l {MNT}; exportfs -ua; umount -l {ROOT}")
    sys.exit(0)

os.makedirs("/sys/fs/cgroup/gnfs-full", exist_ok=True)
nfs.server[0] = ip
prepare = ["/usr/local/bin/glidenfs-prepare", "--user", f"{USER}:{USER}", "--cgroup", "/sys/fs/cgroup/gnfs-full"]
export = ["--export", ip, str(PORT), ROOT, ip, str(BASE)]
serve = prepare + export + ["--", "/usr/local/bin/glidenfs", "--launcher", "2", "--recovery", "--attested"]
if owned:
    serve.append("--owners")


def start():
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    p = subprocess.Popen(serve, stdin=theirs, stdout=subprocess.PIPE, stderr=open("/tmp/full.err", "a"), start_new_session=True)
    theirs.close()
    said = Lines(p.stdout)
    got = said.until(lambda l: l == "READY" or l.startswith("DOWN"), 90)
    if got != "READY":
        stop_here("start", f"the server said {got}")
    return ours, p, said


def newcomer(name):
    """A client the server has never seen. Waits out a grace period."""
    until = time.time() + 60
    while True:
        try:
            return nfs.Client(PORT, name=name.encode())
        except (OSError, AssertionError) as e:
            if time.time() > until:
                stop_here("new-client", f"{name}: {e!r}")
            time.sleep(0.5)


def open_as(client, name, access, deny):
    """OPEN of `work/name` by `client`, past a grace period: its status."""
    for _ in range(300):
        st, _ = client.call(nfs.ROOT, nfs.walk("work") + [nfs.opening(name, access, clientid=client.clientid, deny=deny)])
        if st != nfs.GRACE:
            break
        time.sleep(0.5)
    return st


def reclaimed(step, held):
    """After a restart: the old client's open is there again and its file takes a write."""
    client = newcomer(f"after-{step}-{os.getpid()}")
    try:
        os.pwrite(held, step.encode().ljust(64), 0)
        ok, why = os.pread(held, 64, 0).startswith(step.encode()), "read back other bytes"
    except OSError as e:
        ok, why = False, errno.errorcode[e.errno]
    check(f"{step}-old-client-writes", ok, why)
    st = open_as(client, "held", 1, 2)
    check(f"{step}-old-open-is-reclaimed", st == SHARE_DENIED, f"a deny-write open answered {st}")
    # Not `victim`: this client never closes, and what is open keeps its blocks.
    st = open_as(client, "other", 1, 0)
    check(f"{step}-new-client-opens", st == nfs.OK, f"OPEN answered {st}")


def kept_from_clients(step):
    """No client id, root included, can take what the server keeps."""
    before = os.statvfs(ROOT)
    for uid in (0, CLIENT, 65534):
        if mode == "blocks":
            got = as_user(uid, lambda: put(f"{MNT}/work/take-{uid}-{step}", 4096))[0]
        else:
            got = as_user(uid, lambda: os.close(os.open(f"{MNT}/work/take-{uid}-{step}", os.O_CREAT | os.O_EXCL | os.O_WRONLY)))[0]
        check(f"{step}-uid-{uid}-gets-nothing", got == "ENOSPC", f"{got}, volume {free()} was bavail={before.f_bavail}")


def patiently(call):
    """`call()`, past a grace period or a busy server."""
    until = time.time() + 120
    while True:
        try:
            return call()
        except holder.Refused as e:
            if e.status not in (holder.DELAY, holder.GRACE) or time.time() > until:
                raise
            time.sleep(0.5)


def handle_of(client, path):
    st, r = client.call(nfs.ROOT, nfs.walk(path) + [nfs.GETFH])
    assert st == nfs.OK, f"LOOKUP {path}: {st}"
    return r.opq()


def fill_disk(filler):
    """On the volume itself and not as root, so that nothing is left to anybody
    but the reserve: the server holds room back from its plain clients only."""
    made = 0
    try:
        if mode == "inodes":
            while True:
                os.close(os.open(str(made), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=filler))
                made += 1
        fd = os.open("all", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=filler)
        for size in (1 << 20, 4096):
            try:
                while True:
                    made += os.write(fd, b"f" * size)
                    os.fsync(fd)
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
    except OSError as e:
        if e.errno != errno.ENOSPC:
            raise
    return made


def with_an_owner():
    owner, data, new = bytes(range(16)), b"a" * 8192, b"b" * 4096
    must(f"mkdir -p {ROOT}/v000/work/lent {ROOT}/v000/work/second {ROOT}/v000/filler && echo in-use >{ROOT}/v000/work/in-use && chmod 777 {ROOT}/v000/work {ROOT}/v000/work/lent {ROOT}/v000/work/second {ROOT}/v000/filler")
    ours, server, said = start()
    client = holder.Holder(PORT, owner, b"full-holder")
    assert patiently(client.hello)[0] == "unknown"
    lent = handle_of(client, "work/lent")
    # A plain client with a file of `work` open keeps the grant at `lent`, not above it.
    plain = newcomer("full-plain")
    assert open_as(plain, "in-use", 1, 0) == nfs.OK
    second = handle_of(plain, "work/second")
    grant = patiently(lambda: client.grant(lent))
    if grant is None:
        stop_here("owner-grant", "a grant on an empty volume was refused")
    folder = holder.held(lent)
    what, made = patiently(lambda: client.apply(grant, 1, holder.create(folder, b"kept", 1, "file", 0o644, CLIENT)))
    assert what == "taken", what
    file = holder.held(made[1])
    patiently(lambda: client.apply(grant, 2, holder.write(file, 0, data)))
    patiently(lambda: client.sync(2))

    # Opened before the user is dropped: nobody else gets past the root's mode.
    filler = os.open(f"{ROOT}/v000/filler", os.O_DIRECTORY)
    print(f"filled: {as_user(CLIENT, lambda: fill_disk(filler))} volume {free()}", flush=True)
    os.close(filler)
    s = os.statvfs(ROOT)
    check("volume-is-full", (s.f_bavail * s.f_frsize < 8192 if mode == "blocks" else s.f_ffree == 0), free())
    changes = [(3, holder.write(file, 0, new)), (4, holder.rename(folder, b"kept", folder, b"moved"))]
    try:
        for seq, change in changes:
            patiently(lambda: client.apply(grant, seq, change))
        patiently(lambda: client.sync(3))
        check("owner-goes-on", True)
    except (holder.Refused, AssertionError) as e:
        check("owner-goes-on", False, repr(e))

    # The launcher's end says nothing of the export process under it: wait for
    # every one of them, or a restarted server's welcome could be the old one's.
    def exports():
        return {pid for pid, c in processes() if b"export-child" in c}

    before = exports()
    old_server = {pid for pid, _ in processes()}
    for pid in old_server:
        os.kill(int(pid), signal.SIGKILL)
    server.wait(30)
    until = time.time() + 30
    while (left := old_server & {pid for pid, _ in processes()}) and time.time() < until:
        time.sleep(0.05)
    check("owner-server-stopped", bool(before) and not left, f"export {before}, still running {left}")
    ours, server, said = start()
    after = exports()
    check("owner-server-new", bool(after) and not before & after, f"export before {before}, after {after}")
    print(f"export process before the restart {sorted(before)}, after {sorted(after)}", flush=True)
    client = holder.Holder(PORT, owner, b"full-holder")
    try:
        kind, applied = patiently(client.hello)
        check("owner-restarted", kind == "welcome" and client.mark is not None and applied >= 3,
              f"{kind} {applied} mark {client.mark}")
        # Durable up to 3: the holder's ring is what follows.
        ring = [c for c in changes if c[0] > 3]
        recovery = patiently(lambda: holder.Recovery(client, ring, client.mark, {}))
        for seq, change in ring:
            if seq > applied:
                patiently(lambda: client.apply(grant, seq, change, recovery.redo(seq, change)))
        patiently(lambda: client.sync(4))
        check("owner-resumes", True)
    except (holder.Refused, AssertionError) as e:
        check("owner-resumes", False, repr(e))
    path = f"{ROOT}/v000/work/lent/moved"
    got = open(path, "rb").read() if os.path.exists(path) else None
    check("owner-file", got == new + data[len(new):], "absent" if got is None else f"{len(got)} bytes, {got[:8]!r}")

    late = holder.Holder(PORT, bytes(range(16, 32)), b"full-late")
    try:
        assert patiently(late.hello)[0] == "unknown"
        said_no = patiently(lambda: late.grant(second)) is None
    except holder.Refused:
        said_no = True
    check("new-owner-is-refused", said_no, "a grant was made on a full volume")

    for pid, _ in processes():
        os.kill(int(pid), signal.SIGKILL)
    server.wait(30)
    sh(f"umount -l {ROOT}")
    print(f"{'FAIL' if failed else 'PASS'} full-{mode}-owner", flush=True)
    sys.exit(1 if failed else 0)


if room:
    with_room(room)
if owned:
    with_an_owner()

ours, server, said = start()
mount(f"vers=4.1,port={PORT},noac,lookupcache=none")
seed()
assert as_user(CLIENT, lambda: put(f"{MNT}/work/victim", 1 << 20))[0] == "ok"
assert as_user(CLIENT, lambda: put(f"{MNT}/work/other", 4096))[0] == "ok"
held = os.open(f"{MNT}/work/held", os.O_RDWR | os.O_CREAT | os.O_SYNC, 0o666)
os.write(held, b"h" * 4096)
fcntl.lockf(held, fcntl.LOCK_EX)
print(f"filled: {fill()} volume {free()}", flush=True)
s = os.statvfs(ROOT)
# ext4 can leave a cluster or two that no request fits.
check("volume-is-full", (s.f_bavail * s.f_frsize < 8192 if mode == "blocks" else s.f_ffree == 0), free())
kept_from_clients("running")
if mode == "blocks":
    # The Linux client makes this an exclusive create: its verifier fits the inode (creation.rs).
    got = as_user(CLIENT, lambda: os.close(os.open(f"{MNT}/work/excl", os.O_CREAT | os.O_EXCL | os.O_WRONLY)))[0]
    check("exclusive-create-needs-no-block", got == "ok", f"{got}, volume {free()}")

# The export's process dies: the supervisor starts it again.
children = [pid for pid, c in processes() if b"export-child" in c]
assert children, processes()
for pid in children:
    os.kill(int(pid), signal.SIGKILL)
time.sleep(1)
reclaimed("process-restart", held)
kept_from_clients("process-restart")

# Everything dies and is prepared again.
for pid, _ in processes():
    os.kill(int(pid), signal.SIGKILL)
server.wait(30)
ours, server, said = start()
reclaimed("server-restart", held)
kept_from_clients("server-restart")

print(f"volume before the delete: {free()}", flush=True)
ok, made_room = as_user(CLIENT, calls)
check("delete-then-write", ok == "ok" and made_room, f"{ok} {made_room}")

# A clean stop on a volume that is full again, and a resume from what it saved.
print(f"filled again: {fill()} volume {free()}", flush=True)
ours.sendall(f"STOP {ip} {PORT}\n".encode())
got = said.until(lambda l: l.startswith("STOPPED "), 60) or "nothing"
words = got.split()
check("stop-is-clean-and-saves", len(words) == 5 and words[3] == "clean", got)
if len(words) == 5:
    add = subprocess.run(prepare + ["--add"] + export + ["--resume", words[4]], stdin=ours.fileno(), capture_output=True, text=True, timeout=60)
    check("add-on-the-full-volume", add.returncode == 0, add.stderr)
    got = said.until(lambda l: l.startswith(("READY ", "DOWN", "REFUSED")), 60)
    if got != f"READY {ip} {PORT}":
        stop_here("resumed-ready", str(got))
    client = newcomer(f"resumed-{os.getpid()}")
    # Resumed: there is no grace period, so the first answer is the file's.
    st, _ = client.call(nfs.ROOT, nfs.walk("work") + [nfs.opening("held", 1, clientid=client.clientid, deny=2)])
    check("resumed-without-grace", st == SHARE_DENIED, f"OPEN answered {st}")
    os.pwrite(held, b"resumed".ljust(64), 0)
    check("resumed-old-client-writes", os.pread(held, 7, 0) == b"resumed")

os.close(held)
sh(f"umount -f -l {MNT}")
ours.close()
for pid, _ in processes():
    os.kill(int(pid), signal.SIGKILL)
server.wait(30)
sh(f"umount -l {ROOT}")
print(f"{'FAIL' if failed else 'PASS'} full-{mode}", flush=True)
sys.exit(1 if failed else 0)
