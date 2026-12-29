#!/usr/bin/env python3
"""The two-user sweep and the escape test (design: real file owners, section
4.7): every operation as a user with no rights, fresh and replayed, after root
and the owner warmed the server's caches, on exports with real owners.

    sweep.py IP DEFAULT_PORT SQUASH_PORT FORCED_PORT ANY_PORT

The expected statuses are POSIX's rules for the tree built here, not what the
server happens to answer. Run as root (privileged source ports)."""
import glob
import sys

import nfs
from nfs import *  # noqa: F403

nfs.server[0] = sys.argv[1]
MAIN, SQUASH, FORCED, ANY = (int(p) for p in sys.argv[2:6])
failed = []


ROOTFH = nfs.root_fh()


def check(name, want, got):
    ok = got in want if isinstance(want, set) else got == want
    print(f"{'PASS' if ok else 'FAIL'} {name}: {got}" + ("" if ok else f", want {want}"))
    if not ok:
        failed.append(name)


def ok(c, auth, ops, what):
    st, r = c.call(auth, ops)
    assert st == OK, f"setup {what}: {st}"
    return r


def make(c, auth, path, name, mode=0o644, data=b"0123456789abcdef"):
    r = ok(c, auth, walk(path) + [opening(name, 3, create=1, attrs=fattr(mode=mode), owner=b"mk" + name.encode(), clientid=c.clientid)], name)
    sid = stateid_of(r)
    full = f"{path}/{name}"
    if data:
        ok(c, auth, walk(full) + [write(sid, data)], "write " + name)
    return sid


def both(c, name, want, ops, auth=STRANGER, slot=1):
    """Fresh, then the same request again from the slot's reply cache."""
    st, _ = c.call(auth, ops, slot=slot)
    check(name, want, st)
    again, _ = c.call(auth, ops, slot=slot, seq=c.seq.get(slot))
    check(name + " replayed", want, again)


c = Client(MAIN)

# ---- the tree, made by root and the owner
ok(c, ROOT, ROOTFH + [setattr_(mode=0o755)], "root dir")
for name, mode in [("home", 0o700), ("pub", 0o755), ("tmp", 0o1777), ("list", 0o744), ("sg", 0o775)]:
    ok(c, ROOT, ROOTFH + [mkdir(name, mode)], name)
    ok(c, ROOT, walk(name) + [setattr_(mode=mode, owner=1000, group=3000 if name == "sg" else 1000)], name)
# By a member: root here keeps no CAP_FSETID, so a chmod by a non-member,
# root included, drops setgid.
ok(c, cred(1000, 1000, (3000,)), walk("sg") + [setattr_(mode=0o2775)], "setgid directory")


def opened(name, create):
    return opening(name, 3, create=create, clientid=c.clientid, owner=b"own" + name.encode())


# What each call that makes a name makes is its caller's. Before anything a
# file of the server's would stop.
for label, name, op in [
    ("create open", "made-file", opened("made-file", 1)),
    ("exclusive create", "made-once", opened("made-once", 2)),
    ("mkdir", "made-dir", mkdir("made-dir")),
    ("symlink", "made-link", symlink("made-link", "x")),
    ("mknod", "made-fifo", mkfifo("made-fifo")),
]:
    st, _ = c.call(STRANGER, walk("tmp") + [op])
    owner = attributes(c, f"tmp/{name}")[1] if st == OK else None
    check(f"{label} makes the caller's own", (OK, "2000"), (st, owner))
fsid = make(c, OWNER, "home", "f", 0o600)
ok(c, OWNER, walk("home") + [mkdir("d", 0o700)], "home/d")
ok(c, OWNER, walk("home") + [symlink("l", "f")], "home/l")
secret = make(c, OWNER, "pub", "secret", 0o600)
make(c, OWNER, "pub", "exec", 0o711, b"#!/bin/true\n")
make(c, OWNER, "tmp", "mine", 0o644)
make(c, OWNER, "list", "entry", 0o644)
shared = make(c, OWNER, "pub", "shared", 0o640)
ok(c, ROOT, walk("pub/shared") + [setattr_(group=3000)], "shared group")
gw = make(c, OWNER, "pub", "gwrite", 0o660)
ok(c, ROOT, walk("pub/gwrite") + [setattr_(group=3000)], "gwrite group")
check("the owner of a new file is its creator", ("1000", "1000"), attributes(c, "home/f")[1:3])
check("a chown by root took", "3000", attributes(c, "pub/shared")[2])

# warm: root and the owner look at everything
for who in (ROOT, OWNER):
    for path in ["home", "home/f", "home/d", "home/l", "pub", "pub/secret", "tmp/mine", "list/entry"]:
        c.call(who, walk(path) + [access()])
    for path in ["home", "pub", "tmp", "list"]:
        c.call(who, walk(path) + [readdir(1 << 1 | 1 << 33)])
    c.call(who, walk("home/f") + [read(fsid)])

home, f, sec, d = handle(c, "home"), handle(c, "home/f"), handle(c, "pub/secret"), handle(c, "home/d")

# ---- names under a directory the stranger may not search or write
both(c, "lookup in a closed directory", ACCESS, [putfh(home), lookup("f")])
both(c, "lookupp from a directory without search", ACCESS, [putfh(home), u32(16)])
both(c, "secinfo in a closed directory", ACCESS, [putfh(home), u32(33) + opq(b"f")])
both(c, "readdir of a closed directory", ACCESS, [putfh(home), readdir()])
both(c, "readdir with attributes of a closed directory", ACCESS, [putfh(home), readdir(1 << 1)])
for label, op in [
    ("mkdir", mkdir("x")),
    ("symlink", symlink("x", "y")),
    ("create open", opening("x", 3, create=1, clientid=c.clientid, owner=b"s")),
    ("exclusive create", opening("x", 3, create=2, clientid=c.clientid, owner=b"s")),
    ("remove", remove("f")),
]:
    both(c, f"{label} in a closed directory", ACCESS, [putfh(home), op])
both(c, "open by name in a closed directory", ACCESS, [putfh(home), opening("f", 1, clientid=c.clientid, owner=b"s")])
both(c, "rename in a closed directory", ACCESS, [putfh(home), u32(32), putfh(home), rename("f", "g")])
both(c, "link into a closed directory", ACCESS, walk("tmp/mine") + [u32(32), putfh(home), link("x")])
for label, op in [
    ("remove", remove("secret")),
    ("mkdir", mkdir("x")),
    ("symlink", symlink("x", "y")),
    ("mknod", mkfifo("x")),
    ("create open", opening("x", 3, create=1, clientid=c.clientid, owner=b"s")),
    ("exclusive create", opening("x", 3, create=2, clientid=c.clientid, owner=b"s")),
]:
    both(c, f"{label} in another user's directory", ACCESS, walk("pub") + [op])
both(c, "rename in another user's directory", ACCESS, walk("pub") + [u32(32)] + walk("pub") + [rename("secret", "g")])
both(c, "link a file the stranger may not use", {PERM, ACCESS}, walk("pub/secret") + [u32(32)] + walk("tmp") + [link("stolen")])
both(c, "remove another user's file from a sticky directory", {PERM, ACCESS}, walk("tmp") + [remove("mine")])
both(c, "rename it there", {PERM, ACCESS}, walk("tmp") + [u32(32)] + walk("tmp") + [rename("mine", "theirs")])

# A second name for a symbolic link is made as the caller, on the link itself:
# protected_hardlinks lets only its owner (and root) do it.
ok(c, OWNER, walk("tmp") + [symlink("ownl", "nowhere")], "tmp/ownl")
both(c, "link another user's symlink", {PERM, ACCESS}, walk("tmp/ownl") + [u32(32)] + walk("tmp") + [link("stolenl")])
both(c, "link one's own symlink", OK, walk("tmp/ownl") + [u32(32)] + walk("tmp") + [link("ownl2")], OWNER, slot=2)
both(c, "root links a user's symlink", OK, walk("tmp/ownl") + [u32(32)] + walk("tmp") + [link("ownl3")], ROOT, slot=3)
check("each is the link itself", 0, c.call(ROOT, walk("tmp/ownl3") + [u32(27)])[0])

# ---- a filehandle reaches the object, not its data or attributes
st, r = c.call(STRANGER, [putfh(f), access()])
check("access of a file with no rights", (OK, 0), (st, (r.u32(), r.u32())[1]))
st, r = c.call(STRANGER, [putfh(home), access()])
check("access of a closed directory", (OK, 0), (st, (r.u32(), r.u32())[1]))
st, r = c.call(OWNER, [putfh(f), access(0x0D)])
check("the owner's own access", (OK, 0x0D), (st, (r.u32(), r.u32())[1]))
for label, op in [
    ("anonymous read", read(ANON)),
    ("anonymous write", write(ANON)),
    ("open by handle for read", opening(None, 1, clientid=c.clientid, owner=b"s")),
    ("open by handle for write", opening(None, 2, clientid=c.clientid, owner=b"s")),
    ("commit", commit()),
    ("truncate", setattr_(size=0)),
    ("read with the owner's stateid", read(fsid)),
    ("write with the owner's stateid", write(fsid)),
    ("truncate with the owner's stateid", setattr_(fsid, size=0)),
]:
    both(c, label, ACCESS, [putfh(f), op])
for label, op in [
    ("chmod", setattr_(mode=0o777)),
    ("chown", setattr_(owner=2000)),
    ("chgrp", setattr_(group=2000)),
    ("set a time", setattr_(mtime=1)),
]:
    both(c, label, PERM, [putfh(f), op])
for label, op in [
    ("open by name for read", opening("secret", 1, clientid=c.clientid, owner=b"s")),
    ("open by name for write", opening("secret", 2, clientid=c.clientid, owner=b"s")),
    ("open with deny", opening("secret", 1, clientid=c.clientid, owner=b"s", deny=2)),
    ("unchecked create over a file", opening("secret", 2, create=0, attrs=fattr(size=0), clientid=c.clientid, owner=b"s")),
    ("exclusive create over a file, its verifier unread", opening("secret", 2, create=2, clientid=c.clientid, owner=b"s", verifier=b"w" * 8)),
]:
    both(c, label, ACCESS, walk("pub") + [op])
both(c, "guarded create over a file", EXIST, walk("pub") + [opening("secret", 2, create=1, clientid=c.clientid, owner=b"s")])
# Keeping the values is still a chown: the owner may, nobody else (generic/193).
for label, op in [("chown to the current owner", setattr_(owner=1000)), ("chgrp to the current group", setattr_(group=1000))]:
    both(c, label, PERM, [putfh(f), op])
check("nothing was changed", (0o600, "1000", "1000", 16), attributes(c, "pub/secret"))
check("nothing was changed in home", (0o600, "1000", "1000", 16), attributes(c, "home/f"))

# ---- a replay is its own user's only
ops = [putfh(f), read(ANON)]
st, _ = c.call(OWNER, ops, slot=2)
check("the owner reads", OK, st)
st, _ = c.call(STRANGER, ops, slot=2, seq=c.seq[2])
check("another user cannot replay the owner's read", FALSE_RETRY, st)

# ---- execute counts as read
e = handle(c, "pub/exec")
r = c.call(STRANGER, walk("pub") + [opening("exec", 1, clientid=c.clientid, owner=b"x")])
check("open an execute-only file for read", OK, r[0])
if r[0] == OK:
    sid = stateid_of(r[1])
    both(c, "read it", OK, [putfh(e), read(sid)])
both(c, "write it", ACCESS, walk("pub") + [opening("exec", 2, clientid=c.clientid, owner=b"x2")])
# RFC 8881 §6.2.1.3.1: servers SHOULD allow reading a file a user may only
# execute, and MUST distinguish the two "when replying to ACCESS operations".
st, r = c.call(STRANGER, [putfh(e), access()])
check("ACCESS still says execute and not read", (OK, 0x20), (st, (r.u32(), r.u32())[1]))
both(c, "read it without a stateid", OK, [putfh(e), read(ANON)])

# ---- read permission on every READDIR page; search for entry attributes
listed = handle(c, "list")
both(c, "list names without search", OK, [putfh(listed), readdir()])
st, _ = c.call(STRANGER, [putfh(listed), lookup("entry")])
check("lookup without search", ACCESS, st)
st, r = c.call(STRANGER, [putfh(listed), readdir(1 << 1)])
check("entry attributes without search", ACCESS, st)
for n in range(6):
    make(c, OWNER, "list", f"page{n}", 0o644, b"")
st, r = c.call(STRANGER, [putfh(listed), readdir(maxcount=80)])
check("first page", OK, st)
verf = r.raw(8)
cookie = None
while r.u32() == 1:
    cookie = r.u64()
    r.opq(), r.bitmap(), r.opq()
assert cookie is not None, "an empty first page"
ok(c, ROOT, walk("list") + [setattr_(mode=0o700)], "close the listing")
st, _ = c.call(STRANGER, [putfh(listed), readdir(cookie=cookie, verifier=verf, maxcount=80)])
check("the next page after read permission went", ACCESS, st)

# ---- an approval lasts while the file, the user and the groups do
member = cred(2000, 3000)
supplementary = cred(2001, 2001, (3001, 3000))
without = cred(2001, 2001)
s = handle(c, "pub/shared")
r = c.call(member, walk("pub") + [opening("shared", 1, clientid=c.clientid, owner=b"m")])
check("a group member opens", OK, r[0])
msid = stateid_of(r[1])
both(c, "and reads", OK, [putfh(s), read(msid)], member)
both(c, "a supplementary group counts", OK, [putfh(s), read(msid)], supplementary)
both(c, "without the group the same stateid reads nothing", ACCESS, [putfh(s), read(msid)], without)
ok(c, OWNER, [putfh(s), setattr_(mode=0o600)], "close to the group")
both(c, "a chmod is seen by the next read", ACCESS, [putfh(s), read(msid)], member)
ok(c, OWNER, [putfh(s), setattr_(mode=0o640)], "open to the group")
both(c, "and back", OK, [putfh(s), read(msid)], member)
ok(c, ROOT, [putfh(s), setattr_(group=1000)], "regroup")
both(c, "a chgrp is seen by the next read", ACCESS, [putfh(s), read(msid)], member)
g = handle(c, "pub/gwrite")


def modified():
    st, r = c.call(ROOT, [putfh(g), getattr_(1 << 53)])
    r.bitmap()
    return R(r.opq()).u64()


# RFC 8881 18.30.4: "Changing the size of a file with SETATTR indirectly
# changes the time_modify and change attributes." Write permission is enough for ftruncate(2), which marks the modification
# time (POSIX). A Linux client sends it as one SETATTR of the size and the
# server's time.
for what, size in [("to another size", 1), ("to the size it has", 1)]:
    ok(c, ROOT, [putfh(g), setattr_(mtime=1000)], "an old time")
    both(c, f"a writer who is not the owner truncates {what}", OK, [putfh(g), setattr_(size=size, now=True)], member)
    check(f"the time moved, truncating {what}", True, modified() > 1000)
# ftruncate(2) to the size the file has sends the time alone.
ok(c, ROOT, [putfh(g), setattr_(mtime=1000)], "an old time")
both(c, "a writer marks the modification time", OK, [putfh(g), setattr_(now=True)], member)
check("the time moved alone", True, modified() > 1000)
both(c, "a stranger does not mark it", {PERM, ACCESS}, [putfh(g), setattr_(now=True)])
both(c, "nor the time alone of a file it may not write", ACCESS, [putfh(f), setattr_(now=True)])
both(c, "a stranger does not truncate", {PERM, ACCESS}, [putfh(g), setattr_(size=0, now=True)])
both(c, "nor does the writer choose the time", PERM, [putfh(g), setattr_(size=0, mtime=5)], member)
r = c.call(member, walk("pub") + [opening("gwrite", 2, clientid=c.clientid, owner=b"m")])
check("a group member opens for write", OK, r[0])
wsid = stateid_of(r[1])
both(c, "and writes", OK, [putfh(g), write(wsid)], member)
both(c, "and commits", OK, [putfh(g), commit()], member)
ok(c, OWNER, [putfh(g), setattr_(mode=0o640)], "read only for the group")
both(c, "a write after the chmod", ACCESS, [putfh(g), write(wsid)], member)
both(c, "a commit after the chmod", ACCESS, [putfh(g), commit()], member)

# ---- the owner's allowance never widens a read-only open
r = c.call(OWNER, walk("pub") + [opening("secret", 1, clientid=c.clientid, owner=b"ro")])
ro = stateid_of(r[1])
both(c, "write on a read-only open", OPENMODE, [putfh(sec), write(ro)], OWNER)
ok(c, OWNER, [putfh(sec), setattr_(mode=0o000)], "chmod 000")
both(c, "the owner keeps reading", OK, [putfh(sec), read(ro)], OWNER)
both(c, "the owner reads without a stateid", OK, [putfh(sec), read(ANON)], OWNER)
both(c, "an open by handle is the kernel's alone, as nfsd has it", ACCESS, [putfh(sec), opening(None, 1, clientid=c.clientid, owner=b"ro2")], OWNER)
both(c, "but not by name", ACCESS, walk("pub") + [opening("secret", 2, clientid=c.clientid, owner=b"ro3")], OWNER)
ok(c, OWNER, [putfh(sec), setattr_(mode=0o600)], "chmod back")

# ---- chown, chgrp, set-ID, sticky, setgid
both(c, "the owner cannot give a file away", PERM, [putfh(f), setattr_(owner=2000)], OWNER)
both(c, "the owner cannot take a foreign group", PERM, [putfh(f), setattr_(group=2000)], OWNER)
both(c, "the owner keeps its own id", OK, [putfh(f), setattr_(owner=1000, group=1000)], OWNER)
both(c, "an id outside the window", INVAL, [putfh(f), setattr_(owner=5_000_000)], ROOT)
ok(c, ROOT, [putfh(f), setattr_(mode=0o4755, owner=1000)], "set-uid with owner")
check("size, owner, mode: the mode wins over the chown", 0o4755, attributes(c, "home/f")[0])
ok(c, ROOT, [putfh(f), write(ANON)], "root writes")
check("a write clears set-ID, for root too", 0o755, attributes(c, "home/f")[0])
ok(c, OWNER, walk("sg") + [opening("child", 3, create=1, clientid=c.clientid, owner=b"sg")], "create in sg")
check("a setgid directory gives its group", ("1000", "3000"), attributes(c, "sg/child")[1:3])
both(c, "a non-member's setgid is dropped", OK, walk("sg/child") + [setattr_(mode=0o2750)], OWNER)
check("and stays dropped", 0o750, attributes(c, "sg/child")[0])
ok(c, ROOT, walk("sg") + [mkdir("none", 0)], "a directory no one may read")

# ---- root keeps a setgid on a group it is not in; nobody else does, and no write
ok(c, ROOT, [putfh(f), setattr_(owner=1000, group=3000)], "a foreign group")
ok(c, ROOT, [putfh(f), setattr_(mode=0o2750)], "root's chmod")
check("root's chmod keeps setgid on a foreign group", 0o2750, attributes(c, "home/f")[0])
ok(c, ROOT, [putfh(f), setattr_(mode=0o2640)], "setgid without group execute")
ok(c, ROOT, [putfh(f), setattr_(owner=1001)], "root's chown")
check("root's chown keeps it too", 0o2640, attributes(c, "home/f")[0])
ok(c, STRANGER, root_fh() + [access()], "another user in between")
ok(c, ROOT, [putfh(f), setattr_(owner=1000, mode=0o6755)], "set-ID again")
ok(c, ROOT, [putfh(f), write(ANON)], "root writes after switching back")
check("root's write still clears set-ID", 0o755, attributes(c, "home/f")[0])
ok(c, ROOT, [putfh(f), setattr_(group=1000, mode=0o600)], "as it was")

# ---- root's chown of a set-ID file drops the bits, as a local chown does
for mode, left in [(0o4755, 0o755), (0o2755, 0o755), (0o6755, 0o755), (0o2644, 0o2644)]:
    ok(c, ROOT, [putfh(f), setattr_(mode=mode)], "set-ID")
    ok(c, ROOT, [putfh(f), setattr_(owner=1001, group=1001)], "chown")
    check(f"root's chown of {mode:o}", left, attributes(c, "home/f")[0])
# A refusal while CAP_FSETID is raised leaves it lowered, and the next write
# clears set-ID bits.
ok(c, ROOT, [putfh(f), setattr_(owner=1000, group=1000, mode=0o6755)], "set-ID again")
both(c, "a chown the kernel refuses root", INVAL, [putfh(f), setattr_(owner=5_000_000)], ROOT)
ok(c, ROOT, [putfh(f), write(ANON)], "write after the refusal")
check("the write after it still clears set-ID", 0o755, attributes(c, "home/f")[0])
ok(c, ROOT, [putfh(f), setattr_(mode=0o600)], "as it was")

# ---- a filehandle reaches its object after its directory is closed (as
# nfsd with no_subtree_check)
ok(c, ROOT, root_fh() + [mkdir("shut", 0o755)], "shut")
make(c, ROOT, "shut", "kept", 0o644)
kept = handle(c, "shut/kept")
both(c, "read by handle before", OK, [putfh(kept), read(ANON)])
ok(c, ROOT, walk("shut") + [setattr_(mode=0o700)], "close shut")
both(c, "no lookup afterwards", ACCESS, walk("shut") + [lookup("kept")])
both(c, "the handle still reads", OK, [putfh(kept), read(ANON)])

# ---- ids the export does not have
st, _ = c.call(cred(5_000_000, 1000), ROOTFH)
check("a uid outside the window", ACCESS, st)
st, _ = c.call(cred(1000, 5_000_000), ROOTFH)
check("a gid outside the window", ACCESS, st)
st, _ = c.call(cred(1000, 1000, (5_000_000,)), walk("home"))
check("a group outside the window is dropped", OK, st)

# ---- nothing reaches the server's private files
both(c, "private is no name at the root", NOENT, [u32(24), lookup("private")], ROOT)
both(c, "nor in the tree", NOENT, ROOTFH + [lookup("private")], ROOT)
both(c, "nor the key", NOENT, ROOTFH + [lookup(".glidenfs-key")], ROOT)
both(c, "`..` is not a name", BADNAME, ROOTFH + [lookup("..")], ROOT)
st, _ = c.call(ROOT, ROOTFH + [u32(16), lookup("private")])
check("above the root is the pseudo root alone", NOENT, st)

# ---- source ports
try:
    Client(MAIN, privileged=False)
    check("an unprivileged port", "rpc denied 1 5", "served")
except OSError as e:
    check("an unprivileged port", "rpc denied 1 5", str(e))  # AUTH_ERROR, AUTH_TOOWEAK
# The port vouches for the uid an AUTH_SYS body claims: the NULL probe without
# a credential claims none and is answered from any port, as nfsd does.
check("an unprivileged NULL probe", "accepted 0", bare_call(MAIN, proc=0, flavor=0))
check("an unprivileged AUTH_SYS NULL", "denied 1 5", bare_call(MAIN, proc=0, flavor=1))
check("an unprivileged AUTH_NONE COMPOUND", "denied 1 5", bare_call(MAIN, proc=1, flavor=0))
try:
    Client(ANY, privileged=False)
    check("an unprivileged port where switched off", "served", "served")
except (ConnectionError, OSError):
    check("an unprivileged port where switched off", "served", "refused")

# ---- root squash
q = Client(SQUASH)
both(q, "root's group as a supplementary group is squashed", ACCESS, ROOTFH + [mkdir("y")], cred(1000, 1000, (0,)), slot=1)
both(q, "squashed root cannot write root's directory", ACCESS, ROOTFH + [mkdir("x")], ROOT, slot=1)
both(q, "nor can a root group", ACCESS, ROOTFH + [mkdir("x")], cred(1000, 0, (0,)), slot=1)
st, _ = q.call(OWNER, ROOTFH)
check("others are unchanged by squash", OK, st)

# ---- forced identity
w = Client(FORCED)
st, _ = w.call(STRANGER, ROOTFH + [mkdir("by-stranger")])
check("a forced identity creates as itself", OK, st)
st, r = w.call(ROOT, walk("by-stranger") + [getattr_(1 << 36 | 1 << 37)])
r.bitmap()
a = R(r.opq())
check("and owns what it made", ("1000", "1000"), (a.opq().decode(), a.opq().decode()))
st, _ = w.call(ROOT, ROOTFH + [mkdir("rootonly")])
check("root is the forced user too", OK, st)

# Leave workers that have been another user and come back to the server.
for _ in range(20):
    c.call(STRANGER, walk("pub") + [access()])
    c.call(ROOT, walk("pub") + [access()])
# While the workers are still as the requests left them (the server runs on
# this machine, started by sweep.sh; a thread that acts for a user has that
# user's host id, in the window from 268435456, as its effective uid).
server = [p for p in glob.glob("/proc/[0-9]*")
          if b"/run/gnfs-sweep.sock\0--ids" in open(p + "/cmdline", "rb").read()]
check("one server process", 1, len(server))
effective, window = [], 0
for status in glob.glob(server[0] + "/task/*/status"):
    try:
        fields = dict(line.split(":\t", 1) for line in open(status).read().splitlines() if ":\t" in line)
    except OSError:
        continue
    window += 268_435_456 <= int(fields["Uid"].split()[1]) < 268_435_456 + 65_536
    effective.append(int(fields["CapEff"], 16))
check("threads acting for a user were seen", True, window > 0)
check("no thread keeps CAP_FSETID effective", 0, sum(1 for e in effective if e & 0x10))
print(f"SWEEP: {'ALL PASS' if not failed else 'FAILED ' + str(len(failed))}")
sys.exit(1 if failed else 0)
