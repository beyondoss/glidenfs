#!/usr/bin/env python3
"""Two users of one group, and one outside it, in a setgid and sticky
directory. Every operation's result and every entry's mode and owner go to the
manifest; what POSIX requires is also checked here.

    shared.py DIR MANIFEST      (as root)"""
import errno
import os
import stat
import sys

top, out = sys.argv[1], open(sys.argv[2], "w")
ALICE, BOB, CAROL = (1000, [3000]), (2000, [3000]), (4000, [])
wrong = []


def run(who, op):
    """op() as that user in a child; its errno name, or OK."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.setgroups(who[1])
        os.setresgid(who[0], who[0], who[0])
        os.setresuid(who[0], who[0], who[0])
        os.umask(0o022)
        try:
            op()
            got = "OK"
        except OSError as e:
            got = errno.errorcode[e.errno]
        os.write(w, got.encode())
        os._exit(0)
    os.close(w)
    got = os.read(r, 64).decode()
    os.close(r)
    os.waitpid(pid, 0)
    return got


def expect(name, want, who, op):
    got = run(who, op)
    print(f"{name}: {got}", file=out)
    if got not in want.split("|"):
        wrong.append(f"{name}: {got}, want {want}")


def p(name):
    return f"{top}/{name}"


def write(name, body, flags=os.O_CREAT, mode=0o666):
    def op():
        fd = os.open(p(name), os.O_WRONLY | flags, mode)
        os.write(fd, body)
        os.fsync(fd)
        os.close(fd)

    return op


def read(name):
    return lambda: open(p(name), "rb").read()


expect("alice creates", "OK", ALICE, write("a", b"a"))
expect("bob creates", "OK", BOB, write("b", b"b"))
expect("carol cannot create", "EACCES", CAROL, write("c", b"c"))
expect("alice mkdir", "OK", ALICE, lambda: os.mkdir(p("adir")))
expect("bob reads alice's", "OK", BOB, read("a"))
expect("bob cannot write alice's 0644", "EACCES", BOB, write("a", b"z", 0))
expect("bob cannot unlink alice's", "EPERM", BOB, lambda: os.unlink(p("a")))
expect("bob cannot rename alice's", "EPERM", BOB, lambda: os.rename(p("a"), p("a2")))
expect("bob cannot rename over alice's", "EPERM", BOB, lambda: os.rename(p("b"), p("a")))
expect("bob cannot rmdir alice's", "EPERM", BOB, lambda: os.rmdir(p("adir")))
expect("bob cannot chmod alice's", "EPERM", BOB, lambda: os.chmod(p("a"), 0o777))
expect("bob cannot chown alice's", "EPERM", BOB, lambda: os.chown(p("a"), 2000, -1))
expect("alice cannot give hers away", "EPERM", ALICE, lambda: os.chown(p("a"), 2000, -1))
expect("alice chmod g+w", "OK", ALICE, lambda: os.chmod(p("a"), 0o664))
expect("bob writes alice's 0664", "OK", BOB, write("a", b"bob", 0))
expect("alice reads bob's bytes", "OK", ALICE, read("a"))


def on_fd(name, work):
    def op():
        fd = os.open(p(name), os.O_RDWR)
        work(fd)
        os.close(fd)

    return op


# Write permission is enough to change the size, owner or not.
expect("bob truncates alice's 0664 by descriptor", "OK", BOB, on_fd("a", lambda fd: os.ftruncate(fd, 1)))
expect("bob truncates it by name", "OK", BOB, lambda: os.truncate(p("a"), 2))
expect("bob opens it with O_TRUNC", "OK", BOB, write("a", b"new", os.O_TRUNC))
expect("bob sets both its times to now", "OK", BOB, lambda: os.utime(p("a")))
expect("alice makes it private", "OK", ALICE, lambda: os.chmod(p("a"), 0o600))
expect("bob cannot read 0600", "EACCES", BOB, read("a"))
expect("alice 0770 subdirectory", "OK", ALICE, lambda: os.chmod(p("adir"), 0o2770))
expect("bob creates in it", "OK", BOB, write("adir/bobs", b"x"))
expect("carol cannot look in it", "EACCES", CAROL, lambda: os.stat(p("adir/bobs")))
expect("alice removes bob's in her own unsticky subdirectory", "OK", ALICE, lambda: os.unlink(p("adir/bobs")))
expect("bob renames his own", "OK", BOB, lambda: os.rename(p("b"), p("b2")))
expect("bob links alice's private file", "EPERM|EACCES", BOB, lambda: os.link(p("a"), p("stolen")))
expect("bob unlinks his own", "OK", BOB, lambda: os.unlink(p("b2")))
for name in ["a", "adir"]:
    try:
        s = os.lstat(p(name))
    except OSError as e:
        wrong.append(f"{name}: {errno.errorcode[e.errno]}")
        continue
    print(f"{name} {stat.filemode(s.st_mode)} {s.st_uid}:{s.st_gid}", file=out)
    if s.st_gid != 3000:
        wrong.append(f"{name}: group {s.st_gid}, the setgid directory gives 3000")
if os.path.isdir(p("adir")) and not os.lstat(p("adir")).st_mode & stat.S_ISGID:
    wrong.append("adir lost setgid")
print("\n".join(wrong))
sys.exit(1 if wrong else 0)
