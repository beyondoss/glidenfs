# One process of a program: it makes the file calls it is told, under the
# folder given, and answers each with one line: what it saw, or the errno.
import errno, fcntl, hashlib, mmap, os, stat, struct, sys

root = sys.argv[1]
# The plain folder's process answers a `flock` the open mode does not allow as
# the Linux NFS client does: the one difference expected (ARCHITECTURE).
AS_NFS = sys.argv[2:] == ["as-nfs"]
slots = {}
os.umask(0)

FLAGS = {"ro": os.O_RDONLY, "wo": os.O_WRONLY, "rw": os.O_RDWR, "append": os.O_APPEND,
         "creat": os.O_CREAT, "excl": os.O_EXCL, "trunc": os.O_TRUNC}
LOCKS = {"sh": fcntl.LOCK_SH | fcntl.LOCK_NB, "ex": fcntl.LOCK_EX | fcntl.LOCK_NB,
         "un": fcntl.LOCK_UN}


def at(name):
    return os.path.join(root, name)


def seen(data):
    return "%d:%s" % (len(data), hashlib.md5(data).hexdigest()[:12])


def facts(s):
    kind = "d" if stat.S_ISDIR(s.st_mode) else "f"
    if kind == "d":
        return "d %o" % stat.S_IMODE(s.st_mode)
    return "f %o size=%d nlink=%d" % (stat.S_IMODE(s.st_mode), s.st_size, s.st_nlink)


def pattern(fill, length):
    return bytes((int(fill) + i) % 251 for i in range(int(length)))


def mapped(fd, offset, length, fill):
    size = os.fstat(fd).st_size
    if int(offset) >= size:
        return "past"
    length = min(int(length), size - int(offset))
    base = int(offset) // mmap.PAGESIZE * mmap.PAGESIZE
    skip = int(offset) - base
    with mmap.mmap(fd, skip + length, offset=base) as m:
        if fill is None:
            return seen(m[skip:skip + length])
        m[skip:skip + length] = pattern(fill, length)
        m.flush()
        return "ok"


def call(words):
    op, a = words[0], words[1:]
    if op == "lock":
        op, a = "lockf", [a[0], a[1], a[2], a[3]]
    if op == "open":
        slot, name = a[0], a[1]
        flags = 0
        for flag in a[2].split(","):
            flags |= FLAGS[flag]
        if slot in slots:
            os.close(slots.pop(slot))
        slots[slot] = os.open(at(name), flags, 0o644)
        return "ok"
    if op in ("close", "read", "write", "fstat", "ftruncate", "fsync", "lockf", "flock", "getlk"):
        if a[0] not in slots:
            return "no-slot"
        fd = slots[a[0]]
        if op == "close":
            os.close(slots.pop(a[0]))
        elif op == "read":
            return seen(os.pread(fd, int(a[2]), int(a[1])))
        elif op == "write":
            return "%d" % os.pwrite(fd, pattern(a[3], a[2]), int(a[1]))
        elif op == "fstat":
            return facts(os.fstat(fd))
        elif op == "ftruncate":
            os.ftruncate(fd, int(a[1]))
        elif op == "fsync":
            os.fsync(fd)
        elif op == "lockf":
            fcntl.lockf(fd, LOCKS[a[1]], int(a[3]), int(a[2]))
        elif op == "flock":
            mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
            if AS_NFS and (a[1], mode) in (("ex", os.O_RDONLY), ("sh", os.O_WRONLY)):
                raise OSError(errno.EBADF, "flock")
            fcntl.flock(fd, LOCKS[a[1]])
        elif op == "getlk":
            want = struct.pack("hhqqi4x", fcntl.F_WRLCK, 0, int(a[1]), int(a[2]), 0)
            got = struct.unpack("hhqqi4x", fcntl.fcntl(fd, fcntl.F_GETLK, want))
            # Which of several locks, and its pid, are not compared.
            return "free" if got[0] == fcntl.F_UNLCK else "held"
        return "ok"
    if op == "append":
        fd = os.open(at(a[0]), os.O_WRONLY | os.O_APPEND)
        try:
            return "%d" % os.write(fd, pattern(a[2], a[1]))
        finally:
            os.close(fd)
    if op == "cat":
        with open(at(a[0]), "rb") as f:
            return seen(f.read())
    if op == "stat":
        return facts(os.stat(at(a[0])))
    if op == "truncate":
        os.truncate(at(a[0]), int(a[1]))
    elif op == "rename":
        os.rename(at(a[0]), at(a[1]))
    elif op == "link":
        os.link(at(a[0]), at(a[1]))
    elif op == "unlink":
        os.unlink(at(a[0]))
    elif op == "mkdir":
        os.mkdir(at(a[0]), 0o755)
    elif op == "rmdir":
        os.rmdir(at(a[0]))
    elif op == "readdir":
        return " ".join(sorted(os.listdir(at(a[0] if a else ""))))
    elif op == "chmod":
        os.chmod(at(a[0]), int(a[1], 8))
    elif op in ("mapread", "mapwrite"):
        fd = os.open(at(a[0]), os.O_RDWR)
        try:
            return mapped(fd, a[1], a[2], a[3] if op == "mapwrite" else None)
        finally:
            os.close(fd)
    elif op == "probe":
        # Could another program lock the file now, by either kind of lock?
        said = []
        for lock in (fcntl.flock if a[1] == "flock" else fcntl.lockf,):
            fd = os.open(at(a[0]), os.O_RDWR)
            try:
                lock(fd, LOCKS["ex"])
                lock(fd, fcntl.LOCK_UN)
                said.append("free")
            except OSError as e:
                said.append(errno.errorcode[e.errno])
            finally:
                os.close(fd)
        return " ".join(said)
    elif op == "tree":
        all_of = []
        for folder, dirs, files in os.walk(at("")):
            for name in sorted(dirs + files):
                path = os.path.join(folder, name)
                if name.startswith(".glidenfs-new-"):
                    continue
                s = os.lstat(path)
                line = os.path.relpath(path, root) + " " + facts(s)
                if not stat.S_ISDIR(s.st_mode):
                    with open(path, "rb") as f:
                        line += " " + seen(f.read())
                all_of.append(line)
        return "; ".join(sorted(all_of))
    elif op == "syncdir":
        fd = os.open(at(""), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    else:
        raise SystemExit("unknown call " + op)
    return "ok"


for line in sys.stdin:
    try:
        said = call(line.split())
    except OSError as e:
        said = "E " + errno.errorcode.get(e.errno, str(e.errno))
    except ValueError as e:
        said = "V " + str(e).replace("\n", " ")
    print(said, flush=True)
