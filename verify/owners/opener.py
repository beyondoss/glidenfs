#!/usr/bin/env python3
"""The helper that opens a volume's objects by handle (glidenfs-prepare --open),
asked as a compromised export could ask it. Run as root on a machine that is
thrown away: opener.py BIN_DIR. One PASS or FAIL line per check."""
import array, ctypes, errno, fcntl, os, socket, struct, subprocess, sys, tempfile, time

PREPARE = os.path.join(sys.argv[1], "glidenfs-prepare")
USER = 5000
LANES = 16  # glidenfs_kernels::handle::MAX_LANES
failed = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip(), flush=True)
    if not ok:
        failed.append(name)


def sh(command):
    return subprocess.run(command, shell=True, check=True, capture_output=True, text=True).stdout


class Handle(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint), ("type", ctypes.c_int), ("data", ctypes.c_ubyte * 8)]


def handle(path):
    """The ext4 handle of `path`: (inode, generation)."""
    out, mount = Handle(8), ctypes.c_int()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.name_to_handle_at(-100, path.encode(), ctypes.byref(out), ctypes.byref(mount), 0):
        raise OSError(ctypes.get_errno(), path)
    return struct.unpack("<II", bytes(out.data))


class Helper:
    """One started helper: its pid and the export's ends of its lanes."""

    def __init__(self, mount, count=LANES):
        control, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        fd = os.open(mount, os.O_PATH)
        subprocess.run([PREPARE, "--open-detach", str(USER), str(USER), "-"], stdin=theirs, stdout=fd, check=True)
        theirs.close()
        os.close(fd)
        control.settimeout(10)
        self.lanes = []
        for _ in range(count):
            ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            socket.send_fds(control, [bytes([count])], [theirs.fileno()] + ([2] if not self.lanes else []))
            theirs.close()
            ours.settimeout(10)
            self.lanes.append(ours)
        control.close()
        for _ in range(100):
            if helper_pids():
                break
            time.sleep(0.05)
        [self.pid] = helper_pids()

    def close(self):
        for lane in self.lanes:
            lane.close()


def status_of(pid):
    """The wait status of the helper, which this process reaps."""
    for _ in range(100):
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status
        time.sleep(0.05)


# Orphans come to this process, which can then see how they ended.
ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER


def ended():
    for _ in range(100):
        if not helper_pids():
            return True
        time.sleep(0.05)
    return False


def ask(helper, inode, generation, lane=0):
    """(errno, descriptor or None)."""
    request = struct.pack("<II", inode, generation)
    helper.lanes[lane].send(request)
    fds = array.array("i")
    reply, control, _, _ = helper.lanes[lane].recvmsg(32, socket.CMSG_SPACE(4 * 4))
    for level, kind, data in control:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds.frombytes(data[: len(data) - len(data) % fds.itemsize])
    assert reply[:8] == request and len(reply) == 12, reply
    return struct.unpack("<i", reply[8:])[0], (fds[0] if fds else None)


def refused(helper, name, inode, generation, want):
    got, fd = ask(helper, inode, generation)
    check(name, got == want and fd is None, f"inode {inode}: {errno.errorcode.get(got, got)}")
    if fd is not None:
        os.close(fd)


def helper_pids():
    out = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            words = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if words[1:2] == [b"--open"]:
            out.append(int(pid))
    return out


work = tempfile.mkdtemp(prefix="gnfs-opener-")
root, served = f"{work}/root", f"{work}/served"
# The policy that would leave a process which changed ids dumpable: the helper
# must not depend on the host's.
dumpable = open("/proc/sys/fs/suid_dumpable").read()
open("/proc/sys/fs/suid_dumpable", "w").write("1")
try:
    # What `mkfs.ext4` makes here by default, orphan file included.
    sh(f"truncate -s 256M {work}/img && mkfs.ext4 -q -F {work}/img && mkdir {root} {served}"
       f" && mount -o loop {work}/img {root} && mkdir {root}/v000 {root}/private {root}/v000/dir"
       f" && echo secret >{root}/private/key && echo data >{root}/v000/dir/file && mknod {root}/v000/null c 1 3"
       f" && mount --bind {root}/v000 {served}")
    helper = Helper(served)

    inode, generation = handle(f"{root}/v000/dir/file")
    got, fd = ask(helper, inode, generation)
    check("opens-a-file", got == 0 and fd is not None and os.fstat(fd).st_ino == inode, errno.errorcode.get(got, ""))
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    check("names-only", flags & os.O_PATH != 0, oct(flags))
    os.close(fd)
    refused(helper, "another-generation", inode, (generation + 1) & 0xFFFFFFFF or 1, errno.ESTALE)
    got, fd = ask(helper, inode, 0)
    check("generation-0-is-any", got == 0, "(why the export verifies what it gets)")
    fd is not None and os.close(fd)

    got, fd = ask(helper, *handle(f"{root}/v000/null"))
    check("a-device-is-only-named", got == 0 and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH != 0)
    fd is not None and os.close(fd)

    refused(helper, "volume-root", 2, 0, errno.EPERM)
    refused(helper, "volume-root-by-its-generation", *handle(root), errno.EPERM)
    refused(helper, "journal", 8, 0, errno.EPERM)
    stats = sh(f"dumpe2fs -h {work}/img 2>/dev/null")
    orphan = [int(line.split()[-1]) for line in stats.splitlines() if line.startswith("Orphan file inode")]
    check("has-an-orphan-file", bool(orphan) and orphan[0] >= 11, str(orphan))
    if orphan:
        refused(helper, "orphan-file", orphan[0], 0, errno.ESTALE)

    # A directory outside the served mount has no way up to the volume root.
    got, fd = ask(helper, *handle(f"{root}/private"))
    check("opens-private", got == 0, "(it has that mount already)")
    try:
        up = os.open("..", os.O_PATH, dir_fd=fd)
        check("no-way-up", False, f"reached inode {os.fstat(up).st_ino}")
    except OSError as e:
        check("no-way-up", e.errno == errno.ENOENT, errno.errorcode[e.errno])
    fd is not None and os.close(fd)

    gone = f"{root}/v000/gone"
    open(gone, "w").close()
    doomed = handle(gone)
    os.unlink(gone)
    refused(helper, "removed", *doomed, errno.ESTALE)

    def every_lane(helper):
        answered = []
        for lane in range(len(helper.lanes)):
            got, fd = ask(helper, *handle(f"{root}/v000/dir/file"), lane=lane)
            answered.append(got)
            fd is not None and os.close(fd)
        return answered == [0] * len(helper.lanes)

    for count in (LANES, 4, 1):
        if count != LANES:
            helper = Helper(served, count)
        check(f"every-lane-answers-{count}", every_lane(helper))
        tasks = os.listdir(f"/proc/{helper.pid}/task")
        # One waits, and one more for a while after a request.
        check(f"threads-{count}", 1 <= len(tasks) <= min(count, 2), str(len(tasks)))
        for name, want in [("CapEff", "0000000000000004"), ("CapPrm", "0000000000000004"), ("CapBnd", "0" * 16),
                           ("NoNewPrivs", "1"), ("Seccomp", "2")]:
            got = set()
            for task in tasks:
                lines = open(f"/proc/{helper.pid}/task/{task}/status").read().splitlines()
                got.add(dict(line.split(":\t", 1) for line in lines)[name].strip())
            check(f"{name}-{count}", got == {want}, str(got))
        status = dict(line.split(":\t", 1) for line in open(f"/proc/{helper.pid}/status").read().splitlines())
        # A process that is not dumpable has its files under /proc owned by root.
        owner = os.stat(f"/proc/{helper.pid}/fd").st_uid
        check(f"not-dumpable-{count}", owner == 0, str(owner))
        check(f"ids-{count}", set(status["Uid"].split()) == {str(USER)} and not status["Groups"].strip(), status["Uid"])
        for _ in range(100):
            left = len(os.listdir(f"/proc/{helper.pid}/task"))
            if left == 1:
                break
            time.sleep(0.05)
        check(f"one-thread-when-idle-{count}", left == 1, str(left))
        helper.close()
        status = status_of(helper.pid)
        check(f"ends-cleanly-with-its-peers-{count}", status == 0, str(status))

    # Never K-1 lanes: one peer gone, or one bad request, ends it whole.
    helper = Helper(served)
    helper.lanes[5].close()
    check("one-lane-gone-ends-all", ended())
    helper.close()
    helper = Helper(served)
    helper.lanes[3].send(b"x" * 64)
    check("ends-on-a-bad-request", ended() and helper.lanes[0].recv(32) == b"")
    helper.close()
finally:
    open("/proc/sys/fs/suid_dumpable", "w").write(dumpable)
    subprocess.run(f"umount {served} {root}; rm -rf {work}", shell=True)
sys.exit(1 if failed else 0)
