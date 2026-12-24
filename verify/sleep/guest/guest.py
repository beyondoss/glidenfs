# A sandbox: does what the host asks over one TCP connection, one line each way: OK <seconds> [text] | ERR <text>.
import fcntl, os, socket, sys, time
link = socket.create_connection(("10.50.0.1", 9000)).makefile("rw")
def say(*a): print(*a, file=link, flush=True)
say("HELLO", sys.argv[1])
held, writes = [], 0

def prep():
    for name, lock in (("held", lambda fd: fcntl.flock(fd, fcntl.LOCK_EX)), ("second", lambda fd: fcntl.lockf(fd, fcntl.LOCK_EX, 10, 0))):
        fd = os.open(f"/mnt/s/{name}", os.O_RDWR | os.O_CREAT, 0o644)
        lock(fd)
        os.pwrite(fd, b"%08d" % 0, 0)
        os.fsync(fd)
        held.append(fd)
    return ""

def check():
    """Both files are still open and hold what was last written; write the next number through them."""
    global writes
    for fd in held:
        assert os.pread(fd, 8, 0) == b"%08d" % writes, os.pread(fd, 8, 0)
        os.pwrite(fd, b"%08d" % (writes + 1), 0)
        os.fsync(fd)
    writes += 1
    return f"write {writes}"

def drop():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3")
    return ""

while True:
    word, _, rest = link.readline().strip().partition(" ")
    if not word:
        break
    start = time.monotonic()
    try:
        if word == "stat":
            said = str(os.stat(rest).st_size)
        else:
            said = {"prep": prep, "check": check, "drop": drop}[word]()
        say("OK %.6f %s" % (time.monotonic() - start, said))
    except (OSError, AssertionError) as e:
        say("ERR", repr(e))
