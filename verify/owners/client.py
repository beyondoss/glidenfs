#!/usr/bin/env python3
"""The server's work through a real Linux NFSv4.1 mount of a handed-over
export. `client.py write DIR` makes the tree, `client.py check DIR` reads it
back, `client.py hold DIR` keeps a locked file open across a server restart."""
import errno, fcntl, hashlib, os, stat, sys, time

mode, top = sys.argv[1], sys.argv[2]
data = bytes(range(256)) * 32768  # 8 MiB
digest = hashlib.sha256(data).hexdigest()


def put(name, body):
    fd = os.open(f"{top}/{name}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    os.write(fd, body)
    os.fsync(fd)
    os.close(fd)


if mode == "write":
    os.mkdir(f"{top}/dir", 0o755)
    put("dir/big", data)
    put("dir/small", b"one")
    os.symlink("small", f"{top}/dir/sym")
    os.link(f"{top}/dir/small", f"{top}/dir/hard")
    os.rename(f"{top}/dir/small", f"{top}/dir/renamed")
    os.mkfifo(f"{top}/dir/fifo", 0o600)
    put("dir/gone", b"x")
    os.unlink(f"{top}/dir/gone")
    os.mkdir(f"{top}/dir/sub")
    os.rmdir(f"{top}/dir/sub")
    os.chmod(f"{top}/dir/renamed", 0o640)
    os.utime(f"{top}/dir/renamed", (1000, 2000))
    os.truncate(f"{top}/dir/renamed", 2)
    # Unlinked while open: the server keeps it until CLOSE.
    fd = os.open(f"{top}/dir/open", os.O_RDWR | os.O_CREAT, 0o600)
    os.unlink(f"{top}/dir/open")
    os.write(fd, b"still here")
    os.fsync(fd)
    os.lseek(fd, 0, 0)
    assert os.read(fd, 64) == b"still here"
    os.close(fd)
    for i in range(300):
        put(f"dir/n{i:03}", b"")
    os.sync()
elif mode == "check":
    assert hashlib.sha256(open(f"{top}/dir/big", "rb").read()).hexdigest() == digest
    assert open(f"{top}/dir/renamed", "rb").read() == b"on"
    assert os.readlink(f"{top}/dir/sym") == "small"
    s = os.stat(f"{top}/dir/renamed")
    assert (stat.S_IMODE(s.st_mode), s.st_nlink, s.st_uid) == (0o640, 2, 0), s
    assert stat.S_ISFIFO(os.stat(f"{top}/dir/fifo").st_mode)
    assert len(os.listdir(f"{top}/dir")) == 305, len(os.listdir(f"{top}/dir"))
    assert os.access(f"{top}/dir/big", os.R_OK | os.W_OK)
    os.statvfs(top)
elif mode == "hold":
    fd = os.open(f"{top}/held", os.O_RDWR | os.O_CREAT, 0o600)
    os.write(fd, b"before ")
    fcntl.lockf(fd, fcntl.LOCK_EX)
    open("/run/gate-held", "w").close()
    while not os.path.exists("/run/gate-restarted"):
        time.sleep(0.2)
    os.write(fd, b"after")
    os.fsync(fd)
    os.lseek(fd, 0, 0)
    assert os.read(fd, 64) == b"before after"
    fcntl.lockf(fd, fcntl.LOCK_UN)
    os.close(fd)
elif mode == "moved":
    # A directory the host moves out of the export is stale to its handle
    # (RFC 8881 §15.1.2.7); a file has no path to test and keeps answering its
    # holder. `top` is mounted noac: each fstat asks the server.
    host = sys.argv[3]
    held = [os.open(f"{top}/{name}", os.O_PATH) for name in ("outer/file", "outer/inner")]
    for fd in held:
        os.fstat(fd)
    os.rename(f"{host}/v000/outer", f"{host}/outside")
    os.fstat(held[0])
    try:
        os.fstat(held[1])
    except OSError as e:
        assert e.errno == errno.ESTALE, e
    else:
        raise AssertionError("a directory outside the export was served")
elif mode == "deep":
    # Past PATH_MAX the kernel prints no path and the server climbs `..`. Through
    # a detached mount too: deep inside is served, a directory deep and moved
    # out is stale, and a file moved with it or alone keeps answering.
    host = sys.argv[3]
    name = "d" * 250

    def stale(fd, what):
        try:
            os.fstat(fd)
        except OSError as e:
            assert e.errno == errno.ESTALE, (what, e)
        else:
            raise AssertionError(f"{what}: an object outside the export was served")

    dirs = [os.open(top, os.O_PATH)]
    for _ in range(20):
        os.mkdir(name, dir_fd=dirs[-1])
        dirs.append(os.open(name, os.O_PATH, dir_fd=dirs[-1]))
    for leaf in ("leaf", "stays"):
        os.close(os.open(leaf, os.O_CREAT | os.O_WRONLY, 0o644, dir_fd=dirs[-1]))
    leaf, stays = (os.open(n, os.O_PATH, dir_fd=dirs[-1]) for n in ("leaf", "stays"))
    for fd in (*dirs[1:], leaf, stays):
        os.fstat(fd)
    # One deep file alone, then the whole deep tree, both on the host.
    held = os.open(f"{host}/v000", os.O_PATH)
    for _ in range(20):
        held = os.open(name, os.O_PATH, dir_fd=held)
    os.mkdir(f"{host}/outside-deep", 0o755)
    os.rename("leaf", f"{host}/outside-deep/leaf", src_dir_fd=held)
    os.fstat(leaf)
    os.fstat(stays)
    os.rename(f"{host}/v000/{name}", f"{host}/outside-deep/tree")
    for depth, fd in enumerate(dirs[1:]):
        stale(fd, f"a directory moved out, depth {depth}")
    os.fstat(stays)
print(f"client {mode}: ok")
