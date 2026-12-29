#!/usr/bin/env python3
"""The one-process server, the production binary, on real ext4 volumes and the
kernel's own NFS client. Run as root on a disposable machine:

    python3 verify/one/proof.py target/release/glidenfs [VOLUMES [AT_ONCE]]

It proves: one volume stopped under the load of another; kill -9 of the server,
ADD again, every fsynced write there and the lock still held; SIGTERM stops all
volumes side by side; and measures VOLUMES volumes in one process, added
AT_ONCE (1) `glidenfs add` commands at a time."""
import faulthandler, fcntl, json, os, queue, resource, select, signal, socket, subprocess, sys, threading, time, traceback
from concurrent.futures import ThreadPoolExecutor

BINARY = os.path.abspath(sys.argv[1])
MANY = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[1] != "--write" else 1000
AT_ONCE = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[1] != "--write" else 1
HERE = "/srv/one"
MNT = "/mnt/one"
ADDRESS = "10.77.0.1"
SOCKET = "/run/glidenfs-one.sock"
IDS = "1000000:65536"
PRIVATE = 4294967294
# What the server's unit would give it: room for ten a volume and its clients.
DESCRIPTORS = 65536
SERVER = [BINARY, "--control", SOCKET, "--ids", IDS, "--recovery", "--attested"]


def step(what):
    """Progress on stderr, so a hang names where it is."""
    print(f"{time.strftime('%T')} {what}", file=sys.stderr, flush=True)


def run(*args, check=True):
    done = subprocess.run(args, capture_output=True, text=True, timeout=200)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(args)}: {done.returncode} {done.stdout}{done.stderr}")
    return done


def root(k):
    return f"{HERE}/v{k}"


def port(k):
    return 21000 + k


def make(k):
    image = f"{HERE}/v{k}.img"
    os.makedirs(root(k), exist_ok=True)
    run("truncate", "-s", "16M", image)
    run("mkfs.ext4", "-qF", "-N", "1024", "-J", "size=4", image)
    run("mount", "-o", "loop", image, root(k))
    os.chmod(root(k), 0o700)
    for name in ("v000", "private"):
        os.mkdir(f"{root(k)}/{name}")
    for name, held in ((".glidenfs-key", os.urandom(32)), (".glidenfs-epoch", b"GNFSNEW1")):
        path = f"{root(k)}/private/{name}"
        with open(path, "wb") as f:
            f.write(held)
        os.chmod(path, 0o600)
        os.chown(path, PRIVATE, PRIVATE)
    os.chown(f"{root(k)}/private", PRIVATE, PRIVATE)
    os.chmod(f"{root(k)}/private", 0o700)


class Server:
    def __init__(self):
        self.log = open(f"{HERE}/server.log", "a")
        self.process = subprocess.Popen(SERVER, stdout=subprocess.PIPE, stderr=self.log, text=True)
        said = self.process.stdout.readline().strip()
        assert said == "READY", f"the server said {said!r}: {tail()}"
        self.control = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.control.connect(SOCKET)
        # Read as they come: the server drops a client that reads nothing.
        self.lines = queue.Queue()
        threading.Thread(target=self.hear, daemon=True).start()

    def hear(self):
        while message := self.control.recv(65536):
            self.lines.put(message.decode())
        self.lines.put("")

    def tell(self, line):
        self.control.send(line.encode())

    def expect(self, *starts):
        while True:
            line = self.lines.get(timeout=120).strip()
            assert line, f"the server closed: {tail()}"
            if line.startswith(starts):
                return line
            if not line.startswith(("BUSY", "IDLE", "READY")):
                raise AssertionError(f"expected {starts}, got {line!r}: {tail()}")

    def add(self, k):
        done = run(BINARY, "add", "--control", SOCKET, "--ids", IDS,
                   ADDRESS, str(port(k)), root(k), ADDRESS, check=False)
        assert done.returncode == 0 and done.stdout.startswith("READY"), \
            f"add {k}: {done.stdout}{done.stderr} {tail()}"

    def stop(self, k):
        self.tell(f"STOP {ADDRESS} {port(k)}")
        return self.expect(f"STOPPED {ADDRESS} {port(k)}")

    def status(self):
        with open(f"/proc/{self.process.pid}/status") as f:
            return dict(line.split(":\t", 1) for line in f.read().splitlines() if ":\t" in line)


def tail():
    with open(f"{HERE}/server.log") as f:
        return f.read()[-3000:]


def mount(k):
    at = f"{MNT}/{k}"
    os.makedirs(at, exist_ok=True)
    run("mount", "-t", "nfs4", "-o",
        f"vers=4.1,proto=tcp,port={port(k)},sec=sys,hard,clientaddr={ADDRESS}",
        f"{ADDRESS}:/v000", at)
    return at


def write(path, lock):
    """The writer process: append numbered records, each fsynced, and say each
    one answered for, until a line arrives; hold the file, and its lock, until
    a second one."""
    with open(path, "ab", buffering=0) as file:
        if lock:
            fcntl.lockf(file, fcntl.LOCK_EX)
        n = 0
        while not select.select([sys.stdin], [], [], 0.002)[0]:
            file.write(b"%015d\n" % n)
            os.fsync(file.fileno())
            n += 1
            print(n, flush=True)
        sys.stdin.readline()
        print("done", flush=True)
        sys.stdin.readline()


class Writer:
    """A process of its own that writes: a process with a file open on a mount
    whose server is down cannot start another, which would flush the file as it
    closes it. `acked` counts the records the server has answered for."""

    def __init__(self, path, lock=False):
        self.path, self.acked, self.done = path, 0, threading.Event()
        self.process = subprocess.Popen(
            [sys.executable, "-u", __file__, "--write", path, "lock" if lock else ""],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        threading.Thread(target=self.hear, daemon=True).start()

    def hear(self):
        for line in self.process.stdout:
            if line.strip() == "done":
                self.done.set()
            else:
                self.acked = int(line)

    def say(self):
        self.process.stdin.write("\n")
        self.process.stdin.flush()

    def past(self, n, within=150):
        end = time.time() + within
        while self.acked <= n:
            assert self.process.poll() is None and time.time() < end, \
                f"{self.path} stalled at {self.acked}: {tail()}"
            time.sleep(0.01)

    def finish(self):
        """Stop writing; the file and its lock stay held."""
        self.say()
        assert self.done.wait(150), f"{self.path} did not stop: {tail()}"
        return self.acked

    def release(self):
        self.say()
        assert self.process.wait(150) == 0, f"{self.path}: the writer failed"

    def close(self):
        acked = self.finish()
        self.release()
        return acked


def records(path):
    with open(path, "rb") as f:
        return f.read().split()


def confinement(server):
    status = server.status()
    kept = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 6) | (1 << 7)
    for name in ("CapEff", "CapPrm", "CapBnd"):
        assert int(status[name], 16) & ~kept == 0, f"{name} {status[name]}"
    assert status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2"
    assert status["THP_enabled"].strip() == "0", "huge pages: an idle volume would cost 2 MiB"
    seen = sorted(os.listdir(f"/proc/{server.process.pid}/root"))
    assert seen == ["host", "proc"], f"the server's root: {seen}"
    return {name: status[name].strip() for name in ("CapEff", "CapPrm", "CapBnd", "Seccomp")}


def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (DESCRIPTORS, DESCRIPTORS))
    # A hung mount or write: say where, before the caller gives up.
    faulthandler.dump_traceback_later(500)
    result = {}
    os.makedirs(HERE, exist_ok=True)
    run("ip", "addr", "replace", f"{ADDRESS}/32", "dev", "lo")
    for k in (1, 2):
        make(k)
    step("start, two volumes")
    server = Server()
    server.add(1)
    server.add(2)
    result["confinement"] = confinement(server)

    step("stop one volume under load of another")
    one, two = mount(1), mount(2)
    first, second = Writer(f"{one}/log"), Writer(f"{two}/log")
    first.past(50)
    second.past(50)
    first.close()
    run("umount", one)
    before = second.acked
    began = time.time()
    said = server.stop(1)
    result["stop_under_load"] = {"said": said.split()[3], "seconds": round(time.time() - began, 3)}
    assert said.split()[3] == "clean", said
    second.past(before + 200)
    result["stop_under_load"]["neighbour_acked_after"] = second.acked - before
    second.close()
    server.add(1)

    step("kill -9 and ADD again")
    holder = Writer(f"{two}/locked", lock=True)
    holder.past(100)
    run("dmesg", "-C", check=False)
    server.process.kill()
    server.process.wait()
    at_kill = holder.acked
    server = Server()
    began = time.time()
    server.add(1)
    server.add(2)
    holder.past(at_kill + 100)
    total = holder.finish()
    got = records(f"{two}/locked")
    assert got[: total] == [b"%015d" % n for n in range(total)], f"{len(got)} records of {total}"
    lost = [line for line in run("dmesg", check=False).stdout.splitlines() if "reclaim" in line and "fail" in line]
    assert not lost, lost
    holder.release()
    result["kill"] = {"acked_before": at_kill, "acked_total": total, "on_disk": len(got),
                      "seconds_to_serve_again": round(time.time() - began, 1)}
    run("umount", two)

    step(f"{MANY} volumes in one process")
    for k in range(3, MANY + 1):
        make(k)
    began = time.time()
    with ThreadPoolExecutor(AT_ONCE) as adds:
        list(adds.map(server.add, range(3, MANY + 1)))
    added = time.time() - began
    status = server.status()
    result["many"] = {
        "volumes": MANY,
        "at_once": AT_ONCE,
        "seconds_to_add": round(added, 1),
        "rss_kib": int(status["VmRSS"].split()[0]),
        "peak_rss_kib": int(status["VmHWM"].split()[0]),
        "virtual_kib": int(status["VmSize"].split()[0]),
        "threads": int(status["Threads"]),
        "descriptors": len(os.listdir(f"/proc/{server.process.pid}/fd")),
    }
    for k in (3, MANY):
        at = mount(k)
        with open(f"{at}/f", "w") as f:
            f.write("x")
        run("umount", at)

    step("SIGTERM")
    began = time.time()
    server.process.send_signal(signal.SIGTERM)
    stopped = {}
    while len(stopped) < MANY:
        line = server.expect("STOPPED").split()
        stopped[line[2]] = line[3]
    assert server.process.wait(120) == 0, tail()
    assert set(stopped.values()) == {"clean"}, stopped
    result["sigterm"] = {"volumes": len(stopped), "seconds": round(time.time() - began, 2)}
    print(json.dumps(result, indent=1))


def clean():
    subprocess.run("pkill -x -P %d glidenfs; umount -f -l %s/* 2>/dev/null; umount -l %s/v*[0-9] 2>/dev/null;"
                   " rm -rf %s %s %s" % (os.getpid(), MNT, HERE, HERE, MNT, SOCKET), shell=True)


if __name__ == "__main__" and sys.argv[1] == "--write":
    write(sys.argv[2], sys.argv[3] == "lock")
elif __name__ == "__main__":
    clean()
    try:
        main()
    except BaseException:
        # Before the cleanup, which can itself hang on a dead server's mount.
        traceback.print_exc()
        raise
    finally:
        clean()
