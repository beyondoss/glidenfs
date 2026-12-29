#!/usr/bin/env python3
"""Handovers of the real confined server that go wrong or meet other work.

usage: verify/service/handover.py GLIDENFS IP [CASE...]

GLIDENFS is a fixture build (for GLIDENFS_HANDOVER_KILL; with --ids it is as
confined as a release one), IP an address of this machine that is not loopback.
Root, on a machine to throw away. Cases: stuck, kill, churn.

A client writes to each of two volumes throughout every case, and none of its
calls may fail and none of its writes may be lost.
"""
import array, itertools, os, socket, struct, subprocess, sys, threading, time

BINARY, IP, CASES = sys.argv[1], sys.argv[2], sys.argv[3:] or ["stuck", "kill", "churn"]
SOCKET = "/run/gnfs-hand.sock"
IDS = "268435456"
ARGS = ["--control", SOCKET, "--ids", IDS, "--recovery", "--attested"]
WORK = "/srv/gnfs-hand"
LOG = f"{WORK}/server.log"
STOP = f"{WORK}/stop"
ADD = [BINARY, "add", "--control", SOCKET, "--ids", IDS]
# Where each step of `server/takeover.rs` leaves the service when the process
# that reaches it is killed there.
KILLS = {
    "old-stopped": "nobody",
    "old-sent": "new",
    "old-ready": "new",
    "old-committed": "new",
    "new-asked": "old",
    "new-loaded": "old",
}

WRITER = r"""
import os, struct, sys, time
path, stop, result = sys.argv[1:]
fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
n, longest = 0, 0.0
while not os.path.exists(stop):
    began = time.monotonic()
    os.pwrite(fd, struct.pack("<Q", n), n * 8)
    os.fsync(fd)
    longest = max(longest, time.monotonic() - began)
    n += 1
    time.sleep(0.005)
os.close(fd)
open(result, "w").write(f"{n} {longest}")
"""


def run(*command):
    subprocess.run(command, check=True)


def until(what, holds, seconds=60):
    deadline = time.monotonic() + seconds
    while not holds():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out: {what}")
        time.sleep(0.02)


def port(i):
    return 20500 + i


def volume(i):
    """A volume root on a file system of its own, made once."""
    root = f"{WORK}/volumes/{i}"
    if os.path.ismount(root):
        return root
    os.makedirs(root, exist_ok=True)
    image = f"{WORK}/{i}.img"
    with open(image, "wb") as f:
        f.truncate(256 << 20)
    run("mkfs.ext4", "-q", "-F", image)
    run("mount", "-o", "loop", image, root)
    for part, mode in (("", 0o700), ("v000", 0o755), ("private", 0o700)):
        os.makedirs(f"{root}/{part}", exist_ok=True)
        os.chmod(f"{root}/{part}", mode)
    for name, content in ((".glidenfs-key", os.urandom(32)), (".glidenfs-epoch", b"GNFSNEW1")):
        with open(f"{root}/private/{name}", "wb") as f:
            f.write(content)
        os.chmod(f"{root}/private/{name}", 0o600)
    run("chown", "-R", "4294967294:4294967294", f"{root}/private")
    return root


def words(i):
    return [IP, str(port(i)), volume(i), IP]


def add(i):
    return subprocess.run(ADD + words(i), capture_output=True, text=True, timeout=120)


class Server:
    """A server process: the first one, or with `after` its successor."""

    def __init__(self, after=False, kill_at=None):
        env = dict(os.environ)
        if kill_at:
            env["GLIDENFS_HANDOVER_KILL"] = kill_at
        front = ["--handoff-from", f"{SOCKET}.handoff"] if after else []
        self.process = subprocess.Popen(
            [BINARY] + front + ARGS,
            stdout=subprocess.PIPE,
            stderr=open(LOG, "a"),
            env=env,
        )

    def ready(self):
        return self.process.stdout.readline() == b"READY\n"

    def alive(self):
        return self.process.poll() is None

    def gone(self):
        until(f"process {self.process.pid} ends", lambda: not self.alive())


def hand_over(old, kill_at=None):
    """A successor of `old`: the server that serves afterwards, or None."""
    new = Server(after=True, kill_at=kill_at)
    if new.ready():
        old.gone()
        return new
    new.gone()
    return old if old.alive() else None


def start():
    server = Server()
    assert server.ready(), "the server did not start"
    for i in (0, 1):
        said = add(i)
        assert said.returncode == 0, f"add {i}: {said.stdout}{said.stderr}"
    return server


class Clients:
    def __init__(self):
        if os.path.exists(STOP):
            os.remove(STOP)
        self.writers = []
        for i in (0, 1):
            at = f"{WORK}/mnt/{i}"
            os.makedirs(at, exist_ok=True)
            options = f"vers=4.1,port={port(i)},proto=tcp,sec=sys,hard"
            run("mount", "-t", "nfs4", "-o", options, f"{IP}:/v000", at)
            lines = f"{at}/lines-{time.monotonic_ns()}"
            result = f"{WORK}/result-{i}"
            writer = subprocess.Popen([sys.executable, "-c", WRITER, lines, STOP, result])
            self.writers.append((writer, lines, result))
        self.more()

    def size(self, i):
        path = f"{volume(i)}/v000/{os.path.basename(self.writers[i][1])}"
        return os.path.getsize(path) if os.path.exists(path) else 0

    def more(self, which=(0, 1)):
        """Each of `which` gets further writes through."""
        for i in which:
            was = self.size(i)
            until(f"client {i} writes on", lambda: self.size(i) >= was + 80, 150)

    def done(self):
        """Stop writing, and check every call and every byte. The longest calls."""
        self.more()
        open(STOP, "w").close()
        longest = []
        for i, (writer, lines, result) in enumerate(self.writers):
            assert writer.wait(150) == 0, f"client {i} had a failed call"
            count, slowest = open(result).read().split()
            with open(lines, "rb") as f:
                data = f.read()
            expected = b"".join(struct.pack("<Q", n) for n in range(int(count)))
            assert data == expected, f"client {i}: writes lost or wrong"
            longest.append((int(count), float(slowest)))
            run("umount", f"{WORK}/mnt/{i}")
        return longest


def end(server):
    server.process.terminate()
    server.gone()


def said_since(mark):
    with open(LOG) as f:
        f.seek(mark)
        return f.read()


def stuck():
    """A volume whose disk does not answer cannot drain: the handover is given
    up, the old server goes on, and nobody was refused."""
    old = start()
    clients = Clients()
    mark = os.path.getsize(LOG)
    run("fsfreeze", "-f", volume(0))
    try:
        time.sleep(0.5)
        began = time.monotonic()
        after = hand_over(old)
        took = time.monotonic() - began
        assert after is old, "a volume that cannot drain was handed over"
        assert "did not end in 5 s" in said_since(mark), said_since(mark)
        # The other volume serves on while the first is still stuck.
        clients.more((1,))
    finally:
        run("fsfreeze", "-u", volume(0))
    clients.more()
    new = hand_over(old)
    assert new and new is not old, "no handover once the disk answered"
    calls = clients.done()
    end(new)
    print(f"PASS stuck: aborted after {took:.1f} s; (writes, longest call) {calls}")


def kill():
    """kill -9 of either side at every step."""
    for at, survivor in KILLS.items():
        old = Server(kill_at=at if at.startswith("old") else None)
        assert old.ready()
        for i in (0, 1):
            assert add(i).returncode == 0
        clients = Clients()
        after = hand_over(old, kill_at=at if at.startswith("new") else None)
        if survivor == "nobody":
            assert after is None, f"{at}: somebody serves"
            # As after any crash: started again, and every volume added.
            after = start()
        elif survivor == "old":
            assert after is old, f"{at}: the old server does not serve"
        else:
            assert after and after is not old, f"{at}: the successor does not serve"
            assert not old.alive()
        calls = clients.done()
        end(after)
        print(f"PASS kill at {at}: {survivor}; (writes, longest call) {calls}")


class Control:
    def __init__(self):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.socket.settimeout(60)
        self.socket.connect(SOCKET)

    def send(self, line, fds=()):
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
        self.socket.sendmsg([line.encode()], rights)

    def answer(self, start_of):
        while True:
            said = self.socket.recv(4096).decode()
            assert said, "the server hung up on its launcher"
            if said.startswith(start_of):
                return said


def churn():
    """Handovers while volumes are added, stopped and put to sleep."""
    server = start()
    clients = Clients()
    control = Control()
    stop = threading.Event()
    counts = {"added": 0, "stopped": 0, "slept": 0}
    failed = []

    def launcher():
        try:
            for round_ in itertools.count():
                if stop.is_set():
                    return
                i = 2 + round_ % 3
                name = f"{IP} {port(i)}"
                said = add(i)
                assert said.returncode == 0, f"add {i}: {said.stdout}{said.stderr}"
                counts["added"] += 1
                control.send(f"STOP {name}")
                answer = control.answer(f"STOPPED {name}")
                assert " clean" in answer, answer
                counts["stopped"] += 1
                if round_ % 2:
                    # Asleep: the launcher keeps the socket, then wakes it.
                    listener = socket.socket()
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((IP, port(i)))
                    listener.listen()
                    control.send(f"LISTEN {name}", [listener.fileno()])
                    time.sleep(0.05)
                    said = add(i)
                    assert said.returncode == 0, f"wake {i}: {said.stdout}{said.stderr}"
                    listener.close()
                    control.send(f"STOP {name}")
                    assert " clean" in control.answer(f"STOPPED {name}")
                    counts["slept"] += 1
        except Exception as e:  # noqa: BLE001 - reported by the case
            failed.append(repr(e))

    thread = threading.Thread(target=launcher)
    thread.start()
    mark = os.path.getsize(LOG)
    taken, refused = 0, 0
    try:
        while taken < 30 and not failed:
            after = hand_over(server)
            assert after, "nobody serves"
            if after is server:
                refused += 1
            else:
                taken += 1
                server = after
            time.sleep(0.03)
            assert refused < 500, said_since(mark)[-4000:]
    finally:
        stop.set()
        thread.join(180)
    assert not failed, f"the launcher: {failed}\n{said_since(mark)[-4000:]}"
    aborted = [l for l in said_since(mark).splitlines() if "ABORTED" in l]
    allowed = ("being opened or closed", "changing its phase")
    odd = [l for l in aborted if not any(a in l for a in allowed)]
    assert not odd, "\n".join(odd)
    calls = clients.done()
    end(server)
    print(f"PASS churn: {taken} handovers, {refused} refused, {counts}; (writes, longest call) {calls}")


def clean():
    subprocess.run(["pkill", "-9", "-P", str(os.getpid())], capture_output=True)
    for i in range(5):
        for at in (f"{WORK}/mnt/{i}", f"{WORK}/volumes/{i}"):
            subprocess.run(["umount", "-f", "-l", at], capture_output=True)


os.makedirs(WORK, exist_ok=True)
open(LOG, "w").close()
try:
    for case in CASES:
        {"stuck": stuck, "kill": kill, "churn": churn}[case]()
except BaseException:
    print(said_since(0)[-5000:])
    raise
finally:
    clean()
