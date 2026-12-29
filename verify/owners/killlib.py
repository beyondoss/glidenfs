"""What the scripts that serve volumes share. Root, on a machine that is thrown away."""
import os, queue, re, select, socket, subprocess, sys, threading, time

# A clean stop that saved state says `clean TOKEN`: the checks read `clean`.
TOKEN = re.compile(r"^(STOPPED \S+ \S+ clean) [0-9a-f]{64}$")

HERE = os.path.dirname(os.path.abspath(__file__))
ip = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
# The host ids every volume's ids are shifted into.
IDS = "268435456"
SERVE = os.path.join(HERE, "serve.sh")


def sh(c):
    return subprocess.run(c, shell=True, capture_output=True, text=True)


def volume(n):
    root, img = f"/srv/kill/{n}", f"/srv/kill-{n}.img"
    sh(f"umount {root}; rm -rf {root} {img}")
    assert sh(f"mkdir -p {root} && chmod 755 /srv /srv/kill && truncate -s 64M {img} && mkfs.ext4 -q -F {img} && mount -o loop {img} {root} && rmdir {root}/lost+found"
              f" && mkdir {root}/v000 {root}/private && chmod 700 {root} {root}/private && chmod 755 {root}/v000"
              f" && head -c 32 /dev/urandom >{root}/private/.glidenfs-key && printf GNFSNEW1 >{root}/private/.glidenfs-epoch"
              f" && chmod 600 {root}/private/.glidenfs-key {root}/private/.glidenfs-epoch && chown -R 4294967294:4294967294 {root}/private").returncode == 0
    return root, img


def backed(source):
    """A loop device by the image behind it: its number is whichever was free."""
    try:
        with open(f"/sys/block/{source.group(1)}/loop/backing_file") as image:
            return image.read().strip()
    except FileNotFoundError:
        return source.group(0)


def mounts():
    # a peer group's number changes when this script itself remounts the volume
    # `resuid` is the one change a preparation leaves on a volume: its reserve goes to the export's private id
    lines = (l.split(" ", 4)[4] for l in open("/proc/self/mountinfo") if "/run/user" not in l)
    return sorted(re.sub(r"/dev/(loop\d+)", backed, re.sub(r" (shared|master):\d+|,resuid=\d+", "", l)) for l in lines)


def processes():
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                c = open(f"/proc/{p}/cmdline", "rb").read()
                state = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[0]
            except OSError:
                continue
            first = c.split(b"\0")
            if state != "Z" and (b"glidenfs" in first[0] or b"X-mount" in c):
                out.append((p, c.replace(b"\0", b" ")[:80]))
    return out


def gone(keep=frozenset()):
    for _ in range(100):
        left = [p for p in processes() if p[0] not in keep]
        if not left:
            return []
        time.sleep(0.1)
    return left


class Lines:
    def __init__(self, f):
        self.fd, self.buf = f.fileno(), b""

    def get(self, timeout):
        end = time.time() + timeout
        while b"\n" not in self.buf:
            if not select.select([self.fd], [], [], max(0, end - time.time()))[0]:
                return None
            got = os.read(self.fd, 4096)
            if not got:
                return None
            self.buf += got
        line, self.buf = self.buf.split(b"\n", 1)
        return TOKEN.sub(r"\1", line.decode())

    def until(self, pred, timeout=30):
        end = time.time() + timeout
        while True:
            l = self.get(max(0, end - time.time()))
            if l is None or pred(l):
                return l


def serving(binary, sock, volumes=(), flags=("--recovery", "--attested"), within=90, **popen):
    """serve.sh, past its READY: the process is the server. Each of `volumes` is the words of one `glidenfs add`."""
    p = subprocess.Popen(["bash", SERVE, binary, sock, IDS, *flags, "--", *volumes], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **popen)
    if Lines(p.stdout).until(lambda l: l == "READY", within) is None:
        p.kill()
        p.wait()
        raise RuntimeError(f"the server did not serve {list(volumes)}")
    return p


def add_command(binary, sock, words):
    return [binary, "add", "--control", sock, "--ids", IDS, *words.split()]


def add(binary, sock, words):
    return subprocess.run(add_command(binary, sock, words), capture_output=True, text=True, timeout=60)


class Control:
    """A client of the control socket. BUSY and IDLE are passed over.

    What the server says is read as it comes, as a launcher does: the server
    drops a client that leaves its messages in the socket."""

    def __init__(self, sock):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.sock.connect(sock)
        self.lines = self
        self.said = queue.Queue()
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        try:
            while message := self.sock.recv(65536):
                self.said.put(TOKEN.sub(r"\1", message.decode()))
        except OSError:
            pass  # closed
        self.said.put(None)

    def get(self, timeout):
        """The next line, or None: nothing in `timeout`, or the server hung up."""
        try:
            line = self.said.get(timeout=max(0, timeout))
        except queue.Empty:
            return None
        if line is None:
            self.said.put(None)
        return line

    def tell(self, line):
        """One command, which is one message."""
        self.sock.send(line.encode())

    def until(self, pred, timeout=30):
        end = time.time() + timeout
        while True:
            line = self.get(end - time.time())
            if line is None or (not line.startswith(("BUSY ", "IDLE ")) and pred(line)):
                return line

    def close(self):
        # shutdown: the reader holds the socket open past close.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def fail(n, why, extra=""):
    print(f"FAIL {' '.join(sys.argv)} step {n}: {why} {extra}", flush=True)
    sys.exit(1)


def remount(n, root, img):
    for _ in range(50):
        if sh(f"umount {root}").returncode == 0:
            break
        time.sleep(0.1)
    else:
        fail(n, "volume still busy after the kill")
    assert sh(f"mount -o loop {img} {root}").returncode == 0


