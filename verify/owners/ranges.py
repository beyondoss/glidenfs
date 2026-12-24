#!/usr/bin/env python3
"""Root, throwaway machine, glidenfs (feature fixture) and glidenfs-prepare in /usr/local/bin. ranges.py
A claim on host ids is given up exactly when nothing can use them: its lock is free and its export's cgroup is empty."""
import glob, os, signal, socket, subprocess, sys, time

from killlib import Lines, ip, sh, volume

USER, BASE, APART = "5000", 268435456, 1048577
CLAIMS = "/var/lib/glidenfs/ranges"
GROUPS = "/sys/fs/cgroup"
PREPARE, SERVER = "/usr/local/bin/glidenfs-prepare", "/usr/local/bin/glidenfs"
ORPHAN = "/usr/local/bin/gnfs-orphan.py"
failed = False


def check(name, ok, why=""):
    global failed
    print(f"{'PASS' if ok else 'FAIL'} {name}{'' if ok else ': ' + str(why)[-600:]}", flush=True)
    failed |= not ok


class Server:
    """One supervisor started by the preparation program, inside its own delegated cgroup."""

    def __init__(self, root, base, group="a", port=20491, flags=(), env=None, server_group=None):
        self.dir = f"{GROUPS}/gnfs-ranges-{group}"
        served = f"{GROUPS}/gnfs-ranges-{server_group or group}"
        for d in (self.dir, served):
            os.makedirs(f"{d}/supervisor", exist_ok=True)
        if served != self.dir:  # the preparation program delegates only its own
            for d in (served, f"{served}/cgroup.procs", f"{served}/cgroup.subtree_control", f"{served}/cgroup.threads"):
                os.chown(d, int(USER), int(USER))
        self.log = f"/tmp/ranges-{port}.err"
        self.ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        command = ["sh", "-c", 'echo $$ >"$0/supervisor/cgroup.procs" && exec "$@"', served,
                   PREPARE, "--user", f"{USER}:{USER}", "--cgroup", self.dir, "--export", ip, str(port), root, ip, str(base),
                   "--", SERVER, "--cgroup", served, "536870912", "1280", "--launcher", "4", "--recovery", "--attested", *flags]
        with open(self.log, "w") as log:
            self.proc = subprocess.Popen(command, stdin=theirs, stdout=subprocess.PIPE, stderr=log,
                                         env={**os.environ, **(env or {})})
        theirs.close()
        self.said = Lines(self.proc.stdout)
        self.ready = self.said.until(lambda l: l == "READY") == "READY"
        if not self.ready:
            self.kill()

    def error(self):
        return open(self.log).read()

    def add(self, root, base, port):
        return subprocess.run([PREPARE, "--user", f"{USER}:{USER}", "--cgroup", self.dir, "--add", "--export", ip, str(port), root, ip,
                               str(base)], stdin=self.ours.fileno(), capture_output=True, text=True, timeout=60)

    def answer(self, word):
        return self.said.until(lambda l: l.startswith(word))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(60)
        self.ours.close()

    def kill(self):
        self.proc.kill()
        self.proc.wait()
        self.ours.close()


def refused(server):
    return not server.ready and "not free" in server.error()


def of_uid(uid):
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                status = open(f"/proc/{p}/status").read()
            except OSError:
                continue
            if f"\nUid:\t{uid}\t" in status and "\nState:\tZ" not in status:
                out.append(int(p))
    return out


def empty(predicate):
    for _ in range(100):
        if predicate():
            return True
        time.sleep(0.1)
    return False


def claims():
    return sorted(os.path.basename(p) for p in glob.glob(f"{CLAIMS}/[0-9]*"))


def reset():
    sh(f"pkill -9 -x glidenfs; rm -rf {CLAIMS}")
    for d in glob.glob(f"{GROUPS}/gnfs-ranges-*"):
        for child in glob.glob(f"{d}/*/"):
            sh(f"echo 1 >{child}cgroup.kill; sleep 0.2; rmdir {child}")
        sh(f"rmdir {d}")


with open(ORPHAN, "w") as f:
    # What a compromised export can leave: it forks away, drops every descriptor and stays.
    f.write("#!/usr/bin/env python3\nimport os, time\nif os.fork() == 0:\n    os.setsid()\n    if os.fork() == 0:\n"
            "        os.closerange(0, 65536)\n        time.sleep(3600)\n    os._exit(0)\nos.wait()\n")
os.chmod(ORPHAN, 0o755)
reset()
sh(f"echo '+cpu +io +memory +pids' >{GROUPS}/cgroup.subtree_control")
roots = [volume(n)[0] for n in (1, 2, 3)]
one, two, three = roots

# More volumes than ranges, one after another: every one gets the only range.
for n, root in enumerate(roots):
    s = Server(root, BASE)
    check(f"volume-{n + 1}-takes-the-range-the-last-one-left", s.ready, s.error())
    s.stop()

# ADD and STOP, each with a range of its own: claims do not pile up.
s = Server(one, BASE)
check("loop-server-ready", s.ready, s.error())
for n in range(1, 31):
    added = s.add(two if n % 2 else three, BASE + n * APART, 20493)
    ok = added.returncode == 0 and s.answer("READY ") == f"READY {ip} 20493"
    s.ours.sendall(f"STOP {ip} 20493\n".encode())
    if not (ok and s.answer("STOPPED ") == f"STOPPED {ip} 20493 clean"):
        check("add-stop-loop", False, f"cycle {n}: {added.stderr} {s.error()}")
        break
check("add-stop-loop-leaves-no-claims", len(claims()) <= 2, claims())

# Two exports at once never overlap, at the same base or one id of it.
for name, base in (("same-base", BASE), ("overlapping", BASE + 1000)):
    other = Server(two, base, group="b", port=20495)
    check(f"a-served-range-is-refused-{name}", refused(other), other.error())
    other.stop()

# A supervisor with no export process running still holds its range: the lock alone.
s.proc.send_signal(signal.SIGSTOP)
for pid in of_uid(BASE):
    os.kill(pid, signal.SIGKILL)
check("no-export-process-left", empty(lambda: not of_uid(BASE)), of_uid(BASE))
other = Server(two, BASE, group="b", port=20495)
check("a-supervisor-without-a-process-keeps-its-range", refused(other), other.error())
other.stop()
s.proc.send_signal(signal.SIGCONT)
s.stop()

# What an export leaves running keeps its range after the export and the supervisor: the cgroup alone.
s = Server(one, BASE, env={"GLIDENFS_CONFINE_PROBE": ORPHAN})
check("orphaning-server-ready", s.ready, s.error())
s.kill()
time.sleep(1)
left = of_uid(BASE)
check("one-orphan-outlives-export-and-supervisor", len(left) == 1, left)
group = f"{GROUPS}/gnfs-ranges-a/export-{BASE}"
if left:
    check("orphan-is-in-the-exports-cgroup", open(f"/proc/{left[0]}/cgroup").read().strip().endswith(f"/export-{BASE}"),
          open(f"/proc/{left[0]}/cgroup").read())
for name, base in (("same-base", BASE), ("overlapping", BASE + 1000)):
    other = Server(two, base, group="b", port=20495)
    check(f"an-orphan-keeps-the-range-{name}", refused(other), other.error())
    other.stop()
other = Server(one, BASE, group="b", port=20495)
check("the-volume-cannot-move-to-another-cgroup-past-its-orphan", refused(other), other.error())
other.stop()
again = Server(one, BASE)
check("the-same-volume-starts-again-at-once", again.ready, again.error())
again.stop()
moved = Server(one, BASE + 8 * APART)
check("the-same-volume-starts-with-another-base", moved.ready, moved.error())
moved.stop()
for pid in of_uid(BASE):
    os.kill(pid, signal.SIGKILL)
check("orphan-killed", empty(lambda: not of_uid(BASE)), of_uid(BASE))
other = Server(two, BASE, group="b", port=20495)
check("free-at-the-next-preparation", other.ready, other.error())
other.stop()

# A reboot leaves claims and no cgroup.
reset_groups = [d for d in glob.glob(f"{GROUPS}/gnfs-ranges-*")]
for d in reset_groups:
    for child in glob.glob(f"{d}/*/"):
        os.rmdir(child)
    os.rmdir(d)
check("a-claim-is-left", str(BASE) in claims(), claims())
s = Server(three, BASE, group="c")
check("a-claim-whose-cgroup-is-gone-is-free", s.ready, s.error())
s.stop()

# The preparation program and the server must name one --cgroup.
s = Server(one, BASE + 16 * APART, group="c", server_group="d")
check("another-cgroup-than-the-servers-is-refused", not s.ready and "--cgroup is not the server's" in s.error(), s.error())
s.stop()

reset()
os.remove(ORPHAN)
print("RANGES: ALL PASS" if not failed else "RANGES: FAILED")
sys.exit(1 if failed else 0)
