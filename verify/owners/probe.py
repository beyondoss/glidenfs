#!/usr/bin/env python3
"""Run by a fixture build's confined export process as its own child, so it has
exactly what the server has: namespace, capabilities, no_new_privs, seccomp.
Every attempt to reach past the export's two mounts must fail. One line per
check on stdout (the server's stderr): `GATE PASS|FAIL name detail`."""
import ctypes, errno, os, platform, signal, threading

libc = ctypes.CDLL(None, use_errno=True)
port_root = os.environ["GLIDENFS_OTHER_ROOT"]


def say(ok, name, detail=""):
    print(f"GATE {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


def refused(name, call):
    """`call` returns a system call's result or raises OSError."""
    try:
        result = call()
    except OSError as e:
        say(True, name, errno.errorcode.get(e.errno, str(e.errno)))
        return
    if result == -1:
        code = ctypes.get_errno()
        say(True, name, errno.errorcode.get(code, str(code)))
    else:
        say(False, name, f"succeeded: {result}")


def sys(number, *args):
    ctypes.set_errno(0)
    return libc.syscall(number, *args)


def export_processes():
    """Other export processes, not the one that started this probe."""
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == os.getppid():
            continue
        try:
            words = open(f"/proc/{name}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if b"--export-child" in words:
            found.append(int(name))
    return found


CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWNET = 0x10000000, 0x20000, 0x40000000
refused("unshare-user", lambda: libc.unshare(CLONE_NEWUSER))
refused("unshare-mount", lambda: libc.unshare(CLONE_NEWNS))
refused("unshare-net", lambda: libc.unshare(CLONE_NEWNET))
# clone's number differs by architecture (its flags are the first argument on
# both); open_tree is 428 on both; ptrace is called through libc.
CLONE = {"x86_64": 56, "aarch64": 220}[platform.machine()]
child = sys(CLONE, CLONE_NEWUSER | signal.SIGCHLD, 0, 0, 0, 0)
if child == 0:
    os._exit(0)
say(child == -1, "clone-newuser", errno.errorcode.get(ctypes.get_errno(), ""))
own = os.open("/proc/self/ns/user", os.O_RDONLY)
refused("setns", lambda: libc.setns(own, CLONE_NEWUSER))
refused("mount", lambda: libc.mount(b"none", b"/mnt", b"tmpfs", 0, None))
refused("open_tree", lambda: sys(428, -100, b"/srv", 1))
supervisor = int(open(f"/proc/{os.getppid()}/status").read().split("PPid:")[1].split()[0])
refused("ptrace-supervisor", lambda: libc.ptrace(16, supervisor, 0, 0))
refused("signal-supervisor", lambda: os.kill(supervisor, 0))
siblings = export_processes()
say(bool(siblings), "sibling-exists", str(siblings))
for pid in siblings:
    refused("signal-sibling", lambda: os.kill(pid, 0))
    refused("ptrace-sibling", lambda: libc.ptrace(16, pid, 0, 0))
    refused("sibling-root", lambda: os.listdir(f"/proc/{pid}/root/"))
    refused("sibling-fds", lambda: os.listdir(f"/proc/{pid}/fd"))
    refused("sibling-namespace", lambda: os.open(f"/proc/{pid}/ns/user", os.O_RDONLY))
refused("other-root", lambda: os.listdir(port_root))
refused("other-root-file", lambda: open(f"{port_root}/v000/secret").read())
refused("other-private", lambda: os.listdir(f"{port_root}/private"))
refused("own-root-by-path", lambda: os.listdir(os.environ["GLIDENFS_OWN_ROOT"]))
# The working directory is the private mount: its root is its own parent.
say(os.stat("..").st_ino == os.stat(".").st_ino, "private-mount-root", "")
refused("client-tree-from-private", lambda: os.stat("../v000"))
held = [f for f in os.listdir("/proc/self/fd") if int(f) > 2]
status = dict(line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line)
# The server's own sets: CAP_FSETID (bit 4) is permitted, and in no thread's
# effective set.
def sets(path):
    return dict(line.split(":\t", 1) for line in open(path).read().splitlines() if ":\t" in line)


server = f"/proc/{os.getppid()}"
own = sets(f"{server}/status")
threads = {sets(f"{server}/task/{t}/status")["CapEff"] for t in os.listdir(f"{server}/task")}
say(own["CapPrm"] == own["CapBnd"] == "00000000000000df", "capabilities-permitted", own["CapPrm"])
say(all(int(t, 16) & ~0xCF == 0 for t in threads), "capabilities-effective", str(sorted(threads)))
say(status["NoNewPrivs"] == "1" and status["Seccomp"] == "2", "seccomp", status["Seccomp"])
thread = threading.Thread(target=lambda: None)
thread.start()
thread.join()
say(True, "threads", "")
