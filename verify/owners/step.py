#!/usr/bin/env python3
"""step.py [--tree] [--only WORD] [--calls a,b] N -- COMMAND...
Run COMMAND under ptrace and count system call entries over all its processes in the order the kernel reports them. At the Nth,
SIGKILL the process making it (--tree: every traced process). --only WORD counts only processes whose command line holds WORD.
Tracing ends when a process execs a program named `glidenfs` with --handed-over (preparation is over) unless --only is given.
Prints on stderr `STEP killed N pid NR cmd` or `STEP finished COUNT`. The command goes on running; step.py waits for it."""
import ctypes, os, signal, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
TRACEME, CONT, DETACH, SYSCALL, SETOPTIONS, GET_SYSCALL_INFO = 0, 7, 17, 24, 0x4200, 0x420E
OPTIONS = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x100000  # sysgood, fork, vfork, clone, exec, exitkill


class Info(ctypes.Structure):
    _fields_ = [("op", ctypes.c_uint8), ("pad", ctypes.c_uint8 * 3), ("arch", ctypes.c_uint32), ("ip", ctypes.c_uint64),
                ("sp", ctypes.c_uint64), ("nr", ctypes.c_uint64), ("args", ctypes.c_uint64 * 6)]


args = sys.argv[1:]
tree, only, calls = False, None, None
while args[0].startswith("--") and args[0] != "--":
    a = args.pop(0)
    if a == "--tree":
        tree = True
    elif a == "--only":
        only = args.pop(0).encode()
    elif a == "--calls":
        calls = {int(c) for c in args.pop(0).split(",")}
target = int(args.pop(0))
assert args.pop(0) == "--"


def cmdline(pid):
    try:
        return open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        return b""


child = os.fork()
if child == 0:
    libc.ptrace(TRACEME, 0, None, None)
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execvp(args[0], args)
os.waitpid(child, 0)
libc.ptrace(SETOPTIONS, child, None, OPTIONS)
libc.ptrace(SYSCALL, child, None, None)
traced, count, done, status_of_child = {child}, 0, False, 0
while True:
    try:
        pid, status = os.waitpid(-1, 0x40000000)  # __WALL
    except ChildProcessError:
        break
    if os.WIFEXITED(status) or os.WIFSIGNALED(status):
        traced.discard(pid)
        if pid == child:
            status_of_child = status
        continue
    sig, event = os.WSTOPSIG(status), status >> 16
    traced.add(pid)
    if done:
        libc.ptrace(DETACH, pid, None, ctypes.c_void_p(0 if sig in (signal.SIGSTOP, signal.SIGTRAP, signal.SIGTRAP | 0x80) else sig))
        traced.discard(pid)
        continue
    deliver = 0
    if sig == signal.SIGTRAP | 0x80:
        info = Info()
        libc.ptrace(GET_SYSCALL_INFO, pid, ctypes.sizeof(info), ctypes.byref(info))
        if info.op == 1 and (calls is None or info.nr in calls) and (only is None or all(w in cmdline(pid).split(b"\0") for w in only.split(b","))):
            count += 1
            if count == target:
                words = cmdline(pid).replace(b"\0", b" ")[:80].decode(errors="replace")
                print(f"STEP killed {count} pid {pid} nr {info.nr} {words}", file=sys.stderr, flush=True)
                done = True
                for p in (list(traced) if tree else [pid]):
                    try:
                        os.kill(p, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                traced.discard(pid)
                continue
    elif sig == signal.SIGTRAP and event:
        if event == 4 and only is None:  # exec
            words = cmdline(pid).split(b"\0")
            if b"--handed-over" in words:
                print(f"STEP finished {count}", file=sys.stderr, flush=True)
                done = True
                libc.ptrace(DETACH, pid, None, None)
                traced.discard(pid)
                continue
    elif sig not in (signal.SIGSTOP, signal.SIGTRAP):
        deliver = sig
    libc.ptrace(SYSCALL, pid, None, ctypes.c_void_p(deliver))
if not done:
    print(f"STEP finished {count}", file=sys.stderr, flush=True)
sys.exit(os.WEXITSTATUS(status_of_child) if os.WIFEXITED(status_of_child) else 128 + os.WTERMSIG(status_of_child))
