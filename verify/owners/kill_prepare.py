#!/usr/bin/env python3
"""Root, throwaway machine, glidenfs in /usr/local/bin. kill_prepare.py start|add [--tree] [FROM [STEP]]
Kill the server as it starts, or `glidenfs add` (or one of its children; --tree: all of them), at every system call, then require:
host mount table unchanged, no process left, the volume unmounts (nothing holds it), and the same command works when run again."""
import os, signal, subprocess, sys, time

from killlib import HERE, IDS, Control, Lines, add, add_command, fail, gone, ip, mounts, processes, remount, serving, sh, volume

mode = sys.argv[1]
tree = ["--tree"] if "--tree" in sys.argv else []
nums = [int(a) for a in sys.argv[2:] if a.isdigit()]
start_at, stride = (nums + [1, 1])[0], (nums + [1, 1])[1] if len(nums) > 1 else 1

BINARY, SOCKET = "/usr/local/bin/glidenfs", "/run/gnfs-kill.sock"
root, img = volume(1)
words = f"{ip} 20491 {root} {ip}"
outcomes = {}
err = open(f"/tmp/kill-{mode}{''.join(tree)}.err", "w+")


def told(text):
    """Whether something besides step.py said why."""
    return any(line.strip() and not line.startswith("STEP ") for line in text.splitlines())


if mode == "start":
    command = [BINARY, "--control", SOCKET, "--ids", IDS, "--recovery", "--attested"]
    baseline = mounts()
    n = start_at
    while True:
        err.seek(0); err.truncate()
        p = subprocess.Popen(["python3", f"{HERE}/step.py", *tree, str(n), "--", *command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=err, start_new_session=True)
        out = Lines(p.stdout)
        ready = False
        end = time.time() + 30
        while time.time() < end:
            if out.get(0.02) == "READY":
                ready = True
                break
            if p.poll() is not None:
                break
        if ready:
            for pid, c in processes():
                if b"--control" in c:
                    os.kill(int(pid), signal.SIGTERM)
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            fail(n, "did not end", str(processes()))
        err.seek(0); said = err.read()
        killed = [l for l in said.splitlines() if l.startswith("STEP killed")]
        how = "started" if ready else ("main-killed" if p.returncode == 137 else "failed-and-said" if told(said) else "silent")
        if how == "silent":
            fail(n, f"rc {p.returncode} with nothing said", said[-500:])
        outcomes[how] = outcomes.get(how, 0) + 1
        left = gone()
        if left:
            fail(n, "processes left", str(left))
        if mounts() != baseline:
            fail(n, "mount table changed", str(set(mounts()) ^ set(baseline)))
        remount(n, root, img)
        # again, untraced
        try:
            q = serving(BINARY, SOCKET, [words], stderr=subprocess.DEVNULL)
        except RuntimeError as e:
            fail(n, "rerun did not reach READY", f"after {killed} :: {e}")
        q.send_signal(signal.SIGTERM)
        q.wait(30)
        left = gone()
        if left:
            fail(n, "processes left after the rerun", str(left))
        if n % 100 < stride:
            print(f"... step {n} {outcomes} {killed}", flush=True)
        if ready:
            break
        n += stride
    print(f"PASS start {tree} steps {start_at}..{n} stride {stride}: {outcomes}")
else:
    other, oimg = volume(2)
    server = serving(BINARY, SOCKET, [words], stderr=open("/tmp/kill-add-server.err", "w"))
    control = Control(SOCKET)
    time.sleep(0.5)
    keep = frozenset(p for p, _ in processes())
    baseline = mounts()
    second = f"{ip} 20493 {other} {ip}"
    answer = lambda l: l.split()[0] in ("READY", "REFUSED", "STOPPED", "DOWN")

    def stop(n):
        control.tell(f"STOP {ip} 20493")
        got = control.until(lambda l: l.startswith("STOPPED "))
        if got != f"STOPPED {ip} 20493 clean":
            fail(n, "STOP answered", str(got))

    n = start_at
    while True:
        err.seek(0); err.truncate()
        p = subprocess.Popen(["python3", f"{HERE}/step.py", *tree, str(n), "--", *add_command(BINARY, SOCKET, second)],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            fail(n, "did not end", str(processes()))
        err.seek(0); text = err.read()
        killed = [l for l in text.splitlines() if l.startswith("STEP killed")]
        if p.returncode != 0 and p.returncode != 137 and not told(text):
            fail(n, f"rc {p.returncode} with nothing said", text[-500:])
        # Killed after its line was sent, the server still answers.
        got = control.until(answer, 2 if p.returncode else 30)
        if got == f"READY {ip} 20493":
            how = f"added rc={p.returncode}"
            stop(n)
        elif got is None and p.returncode != 0:
            how = "nothing-added"
        else:
            fail(n, f"rc {p.returncode}, server said", str(got))
        outcomes[how] = outcomes.get(how, 0) + 1
        if server.poll() is not None:
            fail(n, "the running server ended", str(server.returncode))
        left = gone(keep)
        if left:
            fail(n, "processes left", str(left))
        if mounts() != baseline:
            fail(n, "mount table changed", str(set(mounts()) ^ set(baseline)))
        remount(n, other, oimg)
        again = add(BINARY, SOCKET, second)
        got = control.until(answer)
        if again.returncode != 0 or got != f"READY {ip} 20493":
            fail(n, "rerun failed", f"after {killed}: {again.stderr[-300:]} {got}")
        stop(n)
        remount(n, other, oimg)
        if n % 100 < stride:
            print(f"... step {n} {outcomes} {killed}", flush=True)
        if not killed:
            break
        n += stride
    server.send_signal(signal.SIGTERM)
    server.wait(60)
    print(f"PASS add {tree} steps {start_at}..{n} stride {stride}: {outcomes}")
