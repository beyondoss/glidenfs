#!/usr/bin/env python3
"""Root, throwaway machine, glidenfs and glidenfs-prepare in /usr/local/bin. kill_prepare.py start|add [--tree] [FROM [STEP]]
Kill glidenfs-prepare (or one of its helpers; --tree: all of them) at every system call, then require: host mount table unchanged,
no process left, the volume unmounts (nothing holds it), and the same command works when run again."""
import os, signal, socket, subprocess, sys, time

from killlib import HERE, USER, Lines, fail, gone, ip, mounts, processes, remount, sh, volume

mode = sys.argv[1]
tree = ["--tree"] if "--tree" in sys.argv else []
nums = [int(a) for a in sys.argv[2:] if a.isdigit()]
start_at, stride = (nums + [1, 1])[0], (nums + [1, 1])[1] if len(nums) > 1 else 1

root, img = volume(1)
sh("mkdir -p /sys/fs/cgroup/oo")
export = ["--export", ip, "20491", root, ip, "268435456"]
prepare = ["/usr/local/bin/glidenfs-prepare", "--user", f"{USER}:{USER}"]
outcomes = {}
err = open(f"/tmp/kill-{mode}{''.join(tree)}.err", "w+")

if mode == "start":
    command = prepare + ["--cgroup", "/sys/fs/cgroup/oo"] + export + ["--", "/usr/local/bin/glidenfs", "--recovery", "--attested"]
    baseline = mounts()
    n = start_at
    while True:
        err.seek(0); err.truncate()
        p = subprocess.Popen(["python3", f"{HERE}/step.py", *tree, str(n), "--", *command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=err, start_new_session=True)
        out, step = Lines(p.stdout), None
        ready = False
        end = time.time() + 30
        while time.time() < end:
            if out.get(0.02) == "READY":
                ready = True
                break
            if p.poll() is not None:
                break
        if ready:
            # the server itself runs: it survived the kill of a helper, or preparation was already over
            for pid, c in processes():
                if b"--handed-over" in c:
                    os.kill(int(pid), signal.SIGTERM)
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            fail(n, "did not end", str(processes()))
        err.seek(0); said = err.read()
        killed = [l for l in said.splitlines() if l.startswith("STEP killed")]
        finished = not killed
        how = "started" if ready else ("main-killed" if p.returncode == 137 else "failed-and-said" if "glidenfs" in said else "silent")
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
        q = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if Lines(q.stdout).until(lambda l: l == "READY") != "READY":
            q.kill()
            fail(n, "rerun did not reach READY", f"after {killed} :: {q.stderr.read().decode()[-500:]}")
        q.send_signal(signal.SIGTERM)
        q.wait(30)
        left = gone()
        if left:
            fail(n, "processes left after the rerun", str(left))
        if n % 100 < stride:
            print(f"... step {n} {outcomes} {killed}", flush=True)
        if finished:
            break
        n += stride
    print(f"PASS start {tree} steps {start_at}..{n} stride {stride}: {outcomes}")
else:
    other, oimg = volume(2)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    server = subprocess.Popen(prepare + export + ["--", "/usr/local/bin/glidenfs", "--launcher", "2", "--recovery", "--attested"],
                              stdin=theirs, stdout=subprocess.PIPE, stderr=open("/tmp/kill-add-server.err", "w"))
    theirs.close()
    said = Lines(server.stdout)
    assert said.until(lambda l: l == "READY")
    time.sleep(0.5)
    keep = frozenset(p for p, _ in processes())
    baseline = mounts()
    add = prepare + ["--add", "--export", ip, "20493", other, ip, "271581187"]
    answer = lambda l: l.split()[0] in ("READY", "REFUSED", "STOPPED", "DOWN")

    def stop(n):
        ours.sendall(f"STOP {ip} 20493\n".encode())
        got = said.until(lambda l: l.startswith("STOPPED "))
        if got != f"STOPPED {ip} 20493 clean":
            fail(n, "STOP answered", str(got))

    n = start_at
    while True:
        err.seek(0); err.truncate()
        p = subprocess.Popen(["python3", f"{HERE}/step.py", *tree, str(n), "--", *add], stdin=ours.fileno(), stdout=subprocess.DEVNULL, stderr=err)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            fail(n, "did not end", str(processes()))
        err.seek(0); text = err.read()
        killed = [l for l in text.splitlines() if l.startswith("STEP killed")]
        if p.returncode != 0 and p.returncode != 137 and "glidenfs" not in text:
            fail(n, f"rc {p.returncode} with nothing said", text[-500:])
        got = said.until(answer, 0.6 if p.returncode else 30)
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
        again = subprocess.run(add, stdin=ours.fileno(), capture_output=True, text=True, timeout=60)
        got = said.until(answer)
        if again.returncode != 0 or got != f"READY {ip} 20493":
            fail(n, "rerun failed", f"after {killed}: {again.stderr[-300:]} {got}")
        stop(n)
        remount(n, other, oimg)
        if n % 100 < stride:
            print(f"... step {n} {outcomes} {killed}", flush=True)
        if not killed:
            break
        n += stride
    ours.close()
    server.wait(60)
    print(f"PASS add {tree} steps {start_at}..{n} stride {stride}: {outcomes}")
