"""Check the disposable writeback guest's block mapping and direct reads."""
from hashlib import sha256
from pathlib import Path
import re

from commit_wire import require


SCRIPTS = Path(__file__).resolve().parents[1] / "linux"
ZERO = sha256(bytes(8192)).hexdigest()
EIO = "fault-dd: fsync failed for 'standard output': Input/output error"


def fence(port):
    # Every export process names its diagnostics after its port (report.rs),
    # so this also says which export failed.
    return f"export {port}: export writeback failed, recovery required: Input/output error (os error 5)"


def guest(directory: Path, server: str | None, kernel: str, healthy: bytes | None, trial):
    return observations((directory / "stdout").read_text(), (directory / "stderr").read_text(),
                        server, kernel, healthy, trial)


def direct(rows, expected=ZERO):
    for name in ("actual", "file-bytes"):
        require(next(rows, None) == f"{expected}  /run/{name}", "direct reads")


def mapping(trace, server, kernel, trial, scripts, extra=""):
    image, _, body = trace.partition("Filesystem type is: ef53\n")
    boots = re.findall(r"^FAULT TRIAL (\S+) boot=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$", image, re.M)
    require(len(boots) == 1 and boots[0][0] == trial and trace.count("FAULT TRIAL") == 1, "guest trial")
    require(re.findall(r"^(\w+)  /boot/vmlinuz-\S+$", image, re.M) == [kernel], "guest image")
    require(re.findall(r"^(\w+)  .*/root/bin/glidenfs$", image, re.M)
            == ([] if server is None else [server]), "guest server")
    sources = {"overlap-sync": "sync.awk"}
    expected = [(sha256((SCRIPTS / sources.get(name, name)).read_bytes()).hexdigest(), name) for name in scripts]
    require(re.findall(r"^(\w+)  .*/root/(fault-neighbor|fault|fault-overlap|overlap-sync|init)$", image, re.M)
            == expected, "guest scripts")
    # The guest serial log also contains unrelated nfsd startup messages.
    rows = (line.rstrip() for line in body.splitlines() if re.search(
        r"^ *0: |^\d+ \d+ |/run/(actual|file-bytes)|Buffer I/O error|^fault-dd:|^FAULT |^export \d+: export writeback" + extra, line))
    extent = re.fullmatch(r" *0: +0\.\. *(\d+): +(\d+)\.\. *(\d+): +(\d+): *(?:last,eof)?",
                          next(rows, ""))
    require(extent and body.startswith("File size of data is 1048576 (256 blocks of 4096 bytes)\n"),
            "fault extent")
    end, block, last, length = map(int, extent.groups())
    require(2 <= length == end + 1 <= 256 and block > 0 and block + length == last + 1 <= 16384,
            "fault extent")

    direct(rows)
    start = block * 8
    stop = start + 8
    first = re.fullmatch(rf"0 {start} linear (\d+:\d+) 0", next(rows, ""))
    require(first and next(rows, None) == f"{start} 8 error"
            and next(rows, None) == f"{stop} {131072-stop} linear {first[1]} {stop}", "fault mapping")
    return rows, boots[0][1], block, first[1]


def observations(stdout, trace, server, kernel, healthy, trial):
    returning = server is not None and trial.endswith("-true")
    markers = "READY\nFAULT EIO\nFAULT OLD\nFAULT OLD\n"
    if returning:
        markers += "FAULT REATTACHED\nFAULT OLD\n"
    require(stdout == markers, "guest markers")
    scripts = (["fault-neighbor"] if server else []) + ["fault", "init"]
    rows, boot, block, device = mapping(trace, server, kernel, trial, scripts)
    require(re.fullmatch(rf"(?:\[ *\d+\.\d+\] )?Buffer I/O error on device dm-0, logical block {block}",
                         next(rows, "")) and next(rows, None) == EIO, "fault EIO")
    require(next(rows, None) == f"0 131072 linear {device} 0", "fault mapping")
    direct(rows)
    result = {"boot": boot, "block": block, "device": device, "direct_sha256": ZERO, "observations": 4}
    if server is None:
        require(healthy is None, "neighbor data")
        direct(rows)
    else:
        require(healthy is not None and len(healthy) == 4096, "neighbor data")
        before = re.fullmatch(r"FAULT NEIGHBOR phase=before boot=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}) "
                              r"pid=(\d+) start=(\d+) sockets=(\d+):(\d+) fault=(\d+:\d+) healthy=(\d+:\d+) "
                              r"sha256=([0-9a-f]{64})", next(rows, ""))
        require(before and before[1] == boot and int(before[2]) > 1 and int(before[3]) > 0, "neighbor identity")
        sockets = list(map(int, before.group(4, 5)))
        require(min(sockets) > 0 and sockets[0] != sockets[1], "neighbor listeners")
        fault, good = (tuple(map(int, value.split(":"))) for value in before.group(6, 7))
        require(min(*fault, *good) > 0 and fault[0] != good[0], "neighbor devices")
        direct(rows)
        # The faulted export is served on its own port: no relay.
        require(next(rows, None) == fence(2049), "fault EIO")
        identity, _, digest = next(rows, "").partition(" sha256=")
        require(identity == before[0].split(" sha256=")[0].replace("phase=before", "phase=after"),
                "neighbor identity")
        require(before[8] == sha256(bytes(4096)).hexdigest() and digest == sha256(healthy).hexdigest(),
                "neighbor data")
        result.update(pid=int(before[2]), start=int(before[3]), sockets=sockets,
                      fault=before[6], healthy=before[7], healthy_sha256=[before[8], digest])
    direct(rows)
    if returning:
        # The same guest remounts the same file and starts a new server.
        target = f"fault={result['fault']} block={block}"
        original = f"boot={result['boot']} pid={result['pid']} start={result['start']}"
        old = re.fullmatch(rf"FAULT RETURN phase=before {original} {target} clients=([0-9a-f]{{64}})",
                           next(rows, ""))
        require(old, "return identity")
        require(next(rows, None) == "FAULT UNMOUNTED", "return unmount")
        direct(rows)
        new = re.fullmatch(rf"FAULT RETURN phase=after boot={result['boot']} pid=([0-9]+) start=([0-9]+) "
                           rf"{target} clients=([0-9a-f]{{64}})", next(rows, ""))
        require(new, "return identity")
        pid, started = map(int, new.group(1, 2))
        require(pid > 1 and pid != result["pid"], "return pid")
        require(started > result["start"], "return start")
        require(new[3] == old[1], "return clients")
        direct(rows)
        result.update(observations=6, return_pid=pid, return_start=started, clients=old[1])
    require(next(rows, None) is None, "direct reads")
    return result


def guest_controls(directory, server, kernel, healthy, trial):
    stdout = (directory / "stdout").read_text()
    log = (directory / "stderr").read_text()
    controls = [
        ("guest markers", log),
        ("guest trial", log.replace("FAULT TRIAL ", "FAULT TRIAL 0")),
        ("guest image", log.replace(kernel, "0"*64)),
        ("guest server", log.replace(server, "0"*64)),
        ("guest scripts", log.replace("/root/fault-neighbor", "/root/missing")),
        ("fault extent", log.replace("0..", "1..", 1)),
        ("fault mapping", log.replace(" 8 error", " 16 error")),
        ("fault EIO", log.replace(EIO, "")),
        ("direct reads", log.replace(ZERO, sha256(bytes(4096)).hexdigest(), 1)),
        ("neighbor identity", re.sub(r"(FAULT NEIGHBOR phase=after .* pid=)\d+", r"\g<1>1", log)),
        ("neighbor listeners", re.sub(r"sockets=(\d+):\d+", r"sockets=\1:\1", log)),
        ("neighbor devices", re.sub(r"(fault=(\d+):\d+ healthy=)\d+:", r"\1\2:", log)),
        ("neighbor data", log.replace(sha256(healthy).hexdigest(), "0"*64)),
    ]
    if server is not None and trial.endswith("-true"):
        row = observations(stdout, log, server, kernel, healthy, trial)
        changed_clients = f"{int(row['clients'], 16) ^ 1:064x}"
        controls += [
            ("return identity", re.sub(r"(FAULT RETURN phase=before .* block=)\d+", r"\g<1>0", log)),
            ("return unmount", log.replace("FAULT UNMOUNTED", "")),
            ("return pid", log.replace(f"pid={row['return_pid']} ", f"pid={row['pid']} ")),
            ("return start", log.replace(f"start={row['return_start']} ", f"start={row['start']} ")),
            ("return clients", log.replace(f"clients={row['clients']}", f"clients={changed_clients}", 1)),
        ]
    for reason, changed in controls:
        try:
            markers = stdout.replace("FAULT OLD", "FAULT UPDATED", 1) if reason == "guest markers" else stdout
            observations(markers, changed, server, kernel, healthy, trial)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")
