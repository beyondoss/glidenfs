"""Bind concurrent WRITE and COMMIT to one held ext4 sync and its actual EIO."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import SERVER_THREAD, require
from writeback_guest import EIO, direct, fence, mapping
from writeback_overlap import controls, wire


def guest(stdout, log, server, kernel, trial, same):
    require(stdout == "READY\nFAULT HELD\nFAULT ENTERED\nFAULT WRITTEN\nFAULT RELEASED\nFAULT EIO\nFAULT CHECKED\n",
            "overlap markers")
    rows, boot, block, device = mapping(
        log, server, kernel, trial, ["fault", "fault-overlap", "overlap-sync", "init"],
        r"|^OVERLAP |^HELD_ENTRY |^EXT4_SYNC |entries-in-buffer|ext4_sync_file_|/run/item-bytes")
    target = re.fullmatch(r"OVERLAP dev=(\d+):0 data=([1-9]\d*) item=([1-9]\d*)", next(rows, ""))
    require(target and target[2] != target[3] and target[1] + ":0" != device, "overlap target")
    key = f"dev {target[1]},0 ino {target[2]}"

    def count(n):
        require(re.fullmatch(rf"# entries-in-buffer/entries-written: {n}/{n} +#P:2", next(rows, "")),
                "overlap trace count")

    task = SERVER_THREAD if server else "nfsd"
    count(1)
    line = next(rows, "")
    held = re.fullmatch(rf"HELD_ENTRY ({task}-[1-9]\d*) (\d+\.\d{{6}}): {key}", line)
    require(held, "overlap entry")
    count(1)
    require(next(rows, None) == line, "overlap changed sync")
    require(re.fullmatch(rf"(?:\[ *\d+\.\d+\] )?Buffer I/O error on device dm-0, logical block {block}",
                         next(rows, "")), "overlap failed block")
    if server:
        require(next(rows, None) == fence(2049), "overlap export failure")
    count(2)
    prefix = rf" *{held[1]} +\[00[01]\] +\S+ +"
    require(re.fullmatch(prefix + re.escape(held[2]) + rf": ext4_sync_file_enter: {key} parent \d+ datasync 0",
                         next(rows, "")), "overlap final entry")
    end = re.fullmatch(prefix + rf"(\d+\.\d{{6}}): ext4_sync_file_exit: {key} ret -5", next(rows, ""))
    require(end and int(end[1].replace(".", "")) > int(held[2].replace(".", ""))
            and next(rows, None) == f"EXT4_SYNC {key}  enter 1 exit 1 failed 1 intact 1", "overlap sync exit")
    require(next(rows, None) == EIO and next(rows, None) == f"0 131072 linear {device} 0",
            "overlap independent EIO")
    # Data block zero lost the M overwrite. B changed either the adjacent block or item.
    data = sha256(bytes(4096) + (b"B" * 4096 if same else bytes(4096))).hexdigest()
    item = sha256((b"x" if same else b"B") * 31).hexdigest()
    for _ in range(2):
        direct(rows, data)
        require(next(rows, None) == f"{item}  /run/item-bytes", "overlap item")
    require(next(rows, None) is None, "overlap trailing evidence")
    return dict(boot=boot, block=block, device=device, inode=target[2], item_inode=target[3],
                task=held[1], start=held[2], end=end[1], data_sha256=data, item_sha256=item)


def guest_controls(stdout, log, server, kernel, trial, same):
    for label, pattern, replacement, reason in (
        ("guest nonce", r"^FAULT TRIAL ", "FAULT TRIAL 0", "guest trial"),
        ("guest image", kernel, "0" * 64, "guest image"),
        ("fault extent", r" 8 error", " 16 error", "fault mapping"),
        ("second sync", r"(^HELD_ENTRY .*\n[^\n]+\nHELD_ENTRY )", r"\g<1>other", "overlap changed sync"),
        ("missing sample", r"^HELD_ENTRY [^\n]+\n", "", "overlap entry"),
        ("trace loss", r"1/1 +#P", "1/2 #P", "overlap trace count"),
        ("device error", r"logical block \d+", "logical block 0", "overlap failed block"),
        ("failed export", re.escape(fence(2049)), "", "overlap export failure"),
        ("successful sync", "ret -5", "ret 0", "overlap sync exit"),
        ("witness success", re.escape(EIO), "", "overlap independent EIO"),
        ("changed data", r"^\w+  /run/actual$", "changed  /run/actual", "direct reads"),
        ("changed item", r"^\w+  /run/item-bytes$", "changed  /run/item-bytes", "overlap item"),
    ):
        changed = re.sub(pattern, replacement, log, count=1, flags=re.M)
        try:
            guest(stdout, changed, server, kernel, trial, same)
        except ValueError as error:
            require(str(error) == reason, f"unexpected {label} rejection: {error}")
            yield label
        else:
            raise ValueError(f"accepted overlap mutation: {label}")


def readback(run, kernel):
    sys.path.insert(0, str(run))
    server = sha256((run / "server").read_bytes()).hexdigest()
    base = run / "live_overlapping_writeback-capture"
    trials, captures = {}, {}

    def record(path):
        raw = path.read_bytes()
        captures[str(path.relative_to(run))] = sha256(raw).hexdigest()
        return raw

    lines = record(base / "manifest").decode().splitlines()
    require(len(lines) == 6 and lines[0] == "candidate_sha256=" + server
            and re.fullmatch(r"nonce=\d+", lines[1]), "overlap manifest")
    nonce = int(lines[1][6:])
    require(nonce < 2**64, "overlap nonce")
    for case, same in (("same", True), ("different", False)):
        seed = nonce ^ int(same)
        for peer in ("linux", "candidate"):
            label = f"{peer}-{case}"
            candidate = peer == "candidate"
            directory = base / label
            raw = record(directory / "client.wire")
            row = wire(raw, candidate, seed, same)
            expected = ["Error(5)"] * 3 if candidate else ["Error(5)", "NewVerifier", "NewVerifier"]
            require(row["outcomes"] == expected and lines[2 + len(trials)] == f"{label} Ok([{', '.join(expected)}])",
                    "overlap results")
            args = (record(directory / "stdout").decode(), record(directory / "stderr").decode(),
                    server if candidate else None, kernel, f"{seed}-{case}", same)
            row["guest"] = guest(*args)
            if candidate:
                row["controls"] = controls(raw, seed, same) + list(guest_controls(*args))
            trials[label] = row
    require(len({row["guest"]["boot"] for row in trials.values()}) == 4
            and len({h for p, h in captures.items() if p.endswith(".wire")}) == 4, "reused overlap trial")
    return dict(server=server, kernel=kernel, trials=trials, captures=captures)


if __name__ == "__main__":
    print(json.dumps(readback(Path(sys.argv[1]), sys.argv[2]), sort_keys=True))
