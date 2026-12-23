"""Match a reclaimed READ and four guest snapshots to two offline ext4 images."""
from hashlib import file_digest, sha256
from pathlib import Path
import re
import subprocess

from commit_wire import require
from ext4_time import recovered_mtime

SIZE, BLOCK = 1 << 20, 4096
TAIL = bytes(SIZE - BLOCK)
ITEM = b"x" * 31
REPLAY = ("replay/read.img", "replay.img", "entries", "data", "item")


def manifest(store, filename, names):
    hashes = {}
    for name in names:
        with (store / name).open("rb") as f:
            hashes[name] = file_digest(f, "sha256").hexdigest()
    expected = "".join(f"{digest}  {name}\n" for name, digest in hashes.items())
    require((store / filename).read_bytes() == expected.encode(), f"reclaim {filename}")
    return hashes


def guest(observations):
    stages = ("BASELINE", "RECOVERED", "CHECKED", "RESTORED")
    require(len(observations) == len(stages), "reclaim guest roster")
    records = {}
    for stage, line in zip(stages, observations, strict=True):
        match = re.fullmatch(rf"OBSERVED {stage} ([1-9][0-9]*) {SIZE} ([0-9]+) ([0-9a-f]{{64}})", line)
        require(match, f"reclaim {stage} snapshot")
        records[stage] = {"inode": match[1], "size": SIZE, "mtime_seconds": int(match[2]), "sha256": match[3]}
    require(records["RECOVERED"] == records["CHECKED"], "reclaim changed before resend")
    require(len({row["inode"] for row in records.values()}) == 1, "reclaim guest inode")
    require(records["BASELINE"]["sha256"] == sha256(b"A" * BLOCK + TAIL).hexdigest(), "reclaim baseline")
    return records


def debugfs(image, command):
    output = subprocess.run(["/usr/sbin/debugfs", "-R", command, image], check=True,
                            capture_output=True, env={"LC_ALL": "C", "TZ": "UTC"}, timeout=30)
    require(re.fullmatch(rb"debugfs [0-9.]+ \([^()\n]+\)\n", output.stderr), "reclaim debugfs diagnostic")
    return output.stdout


def tree(image):
    """Where the test files are: under v000 on a confined server's volume."""
    return "/v000/d000" if b"/v000/" in debugfs(image, "ls -p /") else "/d000"


def inspect(image, observation):
    stats = debugfs(image, "stats")
    uuid, = re.findall(rb"(?m)^Filesystem UUID: +([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$", stats)
    require(re.findall(rb"(?m)^Filesystem state: +(.+)$", stats) == [b"clean"]
            and not re.search(rb"needs_recovery|orphan_present", stats), "unclean reclaim image")
    root = tree(image)
    entries = debugfs(image, f"ls -p {root}")
    rows = re.fullmatch(rb"/([1-9][0-9]*)/040700/1000/1000/\.//\n/([1-9][0-9]*)/040700/1000/1000/\.\.//\n"
                        rb"/([1-9][0-9]*)/100644/1000/1000/item/31/\n"
                        rb"/([1-9][0-9]*)/100644/1000/1000/data/1048576/\n+", entries)
    require(rows and len(set(rows.groups())) == 4 and rows[4].decode() == observation["inode"],
            "reclaim metadata")
    stamp = recovered_mtime(image, observation["inode"], root)
    require(stamp[0] == observation["mtime_seconds"], "reclaim mtime")
    require(debugfs(image, f"cat {root}/item") == ITEM, "reclaim item")
    data = debugfs(image, f"cat {root}/data")
    require(data[BLOCK:] == TAIL and sha256(data).hexdigest() == observation["sha256"], "reclaim data")
    return uuid.decode(), entries, list(stamp), data[:BLOCK]


def check(store: Path, observations: list[str], read_sha256: str) -> dict:
    records = guest(observations)
    hashes = manifest(store, "hashes", REPLAY)
    hashes.update(manifest(store, "restored.sha256", ("restored.img",)))
    require("GLIDENFS_UNMOUNTED" in (store / "journal.log").read_text().splitlines()
            and all("Pass 5:" in (store / name).read_text() for name in ("fsck.log", "restored/fsck.log")),
            "reclaim journal or fsck")
    uuid, entries, before, block = inspect(store / "replay.img", records["RECOVERED"])
    require(hashes["entries"] == sha256(entries).hexdigest() and hashes["item"] == sha256(ITEM).hexdigest()
            and hashes["data"] == records["RECOVERED"]["sha256"], "reclaim extracted files")
    require(sha256(block).hexdigest() == read_sha256 and all(byte in b"AB" for byte in block),
            "reclaim READ differs from image or expected bytes")
    final_uuid, final_entries, after, restored = inspect(store / "restored.img", records["RESTORED"])
    require(uuid == final_uuid and entries == final_entries, "reclaim volume or inodes changed")
    require(restored == b"B" * BLOCK, "reclaim resend incomplete")

    # Each old byte is an acknowledged B that failed to survive the cut.
    # An intact block cannot establish that a resend repaired anything.
    lost = block.count(b"A")
    return {"lost_bytes": lost, "outcome": "healed" if lost else "intact", "read_sha256": read_sha256,
            "volume_uuid": uuid, "inode": records["BASELINE"]["inode"], "disk": hashes,
            "observations": records, "time_modify": {"recovered": before, "restored": after},
            "data_attributes": {"mode": "100644", "uid": 1000, "gid": 1000, "size": SIZE}}
