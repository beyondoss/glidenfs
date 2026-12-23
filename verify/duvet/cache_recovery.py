"""Read the filesystem warning after a failed COMMIT through a cache VM."""
from hashlib import sha256
from pathlib import Path
import re
import sys

from commit_wire import require
from reclaim_disk import debugfs, tree, ITEM, SIZE, REPLAY, manifest
from ext4_time import recovered_mtime


def journal(text):
    events = [re.sub(r"^\[ *[0-9]+\.\d{6}\] ", "", line) for line in text.splitlines()
              if re.search(r"(EXT4-fs|JBD2).*(warn|error|abort|corrupt|failed|recovery complete)"
                           r"|I/O error|kernel panic|GLIDENFS_UNMOUNTED", line, re.I)]
    require(len(events) == 5 and
            re.fullmatch(r"EXT4-fs warning \(device vda\): ext4_clear_journal_err:\d+: "
                         r"Filesystem error recorded from previous mount: IO failure", events[0])
            and re.fullmatch(r"EXT4-fs warning \(device vda\): ext4_clear_journal_err:\d+: "
                             r"Marked fs in need of filesystem check\.", events[1])
            and events[2:] == ["EXT4-fs (vda): warning: mounting fs with errors, running e2fsck is recommended",
                               "EXT4-fs (vda): recovery complete", "GLIDENFS_UNMOUNTED"],
            "unexpected writeback recovery diagnostics")


def fsck(text):
    lines = text.splitlines()
    require(len(lines) == 7 and re.fullmatch(r"e2fsck [0-9.]+ \([^)]+\)", lines[0])
            and all(line.startswith(f"Pass {n}: Checking ") for n, line in enumerate(lines[1:6], 1))
            and re.fullmatch(r"replay.img: \d+/\d+ files \([\d.]+% non-contiguous\), \d+/\d+ blocks",
                             lines[-1]), "writeback fsck")


def disk(store, inode, item):
    journal((store / "journal.log").read_text())
    hashes = manifest(store, "hashes", REPLAY)
    hashes.update(manifest(store, "first/before.sha256", ("first/before.img",)))
    fsck((store / "fsck.log").read_text())
    image = store / "replay.img"
    stats = debugfs(image, "stats")
    require(re.findall(rb"(?m)^Filesystem state: +(.+)$", stats) == [b"clean with errors"]
            and not re.search(rb"needs_recovery|orphan_present", stats), "expected recorded filesystem error")
    uuid, = re.findall(rb"(?m)^Filesystem UUID: +([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$", stats)
    root = tree(image)
    entries = debugfs(image, f"ls -p {root}")
    rows = re.fullmatch(rb"/([1-9][0-9]*)/040700/1000/1000/\.//\n/([1-9][0-9]*)/040700/1000/1000/\.\.//\n"
                        rb"/([1-9][0-9]*)/100644/1000/1000/item/31/\n"
                        rb"/([1-9][0-9]*)/100644/1000/1000/data/1048576/\n+", entries)
    require(rows and len(set(rows.groups())) == 4 and (int(rows[3]), int(rows[4])) == (item, inode),
            "writeback recovered directory")
    stamp = recovered_mtime(image, str(inode), root)
    require(debugfs(image, f"cat {root}/item") == ITEM, "writeback sibling")
    data = debugfs(image, f"cat {root}/data")
    require(data == bytes(SIZE) and (store / "data").read_bytes() == data
            and (store / "entries").read_bytes() == entries and (store / "item").read_bytes() == ITEM,
            "writeback recovered files")
    raw = store / "replay/read.img"
    require(recovered_mtime(raw, str(inode), root) == stamp
            and debugfs(raw, f"cat {root}/data") == data, "writeback before journal replay")
    return dict(volume=uuid.decode(), sha256=sha256(data).hexdigest(), recovered_mtime=stamp,
                mode="100644", uid=1000, gid=1000, size=SIZE, inode=inode, lost_overwrite_bytes=4096, hashes=hashes,
                state="clean with errors")


if __name__ == "__main__":
    journal(Path(sys.argv[1]).read_text())
