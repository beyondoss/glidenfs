"""Check marker bytes on an independent copy of the crashed GlideFS cache."""
from pathlib import Path
import re
import subprocess
import tempfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_barrier(trace, marker, size):
    """Check QEMU's NBD requests and simple replies over the isolated fsync step."""
    pending = {}
    writes = completed = flushed = fua = barriers = 0
    covered = False
    for line in trace.splitlines():
        if line.startswith("nbd_send_request "):
            fields = re.search(r"\.from = (\d+), \.len = (\d+), \.cookie = (\d+), "
                               r"\.flags = (0x[0-9a-f]+), \.type = (\d+) ", line)
            require(fields is not None, "unrecognized NBD request")
            offset, length, cookie, flags, op = (int(x, 0) for x in fields.groups())
            require(cookie not in pending and op in (0, 1, 3), "unexpected NBD operation")
            require(flags == 0 or (op == 1 and flags == 1), "unexpected NBD flags")
            if op == 1:
                writes += 1
                covered |= offset <= marker and offset + length >= marker + size
            # Only count writes replied to before the FLUSH was issued.
            pending[cookie] = (op, flags, completed)
        elif line.startswith("nbd_receive_simple_reply "):
            fields = re.search(r"\.error = 0 \(success\), cookie = (\d+) ", line)
            require(fields is not None, "unsuccessful NBD reply")
            request = pending.pop(int(fields.group(1)), None)
            require(request is not None, "unmatched NBD reply")
            op, flags, prior = request
            if op == 1:
                if flags & 1:
                    fua += 1
                else:
                    completed += 1
            elif op == 3:
                barriers += 1
                flushed = max(flushed, prior)
        else:
            raise ValueError("unexpected NBD trace event")
    require(not pending and covered and flushed + fua == writes,
            "missing marker range, write completion or flush before cut")
    print(f"Marker offset {marker} covered by {writes} writes, {fua} with FUA, {barriers} flushes")


def run(*args):
    return subprocess.check_output(args, timeout=30)


def crashed_offset(expected):
    # Use a private copy. Replay the cache filesystem journal without running
    # GlideFS or either client. Later client writes can repeat the marker.
    with tempfile.TemporaryDirectory(dir="/dev/shm") as path:
        disk = Path(path) / "journal.img"
        cache = Path(path) / "cache"
        run("cp", "--sparse=always", "first/before.img", disk)
        disk.chmod(0o600)
        run("e2fsck", "-p", "-E", "journal_only", disk)
        run("debugfs", "-R", f"dump /state/fixture.cache {cache}", disk)
        data = cache.read_bytes()
    require(len(data) == 67108864 and data.count(expected) == 1,
            "expected unique synced file contents on crashed disk")
    return data.index(expected)


def main():
    prefix = b"client A creation\n"
    marker = b"client A cutproof\n"
    # Check the physical mapping independently on the final ext4 image.
    block = int(run("debugfs", "-R", "bmap /export/v000/d000/shared/first 0", "second/read.img"))
    stats = Path("superblock.log").read_text()
    match = re.search(r"^Block size: +(\d+)$", stats, re.M)
    require(match and block > 0, "missing final ext4 block mapping")
    offset = block * int(match[1])
    with Path("second/read.img").open("rb") as disk:
        disk.seek(offset + len(prefix))
        require(disk.read(len(marker)) == marker, "missing marker at final ext4 block location")
    if Path("cut.objects").exists():
        require(crashed_offset(prefix + marker) == offset,
                "cache bytes do not match final ext4 block location")
        print(f"Synced file found on pre-replay disk at offset {offset} in the cache")
    check_barrier(Path("first/marker.trace").read_text(), offset + len(prefix), len(marker))


if __name__ == "__main__":
    main()
