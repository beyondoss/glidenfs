"""Read the prefix trial's data mtime from the already hashed replay image."""
from pathlib import Path
import re
import subprocess


def recovered_mtime(image: Path, inode: str) -> tuple[int, int]:
    stat = subprocess.run(["/usr/sbin/debugfs", "-R", "stat /d000/data", image],
                          check=True, capture_output=True, text=True, env={"LC_ALL": "C", "TZ": "UTC"})
    # debugfs can report errors on stderr even when its exit status is zero.
    if not re.fullmatch(r"debugfs [0-9.]+ \([^()\n]+\)\n", stat.stderr):
        raise ValueError("unexpected debugfs diagnostic")

    def field(label, pattern):
        rows = [line.strip() for line in stat.stdout.splitlines() if line.lstrip().startswith(label)]
        if len(rows) != 1 or not (match := re.fullmatch(pattern, rows[0][len(label):].strip())):
            raise ValueError(f"invalid recovered {label}")
        return match

    header = field("Inode:", r"([1-9][0-9]*) +Type: +regular +Mode: +0644 +Flags: 0x[0-9a-f]+")
    if header[1] != inode:
        raise ValueError("wrong recovered inode")
    field("User:", r"1000 +Group: +1000 +Project: +0 +Size: +1048576")
    field("Links:", r"1 +Blockcount: +[0-9]+")
    # i_mtime_extra ends 12 bytes past the original 128-byte inode.
    if int(field("Size of extra inode fields:", r"[0-9]+")[0]) < 12:
        raise ValueError("missing extended mtime")
    raw = field("mtime:", r"0x([0-9a-f]{8}):([0-9a-f]{8}) -- [A-Za-z ]+[0-9 ]+ [0-9:]{8} [0-9]{4}")
    # ext4_decode_extra_time adds the epoch to signed 32-bit i_mtime.
    seconds = int.from_bytes(bytes.fromhex(raw[1]), "big", signed=True)
    extra = int(raw[2], 16)
    nanoseconds = extra >> 2
    if nanoseconds >= 1_000_000_000:
        raise ValueError("invalid recovered mtime nanoseconds")
    return seconds + ((extra & 3) << 32), nanoseconds
