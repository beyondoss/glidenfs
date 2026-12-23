"""Read inode times from the already hashed ext4 replay image."""
from pathlib import Path
import re
import subprocess


def recovered_mtime(image: Path, inode: str, tree: str = "/d000") -> tuple[int, int]:
    mtime, = _stat_times(image, inode, f"{tree}/data", 1048576, 1, ("mtime",))
    return mtime


def recovered_linked(image: Path, inode: str, tree: str = "/d000") -> tuple[tuple[int, int], tuple[int, int]]:
    """Require both names to resolve to the extended file, including its raw inode times."""
    def read(name):
        return _stat_times(image, inode, f"{tree}/{name}", 1052709, 2, ("mtime", "ctime"))

    stamps = read("data")
    if read("alias") != stamps:
        raise ValueError("recovered link timestamps disagree")
    return stamps


def _stat_times(image, inode, name, size, links, timestamps):
    stat = subprocess.run(["/usr/sbin/debugfs", "-R", f"stat {name}", image],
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
    field("User:", rf"1000 +Group: +1000 +Project: +0 +Size: +{size}")
    field("Links:", rf"{links} +Blockcount: +[0-9]+")
    # The extra ctime and mtime fields end 8 and 12 bytes past the original inode.
    if int(field("Size of extra inode fields:", r"[0-9]+")[0]) < 12:
        raise ValueError("missing extended mtime")

    def timestamp(label):
        raw = field(label + ":", r"0x([0-9a-f]{8}):([0-9a-f]{8}) -- [A-Za-z ]+[0-9 ]+ [0-9:]{8} [0-9]{4}")
        # ext4_decode_extra_time adds the epoch to signed 32-bit seconds.
        seconds = int.from_bytes(bytes.fromhex(raw[1]), "big", signed=True)
        extra = int(raw[2], 16)
        nanoseconds = extra >> 2
        if nanoseconds >= 1_000_000_000:
            raise ValueError(f"invalid recovered {label} nanoseconds")
        return seconds + ((extra & 3) << 32), nanoseconds

    return tuple(timestamp(label) for label in timestamps)
