"""Check the first cache VM's physical mapping, ext4 syncs and GlideFS EIO."""
from hashlib import sha256
import re


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check(serial: str, glide: str, offset: int):
    require(type(offset) is int and 0 <= offset <= 67104768, "cache offset")
    require(serial.endswith("\n") and glide.endswith("\n"), "truncated cache log")
    rows = iter(line.rstrip() for line in serial.splitlines())

    def take(pattern):
        row = re.fullmatch(pattern, next(rows, ""))
        require(row, f"cache expected {pattern}")
        return row

    def expect(line):
        require(next(rows, None) == line, f"cache expected {line}")

    expect("READY")
    expect("DRAINED")
    header = take(r"CACHE_WRITEBACK boot=([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}) "
                  rf"daemon=[1-9]\d* dev=([1-9]\d*):0 inode=([1-9]\d*) offset={offset}")
    boot, major, inode = header.groups()
    extent = take(r" *\d+: +(\d+)\.\. *(\d+): +(\d+)\.\. *(\d+): +(\d+):"
                  r"(?: +\d+:)?(?: +(?:last|eof|last,eof))?")
    logical, end, physical, last, size = map(int, extent.groups())
    at = offset // 512
    require(offset % 512 == logical % 8 == physical % 8 == size % 8 == 0
            and logical <= at <= end - 7 and end < 131072 and 0 < physical <= last < 1048576
            and end + 1 - logical == last + 1 - physical == size, "cache extent")
    sector = physical + at - logical
    stop = sector + 8
    require(stop < 1048576 and sector % 8, "expected two cache buffers")

    def zeros():
        for name in ("raw", "file"):
            expect(f"{sha256(bytes(4096)).hexdigest()}  /run/wb-{name}")

    zeros()
    disk = take(rf"0 {sector} linear ([1-9]\d*:0) 0")[1]
    require(disk != major + ":0", "cache device alias")
    expect(f"{sector} 8 error")
    expect(f"{stop} {1048576-stop} linear {disk} {stop}")
    expect("WRITEBACK_ARMED")
    take(r"CACHE_IO uptime=\d+\.\d+ dev=vda stat= *\d+(?: +\d+){16}")
    take(r"# entries-in-buffer/entries-written: 4/4 +#P:2")
    key = f"dev {major},0 ino {inode}"
    previous = 0
    parent = None
    syncs = []
    for status in (-5, 0):
        task = None
        for op in ("enter", "exit"):
            row = take(r"CACHE_SYNC +tokio-runtime-w-([1-9]\d*) +\[00[01]\] +\S+ +"
                       rf"(\d+\.\d{{6}}): ext4_sync_file_{op}: {key} "
                       + (r"parent ([1-9]\d*) datasync 0" if op == "enter" else rf"ret ({status})"))
            stamp = int(row[2].replace(".", ""))
            require(stamp > previous, "cache sync order")
            previous = stamp
            if op == "enter":
                require(parent is None or parent == row[3], "cache parent")
                task, parent = row[1], row[3]
            else:
                require(task == row[1], "cache sync task")
                syncs.append(int(row[3]))
            if status == -5:
                # sync.awk also prints the first entry and exit without a prefix.
                expect(row[0].removeprefix("CACHE_SYNC "))
    expect(f"EXT4_SYNC {key}  enter 2 exit 2 failed 1 intact 1")
    for block in (sector // 8, (stop - 1) // 8):
        take(rf"\[ *\d+\.\d+\] Buffer I/O error on device dm-0, logical block {block}")
    expect(f"0 1048576 linear {disk} 0")
    expect(extent[0])
    zeros()
    expect("WRITEBACK_RESTORED")
    require(next(rows, None) is None, "extra cache event")

    log = re.sub(r"\x1b\[[0-9;]*[mK]", "", glide)
    _, drain, live = log.rpartition("Drain complete — all exports synced to S3.")
    require(drain and log.count("cache error mapped") == log.count("I/O error:") == 1
            and not re.search(r"ERROR|glidefs::failloud|metadata store unreachable|durability weakened|WAL replay failed", log)
            and not re.search(r"disconnect|Draining export|rotated data file|Shutdown complete", live)
            and re.search(r"Client selected export: fixture\n.*? WARN glidefs::block::error: "
                          r"cache error mapped to EIO error=I/O error: Input/output error \(os error 5\)$",
                          live, re.S), "GlideFS cache error")
    return dict(boot=boot, sector=sector, inode=int(inode), syncs=syncs)
