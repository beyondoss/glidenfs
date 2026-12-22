"""Recheck the NFS guest during a cache VM writeback failure."""
from hashlib import sha256
import re

from commit_limits import images
from commit_wire import SERVER_THREAD, require
from writeback_guest import fence


def check(stdout: str, stderr: str, kernel: str, server: str | None):
    data = sha256(bytes(1 << 20)).hexdigest()
    item = sha256(b"x" * 31).hexdigest()
    require(stdout == f"READY\nOBSERVED data={data} item={item}\nOBSERVED HELD\nOBSERVED SYNC\n",
            "cache NFS markers")
    require(server is None or re.fullmatch("[0-9a-f]{64}", server), "cache candidate digest")
    images(stderr, kernel, server)
    require(stderr.endswith("\n"), "cache incomplete trace")
    rows = iter(line.rstrip() for line in stderr.splitlines())

    def take(pattern, name):
        match = re.fullmatch(pattern, next(rows, ""))
        require(match, "cache NFS " + name)
        return match

    boot = take(r"Linux (\S+), TCP 127\.0\.0\.1:\d+", "boot")
    take(rf"{kernel}  /boot/vmlinuz-{re.escape(boot[1])}", "kernel")
    tools = set()
    for line in rows:
        tool = re.fullmatch(r"[0-9a-f]{64}  \S+/root/(init|bin/[\w.-]+)", line)
        if not tool:
            break
        require(tool[1] not in tools, "cache duplicate tool")
        tools.add(tool[1])
    require({"init", "bin/extent-filefrag"} <= tools and ("bin/glidenfs" in tools) == bool(server),
            "cache guest tools")

    # A reported boot-time netdev stall precedes the seed observation.
    # Retain it separately. No warnings or extra errors during the trial.
    stamp = r"\[ *(\d+\.\d{6})\] "
    watchdog = re.fullmatch(stamp + r"virtio_net virtio0 eth0: NETDEV WATCHDOG: CPU: \d+: "
                            r"transmit queue 0 timed out (\d+) ms", line)
    if watchdog:
        take(stamp + r"virtio_net virtio0 eth0: TX timeout on queue: 0, sq: output\.0, vq: 0x[0-9a-f]+, "
             r"name: output\.0, \d+ usecs ago", "watchdog")
        line = next(rows, "")
    if server is None:
        require(re.fullmatch(r"rpc\.mountd: Version [\d.]+ starting", line), "cache mountd")
        take(r"-3 \+4 -4\.0 \+4\.1 -4\.2", "minor version")
        take(stamp + r"NFSD: Using nfsdcld client tracking operations\.", "nfsd")
        take(stamp + r"NFSD: no clients to reclaim, skipping NFSv4 grace period \(net [0-9a-f]+\)", "grace")
        line = next(rows, "")
    require(line == "Filesystem type is: ef53", "cache NFS filesystem")
    take(r"File size of data is 1048576 \(2048 blocks of 512 bytes\)", "file size")
    take(r" *ext: +logical_offset: +physical_offset: +length: +expected: +flags:", "extent columns")
    extent = take(r" *0: +0\.\. *2047: +([1-9]\d*)\.\. *(\d+): +2048: +last,eof", "extent")
    first, last = map(int, extent.groups())
    require(first + 2047 == last < 131072, "cache NFS extent bounds")
    take("data: 1 extent found", "extent count")
    offset = first * 512
    take(f"CACHE_TARGET {offset}", "target")
    if server is None:
        take(r'rpc\.mountd: v4\.1 client attached: 0x[0-9a-f]+ from "10\.0\.2\.2:\d+"', "client")

    progress = r" uptime=(\d+\.\d{2}) dev=([1-9]\d*):16 stat=\d+(?: +\d+){16}"
    sample = take("COMMIT_IO held" + progress, "held device")
    device = f"{sample[2]},16"
    take(r"# entries-in-buffer/entries-written: 1/1 +#P:2", "held count")
    task = SERVER_THREAD if server else "nfsd"
    held = take(rf"HELD_ENTRY ({task}-[1-9]\d*) (\d+\.\d{{6}}): dev {device} ino ([1-9]\d*)", "held entry")
    key = f"dev {device} ino {held[3]}"
    # The vdb journal WRITE failed separately from the cache guest's
    # physical data block. Do not equate either sector with CACHE_TARGET.
    error = take(stamp + r"I/O error, dev vdb, sector (\d+) op 0x1:\(WRITE\) flags 0x[0-9a-f]+ "
                 r"phys_seg \d+ prio class \d+", "journal write")
    sector = int(error[2])
    abort = take(stamp + r"Aborting journal on device vdb-8\.", "journal abort")
    require(0 < sector < 131072 and not first <= sector <= last
            and float(error[1]) <= float(abort[1]), "cache journal sector or ordering")
    if server:
        take(re.escape(fence(2049)), "export failure")
    selected = take(rf"EXT4_SELECTED dev {device} data {held[3]} item ([1-9]\d*)", "selected data")
    completed = take("COMMIT_IO sync" + progress, "sync device")
    require(selected[1] != held[3] and completed[2] == sample[2]
            and float(completed[1]) >= float(sample[1]), "cache NFS inode or device")
    take(r"# entries-in-buffer/entries-written: 2/2 +#P:2", "sync count")
    prefix = rf" *{held[1]} +\[00[01]\] +\S+ +"
    take(prefix + re.escape(held[2]) + rf": ext4_sync_file_enter: {key} parent \d+ datasync 0", "entry")
    end = take(prefix + rf"(\d+\.\d{{6}}): ext4_sync_file_exit: {key} ret -5", "exit")
    require(float(end[1]) > float(held[2]), "cache NFS sync ordering")
    take(f"EXT4_SYNC {key}  enter 1 exit 1 failed 1 intact 1", "sync summary")
    take(r"qemu-system-x86_64: terminating on signal 15 from pid \d+ \(bash\)", "teardown")
    require(next(rows, None) is None, "cache NFS trailing messages")
    return dict(offset=offset, inode=int(held[3]), item_inode=int(selected[1]), device=device,
                task=held[1], start=held[2], end=end[1], ret=-5, journal_sector=sector,
                journal_abort=abort[1], export_failure=server is not None,
                startup_watchdog_ms=int(watchdog[2]) if watchdog else None)
