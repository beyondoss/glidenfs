"""Synthetic NFS guest transcripts, independent of private VM output."""
from hashlib import sha256
from pathlib import Path
import unittest

from cache_nfs import check
from writeback_guest import fence


KERNEL, SERVER = "1" * 64, "2" * 64
INIT = sha256((Path(__file__).resolve().parents[1] / "linux/init").read_bytes()).hexdigest()
OUT = ("READY\nOBSERVED data=" + sha256(bytes(1 << 20)).hexdigest() + " item="
       + sha256(b"x" * 31).hexdigest() + "\nOBSERVED HELD\nOBSERVED SYNC\n")


def trace(candidate):
    peer = "nfs-worker" if candidate else "nfsd"
    start = f"{SERVER}  /guest/root/bin/glidenfs\n" if candidate else (
        "rpc.mountd: Version 1.2 starting\n-3 +4 -4.0 +4.1 -4.2\n"
        "[ 1.000001] NFSD: Using nfsdcld client tracking operations.\n"
        "[ 1.000002] NFSD: no clients to reclaim, skipping NFSv4 grace period (net abc)\n")
    attached = '' if candidate else 'rpc.mountd: v4.1 client attached: 0x1 from "10.0.2.2:321"\n'
    line = fence(2049) + "\n" if candidate else ""
    counters = "1 " * 16 + "2"
    return f"""Linux test, TCP 127.0.0.1:42
{KERNEL}  /boot/vmlinuz-test
{INIT}  /guest/root/init
{'3'*64}  /guest/root/bin/extent-filefrag
{start}Filesystem type is: ef53
File size of data is 1048576 (2048 blocks of 512 bytes)
 ext: logical_offset: physical_offset: length: expected: flags:
 0: 0.. 2047: 1000.. 3047: 2048: last,eof
data: 1 extent found
CACHE_TARGET 512000
{attached}COMMIT_IO held uptime=2.01 dev=253:16 stat={counters}
# entries-in-buffer/entries-written: 1/1 #P:2
HELD_ENTRY {peer}-33 2.010001: dev 253,16 ino 18
[ 2.015000] I/O error, dev vdb, sector 5000 op 0x1:(WRITE) flags 0x10 phys_seg 1 prio class 2
[ 2.015500] Aborting journal on device vdb-8.
{line}EXT4_SELECTED dev 253,16 data 18 item 15
COMMIT_IO sync uptime=2.03 dev=253:16 stat={counters}
# entries-in-buffer/entries-written: 2/2 #P:2
 {peer}-33 [000] ..... 2.010001: ext4_sync_file_enter: dev 253,16 ino 18 parent 11 datasync 0
 {peer}-33 [001] ..... 2.025000: ext4_sync_file_exit: dev 253,16 ino 18 ret -5
EXT4_SYNC dev 253,16 ino 18  enter 1 exit 1 failed 1 intact 1
qemu-system-x86_64: terminating on signal 15 from pid 12 (bash)
"""


class CacheNFS(unittest.TestCase):
    def test_peers(self):
        for server in (SERVER, None):
            log = trace(bool(server))
            facts = check(OUT, log, KERNEL, server)
            self.assertEqual((facts["offset"], facts["inode"], facts["ret"]), (512000, 18, -5))
            self.assertEqual(facts["export_failure"], bool(server))
            with self.assertRaises(ValueError):
                check(OUT, log, KERNEL, None if server else SERVER)
            for line in log.splitlines(keepends=True):
                for replacement in ("", line * 2):
                    with self.subTest(line=line), self.assertRaises(ValueError):
                        check(OUT, log.replace(line, replacement, 1), KERNEL, server)

    def test_startup_watchdog_stays_visible(self):
        warning = ("[ 1.001000] virtio_net virtio0 eth0: NETDEV WATCHDOG: CPU: 1: "
                   "transmit queue 0 timed out 5100 ms\n"
                   "[ 1.002000] virtio_net virtio0 eth0: TX timeout on queue: 0, sq: output.0, "
                   "vq: 0x11, name: output.0, 5100000 usecs ago\n")
        log = trace(True)
        early = log.replace("Filesystem type", warning + "Filesystem type")
        self.assertEqual(check(OUT, early, KERNEL, SERVER)["startup_watchdog_ms"], 5100)
        for point in ("HELD_ENTRY", "EXT4_SELECTED"):
            with self.assertRaises(ValueError):
                check(OUT, log.replace(point, warning + point), KERNEL, SERVER)

    def test_inconsistent_evidence(self):
        log = trace(True)
        for old, new in ((KERNEL, "0"*64), (SERVER, "4"*64), (INIT, "5"*64),
                         ("512000", "512512"), ("3047", "3046"), ("last,eof", "unwritten,last,eof"),
                         ("1/1", "1/2"), ("2/2", "2/3"), ("held uptime=2", "held uptime=3"),
                         ("dev=253", "dev=250"), ("data 18", "data 15"), ("item 15", "item 18"),
                         ("2.010001:", "2.010002:"), ("33 [001]", "34 [001]"),
                         ("2.025000", "2.005000"), ("ino 18 ret", "ino 15 ret"),
                         ("ret -5", "ret 0"), ("datasync 0", "datasync 1"), ("intact 1", "intact 0"),
                         ("vdb-8", "vda-8"), ("sector 5000", "sector 1000"),
                         ("sector 5000", "sector 131072"), ("op 0x1:(WRITE)", "op 0x0:(READ)"),
                         ("2.015500", "2.014000"), ("error 5)", "error 28)")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                check(OUT, log.replace(old, new, 1), KERNEL, SERVER)
        for old in ("data=", "item=", "OBSERVED HELD", "OBSERVED SYNC"):
            with self.assertRaises(ValueError):
                check(OUT.replace(old, ""), log, KERNEL, SERVER)
        for bad in (log + "I/O error\n", "unexpected error\n" + log, log[:-1]):
            with self.assertRaises(ValueError):
                check(OUT, bad, KERNEL, SERVER)
