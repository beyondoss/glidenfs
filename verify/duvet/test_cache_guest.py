from hashlib import sha256
import unittest

from cache_guest import check

BOOT = "12345678-1234-4123-8123-123456789abc"
ZERO = sha256(bytes(4096)).hexdigest()
EXTENT = "   4:    18432..   20487:     296960..    299015:   2056:"
KEY = "dev 253,0 ino 22"
READS = f"{EXTENT}\n{ZERO}  /run/wb-raw\n{ZERO}  /run/wb-file"
GLIDE = """INFO Drain complete — all exports synced to S3.
INFO Client selected export: fixture
2026-12-20T01:02:03Z  WARN glidefs::block::error: cache error mapped to EIO error=I/O error: Input/output error (os error 5)
"""


def sync(pid, start, status):
    prefix = f" tokio-runtime-w-{pid} [000] ..... "
    output = ""
    for i, event in enumerate((f"enter: {KEY} parent 13 datasync 0", f"exit: {KEY} ret {status}")):
        line = f"{prefix}{start+i}.000001: ext4_sync_file_{event}\n"
        output += "CACHE_SYNC " + line
        if status == -5:
            output += line
    return output


SERIAL = f"""READY
DRAINED
CACHE_WRITEBACK boot={BOOT} daemon=177 dev=253:0 inode=22 offset=9438208
{READS}
0 296962 linear 254:0 0
296962 8 error
296970 751606 linear 254:0 296970
WRITEBACK_ARMED
CACHE_IO uptime=0.00 dev=vda stat=1{' 2' * 16}
# entries-in-buffer/entries-written: 4/4   #P:2
{sync(186, 1, -5)}{sync(187, 3, 0)}EXT4_SYNC {KEY}  enter 2 exit 2 failed 1 intact 1
[   1.5] Buffer I/O error on device dm-0, logical block 37120
[   1.6] Buffer I/O error on device dm-0, logical block 37121
0 1048576 linear 254:0 0
{READS}
WRITEBACK_RESTORED
"""


class CacheGuest(unittest.TestCase):
    def test_two_syncs(self):
        self.assertEqual(check(SERIAL, GLIDE, 9438208),
                         dict(boot=BOOT, sector=296962, inode=22, syncs=[-5, 0]))

    def test_serial_controls(self):
        for old, new in (
                ("offset=9438208", "offset=9438720"), ("18432", "18440"), ("299015", "299014"),
                ("2056:", "2056: unwritten"), ("296962 8", "296962 16"), ("751606", "751605"),
                ("37120", "37121"), ("37121", "37122"), ("1048576 linear 254", "1048576 linear 253"),
                ("4/4", "4/5"), ("ino 22", "ino 23"), ("ret -5", "ret 0"), ("ret 0", "ret -5"),
                ("4.000001", "2.000001"), ("187 [000] ..... 4", "177 [000] ..... 4"),
                ("intact 1", "intact 0"), ("WRITEBACK_RESTORED", ""), ("READY", "READY\nREADY")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                check(SERIAL.replace(old, new), GLIDE, 9438208)
        for i in range(4):
            parts = SERIAL.split(ZERO)
            parts[i] += "f"
            with self.subTest(read=i), self.assertRaises(ValueError):
                check(ZERO.join(parts), GLIDE, 9438208)

    def test_glide_controls(self):
        for log in (GLIDE + GLIDE, GLIDE.replace("os error 5", "os error 28"),
                    GLIDE.replace("WARN", "ERROR"), GLIDE.replace("fixture", "other"),
                    GLIDE.replace("INFO Client", "Client disconnected\nINFO Client"), GLIDE[:-1]):
            with self.subTest(log=log), self.assertRaises(ValueError):
                check(SERIAL, log, 9438208)
