"""The prefix cut interrupts a second cache boot before GlideFS opens the WAL."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import commit_range as cr


KILLED = "Storage QEMU exited 137 after SIGKILL"
PREFIX = ["ARMED", KILLED, "DEAD", "journal JOURNAL_READY", KILLED, "JOURNAL_INTERRUPTED",
          "replay READY", "replay STOPPED"]
HEADER = ("Filesystem UUID:          12345678-1234-1234-1234-123456789abc\n"
          "Filesystem features:      has_journal needs_recovery extent\n"
          "CACHE /cache/state/fixture.cache bytes=67108864 blocks=3096 inode=22\n"
          "CACHE /cache/state/fixture.wal bytes=620 blocks=8 inode=23\n"
          + "a" * 64 + "  /cache/state/fixture.wal\n")
JOURNAL = HEADER + "JOURNAL_READY\n"
REPLAY = (HEADER + "CACHE no WAL entries reported replayed\n"
          "INFO cache opened, transitioning to Recovering dirty_blocks=0\nREADY\nDRAINED\nSTOPPED\n")


class JournalInterruption(unittest.TestCase):
    def test_storage_order(self):
        cr.storage_phases(PREFIX, "PrefixCommit")
        ordinary = PREFIX[:3] + PREFIX[6:]
        cr.storage_phases(ordinary, "SuffixCommit")
        cr.storage_phases(["ARMED", "HELD", "RESUMED", *ordinary[1:]], "BlockedCommit")
        for wrong in (ordinary, PREFIX[:4] + PREFIX[5:], PREFIX[:4] + PREFIX[3:],
                      PREFIX[:4] + ["journal READY"] + PREFIX[4:],
                      PREFIX[:3] + [KILLED, "journal JOURNAL_READY"] + PREFIX[5:]):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "storage cut"):
                cr.storage_phases(wrong, "PrefixCommit")
        for wrong in (PREFIX, ordinary + ["JOURNAL_INTERRUPTED"]):
            with self.assertRaisesRegex(ValueError, "storage cut"):
                cr.storage_phases(wrong, "SuffixCommit")

    def read(self, journal=JOURNAL, replay=REPLAY):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory)
            for phase, serial in (("journal", journal), ("replay", replay)):
                (store / phase).mkdir()
                (store / phase / "serial.log").write_text(serial)
            return cr.journal_recovery(store)

    def test_both_logs_hashed(self):
        self.assertEqual(self.read(), {"journal/serial.log": sha256(JOURNAL.encode()).hexdigest(),
                                       "replay/serial.log": sha256(REPLAY.encode()).hexdigest()})

    def test_same_files_and_wal_across_boots(self):
        for old, new in (("789abc", "789abd"), ("inode=22", "inode=32"), ("inode=23", "inode=33"),
                         ("bytes=620", "bytes=621"), ("a" * 64, "b" * 64)):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "cache identity"):
                self.read(replay=REPLAY.replace(old, new))

    def test_both_boots_require_journal_recovery(self):
        for key in ("journal", "replay"):
            for old, new in (("needs_recovery", "no_needs_recovery"), ("67108864", "67108863"),
                             ("a" * 64, "bad"), ("inode=23", "inode=22")):
                serial = JOURNAL if key == "journal" else REPLAY
                with self.subTest(key=key, old=old), self.assertRaisesRegex(ValueError, "cache header"):
                    self.read(**{key: serial.replace(old, new)})

    def test_journal_never_opens_cache(self):
        for tail in ("", "READY\n", "cache opened, transitioning to Recovering\nJOURNAL_READY\n",
                     "JOURNAL_READY\nREADY\n", "JOURNAL_READY\n\n"):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "journal boundary"):
                self.read(journal=HEADER + tail)

    def test_replay_must_finish(self):
        for serial in (JOURNAL, REPLAY.replace("Recovering", "Failed"), REPLAY.replace("STOPPED\n", "")):
            with self.assertRaisesRegex(ValueError, "cache replay"):
                self.read(replay=serial)
