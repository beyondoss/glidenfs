"""Post-reclaim readback may show partial persistence before the resend."""
from types import SimpleNamespace as Record
import unittest
from unittest.mock import patch

from commit_reclaim import readback


class ReclaimedRead(unittest.TestCase):
    def setUp(self):
        self.opened = (1, b"new open....")
        self.request = Record(offset=0, count=4096, stateid=Record(seqid=1, other=self.opened[1]))
        self.reply = Record(data=b"B" * 4096, eof=False)

    def check(self, resent=False):
        return readback(self.request, self.reply, self.opened, resent)

    def test_recovery_and_resend(self):
        self.assertEqual(self.check(), self.check(resent=True))
        for payload in (b"A" * 4096, b"AB" * 2048, b"B" * 4095 + b"A"):
            self.reply.data = payload
            self.assertEqual(self.check(), payload)
            with self.assertRaisesRegex(ValueError, "resend READ"):
                self.check(resent=True)

    def test_unexpected_bytes(self):
        for payload in (b"A" * 4095, b"B" * 4097, bytes(1) + b"B" * 4095, b"A" * 4095 + b"C"):
            self.reply.data = payload
            with self.assertRaisesRegex(ValueError, "recovered READ"):
                self.check()

    def test_read_shape_and_reclaimed_state(self):
        for target, key, bad in ((self.request, "offset", 1), (self.request, "count", 4095),
                                 (self.reply, "eof", True), (self.request.stateid, "seqid", 0),
                                 (self.request.stateid, "other", b"old open....")):
            with patch.object(target, key, bad), self.assertRaisesRegex(ValueError, "READ request"):
                self.check()


class PersistentReclaim(unittest.TestCase):
    def test_reboot_keeps_storage_and_recovery_records(self):
        from commit_reclaim import boot_identity
        volume = "33333333-3333-3333-3333-333333333333"
        boot = "00000000-0000-0000-0000-00000000000"
        first = f"RECLAIM_STATE {boot}1 {boot}2 {volume} " + "a" * 64
        second = first.replace(boot + "1", boot + "3")
        event = "Server QEMU exited 137 after SIGKILL"
        trace = "\n".join([first, event, second])
        self.assertEqual(boot_identity(trace, volume), [boot + "1", boot + "3"])
        for bad in (trace.replace(event, ""), trace.replace(boot + "3", boot + "1"),
                    trace[:-1] + "b", trace.replace(volume, boot + "4"),
                    trace.replace(boot + "2", boot + "5", 1)):
            with self.assertRaises(ValueError):
                boot_identity(bad, volume)

    def test_recording_requires_both_peers_and_all_controls(self):
        import evidence as ev
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            run = Path(tmp)
            self.assertIsNone(ev.reclaim_summary(run, run, {}, None))
            data = {"range_trial": "0" * 16, "linux": {"image": "kernel"},
                    "files": {"server": "server", "reclaim.log": "log", "reclaim.json": "result", "reclaim/verdict": "v"}}
            trials = {}
            recorded = {"server": "server", "kernel": "kernel", "glidefs": "glide", "trials": trials}
            with patch.object(ev, "recheck", return_value=recorded):
                with self.assertRaisesRegex(ValueError, "reclaim"):
                    ev.reclaim_summary(run, run, data, "glide")
                for peer in ("candidate", "linux"):
                    trials[peer] = {"controls": list(ev.RECLAIM_CONTROLS), "returned": False,
                                    "lost_bytes": 4096, "intact": False, "captures": dict.fromkeys(ev.RECLAIM_FILES, "a")}
                    for key in ev.RECLAIM_FILES:
                        data["files"][f"reclaim/{peer}/{key}"] = "a"
                with self.assertRaisesRegex(ValueError, "reclaim"):
                    ev.reclaim_summary(run, run, data, "glide")
                trials["candidate"]["controls"] += ["verifier epoch", "verifier start"]
                self.assertEqual(ev.reclaim_summary(run, run, data, "glide"), trials)
                for change in ({"controls": []}, {"returned": True}, {"lost_bytes": -1},
                               {"intact": True}, {"captures": {"before.wire": "other"}}):
                    with patch.dict(trials["linux"], change), self.assertRaisesRegex(ValueError, "reclaim"):
                        ev.reclaim_summary(run, run, data, "glide")
                with self.assertRaisesRegex(ValueError, "reclaim"):
                    ev.reclaim_summary(run, run, data, "other")

    def test_empty_commit_needs_actual_loss(self):
        import evidence as ev
        cases = (ev.CLEAN_SYNC, ev.CLEAN_REOPEN, ev.BATCHES, ev.SELECTION, ev.SNAPSHOT)
        passed = dict.fromkeys(cases, "PASS")
        methods = ["commit::observe", "commit::select", "commit::append_verifier"]
        data = {"verus": {"functions": methods}, "tests": {ev.LIVE + "operations": "PASS", ev.RECOVERY: "PASS"}}
        trials = {peer: {"lost_bytes": 4096} for peer in ("candidate", "linux")}
        with patch.object(ev, "commit_pair", return_value=True):
            def decisions():
                return ev.empty_decisions(None, "record", data, passed, trials)
            self.assertEqual(set(decisions()), {"clean", "clean_loss"})
            for peer in trials:
                for lost in (0, 1, 4095):
                    with patch.dict(trials[peer], lost_bytes=lost):
                        self.assertEqual(set(decisions()), {"clean"})
            for live in (ev.LIVE + "operations", ev.RECOVERY):
                with patch.dict(data["tests"], {live: "IGNORED"}), self.assertRaisesRegex(ValueError, "empty COMMIT"):
                    decisions()
            for case in cases:
                with patch.dict(passed, {case: "IGNORED"}), self.assertRaisesRegex(ValueError, "empty COMMIT"):
                    decisions()
            for name in methods:
                with patch.dict(data["verus"], functions=list(set(methods) - {name})), \
                        self.assertRaisesRegex(ValueError, "empty COMMIT"):
                    decisions()
            with patch.object(ev, "commit_pair", return_value=False), self.assertRaisesRegex(ValueError, "empty COMMIT"):
                decisions()
