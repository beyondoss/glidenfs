"""Negative checks for Linux fsync readbacks and the relay boundary."""
import copy
import unittest
import unittest.mock

import commit_resend as reader
import resend_session


class Readback(unittest.TestCase):
    def test_extra_bind_on_an_already_associated_connection(self):
        from types import SimpleNamespace as Obj
        sid = b"a" * 16
        arg = Obj(bctsa_sessid=sid, bctsa_dir=3, bctsa_use_conn_in_rdma_mode=False)
        ok = Obj(bctsr_sessid=sid, bctsr_dir=3, bctsr_use_conn_in_rdma_mode=False)
        row = Obj(ops=(41,), args=[Obj(opbind_conn_to_session=arg)],
                  res=[Obj(opbind_conn_to_session=Obj(bctsr_resok4=ok))])
        # The session grant and CB_NULL are checked separately from these extra calls.
        for count in (0, 1, 2):
            self.assertEqual(resend_session.traffic([row] * count, sid, []), ({}, count))
        for obj, key, value in [(arg, "bctsa_sessid", bytes(16)), (ok, "bctsr_sessid", bytes(16)),
                                (arg, "bctsa_dir", 1), (ok, "bctsr_dir", 2),
                                (arg, "bctsa_use_conn_in_rdma_mode", True),
                                (ok, "bctsr_use_conn_in_rdma_mode", True)]:
            with unittest.mock.patch.object(obj, key, value), self.assertRaisesRegex(ValueError, "session binding"):
                resend_session.traffic([row], sid, [])

    def test_reclaim_needed_flag_until_reclaim_complete(self):
        """RFC 8881 18.46.3: until the global RECLAIM_COMPLETE every SEQUENCE sets RESTART_RECLAIM_NEEDED (0x100)."""
        from types import SimpleNamespace as Obj
        sid, fore = b"a" * 16, (64, 64, 64, 8, 16)

        def row(flags, start=0, end=1):
            seq = Obj(sa_sessionid=sid, sa_slotid=0, sa_sequenceid=1, sa_highest_slotid=0, sa_cachethis=True)
            ok = Obj(sr_sessionid=sid, sr_slotid=0, sr_sequenceid=1, sr_status_flags=flags,
                     sr_highest_slotid=15, sr_target_highest_slotid=15)
            return Obj(args=[Obj(opsequence=seq), 0], res=[Obj(opsequence=Obj(sr_status=0, sr_resok4=ok))],
                       call=b"", reply=b"", status=0, start=start, end=end)

        for flags, reclaim, valid in [(0x100, True, True), (0x101, True, True), (0x0, True, False),
                                      (0x1, True, False), (0x0, False, True), (0x1, False, True),
                                      (0x100, False, False), (0x101, False, False), (0x10, False, False),
                                      (0x100, None, True), (0x0, None, True), (0x2, None, False)]:
            with self.subTest(flags=flags, reclaim=reclaim):
                if valid:
                    resend_session.sequence(row(flags), sid, fore, reclaim)
                else:
                    with self.assertRaisesRegex(ValueError, "SEQUENCE echo"):
                        resend_session.sequence(row(flags), sid, fore, reclaim)
        done = Obj(start=10, end=20)
        for call, expected in [(Obj(start=0, end=5), True), (done, True), (Obj(start=12, end=15), None),
                               (Obj(start=20, end=30), False), (Obj(start=5, end=None), None)]:
            self.assertIs(resend_session.reclaim_flag(call, done), expected)
        self.assertFalse(resend_session.reclaim_flag(Obj(start=0, end=5), None))

    def test_stale_request_order(self):
        from types import SimpleNamespace
        retry = SimpleNamespace(ops=(53, 22, 5))
        probe = SimpleNamespace(ops=(53,))
        destroy = SimpleNamespace(ops=(44,))
        for mode in ("hold", "disconnect"):
            self.assertEqual(resend_session.retry_order([retry, destroy], mode), (0, None))
            self.assertEqual(resend_session.retry_order([retry, probe], mode), (0, 1))
            for invalid in ([probe, probe], [retry, retry], [probe, destroy], [destroy, retry]):
                with self.assertRaisesRegex(ValueError, "retry order"):
                    resend_session.retry_order(invalid, mode)
        self.assertEqual(resend_session.retry_order([probe, retry], "disconnect"), (1, 0))
        with self.assertRaisesRegex(ValueError, "retry order"):
            resend_session.retry_order([probe, retry], "hold")

    def test_granted_stateids(self):
        from types import SimpleNamespace
        a = SimpleNamespace(seqid=1, other=b"a"*12)
        b = SimpleNamespace(seqid=1, other=b"b"*12)
        reader.grants(a, b)
        for invalid in (a, SimpleNamespace(seqid=0, other=b"c"*12),
                        SimpleNamespace(seqid=1, other=bytes(12)),
                        SimpleNamespace(seqid=1, other=b"\xff"*12)):
            with self.assertRaisesRegex(ValueError, "stateid grants"):
                reader.grants(a, invalid)

    def test_same_inode_four_distinct_observations(self):
        marks = {"baseline": [101, 0], "dirty": [400, 0], "rollback": [400, 0], "synced": [400, 375]}
        obs = {"connections": [51111], "port": 40212, "pids": [100, 200], "mode": "hold",
               "snapshots": {k: dict(device=55, inode=88, boundary=v) for k, v in marks.items()}}
        data = {"baseline": b"client A creation\n", "dirty": b"9"*65536 + b"S"*65536}
        data.update(rollback=data["baseline"], synced=data["dirty"])
        reader.readbacks(obs, data, "hold", marks)
        for label in marks:
            bad = copy.deepcopy(obs)
            bad["snapshots"][label]["inode"] += 1
            with self.assertRaisesRegex(ValueError, "same inode"):
                reader.readbacks(bad, data, "hold", marks)
            bad = copy.deepcopy(obs)
            bad["snapshots"][label]["boundary"][0] += 1
            with self.assertRaisesRegex(ValueError, "readback order"):
                reader.readbacks(bad, data, "hold", marks)
            with self.assertRaisesRegex(ValueError, "backing bytes"):
                reader.readbacks(obs, dict(data, **{label: data[label][:-1]}), "hold", marks)
        obs["mode"] = "disconnect"
        with self.assertRaisesRegex(ValueError, "relay connections"):
            reader.readbacks(obs, data, "disconnect", marks)
        reader.readbacks(dict(obs, connections=[12341, 12345]), data, "disconnect", marks)


class Attachment(unittest.TestCase):
    def test_both_profiles_and_artifacts_required(self):
        import evidence
        import commit_pilot
        from pathlib import Path
        from unittest.mock import patch
        build = Path("retained")
        files = {"server": "s", "mount-probe": "p", "resend.json": "r"}
        kernel = {"release": "release", "image": "hash"}
        trials = {}
        for mode in ["hold", "disconnect"]:
            names = evidence.resend_paths(mode)
            artifacts = dict.fromkeys(names, "hash")
            self.assertEqual(len(artifacts), 9)
            files.update(artifacts)
            trials[mode] = {
                "files": artifacts, "connections": 1 if mode == "hold" else 2,
                "controls": list(evidence.RESEND_CONTROLS) + (["held release"] if mode == "hold" else []),
                "session": {"extra_binds": [0, 1], "highest_slotids": [0, int(mode == "disconnect")],
                            "held_xid": "12345678", "retry_xid": "12345678"},
                "guest": {"commit_errors": [-10052, 0, 0], "unlock": True},
                "verifiers": ["01" * 8, "02" * 8],
            }
        result = {"server": "s", "probe": "p", "kernel": kernel, "trials": trials}
        meta = {"linux": kernel, "files": files, "resend": result}
        with patch.object(evidence, "recheck", return_value=result):
            def report():
                return evidence.resend_summary(Path("."), build, meta)
            text = commit_pilot.render({"resend": report()})
            self.assertIn("retained/resend.json", text)
            self.assertIn("0→1", text)
            self.assertIn("extra binds 0→1", text)
            for invalid in ([], None, [1], [-1, 1], [True, 1]):
                with patch.dict(trials["hold"]["session"], extra_binds=invalid), self.assertRaises(ValueError):
                    report()
            self.assertNotIn("resend.json", commit_pilot.render())
            for name in list(files):
                with patch.dict(files):
                    del files[name]
                    with self.assertRaises((ValueError, KeyError)):
                        report()
            for mode, trial in trials.items():
                with patch.dict(trials):
                    del trials[mode]
                    with self.assertRaises(ValueError):
                        report()
                for key, bad in [("controls", trial["controls"][:-1]), ("files", {}),
                                 ("verifiers", ["01"*8]*2), ("connections", 0)]:
                    with patch.dict(trial, {key: bad}), self.assertRaises(ValueError):
                        report()


class ReopenRead(unittest.TestCase):
    def test_cached_or_checked_wire_bytes(self):
        from types import SimpleNamespace as Obj
        opened = Obj(seqid=1, other=b"a" * 12)
        arg = Obj(stateid=Obj(seqid=0, other=opened.other), offset=49152, count=65536)
        result = Obj(eof=False, data=reader.FULL[49152:114688])
        fh = Obj(object=b"file")
        read = Obj(ops=(53, 22, 25), start=12, end=22,
                   args=[None, Obj(opputfh=fh), Obj(opread=arg)],
                   res=[None, None, Obj(opread=Obj(resok4=result))])
        self.assertEqual(reader.reads([], b"file", opened, 12, 22), [])
        self.assertEqual(reader.reads([read], b"file", opened, 12, 22), [[49152, 65536, 65536, False]])
        for obj, field, value in ((arg, "offset", 49153), (arg, "count", 65535),
                                  (arg.stateid, "other", b"b" * 12), (arg.stateid, "seqid", 2),
                                  (fh, "object", b"other"), (result, "eof", True),
                                  (result, "data", bytes(65536)), (read, "start", 11),
                                  (read, "end", 23), (read, "ops", (53, 25))):
            with self.subTest(field=field), unittest.mock.patch.object(obj, field, value):
                with self.assertRaises(ValueError):
                    reader.reads([read], b"file", opened, 12, 22)
        arg.offset = 114688
        result.data = reader.FULL[arg.offset:]
        result.eof = True
        self.assertEqual(reader.reads([read], b"file", opened, 12, 22), [[114688, 65536, 16384, True]])
