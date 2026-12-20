"""Negative checks for Linux fsync readbacks and the relay boundary."""
import copy
import unittest

import commit_resend as reader


class Readback(unittest.TestCase):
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
                "session": {"highest_slotids": [0, int(mode == "disconnect")],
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
