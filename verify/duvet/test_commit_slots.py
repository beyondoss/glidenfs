"""Check each COMMIT replay prerequisite independently of the recording."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class SlotDecisions(unittest.TestCase):
    def test_admission_alone_does_not_establish_replay(self):
        sources = {
            135621: ("AUTO", "glidenfs/src/session", "commit_uncached"),
            135724: ("MUST", "kernels/src/session_replay", "commit_budget"),
            149196: ("MUST", "kernels/src/session_replay", "commit_budget"),
            149538: ("MUST", "glidenfs/src/session", "commit_budget"),
        }
        pairs = [f"rfc8881.txt\t{key}\t{level}\tCITATION crates/{path}.rs:11, "
                 f"TEST crates/verify/src/wire/{test}.rs:12\n" for key, (level, path, test) in sources.items()]
        passed = dict.fromkeys(ev.REPLAY_CASES, "PASS")
        functions = list(ev.REPLAY_PROOFS)
        profiles = {ev.LIVE+name: "PASS" for name in ("operations", "commit_budget", "commit_uncached")}
        data = dict(commit_offsets=list(sources), verus=dict(functions=functions), tests=profiles)
        trials = {}
        for peer in ("linux", "candidate"):
            rows = []
            for cache, status, count in [(True, 0, 3), (True, 10067, 15), (False, 0, 1), (False, 10066, 5)]:
                for i in range(count):
                    rows.append(dict(cache=cache, status=status, op=5, sync=[int(not status), 0 if cache else None, 1]))
            trials[peer] = rows
        data["budget"] = dict(trials=trials)
        data["uncached"] = dict(trials={peer: dict(original=10020, retry=10068, next=6) for peer in trials})
        data["commit"] = dict(reconnect={f"{suite}/{peer}": 1 for peer in trials
                                         for suite in ("conformance", "live_ext4_operations-capture")})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            links = root/"links.tsv"
            links.write_text("".join(pairs))

            def decide():
                return ev.slot_decisions(root/"report.json", "run", data, passed)

            decisions = decide()
            self.assertEqual(set(decisions), {"advance", "cache_independent", "cache_success", "cache_error"})
            for value in decisions.values():
                for path in ("proof.json", "tests.xml", "budget.json", "uncached.json", "commit.json"):
                    self.assertIn("run/"+path, value)
            for fn in functions:
                with patch.dict(data["verus"], functions=[f for f in functions if f != fn]), self.assertRaises(ValueError):
                    decide()
            for roster in (profiles, passed):
                for key in roster:
                    for status in ("IGNORED", "FAILED", "TIMEOUT", "BLOCKED", None):
                        with patch.dict(roster, {key: status}), self.assertRaises(ValueError):
                            decide()
            for peer, rows in trials.items():
                with patch.dict(trials, {peer: rows[1:]}), self.assertRaises(ValueError):
                    decide()
                for change in (dict(sync=[1, 1, 1]), dict(sync=[1, 0, 0]), dict(op=53), dict(cache=False)):
                    with patch.dict(rows[0], change), self.assertRaises(ValueError):
                        decide()
                with patch.dict(data["uncached"]["trials"][peer], next=5), self.assertRaises(ValueError):
                    decide()
            with patch.dict(data["commit"], reconnect={}), self.assertRaises(ValueError):
                decide()
            for row in pairs:
                for change in ("", row*2, row.replace("TEST", "CITATION"), row.replace("wire/", "other/")):
                    links.write_text("".join(pairs).replace(row, change))
                    with self.assertRaises(ValueError):
                        decide()
