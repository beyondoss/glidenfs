"""Reply-size decisions require the exact stopping points and observed syncs."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class ReplyLimits(unittest.TestCase):
    def test_requires_caller_proofs_and_actual_sync_effects(self):
        pairs = [f"rfc8881.txt\t{offset}\t{level}\tCITATION crates/{source}.rs:21, "
                 "TEST crates/verify/src/wire/commit_budget.rs:6\n"
                 for offset, (level, source) in (
                     (147679, ("AUTO", "glidenfs/src/session")),
                     (1333677, ("AUTO", "glidenfs/src/session")),
                     (1334446, ("MUST", "glidenfs/src/session")),
                     (148720, ("AUTO", "kernels/src/reply")),
                     (148815, ("MAY", "glidenfs/src/nfs/budget")),
                     (149379, ("MUST", "kernels/src/reply")),
                     (1334208, ("AUTO", "glidenfs/src/session")),
                     (1335400, ("AUTO", "glidenfs/src/session")))]
        rows = []
        for response, cache in ((4096, True), (4096, False), (512, True), (515, True)):
            for op, status, sync in ((5, 0, 1), (5, 1, 0), (5, 1, 0), (5, 1, 0), (10, 1, 1), (34, 1, 1)):
                rows.append(dict(cache=cache, cached=512, response=response, op=op, bytes=512,
                                 status=(10067 if cache else 10066) if status else 0,
                                 sync=[sync, 0 if cache else None, 1]))
        passed = dict.fromkeys(ev.REPLY_TESTS, "PASS")
        functions = list(ev.BUDGET_PROOFS)
        case = ev.LIVE + "commit_budget"
        trials = dict(candidate=rows, linux=[row.copy() for row in rows])
        data = dict(commit_offsets=[147679, 1333677, 1334446, 148720, 148815, 149379, 1334208, 1335400], budget=dict(trials=trials),
                    tests={case: "PASS"}, verus=dict(functions=functions))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            links = root / "links.tsv"
            links.write_text("".join(pairs))

            def decide():
                return ev.reply_decisions(root / "report.json", "run", data, passed)

            self.assertEqual(set(decide()), {"response_over", "response_place", "cache_over", "response_size"})
            for row in rows:
                for change in (dict(status=5), dict(op=53), dict(sync=[1, 1, 1]), dict(sync=[0, 0, 0])):
                    with patch.dict(row, change), self.assertRaises(ValueError):
                        decide()
            for peer in trials:
                for row in trials[peer]:
                    limit = row["cached" if row["cache"] else "response"]
                    for broken in (limit + 4, 0, True):
                        with patch.dict(row, bytes=broken), self.assertRaises(ValueError):
                            decide()
                with patch.dict(trials, {peer: rows[:-1]}), self.assertRaises(ValueError):
                    decide()
            for fn in functions:
                with patch.dict(data["verus"], functions=[f for f in functions if f != fn]), self.assertRaises(ValueError):
                    decide()
            for roster in (passed, data["tests"]):
                for key in roster:
                    with patch.dict(roster, {key: "IGNORED"}), self.assertRaises(ValueError):
                        decide()
            for row in pairs:
                links.write_text("".join(pairs).replace(row, ""))
                with self.assertRaises(ValueError):
                    decide()
