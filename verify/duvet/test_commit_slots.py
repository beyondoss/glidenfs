"""Check each COMMIT replay prerequisite independently of the recording."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev


class SlotDecisions(unittest.TestCase):
    def test_admission_alone_does_not_establish_replay(self):
        sources = ev.SLOT_SOURCES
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


class SequenceErrors(unittest.TestCase):
    def test_rejected_serial_must_be_reused_and_the_reply_replayed(self):
        pairs = [f"rfc8881.txt\t{key}\t{level}\tCITATION crates/{path}.rs:11, "
                 f"TEST crates/glidenfs/src/nfs/tests.rs:12\n" for key, (level, path) in ev.NFS_TESTED.items()]
        passed = dict.fromkeys((*ev.REPLAY_CASES, ev.TAGGED_SEQUENCE), "PASS")
        functions = list(ev.REPLAY_PROOFS)
        row = dict(terminal=53, seq=6, replayed=5, corrected=6)
        data = dict(commit_offsets=list(ev.NFS_TESTED), verus=dict(functions=functions),
                    tests={ev.LIVE + "commit_limits": "PASS"},
                    limits=dict(trials=dict(candidate=dict(operations=dict(row), request=dict(row)))))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            links = root/"links.tsv"
            links.write_text("".join(pairs))

            def decide():
                return ev.sequence_decisions(root/"report.json", "run", data, passed)

            self.assertEqual(set(decide()), {"slot_id", "slot_cache", "sequence_exception"})
            for kind in ("operations", "request"):
                trial = data["limits"]["trials"]["candidate"][kind]
                for change in (dict(terminal=5), dict(corrected=7), dict(replayed=4)):
                    with patch.dict(trial, change), self.assertRaisesRegex(ValueError, "SEQUENCE error"):
                        decide()
            for roster in (passed, data["tests"]):
                for key in roster:
                    with patch.dict(roster, {key: "FAILED"}), self.assertRaises(ValueError):
                        decide()
            with patch.dict(data["verus"], functions=functions[1:]), self.assertRaises(ValueError):
                decide()
            for row in pairs:
                for change in ("", row.replace("TEST", "CITATION"), row.replace("nfs/tests", "other")):
                    links.write_text("".join(pairs).replace(row, change))
                    with self.assertRaises(ValueError):
                        decide()


class DelayedErrors(unittest.TestCase):
    def test_the_injected_device_fault_must_reach_commit_on_every_path(self):
        suite = ev.WRITEBACK_SUITE + " fixture::writeback::"
        tests = {suite + name: "PASS" for name in (ev.WRITEBACK["candidate"], ev.OVERLAP, ev.CACHE_WRITEBACK)}
        passed = dict.fromkeys((*ev.STORAGE_TESTS, ev.FENCE_MODEL, ev.BARRIER, ev.ERROR_SET), "PASS")
        data = dict(commit_offsets=[1124853], verus=dict(functions=["commit::storage_error"]), tests=tests,
                    files={"cache_writeback.json": "d", "server": "s"},
                    writeback=dict(verdicts=dict(candidate="PASS"), server="s",
                                   controls=["COMMIT status", "fault EIO", "fault mapping", "fenced WRITE"],
                                   trials={f"candidate-close-{c}": dict(outcomes=["Error(5)"] * 2)
                                           for c in ("false", "true")}),
                    overlap=dict(trials={f"candidate-{c}": dict(outcomes=["Error(5)"] * 3)
                                         for c in ("same", "different")}))
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp)/"report.json"
            (Path(tmp)/"links.tsv").write_text(
                "rfc8881.txt\t1124853\tAUTO\tCITATION crates/glidenfs/src/volume/writeback.rs:1, "
                "TEST crates/glidenfs/src/volume/writeback/tests.rs:2\n")

            def decide():
                return ev.delayed_decision(report, "run", data, passed)

            for path in ("writeback.json", "overlap.json", "cache_writeback.json", "proof.json", "tests.xml"):
                self.assertIn("run/" + path, decide())
            for roster in (passed, tests):
                for key in roster:
                    with patch.dict(roster, {key: "FAILED"}), self.assertRaisesRegex(ValueError, "delayed error"):
                        decide()
            for peer, outcomes in (("candidate-close-true", ["Error(5)", "NewVerifier"]),
                                   ("candidate-close-false", [])):
                with patch.dict(data["writeback"]["trials"], {peer: dict(outcomes=outcomes)}), \
                        self.assertRaisesRegex(ValueError, "delayed error"):
                    decide()
            with patch.dict(data["overlap"]["trials"], {"candidate-same": dict(outcomes=["Error(5)", "NewVerifier", "NewVerifier"])}), \
                    self.assertRaisesRegex(ValueError, "delayed error"):
                decide()
            with patch.dict(data["writeback"], controls=["COMMIT status"]), self.assertRaisesRegex(ValueError, "delayed error"):
                decide()
            with patch.dict(data["verus"], functions=[]), self.assertRaisesRegex(ValueError, "delayed error"):
                decide()


class AnchorsFollowTheSource(unittest.TestCase):
    """audit.py runs check_commit_pairs on the real links.tsv: a moved annotation must fail the gate (the
    session.rs split of fb2bded silently unverified 16 COMMIT rows because nothing compared the tables to Duvet)."""

    def test_a_moved_annotation_fails_the_audit(self):
        reply = {k: v for k, v in ev.REPLY_SOURCES.items()}
        rows = {k: f"rfc8881.txt\t{k}\t{lvl}\tCITATION crates/{src}.rs:11, TEST crates/verify/src/wire/commit_budget.rs:2\n"
                for k, (lvl, src) in reply.items()}
        with tempfile.TemporaryDirectory() as tmp, patch.object(ev, "commit_pair_offsets", lambda: sorted(reply)):
            (Path(tmp)/"links.tsv").write_text("".join(rows.values()))
            ev.check_commit_pairs(Path(tmp)/"report.json")
            moved = rows[1333677].replace("session/sequence.rs", "session.rs")
            (Path(tmp)/"links.tsv").write_text("".join(rows.values()).replace(rows[1333677], moved))
            with self.assertRaisesRegex(ValueError, "anchors moved: .1333677"):
                ev.check_commit_pairs(Path(tmp)/"report.json")
