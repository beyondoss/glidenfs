"""COMMIT dispositions and observation controls."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

import evidence as ev
import commit_pilot as pilot


class Pilot(unittest.TestCase):
    def test_dispositions(self):
        offsets = [1123092, 1123244, 1123314, 1123474, 1123785, 1124102, 1124770,
                   1124853, 1125539, 1125762, 1126457, 1127384, 1127898, 1128863]
        pilot.check_sources(offsets)
        for changed in [offsets[1:], offsets + offsets[-1:], offsets + [1123000]]:
            with self.assertRaisesRegex(ValueError, "COMMIT dispositions"):
                pilot.check_sources(changed)
        # Still covers every paragraph, but loses a distinct obligation.
        with patch.dict(pilot.SERVER):
            del pilot.SERVER["clean"]
            with self.assertRaisesRegex(ValueError, "COMMIT dispositions"):
                pilot.check_sources(offsets)

    def test_related_dispositions(self):
        self.assertIn(1123314, pilot.SERVER["success"][0])
        self.assertIn(1123314, pilot.SERVER["error"][0])
        self.assertIn(1125762, pilot.SERVER["clean_loss"][0])
        self.assertIn(1124102, pilot.SERVER["restart"][0])
        self.assertIn(1271128, pilot.CLIENT)
        for key, offset in (("continue", 1080503), ("stop", 1080660), ("status", 1082079),
                            ("stateid", 1086830), ("storage", 26898), ("continuous", 1270984),
                            ("unique", 1270984)):
            self.assertEqual(pilot.SERVER[key][0], (offset,))
        text = pilot.render()
        for ref in ("§1.7", "§16.2.3", "§16.2.3.1.2", "§18.32.3"):
            self.assertIn(ref, text)
        self.assertIn("COMMIT pilot · open", text)

    def test_related_sources_require_their_own_sections_and_extractions(self):
        sections = {26898: "1.7", 1080503: "16.2.3", 1080660: "16.2.3", 1082079: "16.2.3",
                    1086830: "16.2.3.1.2", 1270984: "18.32.3", 1271128: "18.32.3"}

        def locate(name, start, end):
            self.assertEqual(name, "rfc8881.txt")
            self.assertGreater(end, start)
            return "section-" + sections[start]

        extracted = {1270984, 1271128}
        pilot.check_related(locate, extracted)
        for offset in extracted:
            with self.assertRaisesRegex(ValueError, "COMMIT sources"):
                pilot.check_related(locate, extracted - {offset})
        with patch.dict(sections, {1086830: "16.2.3"}), self.assertRaisesRegex(ValueError, "COMMIT sources"):
            pilot.check_related(locate, extracted)

    def test_commit_decisions_need_named_results(self):
        functions = ["commit::observe", "commit::select", "commit::storage_error",
                     "reply::limit", "reply::error_size", "reply::fits", "session_replay::admit_request"] + [
            "session_replay::" + name for name in ("needs_identity", "next", "decide", "started",
                "replayable", "finished", "executes_once", "wraps", "first_use")]
        cases = ["glidenfs-kernels::commit observed_target_tracks_the_dirty_counter_and_flush_generation",
                 "glidenfs volume::writeback::tests::admitted_commit_observes_a_later_fence_on_another_inode",
                 "glidenfs volume::writeback::tests::stateright::queued_commit_preserves_new_witness_across_counter_wrap",
                 "glidenfs volume::writeback::tests::stateright::queued_commit_rechecks_pending_after_stable_drain",
                 ev.SELECTION, ev.BATCHES, ev.ERROR_SET, ev.BARRIER, ev.CLEAN_SYNC, ev.ISOLATION,
                 ev.REVOKED, ev.REPLAY, *ev.INPUT_TESTS, *ev.BUDGET_TESTS, "glidenfs session::tests::check_sequence_transitions",
                 "glidenfs session::tests::check_slot_phase_matches_kernel",
                 "glidenfs session::lifecycle::concurrent_slots_admit_one_execution_each_then_replay_their_own_error"]
        passed = dict.fromkeys(cases, "PASS")
        report = ev.commit_decisions("run", functions, passed)
        self.assertIn("run/tests.xml", report)
        self.assertIn("run/proof.json", report)
        for name in functions:
            self.assertIn(name, report)
            with self.assertRaisesRegex(ValueError, "COMMIT proof"):
                ev.commit_decisions("run", [f for f in functions if f != name] + ["other"], passed)
        for case in cases:
            self.assertIn(case, report)
            for status in ("TIMEOUT", "IGNORED", "FAILED", None):
                with patch.dict(passed, {case: status}), self.assertRaisesRegex(ValueError, "COMMIT test"):
                    ev.commit_decisions("run", functions, passed)
        self.assertNotIn("proof.json", pilot.render())

    def test_client_mount_evidence(self):
        directory = Path("example")
        paths = {"mounted/candidate-normal/manifest", "mounted/linux-normal/manifest"}
        files = {"server": "s", "mount-probe": "p", "mounted.log": "l", **dict.fromkeys(paths, "m")}
        self.assertNotIn("explicit fsync", pilot.render())
        with patch.object(ev.mounted, "check", return_value=paths) as check:
            text = pilot.render({"mounted": ev.mount_observation(directory, files, "linux")})
            check.assert_called_once_with(directory, "s", "p", "linux")
            line, = [line for line in text.splitlines() if "explicit fsync" in line]
            self.assertIn("1126457", line)
            self.assertIn("example/mounted.log", line)
            self.assertIn("COMMIT on the wire remains unverified", line)
            for path in [*paths, "mounted.log"]:
                with self.assertRaisesRegex(ValueError, "mounted"):
                    ev.mount_observation(directory, {k: v for k, v in files.items() if k != path}, "linux")

    def test_unattached(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report = root / "report.json"
            report.write_text("{}")
            results = [ev.summary(root, root, report)]
            (root / "evidence.current").write_text("evidence-missing 0")
            results.append(ev.summary(root, root, report))
            for state in ("failed", "collected"):
                data = {"duvet": ev.digest(report), "run": "missing", "state": state}
                with patch.object(ev, "current", return_value=data):
                    results.append(ev.summary(root, root, report))
            for attached, info in results:
                self.assertFalse(attached)
                self.assertIn("COMMIT pilot · open", info)
                self.assertEqual(info.count("1124853"), 4)
                self.assertEqual(info.count("| NFS4ERR_"), 19)
                self.assertIn("Neighboring export", info)
                self.assertNotIn("writeback.json", info)
                self.assertNotIn("commit.json", info)

    def test_wire_counts_require_original_and_retry(self):
        statuses = [0] * 42 + [21] * 12 + [10020] * 2 + [10029] * 2 + [10036] * 6 + [10083] * 4
        access = [13] * 14 + [0] * 10
        self.assertEqual(pilot.counts(statuses, False, True)[21], 6)
        self.assertEqual(pilot.counts(access, True, True)[13], 7)
        for bad in [statuses[:-1], statuses[:-2], [False] * 42 + statuses[42:],
                    [21] + statuses[1:42] + [0] + statuses[43:], [0] * 68]:
            with self.assertRaisesRegex(ValueError, "COMMIT status"):
                pilot.counts(bad, False, True)
        with self.assertRaisesRegex(ValueError, "COMMIT status"):
            pilot.counts(access, True, False)


    def test_four_compound_profiles(self):
        report = {"statuses": {}, "first": {}, "later": {}}
        for peer, denied in (("linux", 2), ("candidate", 7)):
            report["statuses"]["live_ext4_commit_access-capture/" + peer] = (
                [13, 13] * denied + [0, 0] * (12 - denied))
            for profile in ("conformance", "live_ext4_operations-capture"):
                key = f"{profile}/{peer}"
                report["statuses"][key] = (
                    [0] * 42 + [21] * 12 + [10020] * 2 + [10029] * 2 + [10036] * 6 + [10083] * 4)
                report["first"][key] = [10071, 10071]
                report["later"][key] = [20, 20]
        report["checks"] = dict.fromkeys(report["statuses"])
        self.assertIn(10071, pilot.wire_observations(report))
        for key in report["first"]:
            for wrong in (10071, [10071], [10020, 10071], [10071, 10020]):
                with patch.dict(report["first"], {key: wrong}), self.assertRaisesRegex(ValueError, "first COMMIT"):
                    pilot.wire_observations(report)
            for wrong in ([20], [20, 0], [21, 20]):
                with patch.dict(report["later"], {key: wrong}), self.assertRaisesRegex(ValueError, "COMMIT LOOKUP"):
                    pilot.wire_observations(report)

    def test_range_attributes_are_per_cut(self):
        self.assertEqual(pilot.recovery_observations(None), {})
        cases = {"InteriorCommit": (524325, 4096), "RangeCommit": (1048613, 4096),
                 "EofCommit": (1048613, 0), "BlockedCommit": (0, 0)}
        trials = {peer + "-" + cut: dict(offset=start, count=n, data_attributes=dict(
            mode="100644", uid=1000, gid=1000, size=1048576 if cut == "InteriorCommit" else 1052709))
            for peer in ("linux", "candidate") for cut, (start, n) in cases.items()}
        with self.assertRaisesRegex(ValueError, "recovery roster"):
            pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            trials[peer + "-PrefixCommit"] = dict(offset=0, count=4133, inode="14",
                data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1048576),
                time_modify=dict(fileid="14", before=[1, 1], after=[1, 2], recovered=[1, 2]))
        with self.assertRaisesRegex(ValueError, "recovery roster"):
            pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            trials[peer + "-SuffixCommit"] = dict(offset=1040421, count=0, inode="14",
                data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1048576),
                time_modify=dict(fileid="14", before=[2, 1], after=[2, 2], recovered=[2, 2]))
        for peer in ("linux", "candidate"):
            row = trials[peer + "-SuffixCommit"]
            with patch.dict(row, count=8155), self.assertRaisesRegex(ValueError, "wrong range"):
                pilot.recovery_observations(trials)
        facts = pilot.recovery_observations(trials)
        self.assertIn("4133", facts["start"])
        self.assertIn("8155", facts["eof"])
        self.assertIn("time_modify", facts["metadata"])
        for trial in trials.values():
            if "time_modify" not in trial:
                continue
            stamp = trial["time_modify"]
            for key, value in [("fileid", "15"), ("before", stamp["after"]), ("recovered", stamp["before"]),
                               ("before", [1, 10**9]), ("after", [True, 2])]:
                with patch.dict(stamp, {key: value}), self.assertRaisesRegex(ValueError, "time_modify"):
                    pilot.recovery_observations(trials)
        self.assertNotIn("clean", facts)
        for trial in trials.values():
            for key in trial["data_attributes"].copy():
                with patch.dict(trial["data_attributes"], {key: 0}), self.assertRaises(ValueError):
                    pilot.recovery_observations(trials)

    def test_recheck_junit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            suite = {"binary-path": "/tmp/real", "status": "listed",
                     "testcases": {"a": {"ignored": False}, "b": {"ignored": True}}}
            (root / "list.json").write_text(json.dumps({"rust-suites": {"s": suite}, "test-count": 2}))
            xml = ('<testsuites tests="1" failures="0" errors="0"><testsuite name="s">'
                   '<testcase classname="s" name="a"/></testsuite></testsuites>')
            path = root / "tests.xml"
            path.write_text(xml)
            data = dict(files=dict.fromkeys(["list.json", "tests.xml", "real"]),
                        tests={"s a": "PASS", "s b": "IGNORED"}, harnesses={"s": "real"})
            ev.recheck_tests(root, data)
            for status in ("IGNORED", "TIMEOUT", "FAILED"):
                with patch.dict(data["tests"], {"s a": status}), self.assertRaises(ValueError):
                    ev.recheck_tests(root, data)
            with patch.dict(data["harnesses"], s="other"), self.assertRaises(ValueError):
                ev.recheck_tests(root, data)
            path.write_text(xml.replace('name="a"', 'name="b"'))
            with self.assertRaises(ValueError):
                ev.recheck_tests(root, data)
