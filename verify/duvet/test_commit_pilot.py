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

    def test_empty_flush_requires_the_pre_resend_observations(self):
        three = ["01"*8, "02"*8, "03"*8]
        witness = dict(commit_xid=14, read_commit_xid=15, resend_xid=16, verifier=three[1])
        result = dict(exchanges=23, verifiers=three, clean_loss=witness)
        self.assertIn("before resend", pilot.clean_loss_observation(result))
        for key in witness:
            with patch.dict(witness), self.assertRaisesRegex(ValueError, "empty COMMIT"):
                del witness[key]
                pilot.clean_loss_observation(result)
        for change in (dict(verifier=three[0]), dict(read_commit_xid=16), dict(resend_xid=15)):
            with patch.dict(witness, change), self.assertRaisesRegex(ValueError, "empty COMMIT"):
                pilot.clean_loss_observation(result)
        with patch.dict(result, verifiers=[three[1], three[1], three[2]]), self.assertRaisesRegex(ValueError, "empty COMMIT"):
            pilot.clean_loss_observation(result)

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

    def test_unkeyed_write_verifier_guarantee_reuses_both_loss_cases(self):
        self.assertEqual(pilot.RELATED[1268772], ("18.32.3", 1269001))
        for key in ("restart", "loss"):
            self.assertEqual(pilot.SERVER[key][0], (1124102, 1268772))
        text = pilot.render({"restart": "Simulated rollback", "loss": "Stable WRITE refused"})
        self.assertIn("Server behaviors observed · 2/39", text)
        rows = [line for line in text.splitlines() if "§18.32.3 · 1268772" in line]
        self.assertEqual(len(rows), 2)
        self.assertTrue(any("Stable WRITE refused" in row and "Open · no observation" not in row for row in rows))

    def test_related_sources_require_their_own_sections_and_extractions(self):
        sections = {26898: "1.7", 1080503: "16.2.3", 1080660: "16.2.3", 1082079: "16.2.3",
                    1086830: "16.2.3.1.2", 1268772: "18.32.3",
                    1270984: "18.32.3", 1271128: "18.32.3"}

        for section, starts in {
            "2.10.6.1.2": [134656, 134756],
            "2.10.6.1.3": [135621, 135724],
            "2.10.6.4": [147679, 148048, 148144, 148621, 148720, 148815, 149044,
                         149196, 149379, 149538],
            "2.4": [57805],
            "2.10.6.5": [153455, 153861],
            "15.1.11.5": [942817],
            "18.46.4": [1431705, 1432543],
            "18.36.3": [1330013, 1332961, 1333403, 1333677, 1334208, 1334446, 1335400, 1335957],
        }.items():
            sections.update(dict.fromkeys(starts, section))
        self.assertEqual(pilot.SERVER["request_over"][0], (148048, 1333403))
        self.assertEqual(pilot.SERVER["response_over"][0], (148720, 1334208))
        self.assertEqual(pilot.SERVER["cache_over"][0], (149379, 1335400))
        self.assertEqual(set(sections), pilot.RELATED.keys())

        def locate(name, start, end):
            self.assertEqual(name, "rfc8881.txt")
            self.assertGreater(end, start)
            return "section-" + sections[start]

        extracted = dict.fromkeys([134656, 134756, 135724, 149196, 149379, 149538,
                                   1270984, 1271128, 1334446, 1335957, 153455, 1330013], "MUST")
        extracted.update(dict.fromkeys([148144, 148815, 149044, 153861], "MAY"))
        extracted.update(dict.fromkeys([135621, 1080503, 1080660, 1082079, 1086830, 1268772,
                                        147679, 148048, 148720, 1332961, 1333403, 1333677, 1334208, 1335400,
                                        57805, 942817, 1431705, 1432543], "AUTO"))
        extracted[148621] = "SHOULD"
        pilot.check_related(locate, extracted)
        for offset in extracted:
            with patch.dict(extracted), self.assertRaisesRegex(ValueError, "COMMIT sources"):
                del extracted[offset]
                pilot.check_related(locate, extracted)
        with patch.dict(extracted, {148621: "MUST"}), self.assertRaisesRegex(ValueError, "COMMIT sources"):
            pilot.check_related(locate, extracted)
        with patch.dict(extracted, {1268772: "MUST"}), self.assertRaisesRegex(ValueError, "COMMIT sources"):
            pilot.check_related(locate, extracted)
        with patch.dict(sections, {1086830: "16.2.3"}), self.assertRaisesRegex(ValueError, "COMMIT sources"):
            pilot.check_related(locate, extracted)

    def test_early_and_late_request_errors_have_different_slot_observations(self):
        ops = dict(seq=6, value=17, terminal=53, replayed=5, corrected=6)
        request = dict(seq=7, value=8196, terminal=53, replayed=6, corrected=7)
        row = dict(grant=dict(ops=16, request=8192), operations=ops, request=request)
        late = dict(request, terminal=5, replayed=7, corrected=8)
        trials = dict(candidate=row, linux=dict(row, request=late))
        facts = pilot.request_observations(trials)
        self.assertIn("GlideNFS", facts["slot_id"])
        self.assertIn("Linux", facts["slot_id"])  # operation count only
        self.assertIn("GlideNFS", facts["slot_cache"])
        self.assertNotIn("Linux request", facts["slot_cache"])
        self.assertIn("Linux request", facts["advance"])
        self.assertIn("COMMIT", facts["request_place"])
        self.assertIn("8192", facts["request_size"])
        self.assertIn("same sequence 7", facts["slot_id"])
        self.assertIn("previous reply 6", facts["slot_cache"])
        self.assertNotIn("GlideNFS request", facts["advance"])
        early = pilot.request_observations(dict(candidate=row, linux=row))
        self.assertNotIn("advance", early)
        self.assertIn("SEQUENCE", early["crossing"])
        self.assertIn("COMMIT", early["crossing"])
        with patch.dict(late, corrected=7), self.assertRaisesRegex(ValueError, "slot"):
            pilot.request_observations(trials)

    def test_reply_cache_observations_separate_success_and_later_error(self):
        rows = [dict(cache=True, status=0, op=5, sync=[1, 0, 1], bytes=512, cached=512, response=4096),
                dict(cache=True, status=10067, op=10, sync=[1, 0, 1], bytes=512, cached=512, response=4096),
                dict(cache=False, status=10066, op=10, sync=[1, None, 1], bytes=512, cached=512, response=512)]
        facts = pilot.reply_observations(rows)
        self.assertIn("1 successful", facts["cache_success"])
        self.assertIn("1 later error", facts["cache_error"])
        self.assertIn("1 at GETFH", facts["response_place"])
        self.assertNotIn("sequence_exception", facts)
        with patch.dict(rows[1], sync=[1, 1, 1]), self.assertRaisesRegex(ValueError, "retry"):
            pilot.reply_observations(rows)
        with patch.dict(rows[1], op=53), self.assertRaisesRegex(ValueError, "stopping point"):
            pilot.reply_observations(rows)
        with patch.dict(rows[0], bytes=516), self.assertRaisesRegex(ValueError, "size"):
            pilot.reply_observations(rows)

    def test_tagged_sequence_exception_requires_the_production_test(self):
        name = "glidenfs nfs::tests::tagged_sequence_error_preserves_reply_and_slot"
        self.assertIn(name, ev.BUDGET_TESTS)
        self.assertIn(name, ev.REQUIRED_TESTS)
        self.assertNotIn("260-byte", pilot.render())
        for status in ("IGNORED", "TIMEOUT", "FAILED", None):
            with self.assertRaisesRegex(ValueError, "tagged SEQUENCE"):
                ev.tagged_sequence_observation("run", {name: status})
        observation = ev.tagged_sequence_observation("run", {name: "PASS"})
        line, = [line for line in pilot.render({"sequence_exception": observation}).splitlines()
                 if "260-byte" in line]
        self.assertIn("149044", line)
        self.assertIn("run/tests.xml", line)

    def test_reopen_results_require_the_specific_test_and_stay_out_of_wire_counts(self):
        for status in ("TIMEOUT", "IGNORED", "FAILED", None):
            with self.assertRaisesRegex(ValueError, "COMMIT reopen"):
                ev.reopen_observation("run", {ev.REOPEN: status})
        text = pilot.render({"reopen": ev.reopen_observation("run", {ev.REOPEN: "PASS"})})
        self.assertIn("run/tests.xml", text)
        self.assertIn("ESTALE → STALE", text)
        self.assertIn("Direct COMMIT errors · Linux · 0/19", text)
        self.assertIn("Direct COMMIT errors · GlideNFS · 0/19", text)

    def test_argument_decision_requires_matching_sources_cases_and_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report.json"
            links = root / "links.tsv"
            pair = ("rfc8881.txt\t1123092\tAUTO\tCITATION crates/glidenfs/src/nfs/decode.rs:18, "
                    "TEST crates/verify/src/wire/conformance/commit.rs:2\n")
            links.write_text(pair)
            caller = "glidenfs volume::writeback::tests::commit_consumes_exactly_twelve_bytes_before_flush"
            live = ev.LIVE + "commit_args"
            passed = {caller: "PASS"}
            proofs = ["commit::after_args"]
            data = dict(verus=dict(functions=proofs), tests={live: "PASS"}, commit_offsets=[1123092])
            def decision():
                return ev.argument_decision(report, "run", data, passed)
            result = decision()
            for path in ("proof.json", "args.json", "tests.xml", "volume/writeback.rs", "kernels/src/commit.rs"):
                self.assertIn(path, result)
            self.assertIn("Server behaviors verified · 0/39", pilot.render({"args": "wire only"}))
            text = pilot.render({"args": "wire"}, verified={"args": result})
            self.assertIn("Server behaviors verified · 1/39", text)
            self.assertIn("COMMIT pilot · open", text)
            with self.assertRaisesRegex(ValueError, "unobserved"):
                pilot.render({}, verified={"args": result})
            for mapping, field in ((passed, caller), (data["tests"], live)):
                for value in ("FAILED", "IGNORED", "TIMEOUT", None):
                    with patch.dict(mapping, {field: value}), self.assertRaisesRegex(ValueError, "COMMIT arguments"):
                        decision()
            for change in (dict(commit_offsets=[]), dict(verus=dict(functions=["commit::select"]))):
                with patch.dict(data, change), self.assertRaisesRegex(ValueError, "COMMIT arguments"):
                    decision()
            for bad in ("", pair + pair, pair.replace("decode", "other"), pair.replace("TEST ", ""),
                        pair.replace("1123092", "1123093")):
                links.write_text(bad)
                with self.assertRaisesRegex(ValueError, "COMMIT arguments"):
                    decision()

    def test_success_requires_payload_and_union_links_and_exact_proof(self):
        pairs = ("rfc8881.txt\t1123244\tAUTO\tCITATION crates/glidenfs/src/volume/writeback.rs:264, "
                 "TEST crates/verify/src/wire/conformance/commit.rs:25\n"
                 "rfc8881.txt\t1123314\tAUTO\tCITATION crates/glidenfs/src/nfs/request.rs:234, "
                 "TEST crates/verify/src/wire/conformance/commit.rs:121\n")
        cases = ("glidenfs-kernels::commit success_preserves_the_prefix_and_appends_one_opaque_verifier",
                 ev.ARGUMENT_TEST, ev.SHORT_REPLY)
        passed = dict.fromkeys(cases, "PASS")
        data = dict(commit_offsets=[1123244, 1123314], verus={"functions": ["commit::append_verifier"]},
                    tests={ev.LIVE + key: "PASS" for key in ("operations", "commit_access", "commit_budget")})
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.parent / "links.tsv"
            links.write_text(pairs)

            def decide():
                return ev.success_decision(report, "run", data, passed)

            verdict = decide()
            for path in ("proof.json", "tests.xml", "budget.json", "commit.json", "commit.rs"):
                self.assertIn(path, verdict)
            for roster in (passed, data["tests"]):
                for key in roster:
                    for state in ("FAILED", "TIMEOUT", "IGNORED", None):
                        with patch.dict(roster, {key: state}), self.assertRaises(ValueError):
                            decide()
            with patch.dict(data, verus={"functions": ["commit::after_args"]}), self.assertRaises(ValueError):
                decide()
            for bad in (*pairs.splitlines(), pairs.replace("nfs/request.rs", "volume/writeback.rs"), pairs + pairs):
                links.write_text(bad)
                with self.assertRaises(ValueError):
                    decide()

    def test_compound_decisions_require_exact_callers_and_source_positions(self):
        offsets = [1080503, 1080660, 1082079, 1123314]
        pairs = [f"rfc8881.txt\t{n}\tAUTO\tCITATION crates/glidenfs/src/nfs/request.rs:10, "
                 "TEST crates/verify/src/wire/conformance/commit.rs:24\n" for n in offsets]
        passed = dict.fromkeys([
            "glidenfs-kernels::commit commit_finishes_on_each_error_without_an_error_payload",
            "glidenfs-kernels::commit result_cleanup_preserves_setattr_and_denied_lock_payloads",
            "glidenfs nfs::tests::commit_compound_status_follows_the_last_executed_operation",
            "glidenfs nfs::tests::commit_error_stops_before_remove_and_success_removes_only_once",
            ev.REOPEN, ev.TAGGED_SEQUENCE], "PASS")
        live = {ev.LIVE + name: "PASS" for name in ("operations", "commit_access", "commit_args",
                                                     "commit_budget", "commit_uncached")}
        data = dict(commit_offsets=offsets, verus=dict(functions=["reply::finish_operation"]), tests=live)
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            links = report.parent / "links.tsv"
            links.write_text("".join(pairs))

            def decide():
                return ev.compound_decisions(report, "run", data, passed)

            decisions = decide()
            self.assertEqual(set(decisions), {"error", "stop", "continue", "status"})
            for verdict in decisions.values():
                for path in ("proof.json", "tests.xml", "commit.json", "nfs/request.rs"):
                    self.assertIn(path, verdict)
            for roster in (passed, live):
                for key in roster:
                    for outcome in (None, "FAILED", "IGNORED", "BLOCKED", "TIMEOUT"):
                        with patch.dict(roster, {key: outcome}), self.assertRaises(ValueError):
                            decide()
            with patch.dict(data, verus=dict(functions=["reply::fits"])), self.assertRaises(ValueError):
                decide()
            for row in pairs:
                for replacement in ("", row * 2, row.replace("nfs/request.rs", "volume/writeback.rs")):
                    links.write_text("".join(pairs).replace(row, replacement))
                    with self.assertRaises(ValueError):
                        decide()

    def test_commit_decisions_need_named_results(self):
        functions = [ev.GRANT_PROOF, *ev.EPOCH_PROOFS, "session_replay::reserve_fragment", "reply::finish_operation", "commit::append_verifier", "commit::after_args", "commit::observe", "commit::select", "commit::storage_error",
                     "reply::limit", "reply::capacity", "reply::error_size", "reply::fits", "session_replay::admit_request"] + [
            "session_replay::" + name for name in ("needs_identity", "next", "decide", "started",
                "replayable", "record_reply", "finished", "executes_once", "wraps", "first_use")]
        cases = ["glidenfs-kernels::commit slot_keeps_request_and_only_the_requested_reply",
                 "glidenfs nfs::tests::commit_slot_retries_across_wrap_preserve_read_and_later_error",
                 "glidenfs nfs::tests::pending_commit_rejects_duplicate_and_next_serial_until_completion",
                 *ev.FRAGMENT_TESTS, *ev.COMPOUND_TESTS, "glidenfs-kernels::commit success_preserves_the_prefix_and_appends_one_opaque_verifier",
                 "glidenfs-kernels::commit observed_target_tracks_the_dirty_counter_and_flush_generation",
                 "glidenfs volume::writeback::tests::admitted_commit_observes_a_later_fence_on_another_inode",
                 "glidenfs volume::writeback::tests::stateright::queued_commit_preserves_new_witness_across_counter_wrap",
                 "glidenfs volume::writeback::tests::stateright::queued_commit_rechecks_pending_after_stable_drain",
                 "glidenfs volume::writeback::tests::commit_keeps_disjoint_extensions_pending_across_an_older_flush",
                 ev.SELECTION, ev.BATCHES, ev.ERROR_SET, ev.BARRIER, *ev.METADATA_TESTS, *ev.EPOCH_TESTS, *ev.GRANT_TESTS, ev.SELECTED_SYNC, ev.CLEAN_SYNC, ev.ISOLATION,
                 ev.REVOKED, ev.REPLAY, ev.FENCE_MODEL,
                 "glidenfs nfs::tests::commit_reopen_error_stops_before_getfh_and_preserves_the_pending_write",
                 "glidenfs volume::writeback::tests::linux_errno_is_translated_before_commit_filters_storage_errors",
                 "glidenfs volume::writeback::tests::unrelated_linux_errno_cannot_become_stale_by_number",
                 "glidenfs volume::writeback::tests::stable_write_reports_an_older_witness_failure_before_commit",
                 "glidenfs volume::writeback::tests::failed_commit_fences_the_next_batch_without_losing_its_descriptor",
                 "glidenfs nfs::tests::cached_commit_survives_export_fence_but_fresh_commit_reports_io",
                 ev.FENCED_TEST,
                 ev.ARGUMENT_TEST, *ev.INPUT_TESTS, *ev.BUDGET_TESTS, "glidenfs session::tests::check_sequence_transitions",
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
            for state in ("failed", "partial", "collected"):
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
            trials[peer + "-PrefixCommit"] = dict(offset=0, count=4133, inode="14", journal_interrupted=True,
                data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1048576),
                time_modify=dict(fileid="14", before=[1, 1], after=[1, 2], recovered=[1, 2]))
        with self.assertRaisesRegex(ValueError, "recovery roster"):
            pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            trials[peer + "-SuffixCommit"] = dict(offset=1040421, count=0, inode="14",
                data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1048576),
                time_modify=dict(fileid="14", before=[2, 1], after=[2, 2], recovered=[2, 2]))
        with self.assertRaisesRegex(ValueError, "recovery roster"):
            pilot.recovery_observations(trials)
        for peer, base in (("linux", 100), ("candidate", 200)):
            captures = {f"writer-{i}.wire": f"{base + i:064x}" for i in range(16)}
            captures.update({"rpc.wire": f"{base + 16:064x}", "manifest": f"{base + 17:064x}"})
            trials[peer + "-SharedCommit"] = dict(offset=0, count=0, inode="14", writers=16,
                captures=captures, data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1048576),
                time_modify=dict(fileid="14", before=[3, 1], after=[3, 2], recovered=[3, 2]))
        for peer, base in (("linux", 300), ("candidate", 400)):
            with self.assertRaisesRegex(ValueError, "recovery roster"):
                pilot.recovery_observations(trials)
            captures = {f"writer-{i}.wire": f"{base + i:064x}" for i in range(2)}
            captures["rpc.wire"] = f"{base + 2:064x}"
            trials[peer + "-SelectedCommit"] = dict(trials[peer + "-SharedCommit"],
                writers=2, item_inode="13", captures=captures)
        for peer in ("linux", "candidate"):
            with self.assertRaisesRegex(ValueError, "recovery roster"):
                pilot.recovery_observations(trials)
            trials[peer + "-LinkedCommit"] = dict(offset=1048613, count=4096, inode="14",
                data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1052709),
                time_modify=dict(fileid="14", before=[3, 1], after=[3, 2], recovered=[3, 2],
                                 links=[1, 2, 2], ctime=[3, 3], recovered_ctime=[3, 3]))
        for trial in trials.values():
            trial.update(captured_to_validated_ns=1234, validated_to_cut_request_ns=100, captured_to_death_observed_ns=98765)
        for peer in ("linux", "candidate"):
            trials[peer + "-BlockedCommit"]["held_peek"] = "would_block"
            blocked = trials[peer + "-BlockedCommit"]
            for bad in (dict(held_peek="reply"), dict(captured_to_validated_ns=True),
                        dict(validated_to_cut_request_ns=0), dict(captured_to_death_observed_ns=1334)):
                with patch.dict(blocked, bad), self.assertRaisesRegex(ValueError, "cut timing"):
                    pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            selected = trials[peer + "-SelectedCommit"]
            for mutation in ({"item_inode": "14"}, {"item_inode": None}, {"item_inode": "013"},
                             {"item_inode": 13}, {"writers": 1}, {"writers": 2.0},
                             {"captures": trials[peer + "-SharedCommit"]["captures"]}):
                with patch.dict(selected, mutation), self.assertRaisesRegex(ValueError, "writer"):
                    pilot.recovery_observations(trials)
            row = trials[peer + "-SharedCommit"]
            for mutation in ({"offset": 1}, {"count": 4096}):
                with patch.dict(row, mutation), self.assertRaisesRegex(ValueError, "wrong range"):
                    pilot.recovery_observations(trials)
            captures = row["captures"]
            for mutation in ({"writers": 15}, {"writers": 16.0}, {"captures": {}},
                             {"captures": captures | {"writer-16.wire": "f" * 64}},
                             {"captures": captures | {"rpc.wire": captures["writer-0.wire"]}},
                             {"captures": captures | {"writer-15.wire": captures["writer-0.wire"]}},
                             {"captures": captures | {"writer-0.wire": "z" * 64}}):
                with patch.dict(row, mutation), self.assertRaisesRegex(ValueError, "writer"):
                    pilot.recovery_observations(trials)
            for name in ("rpc.wire", "writer-0.wire", "writer-15.wire"):
                with patch.dict(captures), self.assertRaisesRegex(ValueError, "writer"):
                    del captures[name]
                    pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            row = trials[peer + "-SuffixCommit"]
            with patch.dict(row, count=8155), self.assertRaisesRegex(ValueError, "wrong range"):
                pilot.recovery_observations(trials)
        for peer in ("linux", "candidate"):
            prefix = trials[peer + "-PrefixCommit"]
            with patch.dict(prefix), self.assertRaisesRegex(ValueError, "journal interruption"):
                del prefix["journal_interrupted"]
                pilot.recovery_observations(trials)
            with patch.dict(prefix, journal_interrupted=False), self.assertRaisesRegex(ValueError, "journal interruption"):
                pilot.recovery_observations(trials)
        facts = pilot.recovery_observations(trials)
        self.assertIn("4133", facts["storage"])
        self.assertIn("4133", facts["start"])
        self.assertIn("8155", facts["eof"])
        self.assertIn("16 writers", facts["whole"])
        self.assertIn("none on item", facts["unstable"])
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
