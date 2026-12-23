"""Build identity and negative controls for the local verification run."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

import commit_range as cr
import evidence as ev


def boundary_output(test, progress=""):
    return (f"\nrunning 1 test\ntest {test} ... {progress}ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
            "126 filtered out; finished in 3.40s\n\n")


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "target/duvet"
        self.run = self.out / "evidence-example"
        self.run.mkdir(parents=True)
        (self.run / "server").write_bytes(b"candidate")
        (self.run / "proof.json").write_bytes(b"results")
        (self.root / "Cargo.lock").write_text("locked")

    def test_same_verifier_drives_upstream_and_comparison(self):
        verifier = self.run / "verifier"
        verifier.write_bytes(b"release")
        path = self.run / "upstream.log"
        record = f"pynfs verifier {ev.digest(verifier)}"
        path.write_text(record + "\n")
        files = {"verifier": ev.digest(verifier), "upstream.log": ev.digest(path)}
        ev.upstream_verifier(self.run, files)
        for log in ("", "pynfs verifier wrong", record + "\n" + record):
            path.write_text(log + "\n")
            with self.assertRaisesRegex(ValueError, "pynfs verifier"):
                ev.upstream_verifier(self.run, {**files, "upstream.log": ev.digest(path)})
        path.write_text(record + "\n")
        verifier.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "pynfs verifier"):
            ev.upstream_verifier(self.run, files)

    def test_writeback_failure_requires_exact_linux_result(self):
        name = "linux_delayed_writeback"
        test = "fixture::writeback::" + name
        stdout = (f"\nrunning 1 test\ntest {test} ... FAILED\n\nfailures:\n\nfailures:\n    {test}\n\n"
                  "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; "
                  "120 filtered out; finished in 6.31s\n\n")
        rows = ("linux-close-false Ok([SameVerifier, SameVerifier])\n"
                "linux-close-true Ok([SameVerifier, SameVerifier])\n")
        stderr = ("Private artifacts: /src/target/verification/0123456789abcdef\n" + rows
                  + 'Error: "delayed writeback proof failed, see manifest"\n')
        base = self.run / (name + "-capture")
        base.mkdir()
        (base / "manifest").write_text("nonce=4\n" + rows)

        def check(out=stdout, err=stderr, code=101, verdict="FAILED"):
            (self.run / name).write_text(out)
            (self.run / (name + ".stderr")).write_text(err)
            return ev.writeback_log(self.run, name, code, verdict)

        self.assertEqual(check(), Path("/src/target/verification/0123456789abcdef"))
        for change in (dict(code=0), dict(code=1), dict(verdict="PASS"),
                       dict(out=stdout.replace(test, "another")),
                       dict(out=stdout.replace("0 ignored", "1 ignored")),
                       dict(err=stderr.replace("SameVerifier", "Error(5)", 1)),
                       dict(err=stderr.replace("proof failed", "aborted")),
                       dict(err=stderr + "thread panicked\n")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)

    def test_overlap_requires_four_unique_guests_and_exact_harness(self):
        name = ev.OVERLAP
        test = "fixture::writeback::" + name
        base = self.run / (name + "-capture")
        base.mkdir()
        rows = {f"{peer}-{case}": dict(guest=dict(boot=peer + case), controls=ev.OVERLAP_CONTROLS,
                                       outcomes=["Error(5)"] * 3, writeverf="old", post_writeverf=None)
                for peer in ("candidate", "linux") for case in ("same", "different")}
        for case in ("same", "different"):
            rows["linux-" + case].update(outcomes=["Error(5)", "NewVerifier", "NewVerifier"], post_writeverf="new")
        output = "".join(f"{key} Ok([{', '.join(row['outcomes'])}])\n" for key, row in rows.items())
        (self.run / name).write_text(boundary_output(test))
        (self.run / (name + ".stderr")).write_text(
            "Private artifacts: /tmp/run/target/verification/0123456789abcdef\n" + output)
        (base / "manifest").write_text(output)
        argv = ["/tmp/run/target/debug/deps/probe", test, *ev.WRITEBACK_ARGS]
        step = dict(log=name, argv=argv, exit=0)
        data = dict(harnesses={ev.WRITEBACK_SUITE: "probe"}, commands=[step], linux=dict(image="kernel"),
                    writeback=dict(trials={k: dict(guest=dict(boot=k)) for k in range(4)}))
        paths = {f"{base.name}/{key}/{part}" for key in rows for part in ("client.wire", "stdout", "stderr")}
        captures = dict.fromkeys(paths | {base.name + "/manifest"}, "hash")
        result = dict(trials=rows, captures=captures, server=ev.digest(self.run / "server"), kernel="kernel")

        def check():
            ev.overlap_checks(self.run, data, result)

        check()
        for key in list(captures):
            with patch.dict(captures), self.assertRaises(ValueError):
                del captures[key]
                check()
        for key, row in rows.items():
            for change in (dict(guest=dict(boot=1)), dict(outcomes=["Error(5)"]),
                           dict(controls=[]) if key.startswith("candidate") else dict(post_writeverf="old")):
                with patch.dict(row, change), self.assertRaises(ValueError):
                    check()
        for target, change in ((result, dict(kernel="wrong")), (result, dict(server="wrong")),
                               (step, dict(exit=1)), (step, dict(argv=["other", *argv[1:]])),
                               (data, dict(commands=[step, step]))):
            with patch.dict(target, change), self.assertRaises(ValueError):
                check()
        (base / "manifest").write_text(output.split("\n", 1)[1])
        with self.assertRaisesRegex(ValueError, "diagnostics"):
            check()

    def test_reply_budget_needs_both_traces_and_exact_harness(self):
        name = "live_ext4_commit_budget"
        key = ev.LIVE + "commit_budget"
        test = key.split()[1]
        (self.run / (name + ".stderr")).write_text("Private artifacts: /tmp/run/target/verification/0123456789abcdef\n")
        (self.run / name).write_text(boundary_output(test))
        argv = ["/tmp/run/target/debug/deps/probe", test, *ev.WRITEBACK_ARGS]
        step = dict(log=name, argv=argv, exit=0)
        cases = {key: "PASS"}
        peers = ("linux", "candidate")
        captures = {f"{name}-capture/{peer}/{f}": "hash" for peer in peers
                    for f in ("client.wire", "manifest", "stdout", "stderr")}
        rows = [dict(row=i, sync=[0, 0, 1]) for i in range(24)]
        result = dict(server=ev.digest(self.run / "server"), kernel="image", captures=captures,
                      controls=["grant", "SEQUENCE", "READ", "range", "data", "outcome", "replay",
                                "verifier", "sync row-0-after", "sync row-0-replay", "sync row-1-after",
                                "manifest", "equal outcome", "backing data"],
                      differences={peer: [] for peer in peers}, trials={peer: rows for peer in peers})
        data = dict(linux=dict(image="image"), tests=cases, commands=[step], budget=result,
                    harnesses={ev.WRITEBACK_SUITE: "probe"}, files={**captures, name: "hash",
                    name + ".stderr": "hash", "budget.json": "hash"})
        with patch.object(ev, "recheck", return_value=result):
            self.assertIn("budget.json", ev.budget_summary(self.root, self.run, data))
            for mapping, change in (
                (cases, {key: "IGNORED"}), (step, dict(exit=1)), (step, dict(argv=["other", *argv[1:]])),
                (result, dict(server="other")), (result, dict(kernel="other")),
                (result, dict(controls=result["controls"][:-1])), (result, dict(captures={})),
                (result["trials"], dict(linux=rows[:-1])), (result["differences"], dict(candidate=["diff"])),
                (data["files"], {next(iter(captures)): "other"}), (data, dict(budget={})),
            ):
                with patch.dict(mapping, change), self.assertRaisesRegex(ValueError, "budget"):
                    ev.budget_summary(self.root, self.run, data)

    def test_input_boundaries_require_matching_trials_and_controls(self):
        for profile in ("args", "limits", "uncached", "stale"):
            name = "live_ext4_commit_" + profile
            key = ev.LIVE + "commit_" + profile
            test = key.split()[1]
            (self.run / (name + ".stderr")).write_text(
                "Private artifacts: /tmp/run/target/verification/0123456789abcdef\n")
            output = boundary_output(test, "Starting linux\nStarting candidate\n")
            (self.run / name).write_text(output)
            argv = ["/tmp/run/target/debug/deps/probe", test, *ev.WRITEBACK_ARGS]
            step = dict(log=name, argv=argv, exit=0)
            peers = ("linux", "candidate")
            captures = {f"{name}-capture/{peer}/{f}": "hash" for peer in peers
                        for f in ("client.wire", "manifest", "stdout", "stderr")}
            if profile == "args":
                rows = [dict(bytes=n, seq=n+5, result="OK" if n == 12 else "BADXDR") for n in range(13)]
                invalid = [(rows[0], dict(result="OK")), (rows[11], dict(result="GARBAGE_ARGS")),
                           (rows[12], dict(result="BADXDR")), (rows[1], dict(bytes=2))]
            elif profile == "stale":
                rows = dict(terminal=10, status=0, stale_at=None, commit_status=0,
                            fh_expire_type=0, putfh=70, lookup=2)
                invalid = [(rows, dict(commit_status=70)), (rows, dict(terminal=5)),
                           (rows, dict(putfh=0)), (rows, dict(fh_expire_type=2))]
            elif profile == "uncached":
                rows = dict(ports=[40000, 40001], original=10020, retry=10068, next=6)
                invalid = [(rows, dict(ports=[40000, 40000])), (rows, dict(original=10068)),
                           (rows, dict(retry=10020)), (rows, dict(next=5))]
            else:
                rows = dict(grant=dict(request=8192, ops=16),
                            operations=dict(seq=6, value=17, status=10070, terminal=53,
                                            completed=1, replayed=5, corrected=6),
                            request=dict(seq=7, value=8196, status=10065, terminal=53,
                                         completed=1, replayed=6, corrected=7))
                invalid = [(rows["operations"], dict(corrected=7)), (rows["operations"], dict(value=16)),
                           (rows["request"], dict(replayed=7)), (rows["request"], dict(terminal=5))]
            result = dict(server=ev.digest(self.run / "server"), kernel="image", captures=captures,
                          controls=ev.BOUNDARY_CONTROLS[profile], trials=dict.fromkeys(peers, rows))
            data = dict(linux=dict(image="image"), tests={key: "PASS"}, commands=[step],
                        harnesses={ev.WRITEBACK_SUITE: "probe"}, files={**captures, name: "hash",
                        name + ".stderr": "hash", profile + ".json": "hash"})
            if profile == "stale":
                result["trials"]["linux"] = dict(rows, fh_expire_type=0)
            data[profile] = result
            with patch.object(ev, "recheck", return_value=result):
                ev.boundary_result(profile, self.root, self.run, data)
                for bad in (output.replace(test, test + "_other"),
                            output.replace("Starting candidate\n", ""),
                            output.replace("\nok\n", "\nFAILED\n"),
                            output.replace("1 passed", "0 passed"),
                            output.split("test result")[0], output + output):
                    (self.run / name).write_text(bad)
                    with self.assertRaisesRegex(ValueError, "test missing or changed"):
                        ev.boundary_result(profile, self.root, self.run, data)
                (self.run / name).write_text(output)
                for mapping, change in [
                    *invalid, (step, dict(exit=1)), (result, dict(kernel="other")),
                    (result, dict(server="other")), (result, dict(controls=result["controls"][:-1])),
                    (result, dict(trials={"candidate": rows})), (data["tests"], {key: "IGNORED"}),
                    (data["files"], {next(iter(captures)): "other"}), (data, {profile: {}}),
                ]:
                    with patch.dict(mapping, change), self.assertRaisesRegex(ValueError, profile):
                        ev.boundary_result(profile, self.root, self.run, data)

    def test_share_proof_boundary(self):
        offsets = [461890, 461986, 462152, 462248]
        links = self.run / "links.tsv"
        links.write_text("".join(f"rfc8881.txt\t{n}\tMUST\tCITATION src, TEST test\n" for n in offsets))
        functions = ["shares::Scan::" + name for name in ["new", "add", "granted"]]
        data = {"verus": {"functions": functions}}
        report = self.run / "report.json"
        rows = ev.share_links(report, data)
        self.assertEqual(rows["462248"]["functions"], [])
        self.assertEqual(rows["462248"]["tests"], [ev.LIVE + "shares"])
        functions.pop()
        with self.assertRaisesRegex(ValueError, "missing share proof"):
            ev.share_links(report, data)
        links.write_text(links.read_text().replace("TEST ", ""))
        with self.assertRaisesRegex(ValueError, "share links changed"):
            ev.share_links(report, data)

    def test_commit_requires_both_profiles_and_builds(self):
        offsets = (134656, 134756, 135621, 135724, 147679, 148048, 148144, 148621, 148720, 148815, 149044, 149196, 149379, 149538,
                   1080503, 1080660, 1082079, 1086830, 1123092, 1123244, 1123314, 1123474, 1123785, 1124102, 1124770,
                   1124853, 1125539, 1125762, 1126457,
                   1268772, 1270984, 1330013, 1332961, 1333403, 1333677, 1334208, 1334446, 1335400, 1335957)
        report = self.run / "report.json"
        (self.run / "links.tsv").write_text("".join(
            f"rfc8881.txt\t{n}\tAUTO\tCITATION impl, TEST test\n" for n in offsets))
        data = {"profiles": {"conformance": "passed"}, "tests": {ev.LIVE + "operations": "PASS"}}
        budget = "glidenfs::properties commit::reply_budget"
        pending = "glidenfs volume::writeback::tests::short_commit_reply_keeps_the_pending_witness"
        space = "glidenfs nfs::tests::reply_space_includes_the_next_error_without_overflow"
        required = [ev.BATCHES, ev.SELECTED_SYNC, ev.CLEAN_SYNC, ev.REVOKED, ev.SELECTION, *ev.WRITE_TESTS, budget, pending, space,
                    "glidenfs-kernels::commit rpc_reply_capacity_excludes_only_the_record_marker",
                    "glidenfs nfs::tests::commit_reply_counts_rpc_verifier_and_trailer_on_execution_and_replay",
                    "glidenfs nfs::tests::tagged_sequence_error_preserves_reply_and_slot"]
        data["tests"].update(dict.fromkeys(required, "PASS"))
        files = {"server": "s", "verifier": "v"}
        with self.assertRaisesRegex(ValueError, "COMMIT"):
            ev.commit_links(report, data, files)
        bindings = {f"xdrdef/{name}.py": ev.sha256(name.encode()).hexdigest()
                    for name in ("__init__", "nfs4_const", "nfs4_type", "nfs4_pack")}
        files.update(bindings)
        result = {"server": "s", "verifier": "v", "bindings": bindings, "captures": {}}
        data["commit"] = result
        result["checks"] = {}
        for profile in ("conformance", "live_ext4_operations-capture"):
            for peer in ("linux", "candidate"):
                result["checks"][f"{profile}/{peer}"] = [1] * 24
                for name in ("conformance.wire", "guard-observer.wire", "manifest"):
                    path = f"{profile}/{peer}/{name}"
                    files[path] = result["captures"][path] = ev.sha256(path.encode()).hexdigest()
        result["controls"] = ["verifier", "GETFH", "SEQUENCE identity", "callback flags",
                              "operation results", "different retry", "COMMIT roster"]
        # Older profiles have only range, missing-handle and directory cases.
        with self.assertRaisesRegex(ValueError, "COMMIT"):
            ev.commit_links(report, data, files)
        result["controls"] += ["type", "short COMMIT", "boundary", "error payload", "invalid WRITE roster", "invalid WRITE status", "missing COMMIT pairs"]
        result["controls"] += ["WRITE stability", "empty WRITE metadata", "single-byte WRITE data"]
        result["controls"] += ["reconnect log", "reconnect transport", "reconnect retry roster",
                               "reconnect verifier", "reconnect entry", "reconnect revision",
                               "reconnect fresh WRITE verifier", "reconnect fresh COMMIT verifier"]
        result["controls"] += ["reconnect observer order", "reconnect observer range",
                               "reconnect observer move", "reconnect observer contents"]
        result["controls"] += ["stable WRITE verifier", "stable WRITE result", "single instance verifier",
                               "verifier result counts"]
        result["reconnect"] = dict.fromkeys(result["checks"], 1)
        result["controls"] += ["current CLOSE stateid", "COMMIT CREATE backing", "COMMIT CREATE observer",
                               "COMMIT CREATE tail", "COMMIT CREATE XID", "COMMIT CREATE status"]
        result["stateids"] = {}
        result["stopped"] = {}
        for key in result["checks"]:
            local = key == "conformance/candidate"
            if not local:
                path = key + "/stdout"
                files[path] = result["captures"][path] = ev.sha256(path.encode()).hexdigest()
            result["stateids"][key] = {"close": "invalid", "retired": [10025] * 4}
            result["stopped"][key] = {"parent": 19, "child": 20, "before": [5, 4096, 19, 1 << 62, 448, 0, 43],
                                      "after": 6, "backing": "local" if local else "guest"}
        result["levels"] = {name: [0, 1, 2, 0, 2, 2] for name in result["checks"]}
        for name in result["checks"]:
            result["checks"][name] = [1] * 44
        with self.assertRaisesRegex(ValueError, "COMMIT"):
            ev.commit_links(report, data, files)
        result["controls"] += ["access roster", "access COMMIT", "access READ", "terminal status"]
        data["tests"][ev.LIVE + "commit_access"] = "PASS"
        for peer in ("linux", "candidate"):
            folder = f"live_ext4_commit_access-capture/{peer}"
            result["checks"][folder] = [1] * 24
            for name in ("reader.wire", "writer.wire", "stdout", "manifest"):
                path = f"{folder}/{name}"
                files[path] = result["captures"][path] = ev.sha256(path.encode()).hexdigest()
        with self.assertRaisesRegex(ValueError, "missing COMMIT control"):
            ev.commit_links(report, data, files)
        result["controls"] += ["saved pair", "saved range", "saved verifier", "current GETFH",
                               "saved GETFH", "restored GETFH", "saved directory"]
        result["controls"] += ["writer operation grant", "observer operation grant", *ev.GRANT_CONTROLS,
                               "observer scope", "observer major", "observer minor", "observer sequence",
                               "COMMIT LOOKUP compound", "COMMIT LOOKUP operation", "COMMIT LOOKUP roster",
                               "single COMMIT status", "first COMMIT roster", "first COMMIT arguments", "first COMMIT status"]
        with self.assertRaisesRegex(ValueError, "COMMIT observations"):
            ev.commit_links(report, data, files)
        for name in result["levels"]:
            result["checks"][name] = [1] * 68
        for name in ("writer operation grant", "observer operation grant", *ev.GRANT_CONTROLS, "observer scope",
                     "observer major", "observer minor", "observer sequence"):
            without = [item for item in result["controls"] if item != name]
            with self.assertRaisesRegex(ValueError, "missing COMMIT control"):
                ev.commit_links(report, {**data, "commit": {**result, "controls": without}}, files)
        for case in required:
            for status in (None, "IGNORED", "TIMEOUT", "FAILED"):
                tests = data["tests"].copy()
                if status is None:
                    del tests[case]
                else:
                    tests[case] = status
                with self.subTest(case=case, status=status), self.assertRaisesRegex(ValueError, "COMMIT"):
                    ev.commit_links(report, {**data, "tests": tests}, files)
        from test_handle_witnesses import witnesses
        with self.assertRaisesRegex(ValueError, "COMMIT handle witnesses"):
            ev.commit_links(report, data, files)
        result["handles"] = witnesses()
        self.assertEqual(ev.commit_links(report, data, files), list(offsets))
        for kind, changes in (("stateids", [dict(close="unknown"), dict(retired=[0] * 4)]),
                              ("stopped", [dict(parent=18), dict(child=19), dict(after=5),
                                           dict(before=[]), dict(backing="missing")])):
            for profile, row in result[kind].items():
                for change in changes:
                    bad = {**result[kind], profile: {**row, **change}}
                    with self.assertRaisesRegex(ValueError, "COMMIT"):
                        ev.commit_links(report, {**data, "commit": {**result, kind: bad}}, files)
                missing = {k: v for k, v in result[kind].items() if k != profile}
                with self.assertRaisesRegex(ValueError, "COMMIT"):
                    ev.commit_links(report, {**data, "commit": {**result, kind: missing}}, files)
        for name in result["levels"]:
            with self.assertRaisesRegex(ValueError, "reconnect"):
                ev.commit_links(report, {**data, "commit": {**result, "reconnect":
                                {k: 1 for k in result["levels"] if k != name}}}, files)
        for name, levels in result["levels"].items():
            for replacement in [levels[:-1], [0] * 6, [True] * 6, [3] * 6]:
                result["levels"][name] = replacement
                with self.assertRaisesRegex(ValueError, "WRITE"):
                    ev.commit_links(report, data, files)
            result["levels"][name] = levels
        for name, flags in result["checks"].items():
            result["checks"][name] = flags[:-2]
            with self.assertRaisesRegex(ValueError, "COMMIT"):
                ev.commit_links(report, data, files)
            result["checks"][name] = flags
        for key in list(files):
            with self.assertRaisesRegex(ValueError, "COMMIT"):
                ev.commit_links(report, data, {**files, key: "changed"})
        copied = dict(result["captures"])
        for key in copied:
            equivalent = key.replace("live_ext4_operations-capture", "conformance")
            if equivalent in copied:
                copied[key] = copied[equivalent]
        with self.assertRaisesRegex(ValueError, "duplicate COMMIT"):
            ev.commit_links(report, {**data, "commit": {**result, "captures": copied}}, {**files, **copied})
        data["tests"][ev.LIVE + "operations"] = "IGNORED"
        with self.assertRaisesRegex(ValueError, "COMMIT"):
            ev.commit_links(report, data, files)

    def test_properties_engine_identity(self):
        output = self.root / "debug/build/hegeltest-test/out"
        library = output / "lib/libhegel_c.so"
        lock = output / "engine-shim/Cargo.lock"
        for path in [library, lock]:
            path.parent.mkdir(parents=True)
        library.write_bytes(b"selected")
        lock.write_text('[[package]]\nname="hegeltest-c"\nversion="0.49.0"\n'
                        'source="registry+https://github.com/rust-lang/crates.io-index"\n')
        binary = self.root / "debug/deps/properties"
        binary.parent.mkdir()
        self.assertEqual(ev.engine_files(self.root, binary), [library, lock])
        lock.write_text(lock.read_text().replace("0.49.0", "0.48.0"))
        with self.assertRaisesRegex(ValueError, "engine version"):
            ev.engine_files(self.root, binary)
        (binary.parent / library.name).write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "shadow"):
            ev.engine_files(self.root, binary)

    def test_original_failure_retained(self):
        path = self.run / "tests.xml"
        path.write_text("<testsuites tests='1' failures='1' errors='0'><testsuite name='a'>"
                        "<testcase classname='a' name='b'><failure/></testcase></testsuite></testsuites>")
        observed = {}
        with self.assertRaises(ValueError):
            ev.junit(path, {"a b"}, observed)
        self.assertEqual(observed, {"a b": "FAILURE"})

    def test_failed_capture(self):
        peer = self.root / "target/verification/example/linux"
        peer.mkdir(parents=True)
        (peer / "holder.wire").write_bytes(b"partial trace")
        (peer / "manifest").write_text("started")
        (peer / "server").write_bytes(b"executable")
        (peer / "alternate.wire").symlink_to(peer / "server")
        ev.preserve_failure(self.root, self.run)
        saved = self.run / "incomplete/example/linux"
        self.assertEqual((saved / "holder.wire").read_bytes(), b"partial trace")
        self.assertEqual((saved / "manifest").read_text(), "started")
        self.assertFalse((saved / "server").exists())
        self.assertFalse((saved / "alternate.wire").exists())

    def test_identity(self):
        ev.publish(self.out, self.run, {"source": ev.source_id(self.root), "state": "example"})
        self.assertEqual(ev.current(self.root, self.out)["state"], "example")
        with self.assertRaisesRegex(ValueError, "candidate"):
            ev.current(self.root, self.out, self.root / "Cargo.lock")
        (self.root / "Cargo.lock").write_text("changed")
        with self.assertRaisesRegex(ValueError, "source"):
            ev.current(self.root, self.out)
        (self.root / "Cargo.lock").write_text("locked")
        (self.run / "server").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "server"):
            ev.current(self.root, self.out)
        (self.run / "server").write_bytes(b"candidate")
        (self.run / "proof.json").unlink()
        with self.assertRaisesRegex(ValueError, "proof.json"):
            ev.current(self.root, self.out)

    def test_recovery_model_requires_the_executed_harness(self):
        test = ev.RECOVERY.split(" ", 1)[1]
        args = ["/scratch/target/debug/deps/glidenfs-123", test, "--exact", "--ignored",
                "--nocapture", "--test-threads=1"]
        step = {"log": "two_restarts", "exit": 0, "argv": args}
        data = {"tests": {ev.RECOVERY: "PASS"}, "commands": [step], "harnesses": {"glidenfs": "glidenfs-123"},
                "files": {"two_restarts": "ok", "two_restarts.stderr": "ok", "glidenfs-123": "ok"}}
        out, err = self.run / "two_restarts", self.run / "two_restarts.stderr"
        out.write_text(boundary_output(test))
        err.write_text("4517 unique states, 2048 terminal histories, 576 original\n")
        ev.recovery_model(self.run, data)
        for key, value in (("exit", 1), ("argv", args[:-1]), ("argv", ["/wrong"] + args[1:])):
            with patch.dict(step, {key: value}), self.assertRaisesRegex(ValueError, "recovery model"):
                ev.recovery_model(self.run, data)
        for path, old, new in ((out, "1 passed", "0 passed"), (err, "2048", "2047"), (err, "576", "0")):
            saved = path.read_text()
            path.write_text(saved.replace(old, new))
            with self.assertRaisesRegex(ValueError, "recovery model"):
                ev.recovery_model(self.run, data)
            path.write_text(saved)

    def test_require_fresh_decode(self):
        for kind, report in [("resend", "resend.json"), ("reclaim", "reclaim.json"),
                              ("range", "ranges.json"), ("restart", "restart.json"), ("wire", "commit.json")]:
            (self.run / report).write_bytes(b"{}")
            with self.subTest(kind=kind), patch.object(ev.subprocess, "run") as run:
                run.return_value.stdout = b"{}"
                run.return_value.returncode = 1
                with self.assertRaisesRegex(ValueError, "decoder failed"):
                    ev.recheck(self.root, self.run, kind)
                run.return_value.returncode = 0
                self.assertEqual(ev.recheck(self.root, self.run, kind), {})
                run.return_value.stdout = b"[]"
                with self.assertRaisesRegex(ValueError, "changed"):
                    ev.recheck(self.root, self.run, kind)

    def test_blocked_commit_timing_matches_wire(self):
        line = "post_resume_polls=1 post_resume_delays=0 resumed_to_validated_ns=1"
        self.assertEqual(cr.blocked_timing(line, 9), {
            "post_resume_polls": 1, "post_resume_delays": 0, "resumed_to_validated_ns": 1})
        delayed = "post_resume_polls=3 post_resume_delays=2 resumed_to_validated_ns="
        self.assertEqual(cr.blocked_timing(delayed + "2999999999", 11)["post_resume_delays"], 2)
        for bad in ("", line + " extra", line.replace("polls=1", "polls=2"),
                    line.replace("delays=0", "delays=1")):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "post-resume"):
                cr.blocked_timing(bad, 9)
        for elapsed in ("0", "-1", "1.0", "3000000000", "3000000001"):
            with self.subTest(elapsed=elapsed), self.assertRaisesRegex(ValueError, "post-resume"):
                cr.blocked_timing(delayed + elapsed, 11)

    def test_retry_elapsed_includes_each_post_resume_sleep(self):
        for delays, elapsed, valid in ((0, 1, True), (2, 19_999_999, False), (2, 20_000_000, True),
                                       (299, 2_999_999_999, True), (300, 2_999_999_999, False)):
            polls = delays + 1
            line = (f"post_resume_polls={polls} post_resume_delays={delays} "
                    f"resumed_to_validated_ns={elapsed}")
            with self.subTest(reader="manifest", delays=delays, elapsed=elapsed):
                if valid:
                    cr.blocked_timing(line, polls + 8)
                else:
                    with self.assertRaisesRegex(ValueError, "post-resume deadline"):
                        cr.blocked_timing(line, polls + 8)
            with self.subTest(reader="summary", delays=delays, elapsed=elapsed):
                self.assertEqual(ev.timely_retry({
                    "delays": polls, "post_resume_polls": polls, "post_resume_delays": delays,
                    "resumed_to_validated_ns": elapsed}), valid)

    def test_range_profile_requires_both_held_retries(self):
        name = "0123456789abcdef"
        (self.root / "target/verification" / name).mkdir(parents=True)
        (self.run / "ranges.json").write_text("{}")
        trials = {peer + "-" + cut: {} for peer in ("linux", "candidate")
                  for cut in ("RangeCommit", "EofCommit")}
        old = {"glidefs": "fixture", "trials": trials, "controls": list(range(9))}
        with patch.object(ev, "recheck", return_value=old):
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})
            old["controls"] = [
                "RPC roster", "SEQUENCE identity", "UNSTABLE WRITE", "COMMIT range", "COMMIT verifier",
                "COMMIT GETFH", "recovered data", "recovered item", "recovered metadata", "RPC roster",
                "retry identity", "SEQUENCE DELAY", "retry identity", "TCP ports", "TCP ports", "post-resume timing",
                "post-resume polls", "post-resume delays", "post-resume deadline", "held sync snapshots",
                "first committed byte", "last committed byte", "clean guard"]
            old["positive_controls"] = ["old sides", "new sides", "mixed sides"]
            for peer in ("linux", "candidate"):
                trials[peer + "-BlockedCommit"] = {
                    "delays": 1, "post_resume_polls": 1, "post_resume_delays": 0,
                    "resumed_to_validated_ns": 2_999_999_999}
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})
            for peer in ("linux", "candidate"):
                trials[peer + "-InteriorCommit"] = {"offset": 524325, "count": 4096}
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})
            old["controls"].extend(["first prefix byte", "last prefix byte", "corrupt suffix", "prefix guard",
                                    "unchanged time_modify", "prefix fileid", "snapshot slot or cachethis",
                                    "recovered fileid", "recovered time_modify"])
            old["positive_controls"].extend(["old suffix", "mixed suffix", "new suffix"])
            for peer in ("linux", "candidate"):
                trials[peer + "-PrefixCommit"] = {"offset": 0, "count": 4133, "inode": "14", "time_modify": {
                    "fileid": "14", "before": [10, 1], "after": [10, 2], "recovered": [10, 2]}}
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})
            old["controls"].extend(["first suffix byte", "last suffix byte", "corrupt prefix",
                                    "suffix guard", "nonzero suffix count", "unchanged suffix time_modify"])
            old["positive_controls"].extend(["old prefix", "mixed prefix", "new prefix"])
            for peer in ("linux", "candidate"):
                trials[peer + "-SuffixCommit"] = {"offset": 1040421, "count": 0, "inode": "14", "time_modify": {
                    "fileid": "14", "before": [10, 1], "after": [10, 2], "recovered": [10, 2]}}
            old["controls"].extend([
                "shared roster", "EXCHANGE_ID", "shared target", "shared stripe", "shared stripe",
                "shared UNSTABLE WRITE", "shared UNSTABLE WRITE", "shared WRITE verifier",
                "COMMIT range", "COMMIT range", "COMMIT verifier", "COMMIT GETFH",
                "shared recovered data", "shared recovered data", "shared recovered data",
                "shared recovered data", "recovered time_modify"])
            for peer, base in (("linux", 100), ("candidate", 200)):
                with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                    ev.range_summary(self.root, self.run, {"range_trial": name})
                captures = {f"writer-{i}.wire": f"{base + i:064x}" for i in range(16)}
                captures["rpc.wire"] = f"{base + 16:064x}"
                trials[peer + "-SharedCommit"] = {
                    "offset": 0, "count": 0, "inode": "14", "writers": 16, "captures": captures,
                    "data_attributes": {"mode": "100644", "uid": 1000, "gid": 1000, "size": 1048576},
                    "time_modify": {"fileid": "14", "before": [10, 1], "after": [10, 2], "recovered": [10, 2]}}
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})
            old["controls"].extend([
                "selected roster", "selected writer", "selected OPEN", "selected target", "selected data WRITE",
                "selected item WRITE", "selected UNSTABLE WRITE", "selected WRITE verifier", "selected COMMIT target",
                "selected recovered data", "selected data guard", "selected corrupt item", "selected short item",
                "selected item inode", "selected sync target", "selected extra sync"])
            old["positive_controls"].extend(["old item", "mixed item", "new item"])
            for peer, base in (("linux", 300), ("candidate", 400)):
                with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                    ev.range_summary(self.root, self.run, {"range_trial": name})
                captures = {f"writer-{i}.wire": f"{base + i:064x}" for i in range(2)}
                captures["rpc.wire"] = f"{base + 2:064x}"
                trials[peer + "-SelectedCommit"] = dict(trials[peer + "-SharedCommit"],
                    writers=2, item_inode="13", captures=captures)
            old["controls"].extend(["LINK name", "linked numlinks", "linked size", "linked change", "recovered metadata"])
            for peer in ("linux", "candidate"):
                with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                    ev.range_summary(self.root, self.run, {"range_trial": name})
                trials[peer + "-LinkedCommit"] = dict(offset=1048613, count=4096, inode="14",
                    data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1052709),
                    time_modify=dict(fileid="14", before=[3, 1], after=[3, 2], recovered=[3, 2],
                                     links=[1, 2, 2], ctime=[3, 3], recovered_ctime=[3, 3]))
            for trial in trials.values():
                trial.update(captured_to_validated_ns=1234, validated_to_cut_request_ns=100, captured_to_death_observed_ns=98765)
            for peer in ("linux", "candidate"):
                trials[peer + "-BlockedCommit"]["held_peek"] = "would_block"
            for peer in ("linux", "candidate"):
                selected = trials[peer + "-SelectedCommit"]
                for mutation in ({"item_inode": "14"}, {"item_inode": None}, {"item_inode": "013"},
                                 {"item_inode": 13}, {"writers": 1}, {"writers": 2.0},
                                 {"captures": trials[peer + "-SharedCommit"]["captures"]}):
                    with patch.dict(selected, mutation), self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                        ev.range_summary(self.root, self.run, {"range_trial": name})
                shared = trials[peer + "-SharedCommit"]
                for mutation in ({"writers": 15}, {"captures": {}},
                                 {"data_attributes": dict(shared["data_attributes"], size=1052709)}):
                    with patch.dict(shared, mutation), self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                        ev.range_summary(self.root, self.run, {"range_trial": name})
            for name_key, row in trials.items():
                if not name_key.endswith(("PrefixCommit", "SuffixCommit", "SharedCommit", "SelectedCommit", "LinkedCommit")):
                    continue
                for mutation in ({"count": 8155}, {"offset": 1}, {"time_modify": {}}, {"inode": "15"}):
                    with patch.dict(row, mutation), self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                        ev.range_summary(self.root, self.run, {"range_trial": name})
            for peer in ("linux", "candidate"):
                row = trials[peer + "-BlockedCommit"]
                with patch.dict(row, {"delays": 1}, clear=True):
                    with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                        ev.range_summary(self.root, self.run, {"range_trial": name})
                for key, value in (("delays", 0), ("post_resume_polls", 2), ("post_resume_delays", 1),
                                   ("resumed_to_validated_ns", 0), ("resumed_to_validated_ns", 3_000_000_000),
                                   ("resumed_to_validated_ns", 3_000_000_001), ("resumed_to_validated_ns", True)):
                    with self.subTest(peer=peer, key=key, value=value), patch.dict(row, {key: value}):
                        with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                            ev.range_summary(self.root, self.run, {"range_trial": name})
            summary, _ = ev.range_summary(self.root, self.run, {"range_trial": name})
            self.assertIn("whole-file", summary)
            self.assertIn("16 writers", summary)
            with patch.dict(old, controls=old["controls"][:-1] + ["unrelated"]):
                with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                    ev.range_summary(self.root, self.run, {"range_trial": name})
            old["positive_controls"].remove("old sides")
            with self.assertRaisesRegex(ValueError, "incomplete range evidence"):
                ev.range_summary(self.root, self.run, {"range_trial": name})

    def test_range_storage_requires_complete_live_record(self):
        self.assertIn("unrecorded", ev.range_summary(self.root, self.run, {})[0])
        data = {"range_trial": "0123456789abcdef"}
        with self.assertRaisesRegex(ValueError, "range evidence"):
            ev.range_summary(self.root, self.run, data)
        (self.run / "ranges.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "range evidence"):
            ev.range_summary(self.root, self.run, data)
        data["range_trial"] = "../other"
        with self.assertRaisesRegex(ValueError, "range evidence"):
            ev.range_summary(self.root, self.run, data)
        data.pop("range_trial")
        with self.assertRaisesRegex(ValueError, "range evidence"):
            ev.range_summary(self.root, self.run, data)

    def test_modified_record(self):
        ev.publish(self.out, self.run, {"source": ev.source_id(self.root), "state": "failed"})
        (self.run / "results.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "record"):
            ev.current(self.root, self.out)

    def test_zero_subset_and_dependency_only_proofs(self):
        summary = dict(success=True, verified=24, errors=0)
        summary.update({"is-verifying-entire-crate": True, "encountered-error": False,
                        "encountered-vir-error": False})
        proof = {"verification-results": summary, "func-details": {"vstd::x": {}}}
        with self.assertRaisesRegex(ValueError, "kernel"):
            ev.proofs(json.dumps(proof))
        proof["func-details"] = {"glidenfs_kernels::shares::Scan::add": {}}
        for key, value in [("verified", 0), ("is-verifying-entire-crate", False), ("errors", 1)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                ev.proofs(json.dumps({**proof, "verification-results": {**summary, key: value}}))

    def test_nextest_optional_skipped_count(self):
        report = self.run / "tests.xml"
        report.write_text("<testsuites tests='1' failures='0' errors='0'><testsuite name='a'>"
                          "<testcase classname='a' name='b'/></testsuite></testsuites>")
        self.assertEqual(ev.junit(report, {"a b"}), {"a b": "PASS"})

    def test_short_share_manifest(self):
        (self.run / "manifest").write_text("owner=1\nOBSERVED x\nOBSERVED x\n")
        with self.assertRaisesRegex(ValueError, "incomplete OPEN"):
            ev.share_capture(self.run, "candidate")

    def test_missing_skipped_duplicate_and_failed_tests(self):
        report = self.run / "tests.xml"
        for rows in ("", "<testcase classname='a' name='b'><skipped/></testcase>",
                     "<testcase classname='a' name='b'/>" * 2,
                     "<testcase classname='a' name='b'><failure/></testcase>"):
            report.write_text(f"<testsuites tests='1' skipped='0' failures='0' errors='0'>"
                              f"<testsuite name='a'>{rows}</testsuite></testsuites>")
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                ev.junit(report, {"a b"})


class PartialReference(unittest.TestCase):
    def test_held_fixture_cannot_run_or_supply_evidence(self):
        name = ev.LIVE + "commit_tags"
        live = {ev.LIVE + k for k in ev.LIVE_CASES}
        self.assertIn(name, live)
        self.assertEqual(set(ev.active_cases(live)), live - {name})
        self.assertEqual(set(ev.active_boundaries()), set(ev.BOUNDARY_CONTROLS) - {"tags"})
        with self.assertRaises(ValueError):
            ev.active_cases(live - {name})
        record = {"state": "partial", "tests": {name: "BLOCKED", ev.TAG_REFERENCE: "BLOCKED"},
                  "files": {}, "references": {}, "commands": []}
        self.assertIn("BLOCKED", ev.partial_reference(record))
        for key in (name, ev.TAG_REFERENCE):
            for status in ("PASS", "FAILED", "IGNORED", None):
                with patch.dict(record["tests"], {key: status}), self.assertRaises(ValueError):
                    ev.partial_reference(record)
        for change in (dict(state="collected"), dict(tags={}), dict(files={"tags.json": "abc"}),
                       dict(files={"live_ext4_commit_tags-capture/linux/manifest": "abc"}),
                       dict(references={"live_ext4_commit_tags": []}),
                       dict(commands=[{"log": "live_ext4_commit_tags"}])):
            with patch.dict(record, change), self.assertRaises(ValueError):
                ev.partial_reference(record)


if __name__ == "__main__":
    unittest.main()
