"""Collect local results for one private build. Never infer a verdict from an old log."""
from collections import Counter
from hashlib import file_digest, sha256
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from xml.etree import ElementTree

import commit_pilot
import mounted
import rowev
import steps as steps_module
from commit_range import retry_within_window
from upstream import outcomes

FEATURES = ["--locked", "--workspace", "--features", "glidenfs/krb5i,glidenfs/fixture,glidenfs-verify/krb5i"]
REPLAY = "glidenfs-kernels::session_replay_model replay_holds"
SHARE = "glidenfs-kernels::share all_base_masks_and_two_prior_reservations"
ERROR_SET = "glidenfs-kernels::commit storage_failures_stay_within_commit_errors"
BARRIER = "glidenfs volume::writeback::tests::first_commit_barrier_failure_reports_io"
BUDGET_PROOFS = ("reply::limit", "reply::capacity", "reply::error_size", "reply::fits")
TAGGED_SEQUENCE = "glidenfs nfs::tests::tagged_sequence_error_preserves_reply_and_slot"
SHORT_REPLY = "glidenfs volume::writeback::tests::short_commit_reply_keeps_the_pending_witness"
REPLY_TESTS = (
    "glidenfs::properties commit::reply_budget",
    SHORT_REPLY,
    "glidenfs nfs::tests::reply_space_includes_the_next_error_without_overflow",
    "glidenfs-kernels::commit rpc_reply_capacity_excludes_only_the_record_marker",
    "glidenfs nfs::tests::commit_reply_counts_rpc_verifier_and_trailer_on_execution_and_replay",
)
BUDGET_TESTS = (*REPLY_TESTS, TAGGED_SEQUENCE)
WRITE_TESTS = (
    "glidenfs::properties commit::overlapping_writes_preserve_bytes",
    "glidenfs-verify::bin/glidenfs-verify wire::tests::write_reply_matches_rfc_table_20",
    "glidenfs nfs::tests::volume::io::a_zero_length_write_changes_neither_data_nor_metadata",
    "glidenfs volume::writeback::tests::budget_exhaustion_requires_stable_writes_until_permits_return",
)
SNAPSHOT = "glidenfs-kernels::commit observed_target_tracks_the_dirty_counter_and_flush_generation"
WRAP = "glidenfs volume::writeback::tests::stateright::queued_commit_preserves_new_witness_across_counter_wrap"
DISJOINT = "glidenfs volume::writeback::tests::commit_keeps_disjoint_extensions_pending_across_an_older_flush"
DRAIN = "glidenfs volume::writeback::tests::stateright::queued_commit_rechecks_pending_after_stable_drain"
ADMITTED = "glidenfs volume::writeback::tests::admitted_commit_observes_a_later_fence_on_another_inode"
SELECTION = "glidenfs-kernels::commit only_an_observed_flush_may_cover_an_outstanding_commit"
BATCHES = "glidenfs volume::writeback::tests::stateright::commit_coverage_under_reordering"
GRANT_PROOF = "session_replay::grant_flags"
GRANT_TESTS = (
    "glidenfs session::lifecycle::create_session_declines_persistence_even_when_requested",
    "glidenfs-kernels::commit session_flags_never_grant_persistence_or_rdma",
)
GRANT_CONTROLS = tuple(f"{side} {field}" for side in ("writer", "observer")
                       for field in ("session request", "session grant", "server role"))
EPOCH_PROOFS = ("commit::next_epoch", "commit::encode_epoch", "commit::epoch_encoding_is_injective",
               "commit::later_instance_has_a_new_verifier")
EPOCH_TESTS = (
    "glidenfs volume::epoch::tests::successive_reservations_survive_interrupted_staging",
    "glidenfs volume::epoch::tests::every_attachment_reserves_a_distinct_decodable_verifier",
    "glidenfs volume::epoch::tests::missing_damaged_foreign_and_exhausted_epochs_stop_startup",
    "glidenfs volume::epoch::tests::reservation_requires_private_state",
    "glidenfs volume::writeback::tests::stateright::write_verifier_survives_interrupted_reservations",
)
CLEAN_REOPEN = "glidenfs volume::writeback::tests::commit_after_independent_sync_and_reattach"
SELECTED_SYNC = "glidenfs volume::writeback::tests::commit_syncs_only_the_selected_witness"
CLEAN_SYNC = "glidenfs volume::writeback::tests::clean_commit_checks_the_sync_result"
REVOKED = "glidenfs volume::writeback::tests::revoked_commit_keeps_the_writeback_error_for_an_authorized_flush"
RECOVERY = "glidenfs volume::tests::recovery::two_restarts"
LIVE = "glidenfs-verify::bin/glidenfs-verify fixture::paired::live_ext4_"
WRITEBACK_SUITE = LIVE.split()[0]
WRITEBACK = {"linux": "linux_delayed_writeback", "candidate": "live_delayed_writeback"}
OVERLAP = "live_overlapping_writeback"
CACHE_WRITEBACK = "live_cache_writeback"
FENCE_MODEL = "glidenfs volume::writeback::tests::stateright::delayed_sync_failure_fences_overlapping_writes_and_commits"
WRITEBACK_ARGS = ("--exact", "--ignored", "--nocapture", "--test-threads=1")
UNIQUE_LEMMA = "commit::later_instance_has_a_new_verifier"
UNIQUE_TEST = "glidenfs volume::epoch::tests::every_attachment_reserves_a_distinct_decodable_verifier"
FENCED_TEST = "glidenfs volume::writeback::tests::fenced_export_returns_no_verifier_from_any_write_or_commit"
UNIQUE_LIMIT = ("Ephemeral exports draw 64 random bits per attachment. Collision probability is "
                "about n^2/2^65 over n attachments, the stated limit, as with a boot-time verifier.")
WRITEBACK_RESOLVED = ("FAILED · Four COMMITs and their retries returned success with the original "
                      "verifier after observed writeback loss in both CLOSE variants. "
                      + commit_pilot.DEVIATION + " (RFC 8881 §18.3.3, §18.32.3).")
WRITEBACK_FAILURE = ("FAILED · Four COMMITs and their retries returned success with the original "
                     "verifier after observed writeback loss in both CLOSE variants.")
ISOLATION = "glidenfs volume::writeback::tests::one_failed_barrier_fences_only_its_export_and_shutdown_drains_the_rest"
TAG_CASE = LIVE + "commit_tags"
TAG_REFERENCE = "Linux nfsd tagged SEQUENCE comparison"
BOUNDARY_CONTROLS = {
    "stale": ["roster", "guarded", "closed stateid", "expiry", "link count", "saved file",
              "removed name", "placement", "fresh handle", "fresh error payload",
              "missing name", "manifest", "backing"],
    "uncached": ["roster", "cachethis", "range", "original status", "error payload",
                 "trailing GETFH", "retry identity", "retry status", "next sequence",
                 "ports", "manifest", "backing"],
    "tags": ["grant", "tag", "echo", "status", "replayed read", "missing status",
             "prior serial", "correction", "control serial", "direct serial", "direct replay",
             "replay session", "readback", "cleanup", "manifest", "backing"],
    "args": ["roster", "prefix", "length", "cachethis", "terminal", "payload", "candidate RPC",
             "aligned RPC", "RPC duplicate", "range", "GETFH", "verifier", "manifest", "backing"],
    "limits": ["grant", "operation count", "operations error", "saved slot", "exact operation verifier",
               "size error", "request length", "overlapping prefix", "partial prefix",
               "corrected sequence", "readback", "backing data", "manifest"],
    "budget": ["grant", "SEQUENCE", "READ", "range", "data", "outcome", "replay", "verifier",
               "sync row-0-after", "sync row-0-replay", "sync row-1-after", "manifest",
               "equal outcome", "backing data"],
}
LIVE_CASES = {"commit_access", "device_moves", "directory_changes", "directory_moves",
              "operations", "orders", "owners", "shares"} | {"commit_" + k for k in BOUNDARY_CONTROLS} \
    | rowev.live_cases()
REOPEN = "glidenfs nfs::tests::commit_reopen_error_stops_before_getfh_and_preserves_the_pending_write"
STORAGE_TESTS = (
    REOPEN, FENCE_MODEL,
    "glidenfs volume::writeback::tests::linux_errno_is_translated_before_commit_filters_storage_errors",
    "glidenfs volume::writeback::tests::unrelated_linux_errno_cannot_become_stale_by_number",
    "glidenfs volume::writeback::tests::stable_write_reports_an_older_witness_failure_before_commit",
    "glidenfs volume::writeback::tests::failed_commit_fences_the_next_batch_without_losing_its_descriptor",
    "glidenfs volume::writeback::tests::fenced_export_returns_no_verifier_from_any_write_or_commit",
)
HANDLE_TEST = "glidenfs volume::writeback::tests::successful_commit_preserves_current_and_saved_handles"
INSTANCE_TESTS = (
    "glidenfs volume::writeback::tests::one_write_verifier_across_clients_files_and_stability_levels",
    "glidenfs volume::writeback::tests::fresh_volume_draws_a_new_write_verifier_without_data_loss",
)
INSTANCE_CONTROLS = ("stable WRITE verifier", "stable WRITE result", "single instance verifier",
                     "verifier result counts")
ARGUMENT_PROOF = "commit::after_args"
ARGUMENT_TEST = "glidenfs volume::writeback::tests::commit_consumes_exactly_twelve_bytes_before_flush"
SUCCESS_PROOF = "commit::append_verifier"
SUCCESS_TESTS = (
    "glidenfs-kernels::commit success_preserves_the_prefix_and_appends_one_opaque_verifier",
    ARGUMENT_TEST,
    SHORT_REPLY,
)
INPUT_TESTS = (
    "glidenfs nfs::tests::request_limits_are_inclusive_before_slot_selection",
    "glidenfs nfs::tests::oversized_commit_preserves_remove_and_write_prefix",
)
INPUT_PROOF = "session_replay::admit_request"
FRAGMENT_PROOF = "session_replay::reserve_fragment"
FRAGMENT_TESTS = (
    "glidenfs-kernels::commit rpc_fragment_length_counts_only_contents",
    "glidenfs nfs::tests::exact_request_grant_excludes_every_rpc_fragment_marker",
)
REQUEST_SOURCES = {
    148048: ("AUTO", "kernels/src/session_replay"),
    148144: ("MAY", "glidenfs/src/nfs"),
    148621: ("SHOULD", "state/src/session/sequence"),
    1332961: ("AUTO", "glidenfs/src/rpc"),
    1333403: ("AUTO", "state/src/session/sequence"),
    1335957: ("MUST", "kernels/src/session_replay"),
}
REPLY_SOURCES = {
    147679: ("AUTO", "glidenfs/src/session/args"),
    1333677: ("AUTO", "glidenfs/src/nfs"),
    1334446: ("MUST", "glidenfs/src/session"),
    148720: ("AUTO", "kernels/src/reply"),
    148815: ("MAY", "glidenfs/src/budget"),
    149379: ("MUST", "kernels/src/reply"),
    1334208: ("AUTO", "glidenfs/src/nfs"),
    1335400: ("AUTO", "glidenfs/src/nfs"),
}
SLOT_SOURCES = {
    135621: ("AUTO", "state/src/session/sequence", "commit_uncached"),
    135724: ("MUST", "kernels/src/session_replay", "commit_budget"),
    149196: ("MUST", "kernels/src/session_replay", "commit_budget"),
    149538: ("MUST", "glidenfs/src/nfs/request", "commit_budget"),
}
# SEQUENCE rules the dispatcher test tagged_sequence_error_preserves_reply_and_slot pairs with session.rs.
NFS_TESTED = {
    134656: ("MUST", "state/src/session/sequence"),
    134756: ("MUST", "state/src/session/sequence"),
    149044: ("MAY", "glidenfs/src/nfs"),
}
REPLAY_PROOFS = tuple("session_replay::" + name for name in (
    "needs_identity", "next", "decide", "started", "replayable", "record_reply", "finished",
    "executes_once", "wraps", "first_use"))
REPLAY_CASES = (
    REPLAY,
    "glidenfs-kernels::commit slot_keeps_request_and_only_the_requested_reply",
    "glidenfs nfs::tests::commit_slot_retries_across_wrap_preserve_read_and_later_error",
    "glidenfs nfs::tests::pending_commit_rejects_duplicate_and_next_serial_until_completion",
    "glidenfs nfs::tests::cached_commit_survives_export_fence_but_fresh_commit_reports_io",
    "glidenfs session::tests::check_sequence_transitions",
    "glidenfs session::tests::check_slot_phase_matches_kernel",
    "glidenfs session::lifecycle::concurrent_slots_admit_one_execution_each_then_replay_their_own_error",
)
COMPOUND_PROOF = "reply::finish_operation"
COMPOUND_TESTS = (
    "glidenfs-kernels::commit commit_finishes_on_each_error_without_an_error_payload",
    "glidenfs-kernels::commit result_cleanup_preserves_setattr_and_denied_lock_payloads",
    "glidenfs nfs::tests::commit_compound_status_follows_the_last_executed_operation",
    "glidenfs nfs::tests::commit_error_stops_before_remove_and_success_removes_only_once",
    REOPEN,
    TAGGED_SEQUENCE,
)
DIRTY_TESTS = (
    "glidenfs-verify::bin/glidenfs-verify wire::recovery::tests::held_stream_rejects_a_queued_reply_and_eof",
    "glidenfs nfs::tests::pending_commit_rejects_duplicate_and_next_serial_until_completion",
    ADMITTED, BARRIER,
)
METADATA_TESTS = (
    "glidenfs volume::writeback::tests::metadata_change_prevents_sharing_an_older_sync",
    "glidenfs-verify::bin/glidenfs-verify wire::recovery::tests::linked_commit_requires_metadata_transitions",
    "glidenfs-verify::bin/glidenfs-verify wire::recovery::tests::linked_commit_rejects_wrong_snapshot_fields",
    "glidenfs-verify::bin/glidenfs-verify fixture::recovery::recovered_directory_must_match_the_acknowledged_operation",
)
REQUIRED_TESTS = {*GRANT_TESTS, *DIRTY_TESTS, *METADATA_TESTS, *EPOCH_TESTS, SHARE, ERROR_SET, BARRIER, SELECTION, BATCHES, SELECTED_SYNC, CLEAN_SYNC, CLEAN_REOPEN, REVOKED,
                  SNAPSHOT, WRAP, DRAIN, DISJOINT, ADMITTED, ISOLATION, *REPLAY_CASES, *BUDGET_TESTS, *WRITE_TESTS,
                  *STORAGE_TESTS, *INPUT_TESTS, *SUCCESS_TESTS, *INSTANCE_TESTS, HANDLE_TEST, *COMPOUND_TESTS, *FRAGMENT_TESTS}
BINDINGS = ("__init__", "nfs4_const", "nfs4_type", "nfs4_pack")
VERUS = "0.2026.11.02.8bf68ee"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def inputs(root):
    for name in ("crates", "verify", ".cargo", "Cargo.toml", "Cargo.lock",
                 "rust-toolchain.toml", "mise.toml"):
        base = root / name
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")) if base.is_dir() else [base]:
            require(not path.is_symlink(), f"unexpected source symlink {path}")
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".md":
                yield path


def source_id(root):
    files = [(str(p.relative_to(root)), bool(p.stat().st_mode & 0o100), digest(p)) for p in inputs(root)]
    return sha256(json.dumps(files).encode()).hexdigest()


def publish(out, run, data):
    data["files"] = {str(p.relative_to(run)): digest(p) for p in sorted(run.rglob("*"))
                     if p.is_file() and not p.is_symlink()}
    record = run / "results.json"
    record.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    pointer = run / "pointer.tmp"
    pointer.write_text(f"{run.name} {digest(record)}\n")
    pointer.replace(out / "evidence.current")


def unique_fields(items):
    record = dict(items)
    require(len(record) == len(items), "duplicate evidence field")
    return record


def current(root, out, candidate=None):
    name, expected = (out / "evidence.current").read_text().split()
    require(re.fullmatch(r"evidence-[\w-]+", name), "invalid evidence directory")
    run = out / name
    record = run / "results.json"
    raw = record.read_bytes()
    require(sha256(raw).hexdigest() == expected, "changed evidence record")
    data = json.loads(raw, object_pairs_hook=unique_fields)
    require(data["source"] == source_id(root), "source changed since verification")
    for key, value in data["files"].items():
        file = run / key
        require(file.is_file() and not file.is_symlink() and digest(file) == value,
                f"missing or changed {key}")
    if candidate:
        require(digest(Path(candidate)) == data["files"].get("server"), "different candidate")
    return {**data, "run": name}


def proofs(raw):
    # cargo-verus emits consecutive JSON objects, including vstd.
    found = []
    while raw.strip():
        raw = raw.lstrip()
        doc, end = json.JSONDecoder().raw_decode(raw)
        raw = raw[end:]
        result = doc["verification-results"]
        require(result["success"] and result["is-verifying-entire-crate"]
                and not result["encountered-error"] and not result["encountered-vir-error"]
                and result["verified"] > 0 and result["errors"] == 0, "incomplete Verus verification")
        if any(key.startswith("glidenfs_kernels::") for key in doc["func-details"]):
            found.append(doc)
    require(len(found) == 1, "expected exactly one kernel proof report")
    doc, = found
    require(doc["verus"]["version"] == VERUS, "unreviewed Verus version")
    functions = []
    for module in doc["times-ms"]["smt"]["smt-run-module-times"]:
        for item in module["function-breakdown"]:
            name = item["function"]
            require(name.startswith("glidenfs_kernels::") and item["success"] is True,
                    f"unverified function {name}")
            functions.append(name.removeprefix("glidenfs_kernels::"))
    required = {"commit::observe", "commit::select", "commit::storage_error",
                "shares::Scan::new", "shares::Scan::add", "shares::Scan::granted",
                "shares::distribute", "shares::associate", "grace::admit", "grace::completion"}
    required.update((ARGUMENT_PROOF, SUCCESS_PROOF, INPUT_PROOF, COMPOUND_PROOF, FRAGMENT_PROOF))
    required.add(GRANT_PROOF)
    required.update(EPOCH_PROOFS)
    required.update(REPLAY_PROOFS)
    required.update(BUDGET_PROOFS)
    require(required <= set(functions) and doc["verification-results"]["verified"] >= len(required),
            "missing kernel function proofs")
    return {"tool": doc["verus"], "summary": doc["verification-results"],
            "functions": sorted(functions)}


def junit(path, expected, observed=None):
    root = ElementTree.parse(path).getroot()
    rows = {}
    for suite in root.findall("testsuite"):
        for case in suite.findall("testcase"):
            key = case.get("classname") + " " + case.get("name")
            require(key not in rows and case.get("classname") == suite.get("name"),
                    f"unexpected or duplicate case {key}")
            tags = {child.tag for child in case} - {"system-out", "system-err"}
            rows[key] = "PASS" if not tags else " ".join(sorted(tags)).upper()
    if observed is not None:
        observed.update(rows)
    require(rows.keys() == expected and len(rows) == int(root.get("tests")) > 0
            and root.get("skipped", "0") == root.get("failures") == root.get("errors") == "0"
            and set(rows.values()) == {"PASS"},
            "JUnit results do not match the selected tests")
    return rows


def recheck_tests(run, data):
    # Use the retained selection to reconstruct the JUnit roster. An ignored
    # case executed separately has its own log outside this report.
    listing = json.loads((run / "list.json").read_bytes())
    suites = listing["rust-suites"]
    binaries = {name: Path(spec["binary-path"]).name for name, spec in suites.items()}
    require(binaries == data["harnesses"]
            and {"list.json", "tests.xml", *binaries.values()} <= data["files"].keys()
            and all(spec["status"] == "listed" for spec in suites.values()), "changed test binaries")
    selected = {f"{name} {case}": not info["ignored"] for name, spec in suites.items()
                for case, info in spec["testcases"].items()}
    outcomes = junit(run / "tests.xml", {key for key, run_case in selected.items() if run_case})
    require(len(selected) == listing["test-count"]
            and all(data["tests"].get(key) == status for key, status in outcomes.items()),
            "changed JUnit verdicts")
    return outcomes


def share_capture(directory, peer):
    lines = (directory / "manifest").read_text().splitlines()
    require(lines[1].startswith("OBSERVED ") and lines[1] == lines[-1], "missing backing witnesses")
    if peer == "linux":
        lines = [line for line in lines if not line.startswith("REFERENCE FAILURE: Linux OPEN ")]
    require(len(lines) == 2 * 576 + 3, "incomplete OPEN matrix")
    seen = set()
    for request, response in zip(lines[2:-1:2], lines[3:-1:2], strict=True):
        row = re.fullmatch(r"(Linux|GlideNfs) requester=(OtherClient|OtherOwner|SameOwner) "
                           r"held=\(([1-3]), ([0-3])\) request=\(([0-3]), ([0-3])\) "
                           r"rfc=(0|22|10015) a_start=\d+ b_start=\d+", request)
        got = re.fullmatch(r"status=(\d+) a_end=\d+ b_end=\d+", response)
        require(row and got and (row[1] == "Linux") == (peer == "linux"), "wrong share trial")
        require(peer == "linux" or row[7] == got[1], "wrong candidate share status")
        seen.add(row.groups()[1:6])
    require(len(seen) == 576, "duplicate share trial")
    for side in ("holder", "requester"):
        require((directory / (side + ".wire")).stat().st_size > 0, f"missing {side} capture")


def paired(run, src, text, name, candidate):
    paths = re.findall(r"^Private artifacts: (.+)$", text, re.M)
    require(len(paths) == 1, f"missing paired artifacts for {name}")
    base = Path(paths[0])
    require(base.parent == src / "target/verification" and digest(base / "server") == candidate,
            f"wrong server for {name}")
    dest = run / name
    headers = []
    for peer in ("linux", "candidate"):
        directory = base / peer
        header = (directory / "manifest").read_text().splitlines()[0]
        require(re.fullmatch(r"owner=\d+ candidate_sha256=" + candidate, header),
                f"wrong {peer} manifest")
        if name == "live_ext4_shares-capture":
            share_capture(directory, peer)
        headers.append(header)
        wires = list(directory.glob("*.wire"))
        require(wires and all(p.stat().st_size for p in wires), f"missing {peer} wire data")
        shutil.copytree(directory, dest / peer, ignore=shutil.ignore_patterns("model"))
    require(headers[0] == headers[1], "different Linux and candidate trial identities")


def engine_files(target, binary):
    # The pinned frontend builds its engine with a separate Cargo invocation.
    # An adjacent library takes precedence over the build script's output.
    require(not (binary.parent / "libhegel_c.so").exists(), "shadow Hegel engine")
    library, = target.glob("debug/build/hegeltest-*/out/lib/libhegel_c.so")
    lock = library.parents[1] / "engine-shim/Cargo.lock"
    packages = tomllib.loads(lock.read_text())["package"]
    engine, = (p for p in packages if p["name"] == "hegeltest-c")
    require(engine["version"] == "0.49.0" and
            engine["source"] == "registry+https://github.com/rust-lang/crates.io-index",
            "unexpected Hegel engine version")
    return [library, lock]


def writeback_log(run, name, code, verdict):
    # A libtest failure alone cannot distinguish a storage discrepancy
    # from a panic, a timeout, or a partially observed second trial.
    failed = verdict == "FAILED"
    require((verdict == "PASS" and code == 0) or
            (failed and name == "linux_delayed_writeback" and code == 101), "writeback exit")
    test = "fixture::writeback::" + name
    status = "FAILED" if failed else "ok"
    header = f"\nrunning 1 test\ntest {test} ... {status}\n\n"
    if failed:
        header += f"failures:\n\nfailures:\n    {test}\n\n"
    header += (f"test result: {status}. {int(not failed)} passed; {int(failed)} failed; "
               "0 ignored; 0 measured; ")
    require(re.fullmatch(re.escape(header) + r"\d+ filtered out; finished in \d+\.\d+s\n\n",
                         (run / name).read_text()), "writeback libtest result")
    log = (run / (name + ".stderr")).read_text()
    location, _, body = log.partition("\n")
    match = re.fullmatch(r"Private artifacts: (/.+/target/verification/[0-9a-f]{16})", location)
    count = 4 if name == OVERLAP else 2
    rows = (run / (name + "-capture") / "manifest").read_text().splitlines()[-count:]
    suffix = 'Error: "delayed writeback proof failed, see manifest"\n' if failed else ""
    require(match and len(rows) == count and body == "\n".join(rows) + "\n" + suffix,
            "writeback test diagnostics")
    return Path(match[1])


WRITEBACK_CONTROLS = [
    "neighbor ordering", "OPEN sequence", "OPEN state", "RPC roster", "EXCHANGE_ID", "CREATE_SESSION",
    "UNSTABLE WRITE", "READ payload", "CLOSE", "filehandle", "COMMIT range", "different retry",
    "SEQUENCE identity", "COMMIT status", "cachethis", "fenced WRITE", "terminal status", "error payload",
    "COMMIT sentinel", "WRITE sentinel", "result after IO", "neighbor WRITE", "neighbor handle",
    "neighbor COMMIT", "neighbor READ", "neighbor server identity", "neighbor verifier", "guest markers",
    "guest trial", "guest image", "guest server", "guest scripts", "fault extent", "fault mapping",
    "fault EIO", "direct reads", "neighbor identity", "neighbor listeners", "neighbor devices",
    "neighbor data", "return identity", "return unmount", "return pid", "return start", "return clients",
    "reattached roster", "reattached scope", "reattached major", "reattached session", "reattached handle",
    "reattached range", "reattached verifier", "reattached retry", "reattached READ state", "reattached READ bytes",
]


def writeback_checks(run, data, decoded):
    suite = data["harnesses"][WRITEBACK_SUITE]
    require(decoded["server"] == digest(run / "server") and decoded["kernel"] == data["linux"]["image"]
            and len(decoded["captures"]) == 15 and len(decoded["trials"]) == 4
            and "live_delayed_writeback-capture/candidate-close-true/reattached.wire" in decoded["captures"]
            and decoded["controls"] == WRITEBACK_CONTROLS
            and decoded["verdicts"].keys() == WRITEBACK.keys(), "incomplete writeback evidence")
    paths = set()
    for peer, name in WRITEBACK.items():
        steps = [step for step in data["commands"] if step["log"] == name]
        require(len(steps) == 1, "writeback invocation")
        step = steps[0]
        verdict = decoded["verdicts"][peer]
        observed = [v for close in ("false", "true")
                    for v in decoded["trials"][f"{peer}-close-{close}"]["outcomes"]]
        if peer == "candidate":
            require(verdict == "PASS" and observed == ["Error(5)"] * 4, "candidate writeback")
        elif verdict == "FAILED":
            require(observed == ["SameVerifier"] * 4, "unclassified Linux writeback failure")
        else:
            require(len(observed) == 4 and set(observed) <= {"Error(5)", "NewVerifier"},
                    "unexpected Linux writeback success")
        trial = writeback_log(run, name, step["exit"], verdict)
        paths.add(trial)
        # The fixture locates its private directory relative to the same
        # scratch checkout that Cargo used to build the test executable.
        binary = trial.parents[1] / "debug/deps" / suite
        require(step["argv"] == [str(binary), "fixture::writeback::" + name, *WRITEBACK_ARGS],
                "wrong writeback harness")
    require(len(paths) == 2, "reused writeback directory")


def writeback_reference(decoded, name):
    """The open FAILED line, or the resolved line when the RFC decides against the reference."""
    resolved = name == WRITEBACK["linux"] and commit_pilot.resolved_deviation(decoded)
    return [WRITEBACK_RESOLVED if resolved else WRITEBACK_FAILURE]


def active_cases(live):
    require(live == {LIVE + name for name in LIVE_CASES}, "unexpected live test roster")
    return sorted(live - {TAG_CASE})


def active_boundaries():
    return [key for key in BOUNDARY_CONTROLS if key != "tags"]


def partial_reference(data):
    """No fresh verdict for either side of the paused comparison."""
    name = "live_ext4_commit_tags"
    require(data["state"] == "partial"
            and all(data["tests"].get(k) == "BLOCKED" for k in (TAG_CASE, TAG_REFERENCE))
            and "tags" not in data and name not in data["references"]
            and not any(k.startswith((name, "tags.json")) for k in data["files"])
            and not any(c["log"] in (name, "tags.json") for c in data["commands"]),
            "invalid partial COMMIT evidence")
    return ("**BLOCKED** · The paired tagged SEQUENCE comparison is paused after a "
            "[reference guest fault](../../verify/results.md#partial-recording-at-983dfe1). "
            "Neither peer has a result for this case on this build.")


LIVE_STEPS = tuple("live_ext4_" + case for case in sorted(LIVE_CASES - {"commit_tags"}))
PROFILE_STEPS = ("rpc", "conformance", "check", "isolate", "mounted")
BOUNDARY_STEPS = ("args", "limits", "uncached", "stale", "budget")
WRITEBACK_RUNS = (*WRITEBACK.values(), OVERLAP)
# One step per row-evidence family (verify/evidence/*.toml): it needs only that family's paired tests.
ROW_STEPS = tuple("rows_" + family for family in rowev.tables())
STEPS = ("build", "rust", "verus", "two_restarts", *LIVE_STEPS, "replay", *PROFILE_STEPS, "upstream", "commit",
         *BOUNDARY_STEPS, *WRITEBACK_RUNS, "writeback", "overlap", "restart", "resend",
         "ranges", "reclaim", CACHE_WRITEBACK, "cache_writeback", *ROW_STEPS, "share_links", "links", "seal")
# Steps whose output another step decodes. Rows never appear here; their needs are derived.
STEP_NEEDS = {
    "commit": ("upstream", "conformance", "live_ext4_operations", "live_ext4_commit_access"),
    # These readers decode their captures with the XDR modules "upstream" builds.
    "writeback": (*WRITEBACK.values(), "upstream"),
    # overlap_checks also requires its guests to differ from writeback's.
    "overlap": (OVERLAP, "writeback", "upstream"),
    "ranges": ("upstream",),
    "cache_writeback": (CACHE_WRITEBACK, "ranges"),
    "restart": ("upstream",),
    "resend": ("upstream",),
    "reclaim": ("ranges",),
    **{p: ("live_ext4_commit_" + p, "upstream") for p in BOUNDARY_STEPS},
    **{"rows_" + name: (*table.live_steps(), *(("upstream",) if table.needs_pynfs() else ()))
       for name, table in rowev.tables().items()},
}
ALWAYS = ("build", "seal")


def step_of(token):
    """The step that produces what a test, proof or data-key name refers to, or None."""
    if token in STEPS:
        return token
    if token.startswith(LIVE) and token != LIVE:
        return "live_ext4_" + token.removeprefix(LIVE)
    if token.startswith(WRITEBACK_SUITE + " fixture::writeback::"):
        return token.rsplit("::", 1)[1]
    if token == RECOVERY:
        return "two_restarts"
    if "::" in token:
        return "rust" if " " in token else "verus"
    return None


def needs_of(*functions):
    """Steps that the given checks read, derived from the names they mention."""
    found = {step_of(token) for token in steps_module.references(functions)}
    return steps_module.close(found & set(STEPS), STEP_NEEDS) | set(ALWAYS)


def collect(root, out, run, src, data, steps):
    require(os.access(root / "target/pynfs-env/bin/python3", os.X_OK),
            "missing target/pynfs-env/bin/python3, follow verify/suite.md")
    for path in inputs(root):
        copy = src / path.relative_to(root)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(path, copy)
    require(source_id(src) == data["source"], "source changed during copy")
    env = {k: v for k, v in os.environ.items() if not k.startswith(
        ("RUST", "VERUS", "CARGO_", "GLIDENFS_", "NEXTEST", "CANDIDATE", "SUITE_", "HEGEL_", "DOCS_RS"))}
    for key in ("CARGO_HOME", "CARGO_NET_OFFLINE", "CARGO_BUILD_JOBS", "RUSTUP_HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    # A recording must compile in the fresh scratch tree even with the mbx shim on PATH.
    env.update(MBX_DISABLE="1", RUSTUP_TOOLCHAIN="1.92.0", CARGO_TARGET_DIR=str(src / "target"),
               CARGO_TERM_COLOR="never", RUSTFLAGS="-Dwarnings", RUSTDOCFLAGS="-Dwarnings",
               PYTHONNOUSERSITE="1")
    # Let the pinned registry step compile its modules before the captured trials.
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env["PATH"] = str(root / "target/pynfs-env/bin") + os.pathsep + env["PATH"]
    target = src / "target"
    commands = data["commands"] = []
    tests, binaries, references = {}, {}, {}
    data["tests"], data["references"], data["profiles"] = tests, references, {}
    built = {}

    def execute(log, *args, cwd=src, **overrides):
        print(f"Collecting {log}", flush=True)
        step = {"log": log, "argv": list(map(str, args))}
        commands.append(step)
        with (run / log).open("xb") as stdout, (run / (log + ".stderr")).open("xb") as stderr:
            result = subprocess.run(args, cwd=cwd, env={**env, **overrides},
                                    stdout=stdout, stderr=stderr)
        step["exit"] = result.returncode
        # Only this exact reference assertion may produce a recorded
        # failure. Later require the precise wire, disk and libtest evidence.
        reference = (result.returncode == 101 and log == WRITEBACK["linux"]
                     and args == (binaries[WRITEBACK_SUITE], "fixture::writeback::" + log,
                                  *WRITEBACK_ARGS))
        if result.returncode and not reference:
            raise ValueError(f"{log} failed ({result.returncode}), see {run / log} and its stderr")
        return (run / log).read_text()

    @steps("build", fatal=True)
    def build():
        execute("rustc.log", "rustc", "-vV")
        execute("cargo.log", "cargo", "-Vv")
        execute("nextest.log", "cargo", "nextest", "--version")
        table = execute("share.in", sys.executable, "verify/share_table.py", out / "inputs")
        require(table == (src / "verify/fixtures/share-status.in").read_text(), "stale share table")
        # `--workspace --features pkg/feature` leaves the server binary without its features
        # (the guest would refuse the trusted loopback fixture, D6): name each package.
        execute("build.log", "cargo", "build", "--locked", "--release", "-p", "glidenfs-verify", "--features", "krb5i")
        execute("build-server.log", "cargo", "build", "--locked", "--release", "-p", "glidenfs", "--features", "krb5i,fixture")
        # Live steps run the candidate as it ships: verify/linux.sh boots it behind this.
        execute("build-prepare.log", "cargo", "build", "--locked", "--release", "-p", "glidenfs-prepare")
        shutil.copy(target / "release/glidenfs-prepare", run / "prepare")
        env["GLIDENFS_PREPARE"] = str(run / "prepare")
        built["server"], built["verifier"] = run / "server", run / "verifier"
        shutil.copy(target / "release/glidenfs", built["server"])
        shutil.copy(target / "release/glidenfs-verify", built["verifier"])
        shutil.copy(target / "release/mount-probe", run / "mount-probe")
        built["candidate"] = digest(built["server"])
        if os.environ.get("CANDIDATE"):
            require(built["candidate"] == digest(Path(os.environ["CANDIDATE"])), "different candidate")
        print(f"Release server SHA-256 {built['candidate']}", flush=True)
        listing = json.loads(execute("list.json", "cargo", "nextest", "list", *FEATURES,
                                     "--message-format", "json"))
        for suite, spec in listing["rust-suites"].items():
            require(spec["status"] == "listed", f"cannot list {suite}")
            path = Path(spec["binary-path"])
            binaries[suite] = path
            shutil.copy(path, run / path.name)
            for test, info in spec["testcases"].items():
                tests[f"{suite} {test}"] = "IGNORED" if info["ignored"] else "PENDING"
        built["expected"] = {key for key, status in tests.items() if status == "PENDING"}
        built["live"] = {key for key in tests if key.startswith(LIVE)}
        require(built["live"] == {LIVE + name for name in LIVE_CASES}, "unexpected live test roster")
        require(REQUIRED_TESTS <= built["expected"] and RECOVERY in tests
                and all(tests.get(WRITEBACK_SUITE + " fixture::writeback::" + name) == "IGNORED"
                        for name in (*WRITEBACK.values(), OVERLAP, CACHE_WRITEBACK))
                and tests.get(TAG_CASE) == "IGNORED"
                and listing["test-count"] == len(tests), "unexpected test roster")
        properties = {key for key in tests if key.startswith("glidenfs::properties ")}
        require(len(properties) >= 19 and len(properties & built["expected"]) >= 18,
                "incomplete Hegel property roster")
        engine = run / "hegel"
        engine.mkdir()
        for path in engine_files(target, binaries["glidenfs::properties"]):
            shutil.copyfile(path, engine / path.name)
        data["harnesses"] = {suite: path.name for suite, path in binaries.items()}
        data["linux"] = {"release": os.uname().release,
                         "image": digest(Path("/boot/vmlinuz-" + os.uname().release))}
        tests[TAG_CASE] = tests[TAG_REFERENCE] = "BLOCKED"

    server, verifier = run / "server", run / "verifier"
    candidate = lambda: built["candidate"]  # noqa: E731 - read after the build step ran

    @steps("rust")
    def rust():
        # The glidenfs/krb5i tests acquire real GSS contexts: run them in the private
        # realm. kdb5_util and krb5kdc live in /usr/sbin, absent from a non-login PATH.
        try:
            execute("rust.log", "bash", "verify/kerberos.sh", "cargo", "nextest", "run", *FEATURES, "--user-config-file", "none",
                    "--config-file", "verify/duvet/nextest.toml", "-P", "evidence", "-j", "4",
                    PATH=env["PATH"] + os.pathsep + "/usr/sbin")
        finally:
            xml = target / "nextest/evidence/results.xml"
            if xml.exists():
                shutil.copy(xml, run / "tests.xml")
                junit(run / "tests.xml", built["expected"], tests)
        require(xml.exists(), "missing JUnit report")
        docs = execute("doctests.log", "cargo", "test", *FEATURES, "--doc")
        doc_tests = re.findall(r"^test (.+) \.\.\. ok$", docs, re.M)
        require(doc_tests and " ... ignored" not in docs, "missing or ignored doctests")
        tests.update({"doctest " + name: "PASS" for name in doc_tests})

    @steps("verus")
    def verus():
        raw = execute("proof.json", "cargo", "verus", "verify", "--locked", "-p", "glidenfs-kernels",
                      "--", "--output-json", "--time-expanded", RUSTUP_TOOLCHAIN="1.99.1",
                      CARGO_TARGET_DIR=str(src / "verus-target"), RUSTFLAGS="")
        data["verus"] = proofs(raw)

    def live_case(name, key, *, paired_capture, realm=False):
        @steps(name)
        def case():
            tests[key] = "INCOMPLETE"
            suite, test = key.split(" ", 1)
            log = test.split("::")[-1]
            command = [binaries[suite], test, "--exact", "--ignored", "--nocapture", "--test-threads=1"]
            overrides = {"CANDIDATE": str(server)}
            if realm:
                # Two principals (verify/EVIDENCE.md): a private realm whose ticket collection holds both,
                # which the recorder reads by name. kdb5_util and krb5kdc live in /usr/sbin.
                command = ["bash", "verify/kerberos.sh", "bash", "-c",
                           'KRB5CCNAME=$GLIDENFS_CCACHE_COLLECTION exec "$@"', "realm", *command]
                overrides["PATH"] = env["PATH"] + os.pathsep + "/usr/sbin"
            text = execute(log, *command, **overrides)
            require("test result: ok. 1 passed; 0 failed; 0 ignored;" in text, f"did not run {test}")
            if paired_capture:
                stderr = (run / (log + ".stderr")).read_text()
                paired(run, src, stderr, log + "-capture", candidate())
                references[log] = [line for line in (text + stderr).splitlines()
                                   if "REFERENCE FAILURE" in line]
            tests[key] = "PASS"

    live_case("two_restarts", RECOVERY, paired_capture=False)
    for case in sorted(LIVE_CASES - {"commit_tags"}):
        live_case("live_ext4_" + case, LIVE + case, paired_capture=True, realm=case in rowev.realm_cases())

    def row_family(family):
        @steps("rows_" + family)
        def rows():
            rowev.record(run, candidate(), family)

    for family in rowev.tables():
        row_family(family)

    def profile_step(profile):
        @steps(profile)
        def run_profile():
            text = execute(profile + ".log", built["verifier"], profile, server)
            path, = re.findall(r"^Private artifacts: (.+)$", text, re.M)
            base = Path(path)
            require(base.parent == target / "verification", f"wrong fixture directory for {profile}")
            manifests = {"isolate": ["manifest"],
                         "mounted": ["candidate-revalidate/manifest", "candidate-normal/manifest"]}
            for manifest in manifests.get(profile, ["candidate/manifest"]):
                require((base / manifest).read_text().splitlines()[0] == "candidate_sha256=" + candidate(),
                        f"wrong server for {profile}")
            verdict = (base / "verdict").read_text().strip()
            require(verdict and verdict in text and not verdict.startswith(("FAIL", "CONTROL")),
                    f"missing verdict for {profile}")
            data["profiles"][profile] = verdict
            references[profile] = [line for line in text.splitlines()
                                   if "REFERENCE FAILURE" in line or "differs:" in line]
            shutil.copytree(base, run / profile, ignore=shutil.ignore_patterns("volume", "model", "left", "right"))

    @steps("replay")
    def replay():
        execute("replay.log", built["verifier"], "suite", "replay")

    for profile in PROFILE_STEPS:
        profile_step(profile)

    @steps("upstream")
    def upstream():
        roster = execute("roster", built["verifier"], "suite", "extended-cases").split()
        repo = Path(os.environ.get("PYNFS", root / "target/pynfs-src")).resolve()
        try:
            execute("upstream.log", "bash", "verify/pynfs.sh", "--verifier", built["verifier"],
                    "--extended", repo, server)
        finally:
            for capture in target.glob("pynfs.*/second"):
                for peer in ("linux", "second"):
                    shutil.copytree(capture.parent / peer, run / peer, ignore=shutil.ignore_patterns("vol"))
                require((run / "second/fixture.sha256").read_text().strip() == candidate(), "wrong pynfs server")
                data["upstream"] = outcomes(run, roster)
        upstream_verifier(run, {"verifier": digest(target / "release/glidenfs-verify"),
                                "upstream.log": digest(run / "upstream.log")})
        execute("compare.log", built["verifier"], "suite", "compare-extended", run / "linux", run / "second")
        require("upstream" in data, "missing upstream captures")
        bindings, = target.glob("pynfs.*/pynfs/nfs4.1")
        (run / "xdrdef").mkdir()
        for module in BINDINGS:
            shutil.copyfile(bindings / f"xdrdef/{module}.py", run / f"xdrdef/{module}.py")

    @steps("commit")
    def commit():
        data["commit"] = json.loads(execute("commit.json", "python3", "-I", "-B",
                                            "verify/duvet/commit_wire.py", run))

    def boundary_step(profile):
        @steps(profile)
        def decode():
            data[profile] = json.loads(execute(f"{profile}.json", "python3", "-I", "-B",
                                               f"verify/duvet/commit_{profile}.py", run, data["linux"]["image"]))
            boundary_checks(profile, run, data, data[profile])

    for profile in active_boundaries():
        boundary_step(profile)

    def writeback_run(name):
        @steps(name)
        def case():
            key = WRITEBACK_SUITE + " fixture::writeback::" + name
            tests[key] = "INCOMPLETE"
            execute(name, binaries[WRITEBACK_SUITE], "fixture::writeback::" + name,
                    *WRITEBACK_ARGS, CANDIDATE=str(server))
            text = (run / (name + ".stderr")).read_text()
            folder, = re.findall(r"^Private artifacts: (.+)$", text, re.M)
            base = Path(folder)
            require(base.parent == target / "verification" and not base.is_symlink()
                    and re.fullmatch(r"[a-f0-9]{16}", base.name), "wrong writeback directory")
            shutil.copytree(base, run / (name + "-capture"))

    for name in WRITEBACK_RUNS:
        writeback_run(name)

    @steps("writeback")
    def writeback():
        decoded = json.loads(execute("writeback.json", "python3", "-I", "-B",
                                     "verify/duvet/commit_writeback.py", run, data["linux"]["image"]))
        writeback_checks(run, data, decoded)
        data["writeback"] = decoded
        for peer, name in WRITEBACK.items():
            verdict = decoded["verdicts"][peer]
            tests[WRITEBACK_SUITE + " fixture::writeback::" + name] = verdict
            if verdict == "FAILED":
                references[name] = writeback_reference(decoded, name)

    @steps("overlap")
    def overlap():
        result = json.loads(execute("overlap.json", "python3", "-I", "-B",
                                    "verify/duvet/commit_overlap.py", run, data["linux"]["image"]))
        overlap_checks(run, data, result)
        data["overlap"] = result
        tests[WRITEBACK_SUITE + " fixture::writeback::" + OVERLAP] = "PASS"

    @steps("restart")
    def restart():
        # Recovery needs the checkout's ext4 target, even with a tmpfs build.
        execute("restart.log", sys.executable, "-B", src / "verify/restart.py", server,
                "--unstable", "--record-unstable", run, cwd=root)
        data["restart"] = json.loads(execute("restart.json", "python3", "-I", "-B",
                                             "verify/duvet/commit_restart.py", run))

    @steps("resend")
    def resend():
        for mode in ("hold", "disconnect"):
            name = "resend-" + mode
            flags = ("--disconnect",) if mode == "disconnect" else ()
            execute(name + ".log", sys.executable, "-B", src / "verify/unstable.py", server,
                    "--probe", run / "mount-probe", "--record", run / name, *flags, cwd=root)
        data["resend"] = json.loads(execute("resend.json", "python3", "-I", "-B",
                                            "verify/duvet/commit_resend.py", run,
                                            data["linux"]["release"], data["linux"]["image"]))

    # Private disks and logs stay outside the temporary Cargo build.
    cuts = os.environ.get("GLIDENFS_RANGE_CUTS") == "1"

    def glidefs():
        glide = Path(os.environ["GLIDEFS"]).resolve(strict=True)
        return glide, digest(glide)

    @steps("ranges", enabled=cuts)
    def ranges():
        glide, before = glidefs()
        # Record the new trial directly from this invocation, never a glob.
        output = execute("ranges.log", built["verifier"], "recovery", server, glide, "range-commit",
                         cwd=root, GLIDENFS_STORAGE_VM="1", GLIDENFS_TRACE_COMMIT="1")
        folder, = re.findall(r"^Private artifacts: (.+)$", output, re.M)
        trial = Path(folder)
        require(trial.parent == root / "target/verification" and not trial.is_symlink()
                and re.fullmatch(r"[a-f0-9]{16}", trial.name), "wrong range evidence directory")
        result = json.loads(execute("ranges.json", "python3", "-I", "-B",
                                    "verify/duvet/commit_range.py", run, trial))
        require(result["glidefs"] == before == digest(glide), "changed GlideFS executable")
        data["range_trial"] = trial.name

    @steps("reclaim", enabled=cuts)
    def reclaim():
        glide, before = glidefs()
        # Reboot both services after an acknowledged UNSTABLE write.
        # Keep private disk images in the checkout just like range recovery.
        execute("reclaim.log", sys.executable, "-B", root / "verify/reclaim.py", server, glide,
                run / "reclaim", cwd=root)
        result = json.loads(execute("reclaim.json", "python3", "-I", "-B",
                                    "verify/duvet/commit_reclaim.py", run, run / "reclaim",
                                    root / "target", data["linux"]["image"]))
        require(result["glidefs"] == before == digest(glide), "changed reclaim executable")

    @steps(CACHE_WRITEBACK, enabled=cuts)
    def cache_run():
        glide, _ = glidefs()
        key = WRITEBACK_SUITE + " fixture::writeback::" + CACHE_WRITEBACK
        tests[key] = "INCOMPLETE"
        execute(CACHE_WRITEBACK, binaries[WRITEBACK_SUITE], "fixture::writeback::" + CACHE_WRITEBACK,
                *WRITEBACK_ARGS, GLIDENFS_FIXTURE_ROOT=str(root), GLIDENFS_STORAGE_VM="1",
                GLIDENFS_TRACE_COMMIT="1", GLIDENFS_TRACE_WRITERS="1", GLIDENFS_CACHE_WRITEBACK="1",
                CANDIDATE=str(server), GLIDEFS=str(glide))

    @steps("cache_writeback", enabled=cuts)
    def cache_decode():
        glide, before = glidefs()
        trial = cache_directory(root, run)
        cache = json.loads(execute("cache_writeback.json", "python3", "-I", "-B",
                                   "verify/duvet/commit_cache_writeback.py", run, trial,
                                   root / "target", data["linux"]["image"]))
        require(cache["glidefs"] == before == digest(glide), "changed cache executable")
        tests[WRITEBACK_SUITE + " fixture::writeback::" + CACHE_WRITEBACK] = "PASS"

    @steps("seal")
    def seal():
        for path in engine_files(target, binaries["glidenfs::properties"]):
            require(digest(path) == digest(run / "hegel" / path.name), "changed Hegel engine")
        for path in binaries.values():
            require(digest(path) == digest(run / path.name), f"changed test executable {path.name}")
        require(digest(run / "mount-probe") == digest(target / "release/mount-probe"), "changed mount probe")
        require(built["candidate"] == digest(server)
                and digest(verifier) == digest(target / "release/glidenfs-verify"),
                "changed release executable")
        require(data["source"] == source_id(src) == source_id(root), "changed verification source")


def upstream_verifier(run, files, *, replay=None):
    raw = (run / "upstream.log").read_bytes()
    hashes = re.findall(rb"^pynfs verifier (.*)$", raw, re.M)
    require(sha256(raw).hexdigest() == files.get("upstream.log")
            and digest(run / "verifier") == files.get("verifier")
            and hashes == [files["verifier"].encode()], "wrong pynfs verifier")
    if replay is None:
        return
    peers = ("linux", "second")
    required = {"server", "roster", "second/fixture.sha256"}
    required.update(f"{peer}/{name}" for peer in peers for name in ("argv", "status", "pynfs.log"))
    require(required <= files.keys(), "missing pynfs attachment")
    require((run / "second/fixture.sha256").read_text().strip() == files["server"],
            "wrong pynfs server")
    roster = (run / "roster").read_text().split()
    for peer in peers:
        argv = (run / peer / "argv").read_text()
        require(argv.partition("--showomit ")[2].split() == roster, f"wrong {peer} pynfs roster")
    require(outcomes(run, roster) == replay["upstream"], "changed pynfs outcomes")


def paired_offsets(report):
    links = (report.parent / "links.tsv").read_text().splitlines()
    return {int(fields[1]) for row in links if (fields := row.split("\t"))[0] == "rfc8881.txt"
              and "CITATION " in fields[3] and "TEST " in fields[3]}


def handle_witnesses(roster):
    """Every entry pairs the first GETFH with the duplicate in relay order."""
    common = [["data", 37, 601], ["data", 4097, 0], ["data", 0, 0]]
    last, count = 2**64 - 2, 2**32 - 1
    edges = [["data", last, 1], ["data", last, 0], ["data", 0, count], ["data", last + 1, count]]
    expected = {
        "writer": [case for case in common + edges for _ in range(2)],
        "observer": [case for data in common for case in [["item", 0, 0], data] for _ in range(2)],
        "current": ["item", "item", "data", "data", "data", "data", "item", "item"],
        "saved": ["data"] * 2 + ["item"] * 2 + ["d000"] * 4,
        "restored": ["data"] * 4 + ["item"] * 4,
        "duplicate_rejected": True,
    }
    profiles = {f"{p}/{peer}": expected for p in ("conformance", "live_ext4_operations-capture")
                for peer in ("candidate", "linux")}
    # JSON comparison also distinguishes booleans from integer offsets.
    require(json.dumps(roster, sort_keys=True) == json.dumps(profiles, sort_keys=True),
            "missing or changed COMMIT handle witnesses")
    # Each saved-handle trial also records the current handle. Count it once.
    return sum(len(pairs[key]) // 2 for pairs in roster.values()
               for key in ("writer", "observer", "current", "restored"))


EPOCH_SOURCES = (1124102, commit_pilot.LOSS_PROSE)
RANGE_SOURCES = (1123474, 1123785, 1125539, 1125762, 1126457)


def commit_pair_offsets():
    """Every offset whose Duvet pair commit_pair judges by the table above (1270984 has continuity_decision)."""
    return sorted([*commit_pilot.COMPOUND, commit_pilot.CURRENT_STATEID, *REQUEST_SOURCES,
                   *SLOT_SOURCES, *NFS_TESTED, *REPLY_SOURCES, *RANGE_SOURCES, *EPOCH_SOURCES,
                   1123092, 1123244, 1123314, 1124770, 1124853, 1330013])


def check_commit_pairs(report):
    """Fail when a pair the COMMIT reader anchors to moved. audit.py runs this on every real Duvet run,
    so a refactor that moves an annotation fails the push gate instead of silently unverifying rows."""
    offsets = commit_pair_offsets()
    moved = [n for n in offsets if not commit_pair(report, {"commit_offsets": offsets}, n)]
    require(not moved, f"COMMIT reader anchors moved: {moved}; update the source tables in evidence.py")


def commit_links(report, data, files):
    # Source pairs are not verdicts. Only range_decisions attaches storage evidence.
    offsets = sorted([*commit_pair_offsets(), 1270984])
    require(set(offsets) <= paired_offsets(report), "COMMIT links changed")
    require(all(data["tests"].get(case) == "PASS" for case in (SELECTION, BATCHES, SELECTED_SYNC, CLEAN_SYNC, REVOKED)),
            "missing COMMIT batch evidence")
    require(all(data["tests"].get(case) == "PASS" for case in WRITE_TESTS), "missing COMMIT WRITE tests")
    require(all(data["tests"].get(case) == "PASS" for case in BUDGET_TESTS),
            "missing COMMIT reply budget tests")
    result = data.get("commit", {})
    require(result and data["profiles"].get("conformance")
            and all(data["tests"].get(LIVE + case) == "PASS" for case in ("operations", "commit_access")),
            "incomplete COMMIT profiles")
    require(all(files.get(k) and result.get(k) == files[k] for k in ("server", "verifier")),
            "wrong COMMIT build")
    for module in BINDINGS:
        key = f"xdrdef/{module}.py"
        require(files.get(key) and files[key] == result["bindings"].get(key), "wrong COMMIT binding")
    require(sorted(result["controls"]) == sorted([
        "verifier", "GETFH", "SEQUENCE identity", "callback flags", "operation results",
        "observer scope", "observer major", "observer minor", "observer sequence",
        "COMMIT LOOKUP compound", "COMMIT LOOKUP operation", "COMMIT LOOKUP roster",
        "single COMMIT status", "first COMMIT roster", "first COMMIT arguments", "first COMMIT status",
        "different retry", "COMMIT roster", "type", "short COMMIT", "boundary",
        "writer operation grant", "observer operation grant", *GRANT_CONTROLS,
        "current CLOSE stateid", "COMMIT CREATE backing", "COMMIT CREATE observer",
        "COMMIT CREATE tail", "COMMIT CREATE XID", "COMMIT CREATE status",
        "saved pair", "saved range", "saved verifier", "current GETFH",
        "saved GETFH", "restored GETFH", "saved directory",
        "WRITE stability", "empty WRITE metadata", "single-byte WRITE data",
        "reconnect log", "reconnect transport", "reconnect retry roster",
        "reconnect verifier", "reconnect entry", "reconnect revision",
        "reconnect observer order", "reconnect observer range",
        "reconnect observer move", "reconnect observer contents",
        *INSTANCE_CONTROLS, "reconnect fresh WRITE verifier", "reconnect fresh COMMIT verifier",
        "error payload", "invalid WRITE roster", "invalid WRITE status", "missing COMMIT pairs", "access roster", "access COMMIT", "access READ", "terminal status"]), "missing COMMIT control")
    captures = {}
    for profile in ("conformance", "live_ext4_operations-capture", "live_ext4_commit_access-capture"):
        access = profile == "live_ext4_commit_access-capture"
        count = 24 if access else 68
        expected = (("reader.wire", "writer.wire", "manifest", "stdout") if access
                    else ("conformance.wire", "guard-observer.wire", "manifest"))
        for peer in ("linux", "candidate"):
            directory = f"{profile}/{peer}"
            if not access:
                flag = result.get("reconnect", {}).get(directory)
                require(type(flag) is int and flag in ((0, 1) if peer == "linux" else (1,)),
                        f"missing COMMIT reconnect for {directory}")
                levels = result.get("levels", {}).get(directory, [])
                require(len(levels) == 6 and all(type(level) is int and i % 3 <= level <= 2
                                                 for i, level in enumerate(levels)),
                        f"missing or invalid WRITE levels for {directory}")
            flags = result["checks"].get(directory, [])
            require(len(flags) == count and all(type(f) is int and f in (0, 1) for f in flags)
                    and (peer == "linux" or flags == [1] * count),
                    f"missing or invalid COMMIT observations for {directory}")
            names = expected if access or directory == "conformance/candidate" else (*expected, "stdout")
            for name in names:
                path = f"{directory}/{name}"
                require(files.get(path), f"missing COMMIT capture {path}")
                captures[path] = files[path]
    require(captures == result["captures"], "wrong COMMIT captures")
    require(len(set(captures.values())) == len(captures), "duplicate COMMIT capture")
    handle_witnesses(result.get("handles"))
    states, stopped = result.get("stateids", {}), result.get("stopped", {})
    require(states.keys() == stopped.keys() == result["handles"].keys(), "COMMIT compound profiles")
    for profile, state in states.items():
        require(state in ({"close": form, "retired": [10025] * 4} for form in ("invalid", "incremented")),
                "COMMIT current stateid")
        row = stopped[profile]
        parent, child, before, after = (row.get(key) for key in ("parent", "child", "before", "after"))
        require(isinstance(before, list) and len(before) == 7
                and all(type(value) is int for value in [parent, child, after, *before])
                and parent == before[2] > 0 and child > 0 and parent != child
                and before[0] != after and before[4] == 0o700 and 0 <= before[6] < 10**9
                and row.get("backing") == ("local" if profile == "conformance/candidate" else "guest"),
                "COMMIT CREATE effects")
    return offsets


def share_links(report, data):
    # The audited citations pin these offsets in the corrected text. Selection
    # of the input set belongs to the caller, outside the scan contract.
    decisions = {461890: ["new"], 461986: ["add"], 462152: ["add", "granted"], 462248: []}
    paired = paired_offsets(report)
    require(decisions.keys() <= paired, "share links changed")
    results = {}
    for offset, methods in decisions.items():
        names = ["shares::Scan::" + method for method in methods]
        require(set(names) <= set(data["verus"]["functions"]), "missing share proof")
        results[str(offset)] = {"functions": names, "tests": [SHARE, LIVE + "shares"] if names
                                else [LIVE + "shares"]}
    return results


def preserve_failure(src, run):
    # A fixture can abort before the normal capture validation and copy.
    base = src / "target/verification"
    for path in base.rglob("*"):
        if path.name in {"manifest", "verdict", "stdout", "stderr"} or path.suffix == ".wire":
            if path.is_file() and not path.is_symlink():
                saved = run / "incomplete" / path.relative_to(base)
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, saved)


def track(root, out, source, report, only=None):
    """Record every step, or only those `only` selects. Exits through an error if any step failed."""
    run = Path(tempfile.mkdtemp(prefix="evidence-", dir=out))
    print(f"Private build evidence in {run}", flush=True)
    plan = None if only is None else steps_module.select(only, STEPS, FAMILIES, STEP_NEEDS, ALWAYS)
    steps = steps_module.Steps(plan)
    data = {"state": "failed", "source": source, "duvet": digest(report),
            "lock": digest(root / "Cargo.lock"), "recording": {"selector": only},
            "steps": steps.record}
    try:
        with tempfile.TemporaryDirectory(prefix="glidenfs-build-") as scratch:
            src = Path(scratch).resolve()
            try:
                collect(root, out, run, src, data, steps)
            except (Exception, KeyboardInterrupt):
                preserve_failure(src, run)
                raise
            if steps.failed:
                preserve_failure(src, run)

        @steps("share_links")
        def shares():
            data["shares"] = share_links(report, data)

        @steps("links")
        def links():
            selected = ["server", "verifier", *data["commit"]["captures"], *data["commit"]["bindings"]]
            data["commit_offsets"] = commit_links(report, data, {k: digest(run / k) for k in selected})

        data["state"] = "partial"
        if steps.failed:
            raise ValueError("evidence steps failed: " +
                             "; ".join(f"{name} ({why})" for name, why in steps.failed.items()))
    except (Exception, KeyboardInterrupt) as error:
        data["error"] = str(error) or type(error).__name__
        raise
    finally:
        publish(out, run, data)
    return data["state"]


def recheck(root, run, name, *args):
    # Re-decode private captures on every audit, even if the recorded
    # digest and summary agree with one another.
    reader = root / f"verify/duvet/commit_{name}.py"
    check = subprocess.run([root / "target/pynfs-env/bin/python3", "-I", "-B",
                            reader, run, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    record = run / {"cache_writeback": "cache_writeback.json", "reclaim": "reclaim.json", "range": "ranges.json", "restart": "restart.json", "wire": "commit.json",
                    **{k: f"{k}.json" for k in BOUNDARY_CONTROLS},
                    "overlap": "overlap.json", "writeback": "writeback.json", "resend": "resend.json"}[name]
    require(check.returncode == 0 and check.stdout == record.read_bytes(),
            f"changed {name} evidence or decoder failed")
    return json.loads(check.stdout)


def tag_verdict(trials, messages):
    # A successful capture process can carry an unsuccessful comparison.
    # Bind the independently decoded reference findings to its diagnostics.
    candidate = trials["candidate"]
    expected = [dict(tag=n, grant=512, result="REP_TOO_BIG", size=size, replay="OK")
                for n, size in ((468, 512), (469, 516))]
    expected.extend(dict(tag=n, grant=256, result="REP_TOO_BIG", size=size, replay=prior)
                    for n, size, prior in ((212, 256, "DIRECT"), (212, 256, "OK"), (213, 260, "OK")))
    serials = dict(control=2, direct=2, replay=2, overflow=2)
    require(candidate == dict(rows=expected, serials=serials, errors=[], verdict="PASS"), "tags candidate replies")
    linux = trials["linux"]
    rows = linux["rows"]
    require([(r["tag"], r["grant"]) for r in rows] == [(468, 512), (469, 512), (84, 128), (84, 128), (85, 128)]
            and all(r["result"] in ("REP_TOO_BIG", "GARBAGE_ARGS") and r["replay"] == "OK" for r in rows[:2])
            and rows[2]["result"] == rows[3]["result"] == "REP_TOO_BIG"
            and rows[2]["replay"] == "DIRECT" and rows[4]["result"] in ("REP_TOO_BIG", "INCOMPLETE"),
            "tags Linux roster")
    errors = []
    for mode, row in zip(("direct", "replay", "overflow"), rows[2:], strict=True):
        if row["result"] == "INCOMPLETE":
            require(row["replay"] == "NONE", "tags incomplete reply")
            errors.append("Linux incomplete SEQUENCE result")
            serials[mode] = None
            continue
        if mode != "direct":
            require(row["replay"] in ("OK", "SEQ_MISORDERED"), "tags Linux replay")
            if row["replay"] == "SEQ_MISORDERED":
                errors.append(f"Linux SEQ_MISORDERED on prior replay after tag {row['tag']}")
        if linux["serials"].get(mode) == 3:
            errors.append(f"Linux SEQ_FALSE_RETRY on corrected serial 2 ({mode.title()})")
            serials[mode] = 3
    require(linux["serials"] == serials and errors == linux["errors"]
            and messages == ["REFERENCE FAILURE: " + error for error in errors]
            and linux["verdict"] == ("FAILED" if errors else "PASS"), "tags Linux outcome")
    return linux["verdict"]


def boundary_checks(profile, run, data, decoded):
    name = f"live_ext4_commit_{profile}"
    key = LIVE + "commit_" + profile
    test = key.split()[1]
    harness = data["harnesses"][WRITEBACK_SUITE]
    paths = (run / (name + ".stderr")).read_text().splitlines()
    if profile == "tags":
        messages = data["references"][name]
        verdict = tag_verdict(decoded["trials"], messages)
        require(data["tests"].get(TAG_REFERENCE) == verdict and paths[1:] == messages,
                "tags comparison changed")
        paths = paths[:1]
    require(len(paths) == 1 and re.fullmatch(r"Private artifacts: /.+/target/verification/[0-9a-f]{16}",
                                             paths[0]), f"{profile} artifact directory")
    binary = Path(paths[0].removeprefix("Private artifacts: ")).parents[1] / "debug/deps" / harness
    steps = [step for step in data["commands"] if step["log"] == name]
    # With --nocapture, the paired fixture prints between libtest's
    # test name and its verdict. The budget fixture runs silently.
    progress = "" if profile == "budget" else "Starting linux\nStarting candidate\n"
    prefix = f"running 1 test\ntest {test} ... {progress}ok\n\n"
    summary = (r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
               r"\d+ filtered out; finished in \d+\.\d+s")
    require(steps == [dict(log=name, argv=[str(binary), test, *WRITEBACK_ARGS], exit=0)]
            and data["tests"].get(key) == "PASS"
            and re.fullmatch(re.escape(prefix) + summary, (run / name).read_text().strip()),
            f"{profile} test missing or changed")
    peers = {"linux", "candidate"}
    captures = {f"{name}-capture/{peer}/{file}" for peer in peers
                for file in ("client.wire", "manifest", "stdout", "stderr")}
    require(decoded["kernel"] == data["linux"]["image"] and decoded["server"] == digest(run / "server")
            and decoded["controls"] == BOUNDARY_CONTROLS[profile] and decoded["captures"].keys() == captures
            and decoded["trials"].keys() == peers, f"incomplete {profile} evidence")
    if profile == "budget":
        require(decoded["differences"].keys() == peers and not decoded["differences"]["candidate"]
                and all([r["row"] for r in rows] == list(range(24)) for rows in decoded["trials"].values()),
                "incomplete budget evidence")
    elif profile == "args":
        for peer, rows in decoded["trials"].items():
            require([r["bytes"] for r in rows] == list(range(13)) and rows[-1]["result"] == "OK"
                    and all(r["result"] == "BADXDR" or
                            (peer == "linux" and r["bytes"] % 4 and r["result"] == "GARBAGE_ARGS")
                            for r in rows[:-1]), "incomplete args evidence")
    elif profile == "stale":
        commit_pilot.stale_observations(decoded["trials"])
    elif profile == "uncached":
        for peer, trial in decoded["trials"].items():
            ports = trial["ports"]
            require(len(ports) == 2 and all(type(p) is int and 1 <= p <= 65535 for p in ports)
                    and ports[0] != ports[1] and trial["original"] == 10020 and trial["next"] == 6
                    and (trial["retry"] == 10068 or (peer == "linux" and trial["retry"] == 10020)),
                    "incomplete uncached COMMIT evidence")
    elif profile == "limits":
        for peer, trial in decoded["trials"].items():
            for kind, grant, excess, error in (("operations", "ops", 1, 10070), ("request", "request", 4, 10065)):
                row = trial[kind]
                early = row["terminal"] == 53
                require(row["status"] == error and row["value"] == trial["grant"][grant] + excess
                        and (peer == "linux" or early) and early == (row["completed"] == 1)
                        and row["replayed"] == row["seq"] - int(early)
                        and row["corrected"] == row["replayed"] + 1, "incomplete limits evidence")


def boundary_result(profile, root, run, data):
    decoded = recheck(root, run, profile, data["linux"]["image"])
    boundary_checks(profile, run, data, decoded)
    files = data["files"]
    name = f"live_ext4_commit_{profile}"
    require(decoded == data[profile] and {f"{profile}.json", name, name + ".stderr"} <= files.keys()
            and all(files.get(k) == v for k, v in decoded["captures"].items()), f"{profile} record changed")
    return decoded


def budget_summary(root, run, data):
    decoded = boundary_result("budget", root, run, data)
    lines = [f"[Paired reply boundaries]({run.name}/budget.json) · 24 cases per server. "
             "Each snapshot checks the backing file. ext4 sync events show calls, not crash durability.",
             "", "| Peer | Probe syncs | Cached retries | Retry syncs | Control syncs |",
             "|---|---|---|---|---|"]
    for peer, rows in sorted(decoded["trials"].items()):
        probes, replays, controls = zip(*(row["sync"] for row in rows), strict=True)
        retries = [r for r in replays if r is not None]
        lines.append(f"| {peer} | {sum(probes)} | {len(retries)} | {sum(retries)} | {sum(controls)} |")
    lines.extend(["", "Linux differences from the GlideNFS reply policy", ""])
    lines.extend(f"- {diff}" for diff in decoded["differences"]["linux"] or ["None observed"])
    return "\n".join(lines)


OVERLAP_CONTROLS = [
    "missing B retry", "B before A", "B after A", "A replied first", "shared OPEN stateid", "wrong B handle",
    "A first COMMIT success", "A fresh COMMIT success", "B COMMIT success", "different live server",
    "A READ data", "B WRITE stateid", "B WRITE offset", "B WRITE payload", "B WRITE stability",
    "B WRITE verifier", "A first retry", "A fresh sequence", "A fresh retry", "B COMMIT handle",
    "B COMMIT range", "B retry", "B retry result", "guest nonce", "guest image", "fault extent",
    "second sync", "missing sample", "trace loss", "device error", "failed export", "successful sync",
    "witness success", "changed data", "changed item",
]


def overlap_checks(run, data, result):
    labels = {f"{peer}-{case}" for peer in WRITEBACK for case in ("same", "different")}
    base = OVERLAP + "-capture"
    paths = {f"{base}/{label}/{file}" for label in labels for file in ("client.wire", "stdout", "stderr")}
    rows = result["trials"]
    boots = [r["guest"]["boot"] for trials in (rows, data["writeback"]["trials"]) for r in trials.values()]
    require(len(set(boots)) == len(boots) == 8 and rows.keys() == labels
            and result["captures"].keys() == paths | {base + "/manifest"}
            and result["server"] == digest(run / "server") and result["kernel"] == data["linux"]["image"],
            "incomplete overlap evidence")
    for label, row in rows.items():
        if label.startswith("candidate-"):
            require(row["outcomes"] == ["Error(5)"] * 3 and row["post_writeverf"] is None
                    and row["controls"] == OVERLAP_CONTROLS, "overlap candidate evidence")
        else:
            require(row["outcomes"] == ["Error(5)", "NewVerifier", "NewVerifier"]
                    and row["post_writeverf"] and row["post_writeverf"] != row["writeverf"],
                    "overlap Linux evidence")
    trial = writeback_log(run, OVERLAP, 0, "PASS")
    binary = trial.parents[1] / "debug/deps" / data["harnesses"][WRITEBACK_SUITE]
    steps = [step for step in data["commands"] if step["log"] == OVERLAP]
    require(steps == [dict(log=OVERLAP, exit=0, argv=[str(binary), "fixture::writeback::" + OVERLAP,
                                                     *WRITEBACK_ARGS])], "wrong overlap harness")


def writeback_summary(root, run, data):
    result = recheck(root, run, "writeback", data["linux"]["image"])
    files = data["files"]
    writeback_checks(run, data, result)
    overlap = recheck(root, run, "overlap", data["linux"]["image"])
    overlap_checks(run, data, overlap)
    tests = data["tests"]
    require(overlap == data["overlap"] and {OVERLAP, OVERLAP + ".stderr", "overlap.json"} <= files.keys()
            and all(files.get(name) == h for name, h in overlap["captures"].items())
            and tests.get(WRITEBACK_SUITE + " fixture::writeback::" + OVERLAP) == "PASS"
            and tests.get(FENCE_MODEL) == "PASS", "changed overlap verdict")
    require(result == data["writeback"] and files["server"] == result["server"]
            and data["harnesses"][WRITEBACK_SUITE] in files and "writeback.json" in files
            and all(files[name] == value for name, value in result["captures"].items())
            and tests[ISOLATION] == "PASS", "incomplete writeback evidence")
    for peer, name in WRITEBACK.items():
        verdict = result["verdicts"][peer]
        require(name in files and name + ".stderr" in files
                and tests[WRITEBACK_SUITE + " fixture::writeback::" + name] == verdict
                and data["references"].get(name, []) == (writeback_reference(result, name) if verdict == "FAILED" else []),
                "changed writeback verdict")
    return (f"[Delayed writeback]({run.name}/writeback.json) · GlideNFS PASS, "
            f"Linux **{result['verdicts']['linux']}**. Four guests, file held open and closed, "
            f"{len(WRITEBACK_CONTROLS)} controls. GlideNFS returned IO on COMMIT and retry while a second export on "
            "the same GlideNFS process completed WRITE, COMMIT and READ. "
            f"[Four concurrent writeback trials]({run.name}/overlap.json) passed. "
            "Two sync snapshots bracketed each second WRITE. Direct reads confirmed loss of the "
            "first block and retention of the concurrent bytes. These trials use guest ext4.")


RESEND_CONTROLS = [
    "missing rollback", "new inode", "early fsync", "relay source", "lock reclaim", "lock owner",
    "resend offset", "resend payload", "final verifier", "final range", "retry principal",
    "retry identity", "retry handle", "retry range", "highest slot", "CREATE_SESSION identity",
    "backchannel grant", "fore grant", "session identity", "slot progression", "SEQUENCE echo",
]


def resend_paths(mode):
    name = "resend-" + mode
    return {name + ".log", name + ".log.stderr"} | {name + "/" + f for f in (
        "observations.json", "before.wire", "after.wire", "baseline", "dirty", "rollback", "synced")}


def resend_summary(root, run, data):
    kernel, files = data["linux"], data["files"]
    result = recheck(root, run, "resend", kernel["release"], kernel["image"])
    require(result == data["resend"] and result["kernel"] == kernel and "resend.json" in files
            and result["server"] == files["server"] and result["probe"] == files["mount-probe"]
            and set(result["trials"]) == {"hold", "disconnect"}, "incomplete Linux resend evidence")
    observations = []
    for mode in ("hold", "disconnect"):
        row = result["trials"][mode]
        old, new = row["verifiers"]
        require(old != new and row["files"] == {name: files[name] for name in resend_paths(mode)}
                and row["connections"] == (1 if mode == "hold" else 2)
                and row["controls"] == RESEND_CONTROLS + (["held release"] if mode == "hold" else [])
                and row["guest"]["commit_errors"] == [-10052, 0, 0] and row["guest"]["unlock"] is True,
                "incomplete Linux resend trial")
        session = row["session"]
        binds = session.get("extra_binds")
        require(isinstance(binds, list) and len(binds) == 2 and all(type(n) is int and n >= 0 for n in binds),
                "missing explicit bind counts")
        first, last = session["highest_slotids"]
        xid = "unchanged" if session["held_xid"] == session["retry_xid"] else "changed"
        observations.append(f"{mode} · highest slot {first}→{last}, XID {xid}, extra binds {binds[0]}→{binds[1]}")
    return (f"[Linux fsync and resend]({run.name}/resend.json) · " + ". ".join(observations)
            + ". Both original calls were withheld. The replacement returned BADSESSION at SEQUENCE. "
            "Linux reclaimed the open and lock, observed a changed COMMIT verifier, resent two 64 KiB "
            "ranges and committed them before unlock. Same-inode readback matched. This models loss "
            "by restoring the last stable bytes. Cached replay and physical persistence remain open.")


def recovery_model(run, data):
    # The long Stateright run is an explicit invocation outside ordinary JUnit.
    suite, test = RECOVERY.split(" ", 1)
    harness = data["harnesses"][suite]
    steps = [step for step in data["commands"] if step["log"] == "two_restarts"]
    require(len(steps) == 1 and steps[0]["exit"] == 0 and steps[0]["argv"]
            and Path(steps[0]["argv"][0]).parts[-4:] == ("target", "debug", "deps", harness)
            and steps[0]["argv"][1:] == [test, "--exact", "--ignored", "--nocapture", "--test-threads=1"]
            and data["tests"].get(RECOVERY) == "PASS"
            and {"two_restarts", "two_restarts.stderr", harness} <= data["files"].keys(),
            "missing recovery model invocation")
    prefix = f"running 1 test\ntest {test} ... ok\n\n"
    result = (r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
              r"\d+ filtered out; finished in \d+\.\d+s")
    require(re.fullmatch(re.escape(prefix) + result, (run / "two_restarts").read_text().strip())
            and re.fullmatch(r"[1-9]\d* unique states, 2048 terminal histories, 576 original",
                             (run / "two_restarts.stderr").read_text().strip()), "incomplete recovery model")


def restart_summary(root, run, data):
    result = recheck(root, run, "restart")
    files = data["files"]
    require(result == data.get("restart") and result["server"] == files["server"]
            and result["bindings"] == data["commit"]["bindings"]
            and result["exchanges"] == 23 and len(set(result["verifiers"])) == 3
            and len(result["controls"]) == 20
            and {"verifier epoch", "verifier start", "verifier reuse", "lost WRITE verifier", "empty COMMIT verifier", "pre-resend READ",
                 "operation results"} <= set(result["controls"])
            and result["captures"] == {name: files[name] for name in
                                       ("restart.wire", "restart-observations.json", "restart.log")},
            "incomplete restart evidence")


RECLAIM_CONTROLS = [
    "RPC roster", "RPC identity", "reclaim identity", "restart identities", "SEQUENCE identity",
    "OPEN reclaim", "RECLAIM_COMPLETE", "WRITE stability", "WRITE verifier", "filehandle",
    "COMMIT range", "COMMIT GETFH", "slot grant", "READ request", "recovered READ",
    "WRITE payload or state", "resend verifier", "COMMIT verifier", "resend READ", "unchanged verifier",
]
RECLAIM_FILES = {"manifest", "before.wire", "after.wire", "storage.log", "storage.stderr",
                 "server.log", "server.stderr"}


def cache_directory(root, run):
    log = (run / (CACHE_WRITEBACK + ".stderr")).read_text()
    match = re.fullmatch(r"Private artifacts: (/.+/target/verification/[0-9a-f]{16})\n", log)
    require(match, "cache writeback diagnostics")
    trial = Path(match[1])
    require(trial.parent == root / "target/verification" and trial.resolve(strict=True) == trial,
            "wrong cache evidence directory")
    return trial


def cache_summary(root, run, data, glide):
    name = CACHE_WRITEBACK
    logs = {name, name + ".stderr", "cache_writeback.json"}
    test = "fixture::writeback::" + name
    key = WRITEBACK_SUITE + " " + test
    if "range_trial" not in data:
        require(all(not (run / log).exists() for log in logs) and data["tests"][key] == "IGNORED",
                "unattached cache writeback evidence")
        return ""
    trial = cache_directory(root, run)
    spec = json.loads((run / "list.json").read_bytes())["rust-suites"][WRITEBACK_SUITE]
    command = [spec["binary-path"], test, *WRITEBACK_ARGS]
    require([step for step in data["commands"] if step["log"] == name]
            == [dict(log=name, exit=0, argv=command)] and spec["testcases"][test]["ignored"]
            and logs <= data["files"].keys() and data["tests"][key] == "PASS"
            and re.fullmatch(r"\nrunning 1 test\ntest " + re.escape(test) + r" \.\.\. Starting vm\nStarting vm\nok\n\n"
                             r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
                             r"\d+ filtered out; finished in \d+\.\d+s\n\n", (run / name).read_text()),
            "cache writeback harness")
    result = recheck(root, run, "cache_writeback", trial, root / "target", data["linux"]["image"])
    require(result["server"] == data["files"]["server"] and result["glidefs"] == glide,
            "cache writeback build")
    return (f" [GlideFS cache writeback]({run.name}/cache_writeback.json) · both peers returned IO "
            "on COMMIT and replay. A new COMMIT returned IO on GlideNFS and a changed verifier "
            "on Linux. Both recovered the seed and recorded a filesystem error.")


def reclaim_summary(root, run, data, glide):
    if "range_trial" not in data:
        require(not any((run / name).exists() for name in ("reclaim", "reclaim.log", "reclaim.json")),
                "unattached reclaim evidence")
        return None
    kernel = data["linux"]["image"]
    result = recheck(root, run, "reclaim", run / "reclaim", root / "target", kernel)
    files = data["files"]
    trials = result["trials"]
    require(result["server"] == files["server"] and result["kernel"] == kernel
            and result["glidefs"] == glide and trials.keys() == {"linux", "candidate"}
            and {"reclaim.log", "reclaim.json", "reclaim/verdict"} <= files.keys(),
            "incomplete reclaim record")
    for peer, row in trials.items():
        expected = RECLAIM_CONTROLS.copy()
        if peer == "candidate":
            expected += ["verifier epoch", "verifier start"]
        if peer == "linux" and row["returned"] is True:
            expected.insert(1, "DELEGRETURN")
        else:
            require(row["returned"] is False, "unexpected reclaim delegation")
        count = row["lost_bytes"]
        require(type(count) is int and 0 <= count <= 4096 and row["intact"] is (count == 0)
                and row["controls"] == expected and row["captures"].keys() == RECLAIM_FILES
                and all(files.get(f"reclaim/{peer}/{k}") == v for k, v in row["captures"].items()),
                "incomplete reclaim evidence")
    return trials


def timely_retry(row):
    total, polls, delays, elapsed = (row.get(key) for key in (
        "delays", "post_resume_polls", "post_resume_delays", "resumed_to_validated_ns"))
    return (all(type(n) is int for n in (total, polls, delays, elapsed))
            and total == polls == delays + 1 and total > 0 and retry_within_window(delays, elapsed))


# Two roster omissions and two distinct retry changes share diagnostics.
# Keep their order and multiplicity when checking the independent reader.
RANGE_CONTROLS = [
    "RPC roster", "SEQUENCE identity", "UNSTABLE WRITE", "COMMIT range", "COMMIT verifier",
    "COMMIT GETFH", "recovered data", "recovered item", "recovered metadata", "RPC roster",
    "retry identity", "SEQUENCE DELAY", "retry identity", "TCP ports", "TCP ports", "post-resume timing",
    "post-resume polls", "post-resume delays", "post-resume deadline", "held sync snapshots",
    "first committed byte", "last committed byte", "clean guard",
    "first prefix byte", "last prefix byte", "corrupt suffix", "prefix guard", "unchanged time_modify",
    "prefix fileid", "snapshot slot or cachethis", "recovered fileid", "recovered time_modify",
    "first suffix byte", "last suffix byte", "corrupt prefix", "suffix guard",
    "nonzero suffix count", "unchanged suffix time_modify",
    "shared roster", "EXCHANGE_ID", "shared target", "shared stripe", "shared stripe",
    "shared UNSTABLE WRITE", "shared UNSTABLE WRITE", "shared WRITE verifier",
    "COMMIT range", "COMMIT range", "COMMIT verifier", "COMMIT GETFH",
    "shared recovered data", "shared recovered data", "shared recovered data",
    "shared recovered data", "recovered time_modify",
    "selected roster", "selected writer", "selected OPEN", "selected target", "selected data WRITE",
    "selected item WRITE", "selected UNSTABLE WRITE", "selected WRITE verifier", "selected COMMIT target",
    "selected recovered data", "selected data guard", "selected corrupt item", "selected short item",
    "selected item inode", "selected sync target", "selected extra sync",
    "LINK name", "linked numlinks", "linked size", "linked change", "recovered metadata",
]


def timestamped_range(row, offset, count):
    return (row["offset"], row["count"]) == (offset, count) and commit_pilot.overwrite_timestamp(row)


def range_summary(root, run, data):
    record = run / "ranges.json"
    if "range_trial" not in data:
        require(not record.exists() and not (run / "ranges.log").exists(),
                "unattached range evidence")
        return "Range recovery · unrecorded. Run the storage profile to check persistence.", None
    name = data["range_trial"]
    require(re.fullmatch(r"[a-f0-9]{16}", name) and record.is_file(), "missing range evidence")
    trial = root / "target/verification" / name
    require(trial.is_dir() and not trial.is_symlink(), "missing range evidence directory")
    value = recheck(root, run, "range", trial)
    trials = value["trials"]
    peers = ("linux", "candidate")
    cuts = ("RangeCommit", "EofCommit", "BlockedCommit", "InteriorCommit", "PrefixCommit", "SuffixCommit",
            *commit_pilot.WRITER_COUNTS, "LinkedCommit")
    writers = ((trials[f"{peer}-{cut}"], cut) for cut in commit_pilot.WRITER_COUNTS for peer in peers)
    require(set(trials) == {f"{peer}-{cut}" for peer in peers for cut in cuts}
            and commit_pilot.measured_cuts(trials)
            and all(commit_pilot.linked_metadata(trials[f"{peer}-LinkedCommit"]) for peer in peers)
            and value["controls"] == RANGE_CONTROLS
            and value.get("positive_controls") == ["old sides", "new sides", "mixed sides",
                                                   "old suffix", "mixed suffix", "new suffix",
                                                   "old prefix", "mixed prefix", "new prefix",
                                                   "old item", "mixed item", "new item"]
            and all(timestamped_range(trials[f"{peer}-PrefixCommit"], 0, 4133) and
                    timestamped_range(trials[f"{peer}-SuffixCommit"], 1040421, 0) for peer in peers)
            and all(commit_pilot.recovered_range(row, (0, 0), 1048576) and commit_pilot.overwrite_timestamp(row)
                    and commit_pilot.writer_captures(row, cut) for row, cut in writers)
            and all(trials[f"{peer}-InteriorCommit"]["offset"] == 524325 and
                    trials[f"{peer}-InteriorCommit"]["count"] == 4096 for peer in peers)
            and all(timely_retry(trials[f"{peer}-BlockedCommit"]) for peer in peers),
            "incomplete range evidence")
    return (f"[Range recovery]({run.name}/ranges.json) · trial `{name}`, "
            f"GlideFS `{value['glidefs']}`. Both peers recovered a 4096-byte extension "
            "and the preceding 37-byte gap after storage VM loss, with count 4096 or 0. "
            "Both ranges ended at EOF. Both peers also delayed a reconnect retry at "
            "SEQUENCE during a whole-file sync. The client validated each success less than "
            "three seconds after observing storage resume. Both peers recovered after the cut. "
            "Both recovered the 4096-byte interior range spanning two writes. "
            "Both recovered the 4133-byte prefix and 8155-byte suffix in separate trials, "
            "including each changed modification time. Both peers also recovered 16 writers' "
            "blocks, the zero-filled gaps and the changed modification time after an observer's COMMIT. "
            "With two files dirty, both peers synced only the selected file and recovered its changed bytes and time. "
            "Both peers recovered the extended inode under both names with a link count of two "
            "and exact post-WRITE modification and metadata change timestamps. "
            "Both prefix trials lost the cache VM again between journal recovery and GlideFS "
            "startup. The cache disks survived."), trials


def summary(root, out, report) -> tuple[bool, str]:
    try:
        attached, info = build_summary(root, out, report)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError,
            ElementTree.ParseError) as error:
        attached, info = False, f"**Build evidence unavailable** — {error}"
    if not attached:
        info += "\n\n" + commit_pilot.render()
    return attached, info


def mount_observation(directory, files, kernel):
    paths = mounted.check(directory, files["server"], files["mount-probe"], kernel)
    require(paths and paths | {"mounted.log"} <= files.keys(), "missing mounted artifacts")
    return (f"[Linux client B]({directory.name}/mounted.log) used explicit fsync before unlock. "
            "Client A reopened and read the new bytes on both servers under both cache "
            "policies. COMMIT on the wire remains unverified by this observation.")


def commit_pair(report, data, offset):
    """Check the exact pair after audit has validated the full quotation and range."""
    links = (report.parent / "links.tsv").read_text().splitlines()
    if offset == 1330013:
        level, source, test = "MUST", "glidenfs/src/session", None
    elif offset in EPOCH_SOURCES:
        level, source, test = "AUTO", "glidenfs/src/volume/epoch", None
    elif offset in RANGE_SOURCES:
        level, source, test = "AUTO", "glidenfs/src/volume/writeback", "recovery"
    elif offset in SLOT_SOURCES:
        level, source, test = SLOT_SOURCES[offset]
    elif offset in NFS_TESTED:
        (level, source), test = NFS_TESTED[offset], "nfs/tests"
    elif offset in REPLY_SOURCES:
        level, source = REPLY_SOURCES[offset]
        test = "commit_budget"
    elif offset in REQUEST_SOURCES:
        level, source = REQUEST_SOURCES[offset]
        test = "commit_limits"
    else:
        level, test = "AUTO", "conformance/commit"
        # The COMMIT4args annotation sits on the decoder, which consumes the arguments (3cf4cb6).
        module = ("nfs/decode" if offset == 1123092 else
                  "nfs/request" if offset == 1123314 or offset in commit_pilot.COMPOUND else "volume/writeback")
        source = f"glidenfs/src/{module}"
    prefix = f"rfc8881.txt\t{offset}\t"
    rows = [line.removeprefix(prefix) for line in links if line.startswith(prefix)]
    expected = [source] if test is None else [f"verify/src/wire/{test}"]
    if offset == 1330013:
        expected = ["glidenfs/src/session/lifecycle"]
    if offset in NFS_TESTED:
        expected = ["glidenfs/src/nfs/tests"]
    if offset == 1124853:
        expected = ["glidenfs/src/volume/writeback/tests"]
    if offset == 1125762:
        expected.insert(0, "glidenfs/src/volume/writeback/tests")
    paths = ", ".join(rf"TEST crates/{path}\.rs:[1-9]\d*" for path in expected)
    return (offset in data["commit_offsets"] and len(rows) == 1 and re.fullmatch(
        rf"{level}\tCITATION crates/{source}\.rs:[1-9]\d*, {paths}", rows[0]) is not None)


def persistence_decision(report, run, data, passed):
    """Scope the DEADSESSION exclusion to the sessions decoded again by build_summary."""
    expected = {
        f"{suite}/{peer}": {side: dict(requested=0, granted=0, role=role) for side in ("writer", "observer")}
        for suite in ("conformance", "live_ext4_operations-capture")
        for peer, role in (("candidate", 0x10000), ("linux", 0x20000))
    }
    wire = data["commit"]
    require(commit_pair(report, data, 1330013)
            and all(passed.get(name) == "PASS" for name in GRANT_TESTS)
            and data["tests"].get(LIVE + "operations") == "PASS"
            and GRANT_PROOF in data["verus"]["functions"]
            and set(GRANT_CONTROLS) <= set(wire["controls"])
            and json.dumps(wire.get("negotiation"), sort_keys=True) == json.dumps(expected, sort_keys=True),
            "incomplete COMMIT persistence evidence")
    return (f"Inapplicable for the eight [observed sessions]({run}/commit.json). "
            "Neither peer granted persistence. GlideNFS declines it even when requested "
            f"([caller tests]({run}/tests.xml), [grant proof]({run}/proof.json)). "
            "Other profiles remain open.")


def restart_decisions(report, run, data, passed, reclaim):
    """After exact wire and disk rechecks for the three-start and persistent profiles."""
    if "range_trial" not in data and reclaim is None:
        return {}
    require(data.get("range_trial") and reclaim and reclaim.keys() == {"candidate", "linux"}
            and all(commit_pair(report, data, n) for n in EPOCH_SOURCES)
            and set(EPOCH_PROOFS + (SUCCESS_PROOF,)) <= set(data["verus"]["functions"])
            and all(passed.get(name) == "PASS" for name in EPOCH_TESTS)
            and data["tests"].get(RECOVERY) == "PASS"
            and "verifier epoch" in data["restart"]["controls"]
            and "verifier epoch" in reclaim["candidate"]["controls"],
            "incomplete COMMIT restart evidence")
    return {"restart": f"[Three starts]({run}/restart.json) and [persistent reclaim]({run}/reclaim.json) "
            "confirmed the expected changes for a provisioned recovery export. "
            f"[Verus]({run}/proof.json) proves increment and encoding. "
            f"[Caller and model tests]({run}/tests.xml) cover interruption and exhaustion. "
            "Requires exclusive ownership and no rollback after sync. Ephemeral mode, migration "
            "and losses without restart remain separate."}


def unique_decision(report, run, data, passed):
    """Uniqueness across instances: proved for recovery mode, stated limit for ephemeral mode."""
    verifiers = data["restart"].get("verifiers", [])
    require(1270984 in data["commit_offsets"]
            and UNIQUE_LEMMA in data["verus"]["functions"]
            and passed.get(UNIQUE_TEST) == "PASS"
            and len(verifiers) >= 3 and len(set(verifiers)) == len(verifiers),
            "incomplete COMMIT verifier uniqueness evidence")
    return (f"[Verus]({run}/proof.json) proves `later_instance_has_a_new_verifier` with no bound for "
            f"recovery exports, which reserve one epoch per attachment. [Caller test]({run}/tests.xml) "
            f"decodes 64 consecutive attachments and [three starts]({run}/restart.json) differ. "
            + UNIQUE_LIMIT)


def loss_decision(report, run, data, passed):
    """Loss without restart is fail-closed: the export returns IO, never a verifier that hides it."""
    result = data.get("writeback", {})
    candidate = [o for close in ("false", "true")
                 for o in result.get("trials", {}).get("candidate-close-" + close, {}).get("outcomes", [])]
    require(all(n in data["commit_offsets"] for n in EPOCH_SOURCES)
            and passed.get(FENCED_TEST) == "PASS"
            and data["tests"].get(WRITEBACK_SUITE + " fixture::writeback::" + WRITEBACK["candidate"]) == "PASS"
            and result.get("verdicts", {}).get("candidate") == "PASS" and candidate == ["Error(5)"] * 4
            and {"fenced WRITE", "COMMIT status"} <= set(result.get("controls", []))
            and result.get("server") == data["files"].get("server"),
            "incomplete COMMIT loss evidence")
    return (f"After any event that may lose uncommitted data without a restart the export is fenced and "
            f"returns IO to every later WRITE and COMMIT, so no COMMIT succeeds with the old verifier and "
            f"the client keeps its buffers. [Regression]({run}/tests.xml) covers three stability levels and "
            f"[the writeback trial]({run}/writeback.json) recorded IO on four fresh calls on this build. "
            "RFC 8881 §18.3.3 asks for a verifier change so the client detects loss. Refusing every "
            "verifier-bearing reply meets that purpose because the old value is never confirmed again. "
            "A changed value after in-place recovery is a separate, absent path.")


def empty_decisions(report, run, data, passed, reclaim):
    """After the wire, three-start and optional persistent profiles were checked."""
    require(all(commit_pair(report, data, n) for n in (1124853, 1125762))
            and {"commit::observe", "commit::select", SUCCESS_PROOF} <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in
                    (CLEAN_SYNC, CLEAN_REOPEN, BATCHES, SELECTION, SNAPSHOT))
            and data["tests"].get(LIVE + "operations") == data["tests"].get(RECOVERY) == "PASS",
            "incomplete empty COMMIT evidence")
    refs = (f" [Verus]({run}/proof.json) checks selection given the snapshot. "
            f"[Callers]({run}/tests.xml) exercise empty sync success and failure.")
    decisions = {"clean": f"[Both peers]({run}/commit.json) succeeded on the untouched item. "
                 "GlideNFS also succeeded after sync through an independent descriptor, with and "
                 "without an outstanding write witness." + refs}
    if (reclaim and reclaim.keys() == {"linux", "candidate"}
            and all(row["lost_bytes"] == 4096 for row in reclaim.values())):
        decisions["clean_loss"] = (f"[Both recovered files]({run}/reclaim.json) held the stable baseline. "
                                   "The first COMMIT succeeded before any resend. "
                                   f"[Three starts]({run}/restart.json) also cover simulated loss." + refs)
    return decisions


def range_decisions(report, run, data, passed, trials):
    """Only after range_summary re-decodes every stream, trace and recovered image."""
    if "range_trial" not in data and trials is None:
        return {}
    require(data.get("range_trial") and trials
            and all(commit_pair(report, data, n) for n in (*RANGE_SOURCES, 1124853))
            and {ARGUMENT_PROOF, SUCCESS_PROOF, "commit::storage_error", "commit::observe", "commit::select"} <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in
                    (ARGUMENT_TEST, SNAPSHOT, SELECTION, BATCHES, SELECTED_SYNC, WRAP, DRAIN, DISJOINT, *METADATA_TESTS, *DIRTY_TESTS)),
            "incomplete COMMIT range evidence")
    recovered = commit_pilot.recovery_observations(trials)
    refs = (f" [Verus]({run}/proof.json) covers parsing and selection for supplied snapshots. "
            f"[Caller and Stateright tests]({run}/tests.xml) exercise overlapping generations. "
            f"[Recovered extents]({run}/ranges.json) cover writes acknowledged before COMMIT.")
    decisions = {key: recovered[key] + refs for key in ("start", "range", "eof", "whole")}
    decisions["unstable"] = (recovered["unstable"] + refs +
                             " The caller test exercises both file choices. The proof assumes the selected inode.")
    decisions["dirty"] = (recovered["dirty"] + refs +
        " Clock intervals start in the client. The sync trace, held request and storage cut sample "
        "ordering and persistence. Verus does not model the physical device.")
    require(data["tests"].get(RECOVERY) == "PASS"
            and all(trials[f"{peer}-PrefixCommit"].get("journal_interrupted") is True
                    for peer in ("linux", "candidate")),
            "incomplete COMMIT cascading loss evidence")
    decisions["storage"] = (recovered["storage"] + refs +
        f" [Stateright]({run}/tests.xml) checks every interleaving of repeated restarts in the two-restart model. "
        "The recorded cascade is two consecutive cache VM losses, the second during recovery of the first. "
        "A longer chain, power loss inside the storage medium and hardware failure there are outside this evidence.")
    decisions["metadata"] = (recovered["metadata"] + refs +
        " The trace isolates the WRITE and COMMIT after LINK. LINK may have persisted its own effects. "
        "The proof assumes accurate generation samples and successful syncs that honor the storage contract.")
    return decisions


def admission_decisions(report, run, data, passed):
    """After boundary_result checks the request grant, both peers, slot and corrected request."""
    trials = data["limits"]["trials"]
    require(all(commit_pair(report, data, n) for n in REQUEST_SOURCES)
            and {INPUT_PROOF, FRAGMENT_PROOF} <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in (*INPUT_TESTS, *FRAGMENT_TESTS))
            and data["tests"].get(LIVE + "commit_limits") == "PASS"
            and trials.keys() == {"candidate", "linux"}
            and trials["candidate"].get("request", {}).get("terminal") == 53
            and all(trial.get("prefix_offset") == 8192
                    and trial.get("request", {}).get("terminal") in (53, 22, 38, 5)
                    and trial.get("prefix_write") is (trial["request"]["terminal"] == 5)
                    for trial in trials.values()),
            "incomplete COMMIT request evidence")
    refs = (f" [Verus]({run}/proof.json) · [caller]({run}/tests.xml) · [wire]({run}/limits.json)")
    return {
        "request_size": "The [record reader](../../crates/glidenfs/src/rpc.rs) counts the full RPC "
                        "without markers. Local AUTH_SYS coverage uses two header widths and one or "
                        "seven fragments. The paired capture is unframed." + refs,
        "request_over": "Within the operation limit, exceeding the request grant returns REQ_TOO_BIG. "
                        "Both limits exceeded together select TOO_MANY_OPS in this implementation." + refs,
        "operations": "The [admission decision](../../crates/kernels/src/session_replay.rs) rejects "
                      "operation counts above the grant, including simultaneous size overflow. "
                      "Only forechannel COMPOUND is covered." + refs,
        "request_place": "[Session admission](../../crates/glidenfs/src/session.rs) rejects before "
                         "slot selection. No prefix WRITE, previous reply retained and corrected serial accepted. "
                         "See the separate placement decision below." + refs,
        "crossing": "**SHOULD exception** · [GlideNFS](../../crates/glidenfs/src/session.rs) "
                    "rejects at SEQUENCE because it already has the complete length. "
                    "Early rejection avoids a partial mutation and keeps the slot reusable. "
                    "The client loses the precise crossing location. Paired READ and backing checks "
                    "cover the rejected WRITE separately from the correction. The dispatcher test "
                    "also covers REMOVE and both cache policies." + refs,
    }


def compound_decisions(report, run, data, passed):
    """After fresh checks of the wire roster, effects, error bodies and boundary profiles."""
    require(all(commit_pair(report, data, n) for n in (*commit_pilot.COMPOUND, 1123314))
            and COMPOUND_PROOF in data["verus"]["functions"]
            and all(passed.get(test) == "PASS" for test in COMPOUND_TESTS)
            and all(data["tests"].get(LIVE + name) == "PASS" for name in
                    ("operations", "commit_access", "commit_args", "commit_budget", "commit_uncached")),
            "incomplete COMMIT compound evidence")
    references = (f" [Decision]({run}/proof.json) · [dispatcher](../../crates/glidenfs/src/nfs/request.rs) · "
                  f"[tests]({run}/tests.xml) · [wire]({run}/commit.json)")
    return {
        "error": "The executed error retains only the prefix through the COMMIT status. "
                 "All 19 error discriminants were supplied to the encoder decision. "
                 f"Standalone and [uncached]({run}/uncached.json) replies end at status. "
                 "This verifies encoding only. Error reachability is tracked separately." + references,
        "stop": "The first failed operation ends execution with its own result. "
                "A second client checked suppressed CREATE. The dispatcher checked suppressed REMOVE, "
                "replay and a successful control." + references,
        "continue": "Success leaves the result intact and permits the next operation. "
                    "GETFH and CLOSE ran on the wire. The dispatcher executed a later REMOVE once." + references,
        "status": "Error returns its status and one-based result count. The tests checked COMMIT first, "
                  "successful completion, failure at COMMIT and a later NOTDIR after GETFH, "
                  "including cached replies." + references,
    }


def success_decision(report, run, data, passed):
    """Check only the success payload after wire_observations and budget_summary."""
    require(all(commit_pair(report, data, offset) for offset in (1123244, 1123314))
            and SUCCESS_PROOF in data["verus"]["functions"]
            and all(passed.get(case) == "PASS" for case in SUCCESS_TESTS)
            and all(data["tests"].get(LIVE + name) == "PASS"
                    for name in ("operations", "commit_access", "commit_budget")),
            "incomplete COMMIT success evidence")
    return (f"[Verus]({run}/proof.json) proves [append_verifier](../../crates/kernels/src/commit.rs) "
            "preserves the prefix and appends exactly the eight supplied bytes in order. "
            f"[Caller tests]({run}/tests.xml) check the volume verifier and exact fit. "
            f"[Wire]({run}/commit.json) and [reply limits]({run}/budget.json) check the result arm "
            "and following operations. Verifier lifetime and storage remain separate.")


def reply_decisions(report, run, data, passed):
    """The independent reader has checked actual length, content and each sync snapshot."""
    trials = data["budget"]["trials"]
    require(all(commit_pair(report, data, n) for n in REPLY_SOURCES)
            and set(BUDGET_PROOFS) <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in REPLY_TESTS)
            and data["tests"].get(LIVE + "commit_budget") == "PASS"
            and trials.keys() == {"linux", "candidate"} and all(len(rows) == 24 for rows in trials.values()),
            "incomplete COMMIT reply prerequisites")
    for rows in trials.values():
        for row in rows:
            require(type(row.get("bytes")) is int and 0 < row["bytes"] <= row["response"]
                    and type(row["cache"]) is bool and (not row["cache"] or row["bytes"] <= row["cached"]),
                    "COMMIT reply outside channel grant")
    # Linux may stop before COMMIT. Its different stopping points stay visible.
    outcomes = Counter()
    for r in trials["candidate"]:
        cache, status, op = r["cache"], r["status"], r["op"]
        require(type(cache) is bool and op in (5, 10, 34)
                and (status == (10067 if cache else 10066) or (op == 5 and status == 0))
                and r["sync"] == [int(op != 5 or status == 0), 0 if cache else None, 1],
                "incomplete COMMIT reply effects")
        outcomes[cache, r["cached"] == r["response"], status == 0, op] += 1
    expected = {(cache, equal, success, op): grants * count
                for cache, equal, grants in ((False, False, 1), (True, False, 2), (True, True, 1))
                for success, op, count in ((True, 5, 1), (False, 5, 3), (False, 10, 1), (False, 34, 1))}
    require(outcomes == expected, "incomplete COMMIT reply coverage")
    refs = (f" [Verus]({run}/proof.json) · [Hegel and callers]({run}/tests.xml) · "
            f"[replies and syncs]({run}/budget.json)")
    return {
        "response_size": "All 24 replies per peer fit the observed forechannel grants. "
                         "[GlideNFS](../../crates/glidenfs/src/session.rs) counts RPC bytes "
                         "excluding the record marker. The dispatcher test varies the verifier and trailer "
                         "on execution and replay. These widths are synthetic. The wire trials use AUTH_SYS. "
                         "Callback channel negotiation remains separate." + refs,
        "response_over": "Five uncached GlideNFS overflows returned REP_TOO_BIG within the grant. "
                         "Cached requests with equal limits are checked separately." + refs,
        "response_place": "Three uncached rejections at COMMIT issued no sync. GETFH and SETATTR each "
                          "failed once after a successful sync. This covers later placement." + refs,
        "cache_over": "Fifteen cached overflows returned REP_TOO_BIG_TO_CACHE, including five with "
                      "equal grants. The cached limit wins ties here. Retries issued no further sync." + refs,
    }


def slot_decisions(report, run, data, passed):
    """Require the paired traces and the slot decisions used by this dispatcher."""
    require(all(commit_pair(report, data, n) for n in SLOT_SOURCES)
            and set(REPLAY_PROOFS) <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in REPLAY_CASES)
            and all(data["tests"].get(LIVE + name) == "PASS"
                    for name in ("operations", "commit_budget", "commit_uncached")),
            "incomplete COMMIT slot prerequisites")
    peers = {"linux", "candidate"}
    profiles = {f"{suite}/{peer}" for suite in ("conformance", "live_ext4_operations-capture") for peer in peers}
    budget, uncached = data["budget"]["trials"], data["uncached"]["trials"]
    require(data["commit"]["reconnect"].keys() == profiles and budget.keys() == uncached.keys() == peers,
            "incomplete COMMIT slot profiles")
    for peer, rows in budget.items():
        retry = uncached[peer]
        require(retry["original"] == 10020 and retry["next"] == 6
                and (retry["retry"] == 10068 or peer == "linux" and retry["retry"] == 10020),
                "incomplete COMMIT uncached replay")
        # The independent reader already compared the entire replay suffix
        # and checked the next control serial and the per-inode sync trace.
        require(len(rows) == 24
                and all(type(r["cache"]) is bool and r["op"] != 53 and
                        r["sync"][1:] == [0 if r["cache"] else None, 1] for r in rows)
                and Counter((r["cache"], r["status"] == 0) for r in rows)
                == {(True, True): 3, (True, False): 15, (False, True): 1, (False, False): 5},
                "incomplete COMMIT slot outcomes")
    refs = (f" [Verus]({run}/proof.json) · [Stateright and callers]({run}/tests.xml) · "
            f"[paired limits]({run}/budget.json) · [uncached]({run}/uncached.json) · [reconnect]({run}/commit.json)")
    return {
        "advance": "Each new successful SEQUENCE consumed one serial, including later operation errors. "
                   "The dispatcher exercised MAX → 0 → 1 and an outstanding reservation." + refs,
        "cache_independent": "Both peers accepted the next serial after 18 cached and six uncached cases. "
                             "The uncached COMMIT retry on a new transport did not consume a new serial." + refs,
        "cache_success": "Three successful cached replies per peer matched without another sync. A separate "
                         "COMMIT and RENAME survived reconnect. Local retries kept the earlier READ data." + refs,
        "cache_error": "Fifteen cached later failures per peer repeated the prefix and error with no retry "
                       "sync. The local dispatcher preserved a prior READ despite changed bytes and a pending "
                       "WRITE. Paired error duplicates used the original connection." + refs,
    }


def delayed_decision(report, run, data, passed):
    """A delayed writeback error reaches COMMIT as IO and fences the export, on a GlideFS device fault."""
    result, overlap = data["writeback"], data["overlap"]["trials"]
    candidate = [o for close in ("false", "true")
                 for o in result["trials"].get("candidate-close-" + close, {}).get("outcomes", [])]
    require(commit_pair(report, data, 1124853)
            and all(passed.get(case) == "PASS" for case in (*STORAGE_TESTS, FENCE_MODEL, BARRIER, ERROR_SET))
            and "commit::storage_error" in data["verus"]["functions"]
            and data["tests"].get(WRITEBACK_SUITE + " fixture::writeback::" + WRITEBACK["candidate"]) == "PASS"
            and data["tests"].get(WRITEBACK_SUITE + " fixture::writeback::" + OVERLAP) == "PASS"
            and data["tests"].get(WRITEBACK_SUITE + " fixture::writeback::" + CACHE_WRITEBACK) == "PASS"
            and "cache_writeback.json" in data["files"]
            and result["verdicts"].get("candidate") == "PASS" and candidate == ["Error(5)"] * 4
            and {"COMMIT status", "fault EIO", "fault mapping", "fenced WRITE"} <= set(result["controls"])
            and result["server"] == data["files"].get("server")
            and all(overlap[f"candidate-{case}"]["outcomes"] == ["Error(5)"] * 3 for case in ("same", "different")),
            "incomplete COMMIT delayed error evidence")
    return (f"[The writeback trial]({run}/writeback.json) mapped a GlideFS block extent and injected EIO below "
            "an acknowledged UNSTABLE WRITE. GlideNFS returned IO on four fresh COMMITs and their retries and "
            f"on the following WRITE. [Overlapping clients]({run}/overlap.json) with sync held across another "
            "WRITE, on the same and on a second inode, each got IO on the first COMMIT and its retry. "
            f"[GlideFS cache writeback]({run}/cache_writeback.json) failed in the cache path and IO reached COMMIT. "
            f"[Verus]({run}/proof.json) proves commit::storage_error for every status and both fence states. "
            f"[Callers and Stateright]({run}/tests.xml) cover the first barrier, older witnesses and overlapping "
            "writes. The proof assumes the caller supplies the fence state. Errors from devices other than "
            "the injected GlideFS extent and cache path remain separate.")


def sequence_decisions(report, run, data, passed):
    """SEQUENCE errors leave the slot untouched, and the dispatcher may reject at SEQUENCE past the grant."""
    trials = data["limits"]["trials"]["candidate"]
    require(all(commit_pair(report, data, n) for n in NFS_TESTED)
            and set(REPLAY_PROOFS) <= set(data["verus"]["functions"])
            and all(passed.get(case) == "PASS" for case in (*REPLAY_CASES, TAGGED_SEQUENCE))
            and data["tests"].get(LIVE + "commit_limits") == "PASS"
            and all(trials[kind]["terminal"] == 53 and trials[kind]["replayed"] == trials[kind]["seq"] - 1
                    and trials[kind]["corrected"] == trials[kind]["replayed"] + 1
                    for kind in ("operations", "request")),
            "incomplete COMMIT SEQUENCE error evidence")
    refs = (f" [Verus]({run}/proof.json) proves the replay decision from the slot phase and serial alone. "
            f"[Dispatcher test]({run}/tests.xml) · [paired limits]({run}/limits.json)")
    return {
        "slot_id": "TOO_MANY_OPS and REQ_TOO_BIG at SEQUENCE left the slot sequence unchanged: the corrected "
                   "request reused the rejected serial and was accepted. The proof covers every error verdict "
                   "of the replay decision. NFS4ERR_BADSLOT above the granted highest slot retires that slot "
                   "and is outside this row." + refs,
        "slot_cache": "After each SEQUENCE rejection the previous reply replayed unchanged and the dispatcher "
                      "did not execute the cached REMOVE again. Replay and error verdicts take the slot by "
                      "shared reference." + refs,
        "sequence_exception": "The dispatcher returned 256-byte and 260-byte REP_TOO_BIG replies at SEQUENCE "
                              "against a 256-byte grant, with the tag echoed. The paired Linux TCP comparison "
                              "is blocked, so only GlideNFS is observed." + refs,
    }


def continuity_decision(report, run, data, passed):
    """After recheck(wire), cover only continuity in the shared §18.32.3 sentence."""
    links = (report.parent / "links.tsv").read_text().splitlines()
    rows = [line for line in links if line.startswith("rfc8881.txt\t1270984\t")]
    locations = (r"rfc8881.txt\t1270984\tMUST\tCITATION crates/glidenfs/src/volume\.rs:[1-9]\d*, "
                 r"TEST crates/glidenfs/src/volume/writeback/tests\.rs:[1-9]\d*, "
                 r"TEST crates/verify/src/wire\.rs:[1-9]\d*")
    totals = data["commit"].get("verifier_totals", {})
    profiles = {f"{profile}/{peer}" for profile in ("conformance", "live_ext4_operations-capture")
                for peer in ("candidate", "linux")}
    require(1270984 in data["commit_offsets"] and len(rows) == 1 and re.fullmatch(locations, rows[0])
            and SUCCESS_PROOF in data["verus"]["functions"]
            and all(passed.get(case) == "PASS" for case in INSTANCE_TESTS)
            and data["tests"].get(LIVE + "operations") == "PASS"
            and {*INSTANCE_CONTROLS, "reconnect fresh WRITE verifier", "reconnect fresh COMMIT verifier"}
            <= set(data["commit"]["controls"]) and totals.keys() == profiles
            and all(streams == {"writer": {"WRITE": 54, "COMMIT": 35}, "observer": {"WRITE": 0, "COMMIT": 12}}
                    and all(type(n) is int for counts in streams.values() for n in counts.values())
                    for streams in totals.values()), "incomplete COMMIT verifier continuity evidence")
    return ("[One immutable value](../../crates/glidenfs/src/volume.rs) per attached export. "
            f"Both operations use [the proved encoder]({run}/proof.json). "
            f"[Caller tests]({run}/tests.xml) cover two files, two clients and all requested stability modes. "
            f"[Each stream pair]({run}/commit.json) matched 54 WRITE and 47 COMMIT results, including "
            "fresh calls after reconnect. This covers continuity only. Ephemeral attachments still sample random values.")


def stateid_decision(report, run, data, passed):
    """The re-decoded CLOSE uses the special current stateid, never an explicit OPEN ID."""
    commit = data["commit"]
    states = commit["stateids"]
    profiles = {f"{profile}/{peer}" for profile in ("conformance", "live_ext4_operations-capture")
                for peer in ("candidate", "linux")}
    require(commit_pair(report, data, commit_pilot.CURRENT_STATEID)
            and passed.get(HANDLE_TEST) == "PASS" and data["tests"].get(LIVE + "operations") == "PASS"
            and "current CLOSE stateid" in commit["controls"] and states.keys() == profiles
            and all(r == {"close": "invalid", "retired": [10025] * 4} for r in states.values()),
            "incomplete COMMIT current stateid evidence")
    return (f"[Caller]({run}/tests.xml) checks both stateids across "
            "[the shared borrow](../../crates/glidenfs/src/volume/writeback.rs). "
            "Closing the active grant leaves the saved grant usable after RESTOREFH. "
            f"[Wire]({run}/commit.json) checks CLOSE with the special current stateid and "
            "TEST_STATEID retirement on both peers. Limited to COMMIT.")


def handle_decision(report, run, data, passed):
    """The complete conformance and live profiles were freshly decoded by recheck(wire)."""
    require(commit_pair(report, data, 1124770) and passed.get(HANDLE_TEST) == "PASS"
            and data["tests"].get(LIVE + "operations") == "PASS"
            and handle_witnesses(data["commit"]["handles"]) == 84,
            "incomplete COMMIT handle evidence")
    return (f"[Rust test]({run}/tests.xml) requires a shared receiver for "
            "[Files::commit](../../crates/glidenfs/src/volume/writeback.rs). "
            "Rust prevents replacing the current or saved handle through that borrow. "
            "The mutable dispatcher test checks both node identities and GETFH with and without pending writes. "
            f"[Wire]({run}/commit.json) checked 84 originals and 84 duplicates on both peers combined. "
            "This covers handle preservation, independent of durability.")


def argument_decision(report, run, data, passed):
    """After commit_links, proof recheck and fresh decodes of args.json and commit.json."""
    require(commit_pair(report, data, 1123092)
            and ARGUMENT_PROOF in data["verus"]["functions"]
            and passed.get(ARGUMENT_TEST) == "PASS"
            and data["tests"].get(LIVE + "commit_args") == "PASS", "incomplete COMMIT arguments evidence")
    return (f"[Verus]({run}/proof.json) proves [after_args](../../crates/kernels/src/commit.rs) "
            "returns the exact suffix after 12 bytes or rejects a shorter input. "
            f"[Caller test]({run}/tests.xml) checks [Files::commit](../../crates/glidenfs/src/volume/writeback.rs) "
            f"leaves short input, output and pending work unchanged. [Paired decode]({run}/args.json) "
            "covers all short lengths and the following GETFH. This verifies framing only.")


def reopen_observation(run, passed):
    require(passed.get(REOPEN) == "PASS", "missing COMMIT reopen test")
    return (f"[Dispatcher test]({run}/tests.xml) · One-shot reopen errors after an UNSTABLE WRITE. "
            "ESTALE → STALE, ECOMM → IO, EMFILE → DELAY, EROFS → SERVERFAULT. "
            "Each failed at COMMIT, omitted GETFH, preserved the pending write and replayed its error. "
            "The next serial succeeded with the original verifier and filehandle.")


def tagged_sequence_observation(run, passed):
    require(passed.get(TAGGED_SEQUENCE) == "PASS", "missing tagged SEQUENCE test")
    return (f"[GlideNFS dispatcher]({run}/tests.xml) returned 256-byte and 260-byte REP_TOO_BIG "
            "replies at SEQUENCE with a 256-byte grant. The previous REMOVE replay left the replacement "
            "file intact. Both rejections preserved the lease timestamp. Cached replay, corrected "
            "COMMIT with NOFILEHANDLE and the uncached retry renewed the lease.")


def commit_decisions(run, functions, passed):
    """Show the verified decisions separately from observations of server behavior."""
    lines = ["#### COMMIT decisions and proof limits", "",
             f"[Verus contracts]({run}/proof.json) and [individual test results]({run}/tests.xml) "
             "apply to this build. The tests exercise specific callers and examples.", ""]

    def decision(title, kernel, caller, names, cases, limit):
        require(set(names) <= set(functions), "missing COMMIT proof")
        require(all(passed.get(case) == "PASS" for case in cases), "missing or failed COMMIT test")
        lines.extend([f"**{title}** · [contract](../../crates/kernels/src/{kernel}.rs) · "
                      f"[caller](../../crates/glidenfs/src/{caller}.rs)", "", limit, "",
                      "Verified functions · " + ", ".join(f"`{name}`" for name in names), "",
                      *(f"- PASS `{case}`" for case in cases), ""])

    decision("Write verifier on recovery startup · §§18.3.3 and 18.32.3 · 1124102, 1268772",
             "commit", "volume/epoch", EPOCH_PROOFS, EPOCH_TESTS,
             "Verus proves checked advance and injectivity under a fixed export mask. Stateright models "
             "interrupted reservations including both rename outcomes. This assumes one fenced writer "
             "and persistent state after directory sync. It excludes rollback and ephemeral mode.")
    decision("Outstanding writes and clean sync · §§18.3.3–4 · 1123474, 1124853",
             "commit", "volume/writeback", ("commit::observe", "commit::select"),
             (SNAPSHOT, SELECTION, BATCHES, SELECTED_SYNC, CLEAN_SYNC, WRAP, DRAIN, DISJOINT, *METADATA_TESTS),
             "Target classification, selection and detach counter wrap are proved for supplied inputs. "
             "Stateright checks "
             "174 histories on one inode. Caller tests cover two dirty files with either witness faulted, "
             "a stable drain, counter wrap and "
             "disjoint extensions while an older flush is outstanding. "
             "Sampling, generation reuse, scheduling and durability remain open.")
    decision("Delayed errors · §18.3.4 · 1124853", "commit", "volume/writeback",
             ("commit::storage_error",), (ERROR_SET, BARRIER, REVOKED, ISOLATION, ADMITTED, *STORAGE_TESTS),
             "The mapping covers every status and supplied fence state. Tests inject errors "
             "or substitute file descriptors. Another inode fails after admission and before completion. "
             "The Linux conversion tests distinguish ESTALE from ECOMM. A new stable WRITE "
             "must report an older pending failure. Concurrent batches keep distinct file descriptions. "
             "Stateright checked 60 orders across two inodes. The proof starts after OS error "
             "conversion. The model checks publication and live bytes. Device loss needs separate evidence.")
    decision("COMMIT arguments · §18.3.1 · 1123092", "commit", "volume/writeback",
             (ARGUMENT_PROOF,), (ARGUMENT_TEST,),
             "The proof assumes the standard slice split contract. Whole-file sync does not need "
             "the numeric values. Range coverage and durability remain separate.")
    decision("COMMIT success payload · §18.3.2 · 1123244, 1123314", "commit", "volume/writeback",
             (SUCCESS_PROOF,), SUCCESS_TESTS,
             "The contract starts with the supplied verifier and covers only the success payload. "
             "It relies on the standard vector extension contract.")
    decision("COMMIT in COMPOUND · §§16.2.3 and 18.3.2", "reply", "nfs",
             (COMPOUND_PROOF,), COMPOUND_TESTS,
             "Given a patched result header, payload boundary and zero-based index below u32::MAX, "
             "the proof covers payload cleanup, continuation and the error status and count. "
             "The dispatcher loop, header patching and replay paths are tested separately.")
    decision("Session persistence · §18.36.3 · 1330013", "session_replay", "session",
             (GRANT_PROOF,), GRANT_TESTS,
             "For every offer the grant retains only the requested backchannel bit. "
             "The caller checks valid and invalid offers. Parsing, encoding and the peer's "
             "policy require separate observations. Persistent replay remains untested.")
    decision("RPC fragment lengths · §18.36.3 · 1332961", "session_replay", "rpc",
             (FRAGMENT_PROOF,), FRAGMENT_TESTS,
             "The proof covers prefix preservation and length after reserving one fragment. "
             "Reading the bytes, assembling all fragments and passing the length are tested in Rust.")
    decision("Request boundaries · §§2.10.6.4 and 18.36.3",
             "session_replay", "session", (INPUT_PROOF,), INPUT_TESTS,
             "The proof covers the supplied lengths and operation count, including exact fits. "
             "It assumes the RPC length and grants are correct.")
    decision("Retry and reply caching · §§2.10.6.1–2 and 18.46.3", "session_replay", "session",
             REPLAY_PROOFS, (*REPLAY_CASES, BUDGET_TESTS[0]),
             "The proof covers slot decisions and replacement of the request and optional response suffix. "
             "It assumes the supplied identity, cache flag and operation count. Stateright "
             "checks one slot and three operations. The dispatcher test replays a pre-fence COMMIT success "
             "and requires IO on the next serial. Concurrent slots use synthetic replies. "
             "COMMIT reply limits are exercised separately. Caller locking, request identity, "
             "physical sync counts and persistence remain open.")
    decision("Reply space and the pending write · §2.10.6.4 · 1123244", "reply", "budget",
             BUDGET_PROOFS, BUDGET_TESTS,
             "For supplied inputs the proof covers the effective [channel limit]"
             "(../../crates/glidenfs/src/session.rs), the prefix and trailer, the next size error and exact fit "
             "without overflow. The cached error wins ties. The writeback test checks pending state directly. "
             "Parsing, RPC token generation, actual sync and slot completion "
             "need separate evidence.")
    return "\n".join(lines)


CHECK_ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError,
                ElementTree.ParseError, json.JSONDecodeError)


class Readback:
    """Re-read recorded evidence. A check whose steps failed or never ran verifies nothing.

    A check that fails on evidence it does read also fails the steps it covers, so every
    row that needs one of them stays open. Row decisions fail only their own rows.
    """

    def __init__(self, record):
        self.state = {name: step["state"] for name, step in record.items()}
        self.reason = {name: step.get("error", step["state"]) for name, step in record.items()}
        self.failures = {}

    def run(self, label, function, *args, covers=(), needs=None, default=None, row=False, **kwargs):
        wanted = needs_of(function) if needs is None else set(needs) | set(ALWAYS)
        wanted = steps_module.close(wanted | set(covers), STEP_NEEDS)
        blocked = sorted(n for n in wanted if self.state.get(n) != "ok")
        if blocked:
            self.failures[label] = "; ".join(
                f"step {n} {self.reason.get(n, 'never ran')}" for n in blocked)
            return default
        try:
            return function(*args, **kwargs)
        except CHECK_ERRORS as error:
            self.failures[label] = str(error) or type(error).__name__
            if not row:
                for name in wanted - set(ALWAYS):
                    self.state[name], self.reason[name] = "failed", f"{label}: {self.failures[label]}"
            return default


def named_tests(passed):
    require(REQUIRED_TESTS <= passed.keys(), "missing named JUnit result")


def proof_record(directory, data):
    require("proof.json" in data["files"]
            and proofs((directory / "proof.json").read_text()) == data["verus"],
            "missing report or changed proof summary")


def commit_link_check(report, directory, root, data):
    require(commit_links(report, data, data["files"]) == data["commit_offsets"]
            and recheck(root, directory, "wire") == data["commit"], "changed COMMIT evidence")


def build_summary(root, out, report):
    if not (out / "evidence.current").exists():
        return False, "No build evidence attached. Run `mise run verify:evidence`."
    data = current(root, out, os.environ.get("CANDIDATE"))
    require(data["duvet"] == digest(report), "Duvet source mapping changed")
    run = data["run"]
    details = f"[Per-test results and artifact hashes]({run}/results.json)"
    if data["state"] != "partial":
        return False, f"**Incomplete run** — {data.get('error', 'no verdict')}. {details}"
    directory = out / run
    rb = Readback(data["steps"])
    rb.run("pynfs verifier", upstream_verifier, directory, data["files"], replay=data, covers=("upstream",))
    passed = rb.run("rust tests", recheck_tests, directory, data, covers=("rust",), default={})
    rb.run("named tests", named_tests, passed, covers=("rust",))
    rb.run("proof record", proof_record, directory, data, covers=("verus",))
    rb.run("recovery model", recovery_model, directory, data, covers=("two_restarts",))
    rb.run("restart", restart_summary, root, directory, data, covers=("restart",))
    for profile in ("args", "limits", "uncached", "stale"):
        rb.run(profile, boundary_result, profile, root, directory, data, covers=(profile,))
    held = rb.run("tag comparison", partial_reference, data, default="")
    budget = rb.run("budget", budget_summary, root, directory, data, covers=("budget",), default="")
    writeback = rb.run("writeback", writeback_summary, root, directory, data,
                       covers=("writeback", "overlap"), default="")
    ranges, trials = rb.run("ranges", range_summary, root, directory, data,
                            covers=("ranges",), default=("", None))
    rb.run("links", commit_link_check, report, directory, root, data, covers=("links", "commit"))
    def guard(label, section, steps):
        return rb.run("observation " + label, section, covers=steps, needs=(), row=True, default=False)

    observations = commit_pilot.observations(data, trials, guard)
    glide = (json.loads((directory / "ranges.json").read_bytes())["glidefs"]
             if trials and rb.state.get("ranges") == "ok" else None)
    cache = rb.run("cache writeback", cache_summary, root, directory, data, glide,
                   covers=("cache_writeback",), default="")
    for key in (5, "delayed", "loss"):
        if key in observations:
            observations[key] += cache
    reclaim = rb.run("reclaim", reclaim_summary, root, directory, data, glide, covers=("reclaim",))
    if reclaim:
        lost = ", ".join(f"{name} {row['lost_bytes']}" for name, row in sorted(reclaim.items()))
        observation = (f" [GlideFS reboot]({run}/reclaim.json) · first COMMIT after OPEN reclaim "
                       f"returned a changed verifier before resend. Bytes lost out of 4096 · {lost}. "
                       "Both peers returned the replacement bytes after FILE_SYNC4 resend.")
        for key in ("restart", "clean_loss"):
            if key in observations and (key == "restart" or all(r["lost_bytes"] == 4096 for r in reclaim.values())):
                observations[key] += observation
    for key, label, function, args in (
            ("mounted", "mounted", mount_observation, (directory, data["files"], data["linux"])),
            ("resend", "resend", resend_summary, (root, directory, data)),
            ("sequence_exception", "tagged sequence", tagged_sequence_observation, (run, passed)),
            ("reopen", "reopen", reopen_observation, (run, passed))):
        text = rb.run(label, function, *args, covers=({"mounted": "mounted", "resend": "resend"}.get(key, "rust"),))
        if text:
            observations[key] = text
    for key in ("slot_id", "slot_cache", "sequence_exception"):
        if key in observations:
            observations[key] += " Paired TCP tag comparison blocked."
    verified = {}
    decisions = (("args", argument_decision), ("success", success_decision), ("handle", handle_decision),
                 ("stateid", stateid_decision), ("continuous", continuity_decision),
                 ("unique", unique_decision), ("loss", loss_decision))
    for label, decision in decisions:
        text = rb.run(label, decision, report, run, data, passed, row=True)
        if text:
            verified[label] = text
    for decision in (restart_decisions, empty_decisions):
        verified.update(rb.run(decision.__name__, decision, report, run, data, passed, reclaim,
                               row=True, default={}))
    verified.update(rb.run("range_decisions", range_decisions, report, run, data, passed, trials,
                           row=True, default={}))
    text = rb.run("delayed", delayed_decision, report, run, data, passed, row=True)
    if text:
        verified["delayed"] = text
    for decision in (admission_decisions, compound_decisions, slot_decisions, sequence_decisions, reply_decisions):
        verified.update(rb.run(decision.__name__, decision, report, run, data, passed, row=True, default={}))
    persistence = rb.run("persistence", persistence_decision, report, run, data, passed, row=True)
    witnessed = commit_pilot.witnessed(observations)
    for key in sorted(verified.keys() - witnessed, key=str):
        rb.failures[f"row {key}"] = "decided but never observed"
        del verified[key]
    pilot = commit_pilot.render(observations, verified=verified, persistence=persistence)
    body = rb.run("report text", report_text, run, data, passed, details, held, budget, writeback,
                  ranges, pilot, needs=(), row=True)
    unverified = sorted(set(commit_pilot.SERVER) - set(verified), key=str)
    lines = [recording_label(data), "",
             f"COMMIT server behaviors verified · {len(verified)}/{len(commit_pilot.SERVER)}", ""]
    spec = (report.parent / "rfc8881.txt").read_text()
    pynfs = rowev.pynfs_outcomes(data["upstream"]) if rb.state.get("upstream") == "ok" else None
    legacy = {str(key): "observed" for key in witnessed} | {str(key): "verified" for key in verified}
    for family in rowev.tables():
        text = rb.run("rows " + family, row_evidence, directory, data["files"]["server"], family, spec, pynfs,
                      legacy if family == "commit" else None,
                      covers=("rows_" + family,), needs=("rows_" + family,))
        if text:
            lines += [text, ""]
    if unverified:
        lines += ["Unverified COMMIT rows · " + ", ".join(map(str, unverified)), ""]
    lines += [f"- {label} · {reason}" for label, reason in sorted(rb.failures.items())]
    lines += ["", body or pilot]
    return True, "\n".join(lines)


def row_evidence(directory, build, family, spec, pynfs, legacy):
    """Re-decode a family's captures against its table and re-run every tamper control."""
    table, got, extra, red = rowev.run_family(directory, build, family, spec, pynfs, True, legacy)
    rejected = [r.row["id"] for r in got.values() if r.state == "rejected"]
    require(not rejected and not extra, f"{family} rows rejected: {rejected} {[rid for _, rid in extra]}")
    text = rowev.report(table, got, extra).splitlines()
    text[0] = "Row evidence · " + text[0]
    return "\n".join(text + [f"  {len(red)} tamper controls red"])


def recording_label(data):
    """Say whether this recording is the full release recording or only part of it."""
    selector = data.get("recording", {}).get("selector")
    if selector is not None:
        return f"partial · only `{selector}` was recorded, every other row is unverified"
    failed = sorted(n for n, s in data.get("steps", {}).items() if s["state"] == "failed")
    skipped = sorted(n for n, s in data.get("steps", {}).items() if s["state"] == "skipped")
    if failed or skipped:
        return f"partial · steps failed {failed or 'none'} · steps skipped {skipped or 'none'}"
    return "partial"


def report_text(run, data, passed, details, held, budget, writeback, ranges, pilot):
    files, tests, proof = data["files"], data["tests"], data["verus"]
    properties = {key.split(" ", 1)[1]: status for key, status in tests.items()
                  if key.startswith("glidenfs::properties ")}
    lines = [
        "## Exact build evidence · " + recording_label(data), "", held, "",
        f"Server `{files['server']}` · verifier `{files['verifier']}`",
        f"Source `{data['source']}` · {details}", "",
        f"Rust and live tests · {dict(Counter(tests.values()))}. "
        f"[Nextest JUnit]({run}/tests.xml) covers the ordinary Rust tests.",
        f"Hegel · {dict(Counter(properties.values()))}. [Engine lock]({run}/hegel/Cargo.lock).",
        *(f"- {status} · `{name}`" for name, status in properties.items() if status != "PASS"), "",
        "Release checks · " + ", ".join(f"[{key}]({run}/{key}.log)" for key in data["profiles"]) + ".",
        f"Stateright · replay {tests[REPLAY]}, two restarts {tests[RECOVERY]}, "
        f"COMMIT batches {tests[BATCHES]} (174 terminal histories).",
        f"Verus {VERUS} · {proof['summary']['verified']} verified, zero errors in "
        f"glidenfs-kernels. [Source proofs]({run}/proof.json) cover the listed functions.",
        "",
        f"§9.7 · regenerated table, finite test {tests[SHARE]}, "
        f"[paired wire test]({run}/live_ext4_shares) {tests[LIVE + 'shares']}. "
        "Tests are linked to the source rows below. A proof covers only the named contract.", "",
        "| RFC 8881 §9.7 byte | Tests passed | Verus coverage |",
        "|---|---|---|",
        *[f"| {offset} | {', '.join('matrix' if t == SHARE else 'wire' for t in row['tests'])} "
          f"| {', '.join(row['functions']) or 'Caller selection remains unproved'} |"
          for offset, row in data.get("shares", {}).items()], "",
        pilot, "", commit_decisions(run, proof["functions"], passed),
        "#### Evidence and limitations", "", ranges, "", writeback, "",
        f"[Independent pynfs decode]({run}/commit.json) · release and paired ext4, "
        f"two clients per peer. {len(data['commit']['controls']) - 1} individual controls, "
        "34 pair omissions and four duplicate GETFH controls rejected.", "",
        "Six ordered pairs of distinct handles exercised COMMIT before and after RESTOREFH. "
        "Directory targets returned ISDIR at COMMIT. File successes returned the WRITE "
        "verifier and the expected GETFH values. These replies cannot identify the inode synced.", "",
        "Reconnect · the driver closed before reading the reply. A separate session "
        "observed the following RENAME before the retry. The retry on a new connection "
        "returned the original WRITE verifier, current handle and matching directory change. "
        "The wire evidence cannot count storage syncs.", "",
        *[f"- {name} · SEQUENCE flags on reconnect {flag}"
          for name, flag in sorted(data["commit"]["reconnect"].items())], "",
        budget, "",
        "COMMIT reply sizes · the loopback and writeback checks passed. "
        "The loopback property checks the success and error arms at the negotiated "
        "limits and tests replay after changing the READ data. The writeback test requires "
        "a pending witness after rejection and none after exact fit. Neither counts sync calls.", "",
        "WRITE · Table 20, zero-length metadata and permit fallback tests passed. "
        "Observed committed levels in request order UNSTABLE, DATA_SYNC, FILE_SYNC. "
        "Each one-byte write was read back. These levels alone do not establish durability.", "",
        "| Capture | Empty | One byte |", "|---|---|---|",
        *[f"| {name} | {levels[:3]} | {levels[3:]} |"
          for name, levels in sorted(data["commit"]["levels"].items())], "",
        "WRITE · stable_how4 values 3 and 0xffffffff produced BADXDR on each peer. "
        "No GETFH result followed. File bytes and the sampled attributes were unchanged.", "",
        "Each peer returned SYMLINK on the link and WRONG_TYPE on the FIFO and socket. "
        "Both stopped before GETFH. Both returned BADXDR at 0, 4 and 8 argument bytes. "
        "They accepted MAXFILEOFF with counts 1 and 0 and offset zero with maximum count. "
        "The all-ones offset and count are an additional robustness observation.", "",
        "Access · paired ext4, two sessions with UID 1000. The independent reader checked "
        "GETATTR against ten guest stat observations per peer. Both denied the non-owner. "
        "Linux permitted the owner at 0400 and GlideNFS denied access. Replays retained the "
        "original responses. Fresh calls after restoration succeeded. The Rust driver "
        "orders the changes between streams.", "",
        f"COMMIT access denial preserved the error cursor {tests[REVOKED]}. "
        f"Clean sync failure {tests[CLEAN_SYNC]}. Batch boundary tests {tests[SELECTION]}. "
        "Verus proved commit::select for every supplied target, counter and pending flag. "
        "Snapshot accuracy, lock order and actual sync completion are caller obligations. "
        "The batch model checks one inode and "
        "a follower with up to one overtaking COMMIT. Thread scheduling, crash persistence "
        "and real delayed errors are outside this model.", "",
        f"Storage errors · RFC table check {tests[ERROR_SET]}, first barrier {tests[BARRIER]}. "
        "Verus proved commit::storage_error for all codes and both fence states. The proof "
        "assumes the caller supplies the correct fence state.", "",
        "The wire observations do not establish persistence, cross-stream ordering, "
        "loss handling, proof coverage or complete error behavior.", "",
        f"[Simulated loss]({run}/restart.json) · 23 AUTH_SYS exchanges with GlideNFS on "
        "three starts. The verifiers were distinct and a FILE_SYNC resend survived restart. "
        "The driver reports process death and rollback of the same inode. "
        "This does not prove lifetime uniqueness or power-loss recovery.", "",
        "### Upstream outcomes", "",
        "Only the extended profile ran. The other 152 cases have no result from this run.", "",
        "| Peer | Original outcomes |", "|---|---|"]
    for peer, results in data["upstream"].items():
        label = "GlideNFS" if peer == "second" else "Linux"
        lines.append(f"| [{label}]({run}/{peer}/pynfs.log) | {dict(Counter(results.values()))} |")
    lines.extend(["", "### Reference discrepancies", ""])
    for name, flags in data["commit"]["checks"].items():
        if name.endswith("/linux") and any(f != 1 for f in flags):
            lines.append(f"- [COMMIT {name}]({run}/commit.json) · SEQUENCE flags "
                         f"original/retry {dict(Counter(zip(flags[::2], flags[1::2])))}. "
                         "No negotiated backchannel. See RFC 8881 §§2.10.6.1.1 and 18.46.3.")
    for test, messages in data["references"].items():
        log = test + (".log" if test in data["profiles"] else ".stderr")
        lines.extend(f"- [{test}]({run}/{log}) · {message}" for message in messages)
    return "\n".join(lines)


# What a step needs, from the checks that read its output.
STEP_NEEDS["share_links"] = tuple(sorted(needs_of(share_links) - {"share_links"}))
STEP_NEEDS["links"] = tuple(sorted(needs_of(commit_links) - {"links"}))
# The COMMIT family is whatever the COMMIT readback reads.
FAMILIES = {"commit": needs_of(build_summary, commit_pilot.observations) | {"links"}}
FAMILIES.update({name: FAMILIES.get(name, set(ALWAYS)) | steps_module.close({"rows_" + name}, STEP_NEEDS)
                 for name in rowev.tables()})
