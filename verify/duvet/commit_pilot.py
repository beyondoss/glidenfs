"""COMMIT worklist. Only the evidence readers can supply observations."""
from collections import Counter

from commit_wire import require


# Several paragraphs restate the same behavior. Keep every offset. A
# client duty in a mixed paragraph cannot become an implementation link.
SERVER = {
    "args": ((1123092,), "Consume offset4 and count4 on the current file",
             "Check every partial field and distinguish failure at RPC decode."),
    "success": ((1123244, 1124102, 1126457), "Return exactly one verifier on success",
                "Exercise the response boundaries with the paired client."),
    "error": ((1123314, 1126457), "Return status alone on error",
              "Check each reachable error arm against the tables below."),
    "stop": ((1123314,), "Stop the compound at a failed COMMIT (§16.2.3)",
             "Account for operations rejected before reaching COMMIT."),
    "unstable": ((1123474,), "Cover outstanding writes returned as UNSTABLE4 on the current file",
                 "Check the selected inode with two dirty files and distinct clients."),
    "start": ((1123785,), "Start at byte zero when offset is zero",
              "Check a shorter prefix with concurrent writes to the same file."),
    "range": ((1123785, 1125539, 1125762, 1126457), "Flush the requested nonzero extent",
              "Vary the alignment and the relation of the range to EOF."),
    "eof": ((1123785, 1125762), "Count zero covers offset through EOF",
            "Cover an extension concurrent with COMMIT."),
    "whole": ((1125762, 1126457), "Flush the whole file for (0, 0)",
              "Cut after a sync covering several disjoint dirty extents."),
    "continuous": ((1124102,), "Keep one verifier within a server instance absent possible loss",
                   "Check verifier scope across files and exports for one server identity."),
    "restart": ((1124102,), "Change verifier on a restart that can lose data",
                "Check uniqueness across server instances beyond three observed starts."),
    "loss": ((1124102,), "Change verifier on every non-restart event that may lose uncommitted data",
             "Check verifier rotation on return to service. Refusal alone cannot show rotation."),
    "handle": ((1124770,), "Preserve the current handle on success",
               "Confirm storage target selection independently of GETFH."),
    "dirty": ((1124853,), "Synchronize modified data before success",
              "Bound the interval from reply to cut and cover other loss points."),
    "metadata": ((1124853, 1125762, 1126457), "Synchronize associated metadata before success",
                 "Check link count and other metadata changes at recovery."),
    "clean": ((1124853, 1125762), "Succeed when nothing is dirty and no error occurred",
              "Observe a completed background sync before COMMIT independently."),
    "delayed": ((1124853,), "Report an unexpected delayed writeback error",
                "Exercise GlideFS device failure separately from guest ext4 failure."),
}

CLIENT = {
    1124102: "Compare WRITE and COMMIT verifiers. The client owns the outstanding buffers.",
    1125539: "Choose a range for buffer reclamation. The client controls eviction.",
    1126457: "Choose when to flush on reuse or close. The server cannot release client buffers.",
    1127384: "Retain buffers until COMMIT succeeds with the expected verifier or WRITE returns DATA_SYNC4 or FILE_SYNC4.",
    1127898: "Resend all uncommitted buffers on WRITE or COMMIT mismatch. Use FILE_SYNC4 for a single buffer or repeated mismatches.",
    1128863: "Apply retention and resend to both buffer and page caches. These reside in the client.",
}


def check_sources(offsets):
    # Reviewed number of independent dispositions at each source block.
    # The source inventory also pins the full ranges, level and RFC text.
    expected = {1123092: 1, 1123244: 1, 1123314: 2, 1123474: 1, 1123785: 3,
                1124102: 5, 1124770: 1, 1124853: 4, 1125539: 2, 1125762: 5,
                1126457: 6, 1127384: 1, 1127898: 1, 1128863: 1}
    actual = Counter(offset for sources, _, _ in SERVER.values() for offset in sources)
    actual.update(CLIENT.keys())
    require(sorted(offsets) == sorted(expected) and actual == expected, "changed COMMIT dispositions")


def counts(statuses, access, candidate):
    expected = {0: 21, 21: 6, 10020: 1, 10029: 1, 10036: 3, 10083: 2}
    if access:
        expected = {0: 5, 13: 7} if candidate else {0: 10, 13: 2}
    observed = Counter(statuses[::2])
    require(all(type(n) is int for n in statuses) and statuses[::2] == statuses[1::2]
            and observed == expected, "incomplete COMMIT status pairs")
    return observed


ERRORS = {
    ("NFS4ERR_ACCESS", 13): (
        "COMMIT cannot reopen the current file for writing under the effective identity.",
        "Reconnect across revocation and compare cached and fresh calls under distinct principals."),
    ("NFS4ERR_BADXDR", 10036): (
        "COMMIT cannot decode a truncated offset or count. An RPC pre-parser may reject it earlier.",
        "Truncate inside each field and distinguish RPC rejection from a COMMIT error with an empty arm."),
    ("NFS4ERR_DEADSESSION", 10078): (
        "Only a dead persistent session can fail at COMMIT as the first unprocessed operation on replay.",
        "Restart after persisting the prefix. Check COMMIT on replay and SEQUENCE on a new call."),
    ("NFS4ERR_DELAY", 10008): (
        "Transient resource exhaustion prevents COMMIT from reopening the file.",
        "Exhaust descriptors, restore capacity and retry on a new sequence or slot. Reuse both if SEQUENCE returns DELAY."),
    ("NFS4ERR_FHEXPIRED", 10014): (
        "A volatile handle expires while its object survives. PUTFH may fail before COMMIT.",
        "With FH4_VOLATILE_ANY, restart and identify the failing operation. Reacquire the surviving file."),
    ("NFS4ERR_IO", 5): (
        "COMMIT encounters a writeback error or a failed export barrier.",
        "Race a second COMMIT with a failing sync and check that the export stays fenced after recovery of the device."),
    ("NFS4ERR_ISDIR", 21): (
        "COMMIT targets a directory, including the pseudo-root.",
        "Select a directory by LOOKUP, then require COMMIT to fail before a trailing GETFH."),
    ("NFS4ERR_MOVED", 10019): (
        "COMMIT targets a filesystem absent or inaccessible at this server address.",
        "If COMMIT returns MOVED, retrieve fs_locations from the source. Distinguish any earlier PUTFH failure."),
    ("NFS4ERR_NOFILEHANDLE", 10020): (
        "COMMIT has no current filehandle after SEQUENCE or a handle-clearing operation.",
        "Follow successful SECINFO with COMMIT and GETFH. Require the error at COMMIT and no GETFH result."),
    ("NFS4ERR_OP_NOT_IN_SESSION", 10071): (
        "COMMIT is first in the COMPOUND without SEQUENCE.",
        "Check the same precedence for a single-operation COMPOUND."),
    ("NFS4ERR_REP_TOO_BIG", 10066): (
        "The reply exceeds the response limit. SEQUENCE or a later operation such as COMMIT may fail.",
        "Exceed the limit at COMMIT by one XDR word and trace whether the rejected call issued a sync."),
    ("NFS4ERR_REP_TOO_BIG_TO_CACHE", 10067): (
        "With cachethis true, COMMIT exceeds the cache limit while the full response limit permits success.",
        "Trace syncs on rejection and verify replay of the successful prefix and COMMIT error after reconnect."),
    ("NFS4ERR_REQ_TOO_BIG", 10065): (
        "GlideNFS rejects an oversized COMPOUND at SEQUENCE before COMMIT.",
        "Cross the request limit and check the slot stays unchanged at SEQUENCE or advances on later rejection."),
    ("NFS4ERR_RETRY_UNCACHED_REP", 10068): (
        "On an uncached retry, operation two fails. This is COMMIT only if it immediately follows SEQUENCE.",
        "Clear cachethis, disconnect before reading NOFILEHANDLE and retry. Allow a cached original reply."),
    ("NFS4ERR_SERVERFAULT", 10006): (
        "Before fencing, COMMIT maps unrecognized storage statuses other than PERM to SERVERFAULT.",
        "Inject an unmapped status at reopen and check a fresh COMMIT after clearing the fault."),
    ("NFS4ERR_STALE", 70): (
        "The server knows the object was removed. PUTFH may reject the stale handle before COMMIT.",
        "Remove the object after successful handle selection and record whether COMMIT detects removal."),
    ("NFS4ERR_SYMLINK", 10029): (
        "COMMIT targets a symbolic link.",
        "Restore a saved symlink handle before COMMIT and check SYMLINK takes precedence over WRONG_TYPE."),
    ("NFS4ERR_TOO_MANY_OPS", 10070): (
        "GlideNFS rejects a COMPOUND above the negotiated operation count at SEQUENCE before COMMIT.",
        "Include COMMIT at the maximum and one operation above it. Check slot reuse after rejection."),
    ("NFS4ERR_WRONG_TYPE", 10083): (
        "COMMIT targets a nonregular object such as a FIFO or socket with no more specific type error.",
        "Restore a FIFO or socket handle and require COMMIT to fail without executing a trailing GETFH."),
}


def wire_observations(report):
    statuses = report["statuses"]
    require(statuses.keys() == report["checks"].keys(), "changed COMMIT profile roster")
    seen = {}
    for peer in ("candidate", "linux"):
        common = counts(statuses[f"conformance/{peer}"], False, peer == "candidate")
        other = counts(statuses[f"live_ext4_operations-capture/{peer}"], False, peer == "candidate")
        access = counts(statuses[f"live_ext4_commit_access-capture/{peer}"], True, peer == "candidate")
        seen[peer] = common + other + access
    ok = seen["candidate"][0], seen["linux"][0]
    facts = {
        "args": "Both peers consumed offset and count before GETFH, including (37, 601).",
        "success": f"{ok[0]} GlideNFS and {ok[1]} Linux success pairs decoded with an eight-byte verifier.",
        "error": "No error payload on the decoded COMMIT failures.",
        "stop": "No trailing GETFH result on handle, type and access failures.",
        "continuous": "WRITE verifier matched on the same file, another file and retries.",
        "handle": "GETFH matched for four successful handle pairs per pass. The other two returned ISDIR.",
        "clean": "Both peers succeeded on item. The decoded COMMIT windows contain no WRITE to it.",
    }
    require(report["first"] == {f"{profile}/{peer}": 10071
                                for profile in ("conformance", "live_ext4_operations-capture")
                                for peer in ("linux", "candidate")}, "missing first COMMIT results")
    facts[10071] = "Both peers rejected first-position COMMIT before GETFH in both profiles."
    for _, code in ERRORS:
        left, right = seen["candidate"][code], seen["linux"][code]
        if left or right:
            facts[code] = f"Same-connection pairs · GlideNFS {left}, Linux {right}."
    facts[10078] = "No persistent session requested or granted. DEADSESSION is outside these sessions."
    facts["pnfs"] = "GlideNFS advertised USE_NON_PNFS and Linux USE_PNFS_MDS. No layout used."
    return facts


def overwrite_timestamp(trial):
    record = trial.get("time_modify", {})
    values = [record.get(key) for key in ("before", "after", "recovered")]
    return (record.get("fileid") == trial.get("inode") and bool(trial.get("inode"))
            and all(isinstance(t, list) and len(t) == 2 and all(type(n) is int for n in t)
                    and 0 <= t[1] < 10**9 for t in values)
            and values[0] != values[1] == values[2])


def recovery_observations(trials):
    if trials is None:
        return {}
    cuts = {"InteriorCommit": (524325, 4096), "RangeCommit": (1048613, 4096),
            "EofCommit": (1048613, 0), "BlockedCommit": (0, 0),
            "PrefixCommit": (0, 4133), "SuffixCommit": (1040421, 0)}
    require(set(trials) == {peer + "-" + cut for peer in ("linux", "candidate") for cut in cuts},
            "incomplete COMMIT recovery roster")
    for cut, bounds in cuts.items():
        for peer in ("candidate", "linux"):
            trial = trials[f"{peer}-{cut}"]
            require((trial["offset"], trial["count"]) == bounds and trial["data_attributes"] == {
                "mode": "100644", "uid": 1000, "gid": 1000,
                "size": 1048576 if cut in ("InteriorCommit", "PrefixCommit", "SuffixCommit") else 1052709,
            }, "missing recovered COMMIT attributes or wrong range")
            if cut in ("PrefixCommit", "SuffixCommit"):
                require(overwrite_timestamp(trial), "incomplete COMMIT time_modify evidence")
    return {
        "start": "Both peers recovered 4133 bytes starting at zero across the WRITE boundary.",
        "unstable": "Both peers recovered a slice across two UNSTABLE writes by one writer.",
        "range": "Both recovered 4096 bytes at offset 524325 and a separate extending write.",
        "eof": "With count zero both recovered the 4096-byte extension at 1048613 and, separately, "
               "the last 8155 bytes of an existing file starting at 1040421.",
        "whole": "Both recovered the extension after a blocked whole-file sync and reconnect retry.",
        "dirty": "File bytes checked after journal replay. Cache disk and MinIO survived.",
        "metadata": "Mode 100644, UID/GID 1000/1000. Size grew to 1052709 in three cuts per peer "
                    "and stayed 1048576 for three overwrites. For prefix and suffix each recovered inode "
                    "matched the changed time_modify down to nanoseconds.",
    }


def observations(data, trials):
    """Called only after re-reading the profile, proofs, tests and captures."""
    run = data["run"]

    def link(path, text):
        return f"[{text}]({run}/{path})"

    facts = {k: link("commit.json", v) for k, v in wire_observations(data["commit"]).items()}
    for key, value in recovery_observations(trials).items():
        facts[key] = link("ranges.json", value)
    result = data["writeback"]
    for close in ("true", "false"):
        row = result["trials"]["candidate-close-" + close]
        require(row["outcomes"] == ["Error(5)", "Error(5)"]
                and len(set(row["guest"]["healthy_sha256"])) == 2,
                "missing writeback or neighbor observation")
    linux = result["verdicts"]["linux"]
    ref = ("FAILED · Linux returned success with the original verifier after observed loss."
           if linux == "FAILED" else "Linux returned IO or a changed verifier.")
    facts[5] = facts["delayed"] = link("writeback.json",
        "GlideNFS returned IO on four fresh calls and their retries. " + ref)
    facts["loss"] = link("writeback.json", "GlideNFS refused the subsequent stable WRITE. " + ref)
    facts["neighbor"] = link("writeback.json",
        "Same PID, two devices. The other export committed and read back 4096 bytes.")
    facts["restart"] = link("restart.json", "Three distinct GlideNFS verifiers under simulated loss.")
    for code in (10066, 10067):
        facts[code] = link("tests.xml", "commit::reply_budget passed in loopback. No storage trace.")
    return facts


def render(facts=None):
    facts = facts or {}

    def observed(key):
        return facts.get(key, "Open · no observation")

    lines = [
        "### COMMIT pilot · open", "",
        "RFC 8881 §18.3 uses corrected byte offsets. Each observation covers the stated case only. "
        "Every server row still needs the listed check and independent review. "
        "The [server path](../../crates/glidenfs/src/volume/writeback.rs) delegates batch selection "
        "and storage status mapping to [the kernel functions](../../crates/kernels/src/commit.rs). "
        "The [compound encoder](../../crates/glidenfs/src/nfs.rs) handles operation errors.", "",
        "| RFC byte | Server behavior | Rechecked observation | Remaining check |",
        "| --- | --- | --- | --- |",
    ]
    for key, (sources, behavior, remaining) in SERVER.items():
        offsets = ", ".join(map(str, sources))
        lines.append(f"| {offsets} | {behavior} | {observed(key)} | {remaining} |")
    lines += ["", "**Neighboring export** · " + observed("neighbor") +
              " This isolation check is separate from §18.3.", "",
              "#### Client responsibilities", "",
              "These decisions belong to the client. Server observations cannot establish them.", ""]
    for offset, reason in CLIENT.items():
        detail = " " + facts["mounted"] if offset == 1126457 and "mounted" in facts else ""
        lines.append(f"- Byte {offset} · {reason}{detail}")
    if "resend" in facts:
        lines += ["", "**Client observations · 1124102, 1127384, 1127898**", "",
                  facts["resend"], "",
                  "The resends show the bytes were available. Buffer eviction, cache internals, "
                  "single-buffer recovery and repeated mismatches remain unobserved."]
    lines += ["", "#### COMMIT errors · Tables 12 and 14", "",
              "An allowed status needs a matching condition. An earlier failure at SEQUENCE or PUTFH "
              "does not count as a COMMIT result. Counts exclude reconnect and storage trials.", "",
              "| Status | Code | Condition | Rechecked observation | Remaining check |",
              "| --- | --- | --- | --- | --- |"]
    for (name, code), (condition, remaining) in sorted(ERRORS.items()):
        lines.append(f"| {name} | {code} | {condition} | {observed(code)} | {remaining} |")
    lines += ["", "**File layouts (§§12.5.7 and 13.7)** · " + observed("pnfs") +
              " Layout routing and coordinated verifier changes remain conditional.", "",
              "Related WRITE, replay, negotiated features, client observations, proof boundaries "
              "and outstanding discrepancies remain under [protocol review](../../verify/protocol.md#commit-obligations)."]
    return "\n".join(lines)
