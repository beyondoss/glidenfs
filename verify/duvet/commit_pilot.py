"""COMMIT worklist. Only the evidence readers can supply observations."""
from collections import Counter
import re

from commit_wire import require
import commit_errors


# Several paragraphs restate the same behavior. Keep every offset. A
# client duty in a mixed paragraph cannot become an implementation link.
SERVER = {
    "args": ((1123092,), "Consume offset4 and count4 on the current file",
             "Check byte consumption and the pending write across partial and complete inputs."),
    "success": ((1123244, 1123314, 1124102, 1126457), "Return exactly one verifier on success",
                "Check the fixed verifier width and dispatch path against exact fits and following errors."),
    "error": ((1123314, 1126457), "Return status alone on error",
              "Check each reachable error arm against the tables below."),
    "continue": ((1080503,), "Execute the next operation after a successful COMMIT",
                 "Check dispatch and the CLOSE retirement and RENAME observations."),
    "stop": ((1080660,), "Stop the compound at a failed COMMIT",
             "Compare a different trailing mutation and check the observed order."),
    "status": ((1082079,), "Return the last executed operation's status for a nonempty result array",
               "Check header status and count across completion, reply limits and slot failure."),
    "stateid": ((1086830,), "Leave the current stateid unchanged across COMMIT",
                "Check current and saved stateids across RESTOREFH and check the dispatch path."),
    "storage": ((26898,), "Recover committed data after cascading power losses, OS failures "
                "and hardware failures outside the storage medium",
                "Test repeated failures including during recovery. One VM cut covers only one loss point."),
    "unstable": ((1123474,), "Cover outstanding writes returned as UNSTABLE4 on the current file",
                 "Trace sync on the selected inode with two dirty files and distinct clients."),
    "start": ((1123785,), "Start at byte zero when offset is zero",
              "Check a shorter prefix with concurrent writes to the same file."),
    "range": ((1123785, 1125539, 1125762, 1126457), "Flush the requested nonzero extent",
              "Vary the alignment and the relation of the range to EOF."),
    "eof": ((1123785, 1125762), "Count zero covers offset through EOF",
            "Cover an extension concurrent with COMMIT."),
    "whole": ((1125762, 1126457), "Flush the whole file for (0, 0)",
              "Cut after a sync covering several disjoint dirty extents."),
    "continuous": ((1270984,), "Keep one verifier throughout a server instance",
                   "Check the volume lifetime and verify continuity across a transport change."),
    "unique": ((1270984,), "Use a unique verifier for each server instance",
               "Check reuse beyond three starts, including restarts without loss."),
    "restart": ((1124102, 1268772), "Change verifier on a restart that can lose data",
                "Check verifier turnover on the persistent GlideFS path."),
    "loss": ((1124102, 1268772), "Change verifier on every non-restart event that may lose uncommitted data",
             "Check verifier rotation on return to service. Refusal alone cannot show rotation."),
    "handle": ((1124770,), "Preserve the current handle on success",
               "Check the saved and current handles on every original and duplicate across both profiles."),
    "dirty": ((1124853,), "Synchronize modified data before success",
              "Bound the interval from reply to cut and cover other loss points."),
    "metadata": ((1124853, 1125762, 1126457), "Synchronize associated metadata before success",
                 "Check link count and other metadata changes at recovery."),
    "clean": ((1124853, 1125762), "Succeed when nothing is dirty and no error occurred",
              "Observe a completed background sync before COMMIT independently."),
    "clean_loss": ((1125762,), "Do not treat an empty flush after server failure as an error",
                   "Compare Linux after the same remount and test loss on the persistent GlideFS path."),
    "delayed": ((1124853,), "Report an unexpected delayed writeback error",
                "Exercise GlideFS device failure separately from guest ext4 failure."),
    "request_size": ((1332961,), "Count XDR bytes including RPC headers, credentials and verifiers, excluding transport framing",
                     "Vary RPC header lengths and fragment boundaries."),
    "request_over": ((148048, 1333403), "Return REQ_TOO_BIG above the granted request size",
                     "Exercise simultaneous operation count and size overflow."),
    "operations": ((1335957,), "Return TOO_MANY_OPS above the granted operation count",
                   "Repeat after reconnect. This paragraph does not choose a stopping point."),
    "request_place": ((148144,), "REQ_TOO_BIG may stop at SEQUENCE or later",
                      "Check prefix effects separately. A SEQUENCE rejection executes no operations."),
    "crossing": ((148621,), "REQ_TOO_BIG SHOULD identify the operation crossing the limit",
                 "[Session::begin](../../crates/glidenfs/src/session.rs) sees the full length before slot admission. "
                 "Rejecting there avoids executing WRITE. Check effects under other prefix operations."),
    "slot_id": ((134656,), "Preserve the slot sequence ID on a SEQUENCE error",
                "Check pending requests and wraparound in addition to admission errors."),
    "slot_cache": ((134756,), "Preserve the previous reply cache entry on a SEQUENCE error",
                   "Retry across a transport change and distinguish a stored reply from re-execution."),
    "advance": ((135724,), "Advance the slot ID once for each new successful SEQUENCE",
                "Exercise a later failure with an observable prefix effect."),
    "cache_independent": ((135621,), "Process the slot regardless of cachethis",
                          "Cross both cache modes with retries and wraparound."),
    "response_size": ((147679, 1333677, 1334446), "Use the negotiated fore-channel reply and cache sizes including RPC headers",
                      "Exercise variable reply verifier sizes. The fixture uses TCP and AUTH_SYS."),
    "response_over": ((148720, 1334208), "Return REP_TOO_BIG for reply overflow without caching",
                      "Treat simultaneous cached and full reply overflow separately."),
    "response_place": ((148815,), "REP_TOO_BIG may stop at SEQUENCE or later",
                       "Check each stopping point against its visible prefix and sync count."),
    "sequence_exception": ((149044,), "A SEQUENCE REP_TOO_BIG reply may itself exceed the grant",
                           "Compare the [dispatcher test](../../crates/glidenfs/src/nfs/tests.rs) with Linux over TCP."),
    "cache_success": ((149196,), "Cache successful replies when cachethis is true",
                      "Repeat after reconnect with changed READ data to distinguish recomputation."),
    "cache_over": ((149379, 1335400), "Return REP_TOO_BIG_TO_CACHE for cached overflow with cachethis true",
                   "Check additional grants. The text gives no explicit tie precedence."),
    "cache_error": ((149538,), "Cache the prefix and a later error when cachethis is true",
                    "Retry after reconnect and compare the prefix and error result."),
}

CLIENT = {
    1124102: "Compare WRITE and COMMIT verifiers. The client owns the outstanding buffers.",
    1125539: "Choose a range for buffer reclamation. The client controls eviction.",
    1126457: "Choose when to flush on reuse or close. The server cannot release client buffers.",
    1127384: "Retain buffers until COMMIT succeeds with the expected verifier or WRITE returns DATA_SYNC4 or FILE_SYNC4.",
    1127898: "Resend all uncommitted buffers on WRITE or COMMIT mismatch. Use FILE_SYNC4 for a single buffer or repeated mismatches.",
    1128863: "Apply retention and resend to both buffer and page caches. These reside in the client.",
    1271128: "On verifier change, assume all old-verifier UNSTABLE4 data was lost and recover it.",
}


# Corrected byte ranges [start, end) outside §18.3. Retain both the
# general rule and its restatement in each channel field definition.
RELATED = {
    26898: ("1.7", 27330),
    57805: ("2.4", 57950),
    134656: ("2.10.6.1.2", 134754),
    134756: ("2.10.6.1.2", 134884),
    135621: ("2.10.6.1.3", 135722),
    135724: ("2.10.6.1.3", 135838),
    147679: ("2.10.6.4", 148043),
    148048: ("2.10.6.4", 148142),
    148144: ("2.10.6.4", 148619),
    148621: ("2.10.6.4", 148715),
    148720: ("2.10.6.4", 148813),
    148815: ("2.10.6.4", 149042),
    149044: ("2.10.6.4", 149191),
    149196: ("2.10.6.4", 149377),
    149379: ("2.10.6.4", 149534),
    149538: ("2.10.6.4", 149778),
    153455: ("2.10.6.5", 153823),
    153861: ("2.10.6.5", 153989),
    942817: ("15.1.11.5", 943043),
    1080503: ("16.2.3", 1080658),
    1080660: ("16.2.3", 1080819),
    1082079: ("16.2.3", 1082244),
    1086830: ("16.2.3.1.2", 1086947),
    # The first clause forbids discarding unstable data without changing writeverf.
    1268772: ("18.32.3", 1269001),
    1270984: ("18.32.3", 1271126),
    1271128: ("18.32.3", 1271326),
    1330013: ("18.36.3", 1330174),
    1332961: ("18.36.3", 1333173),
    1333403: ("18.36.3", 1333580),
    1333677: ("18.36.3", 1333885),
    1334208: ("18.36.3", 1334438),
    1334446: ("18.36.3", 1334606),
    1335400: ("18.36.3", 1335663),
    1335957: ("18.36.3", 1336150),
    1431700: ("18.46.4", 1432070),
    1432538: ("18.46.4", 1432829),
}


COMPOUND = (1080503, 1080660, 1082079)
CURRENT_STATEID = 1086830
LOSS_PROSE = 1268772
PERSIST_PROSE = (57805, 942817, 1431700, 1432538)
PERSIST_SOURCES = (*PERSIST_PROSE, 153455, 153861, 1330013)
CHANNEL_PROSE = (135621, 147679, 148048, 148720, 1332961, 1333403, 1333677, 1334208, 1335400)


def check_related(locate, extracted):
    # 1334446 starts an extraction containing a later MUST. Its size
    # definition is prose. The level belongs to the extraction only.
    levels = dict.fromkeys((134656, 134756, 135724, 149196, 149379, 149538,
                            1270984, 1271128, 1334446, 1335957, 153455, 1330013), "MUST")
    levels.update(dict.fromkeys((*COMPOUND, CURRENT_STATEID, LOSS_PROSE, *CHANNEL_PROSE, *PERSIST_PROSE), "AUTO"))
    levels.update({153861: "MAY", 148144: "MAY", 148621: "SHOULD", 148815: "MAY", 149044: "MAY"})
    require({start: extracted[start] for start in RELATED if start in extracted} == levels
            and all(locate("rfc8881.txt", start, end) == "section-" + section
                    for start, (section, end) in RELATED.items()), "changed related COMMIT sources")


def check_sources(offsets):
    # Reviewed number of independent dispositions at each source block.
    # The source inventory also pins the full ranges, level and RFC text.
    expected = {1123092: 1, 1123244: 1, 1123314: 2, 1123474: 1, 1123785: 3,
                1124102: 4, 1124770: 1, 1124853: 4, 1125539: 2, 1125762: 6,
                1126457: 6, 1127384: 1, 1127898: 1, 1128863: 1}
    actual = Counter(offset for sources, _, _ in SERVER.values() for offset in sources)
    actual.update(CLIENT.keys())
    actual.update(PERSIST_SOURCES)
    related = dict.fromkeys(RELATED, 1)
    related[1268772] = related[1270984] = 2
    require(sorted(offsets) == sorted(expected) and actual == (expected | related), "changed COMMIT dispositions")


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
        "Check the error arm, the RPC boundary and slot behavior for each partial length."),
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
        "Check the same outcomes under a delayed GlideFS device error. Mounted ext4 and a mapper error cover a different failure path."),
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
        "Check dispatch precedence before filehandle checks for both request lengths."),
    ("NFS4ERR_REP_TOO_BIG", 10066): (
        "The reply exceeds the response limit. SEQUENCE or a later operation such as COMMIT may fail.",
        "Check early rejection and the sync trace separately from later GETFH or SETATTR failures."),
    ("NFS4ERR_REP_TOO_BIG_TO_CACHE", 10067): (
        "With cachethis true, COMMIT exceeds the cache limit while the full response limit permits success.",
        "Trace syncs on rejection and verify replay of the successful prefix and COMMIT error after reconnect."),
    ("NFS4ERR_REQ_TOO_BIG", 10065): (
        "GlideNFS rejects an oversized COMPOUND at SEQUENCE before COMMIT.",
        "Explain early rejection against the crossing-operation SHOULD in §2.10.6.4."),
    ("NFS4ERR_RETRY_UNCACHED_REP", 10068): (
        "On an uncached retry, operation two fails. This is COMMIT only if it immediately follows SEQUENCE.",
        "Exercise slot reuse and another transport loss after the uncached retry."),
    ("NFS4ERR_SERVERFAULT", 10006): (
        "Before fencing, COMMIT maps unrecognized storage statuses other than PERM to SERVERFAULT.",
        "Inject an unmapped status at reopen and check a fresh COMMIT after clearing the fault."),
    ("NFS4ERR_STALE", 70): (
        "The server knows the object was removed. PUTFH may reject the stale handle before COMMIT.",
        "Check whether the saved reference can become stale during COMMIT. Distinguish earlier and later errors."),
    ("NFS4ERR_SYMLINK", 10029): (
        "COMMIT targets a symbolic link.",
        "Restore a saved symlink handle before COMMIT and check SYMLINK takes precedence over WRONG_TYPE."),
    ("NFS4ERR_TOO_MANY_OPS", 10070): (
        "GlideNFS rejects a COMPOUND above the negotiated operation count at SEQUENCE before COMMIT.",
        "Check precedence when the request exceeds both input limits and replay after reconnect."),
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
        "continuous": "Both sessions used the same advertised server identity. The writer’s data WRITE "
                      "verifier matched COMMIT on data and item, including the observer’s retries.",
        "handle": "Both peers in both profiles matched 21 GETFH originals and 21 duplicates each, "
                  "including eight successes with saved handles. Four also checked the saved value after restore.",
        "clean": "Both peers succeeded on item. The decoded COMMIT windows contain no WRITE to it.",
    }
    require(report["first"] == {f"{profile}/{peer}": [10071, 10071]
                                for profile in ("conformance", "live_ext4_operations-capture")
                                for peer in ("linux", "candidate")}, "missing first COMMIT results")
    require(report["later"] == dict.fromkeys(report["first"], [20, 20]), "missing COMMIT LOOKUP results")
    facts["status"] = ("Compound status matched COMMIT failures and, after successful COMMIT and GETFH, "
                       "LOOKUP returned NOTDIR as the last result on both attempts.")
    facts[10071] = "Both peers rejected COMMIT alone and before GETFH without SEQUENCE in both profiles."
    for _, code in ERRORS:
        left, right = seen["candidate"][code], seen["linux"][code]
        if left or right:
            facts[code] = f"Same-connection pairs · GlideNFS {left}, Linux {right}."
    facts["pnfs"] = "GlideNFS advertised USE_NON_PNFS and Linux USE_PNFS_MDS. No layout used."
    return facts


def overwrite_timestamp(trial):
    record = trial.get("time_modify", {})
    values = [record.get(key) for key in ("before", "after", "recovered")]
    return (record.get("fileid") == trial.get("inode") and bool(trial.get("inode"))
            and all(isinstance(t, list) and len(t) == 2 and all(type(n) is int for n in t)
                    and 0 <= t[1] < 10**9 for t in values)
            and values[0] != values[1] == values[2])


def recovered_range(trial, bounds, size):
    observed = (trial.get("offset"), trial.get("count"))
    attrs = trial.get("data_attributes")
    return (all(type(n) is int for n in observed) and observed == bounds
            and attrs == {"mode": "100644", "uid": 1000, "gid": 1000, "size": size}
            and type(attrs["size"]) is int)


WRITER_COUNTS = {"SharedCommit": 16, "SelectedCommit": 2}


def writer_captures(trial, cut):
    count = WRITER_COUNTS[cut]
    if cut == "SelectedCommit":
        ids = (trial.get("inode"), trial.get("item_inode"))
        if not (all(isinstance(i, str) and re.fullmatch(r"[1-9][0-9]*", i) for i in ids) and ids[0] != ids[1]):
            return False
    captures = trial.get("captures")
    if type(trial.get("writers")) is not int or trial["writers"] != count or not isinstance(captures, dict):
        return False
    expected = {"rpc.wire"} | {f"writer-{i}.wire" for i in range(count)}
    wires = {name for name in captures if name.endswith(".wire")}
    return (wires == expected
            and all(isinstance(captures[k], str) and re.fullmatch(r"[a-f0-9]{64}", captures[k]) for k in wires)
            and len({captures[k] for k in wires}) == len(expected))


def linked_metadata(row):
    if not (recovered_range(row, (1048613, 4096), 1052709) and overwrite_timestamp(row)):
        return False
    record = row["time_modify"]
    links = record.get("links")
    times = [record.get(key) for key in ("ctime", "recovered_ctime")]
    return (links == [1, 2, 2] and all(type(n) is int for n in links)
            and all(isinstance(t, list) and len(t) == 2 and all(type(n) is int for n in t)
                    and 0 <= t[1] < 10**9 for t in times) and times[0] == times[1])


def measured_cuts(trials):
    for row in trials.values():
        check, send, end = (row.get(k) for k in (
            "captured_to_validated_ns", "validated_to_cut_request_ns", "captured_to_death_observed_ns"))
        if not (all(type(n) is int and n > 0 for n in (check, send, end)) and check + send < end):
            return False
    return all(trials[peer + "-BlockedCommit"].get("held_peek") == "would_block"
               for peer in ("linux", "candidate"))


def recovery_observations(trials):
    if trials is None:
        return {}
    cuts = {"InteriorCommit": (524325, 4096), "RangeCommit": (1048613, 4096),
            "LinkedCommit": (1048613, 4096), "EofCommit": (1048613, 0), "BlockedCommit": (0, 0),
            "PrefixCommit": (0, 4133), "SuffixCommit": (1040421, 0), **dict.fromkeys(WRITER_COUNTS, (0, 0))}
    require(set(trials) == {peer + "-" + cut for peer in ("linux", "candidate") for cut in cuts},
            "incomplete COMMIT recovery roster")
    require(measured_cuts(trials), "incomplete COMMIT cut timing or pending reply")
    latest = max(row["captured_to_death_observed_ns"] for row in trials.values())
    for cut, bounds in cuts.items():
        for peer in ("candidate", "linux"):
            trial = trials[f"{peer}-{cut}"]
            size = 1052709 if cut in ("RangeCommit", "EofCommit", "BlockedCommit", "LinkedCommit") else 1048576
            require(recovered_range(trial, bounds, size), "missing recovered COMMIT attributes or wrong range")
            if cut == "LinkedCommit":
                require(linked_metadata(trial), "incomplete COMMIT link and time_modify evidence")
            if cut in WRITER_COUNTS:
                require(writer_captures(trial, cut), "incomplete COMMIT writer captures")
            if cut in ("PrefixCommit", "SuffixCommit", *WRITER_COUNTS):
                require(overwrite_timestamp(trial), "incomplete COMMIT time_modify evidence")
            if cut == "PrefixCommit":
                require(trial.get("journal_interrupted") is True, "missing cache journal interruption")
    return {
        "storage": "Both peers recovered the 4133-byte prefix and time_modify after a second cache VM "
                   "loss between ext4 journal recovery and GlideFS startup. Cache disk and MinIO survived.",
        "start": "Both peers recovered 4133 bytes starting at zero across the WRITE boundary.",
        "unstable": "Both peers acknowledged UNSTABLE writes to two files from distinct clients. "
                    "A third client committed data. Each trace showed one sync on data and none on item. "
                    "Both recovered the selected bytes and time_modify. The separate 16-writer cut "
                    "covers outstanding writes from multiple clients on one file.",
        "range": "Both recovered 4096 bytes at offset 524325 and a separate extending write.",
        "eof": "With count zero both recovered the 4096-byte extension at 1048613 and, separately, "
               "the last 8155 bytes of an existing file starting at 1040421.",
        "whole": "Both recovered the extension after a blocked whole-file sync and reconnect retry. "
                 "Both also recovered all 16 writers' blocks and the gaps after an observer's whole-file COMMIT.",
        "dirty": "Both peers had no queued reply at the held sync sample. The retry returned DELAY. "
                 f"After successful COMMIT replies, storage VM death was observed within {latest} ns "
                 "of the final client capture across these trials. Recovered bytes matched. Cache disk and MinIO survived.",
        "metadata": "Mode 100644, UID/GID 1000/1000. Size grew to 1052709 in four cuts per peer "
                    "and stayed 1048576 for five cuts. For prefix, suffix, shared and selected writes each recovered "
                    "inode matched the changed time_modify down to nanoseconds. "
                    "Both names of the extended file retained the same inode, two links, time_modify and time_metadata.",
    }


def request_observations(trials):
    """Only called with decoded, checked exact fits, excesses and retries."""
    names = {53: "SEQUENCE", 22: "PUTFH", 10: "GETFH", 38: "WRITE", 5: "COMMIT"}
    ids, saved, advanced = [], [], []
    facts = {}
    for kind, grant, code in (("operations", "ops", 10070), ("request", "request", 10065)):
        results = []
        for peer, label in (("candidate", "GlideNFS"), ("linux", "Linux")):
            trial = trials[peer]
            row = trial[kind]
            limit = trial["grant"][grant]
            stop = names[row["terminal"]]
            stored, corrected = row["replayed"], row["corrected"]
            early = stop == "SEQUENCE"
            require(stored == row["seq"] - int(early) and corrected == stored + 1, "request slot")
            case = f"{label} {kind}"
            results.append(f"{label} accepted {limit} and rejected {row['value']} at {stop}.")
            if early:
                ids.append(f"{case} accepted the correction at the same sequence {corrected}.")
                saved.append(f"{case} replayed the previous reply {stored}.")
            else:
                advanced.append(f"{case} replayed error {stored} and accepted sequence {corrected}.")
        facts[code] = " ".join(results)
    facts["operations"] = facts[10070]
    facts["request_size"] = facts["request_over"] = facts["request_place"] = facts[10065]
    # The reader checks that a 16-byte COMMIT ends this RPC four bytes
    # beyond the negotiated maximum. No other operation crosses it.
    facts["crossing"] = "The final COMMIT crossed the grant by four bytes. " + facts[10065]
    if ids:
        facts["slot_id"] = " ".join(ids)
        facts["slot_cache"] = " ".join(saved)
    if advanced:
        facts["advance"] = " ".join(advanced)
    return facts


def reply_observations(rows):
    """Count GlideNFS successes and later failures separately on replay."""
    outcomes = Counter()
    stops = Counter()
    for row in rows:
        cache, status = row["cache"], row["status"]
        size = row["bytes"]
        require(row["op"] in (5, 10, 34), "unexpected candidate stopping point")
        require(size <= row["response"] and (not cache or size <= row["cached"]), "reply size")
        require(row["sync"][1] == (0 if cache else None), "reply retry")
        if cache:
            outcomes["error" if status else "success"] += 1
            if status == 10067:
                outcomes["equal" if row["cached"] == row["response"] else "distinct"] += 1
        else:
            outcomes["uncached"] += 1
            if status == 10066:
                stops[{5: "COMMIT", 10: "GETFH", 34: "SETATTR"}[row["op"]]] += 1
    cached = outcomes["success"] + outcomes["error"]
    facts = {"response_size": f"All {len(rows)} GlideNFS replies fit the applicable grants."}
    if stops:
        facts["response_over"] = f"{sum(stops.values())} GlideNFS REP_TOO_BIG results with cachethis false."
        facts["response_place"] = ", ".join(f"{n} at {op}" for op, n in sorted(stops.items())) + " on GlideNFS."
    if outcomes["success"]:
        facts["cache_success"] = f"{outcomes['success']} successful GlideNFS replies repeated without another sync."
    if outcomes["error"]:
        facts["cache_error"] = f"{outcomes['error']} later error replies matched the prefix and error with no retry sync."
    if outcomes["equal"] or outcomes["distinct"]:
        facts["cache_over"] = (f"GlideNFS returned REP_TOO_BIG_TO_CACHE with equal grants in "
                               f"{outcomes['equal']} cases and distinct grants in {outcomes['distinct']}.")
    if cached and outcomes["uncached"]:
        facts["cache_independent"] = (f"GlideNFS accepted the next sequence after {cached} cached and "
                                      f"{outcomes['uncached']} cachethis-false probes.")
        if outcomes["error"]:
            facts["advance"] = f"GlideNFS accepted the next sequence after {len(rows)} probes including later errors."
    return facts


def clean_loss_observation(result):
    verifiers = result.get("verifiers", [])
    require(result.get("exchanges") == 23 and len(verifiers) == len(set(verifiers)) == 3
            and result.get("clean_loss") == dict(commit_xid=14, read_commit_xid=15,
                                                resend_xid=16, verifier=verifiers[1]),
            "missing empty COMMIT after loss")
    return ("GlideNFS after simulated rollback, before resend. Whole-file COMMIT succeeded with a "
            "new verifier. READ returned the baseline and a second COMMIT repeated the verifier.")


def budget_error(trials, code):
    counts = {}
    for peer in ("candidate", "linux"):
        rows = [r for r in trials[peer] if r["status"] == code and r["op"] == 5]
        require((rows or peer == "linux")
                and all(r["sync"] == [0, 0 if r["cache"] else None, 1] for r in rows),
                "missing rejected COMMIT sync observations")
        counts[peer] = len(rows)
    return (f"Rejections at COMMIT · GlideNFS {counts['candidate']}, Linux {counts['linux']}. "
            "No observed sync on rejection or cached retry. Each fresh control synced once.")


def stale_observations(trials):
    """A stale saved handle does not imply STALE at COMMIT."""
    allowed = {(31, 70, "RESTOREFH", None), (5, 70, "COMMIT", 70),
               (10, 70, "GETFH", 0), (10, 0, None, 0)}
    notes, direct = [], []
    for peer, label, expiry in (("candidate", "GlideNFS", 2), ("linux", "Linux", 0)):
        row = trials[peer]
        require((row["terminal"], row["status"], row["stale_at"], row["commit_status"]) in allowed
                and (row["fh_expire_type"], row["putfh"], row["lookup"]) == (expiry, 70, 2),
                "stale saved lifetime evidence")
        if row["commit_status"] == 70:
            direct.append(label)
        notes.append(f"{label} fh_expire_type {expiry} · " +
                     (f"STALE at {row['stale_at']}" if row["stale_at"] else "success through GETFH"))
    facts = {"saved_lifetime": ". ".join(notes) + ". Both peers returned STALE on fresh PUTFH and NOENT on LOOKUP."}
    if direct:
        facts[70] = " and ".join(direct) + " returned STALE at COMMIT after last-link removal."
    return facts


# A reference deviation is resolved only against the RFC text it violates.
# Each entry names the sections and the exact outcomes the reference showed.
DEVIATIONS = {
    "linux_delayed_writeback": {"sections": ("18.3.3", "18.32.3"), "observed": ["SameVerifier"] * 4},
}
DEVIATION = "Reference deviates; RFC decides"


def resolved_deviation(result, name="linux_delayed_writeback", table=None):
    """Text for a resolved reference deviation, or None while it stays open.

    All three must hold on the recorded run: the GlideNFS observation passes
    (IO on every fresh call), the Linux observation is recorded in the same
    run with the table's outcomes, and the table cites both RFC sections.
    A GlideNFS failure is never resolved by this path."""
    entry = (DEVIATIONS if table is None else table).get(name)
    if not entry or result["verdicts"].get("candidate") != "PASS" or result["verdicts"].get("linux") != "FAILED":
        return None
    trials = result["trials"]
    candidate = [o for close in ("false", "true") for o in trials.get("candidate-close-" + close, {}).get("outcomes", [])]
    linux = [o for close in ("false", "true") for o in trials.get("linux-close-" + close, {}).get("outcomes", [])]
    recorded = any(key.startswith("linux_delayed_writeback-capture/") for key in result.get("captures", {}))
    if (candidate != ["Error(5)"] * 4 or not recorded or linux != entry["observed"]
            or tuple(entry.get("sections", ())) != ("18.3.3", "18.32.3")):
        return None
    return f"{DEVIATION} · RFC 8881 §18.3.3 and §18.32.3 require a changed verifier or an error."


def witnessed(facts):
    """The rows with a recorded observation. Context rows and blank text do not count."""
    return {key for key, value in facts.items() if isinstance(value, str) and value.strip()} - {10078}


def observations(data, trials, guard=None):
    """Each section is all-or-nothing: a section that cannot be read again leaves its rows unobserved.

    `guard(label, section, steps)` runs one section against a scratch copy and reports whether it
    held. The default runs it and lets any error through.
    """
    run = data["run"]
    facts = {}

    def link(path, text):
        return f"[{text}]({run}/{path})"

    def plain(label, section, steps):
        return section()

    guard = guard or plain

    def section(label, steps):
        def decorate(body):
            scratch = dict(facts)
            if guard(label, lambda: body(scratch) or True, steps):
                facts.clear()
                facts.update(scratch)
        return decorate

    @section("wire", ("commit",))
    def wire(facts):
        facts.update({k: link("commit.json", v) for k, v in wire_observations(data["commit"]).items()})
        # commit_links validates both paired profiles, including both peers.
        states = data["commit"]["stateids"]
        forms = ", ".join(sorted({r["close"] for r in states.values()}))
        facts["continue"] = link("commit.json", "GETFH succeeded after COMMIT. In a separate compound CLOSE "
                                  "succeeded after COMMIT and TEST_STATEID confirmed the grant was retired.")
        facts["stateid"] = link("commit.json", "Both peers closed the OPEN with the current stateid after "
                                 f"GETFH and COMMIT. CLOSE results were {forms}. TEST_STATEID confirmed retirement.")
        facts["stop"] = link("commit.json", "Both peers stopped at directory COMMIT with ISDIR. An independent "
                              "client and backing checks found no child before or after the duplicate. The same "
                              "CREATE without COMMIT succeeded.")

    @section("range recovery", ("ranges",))
    def recovery(facts):
        for key, value in recovery_observations(trials).items():
            facts[key] = link("ranges.json", value)

    @section("writeback", ("writeback",))
    def writeback(facts):
        result = data["writeback"]
        for close in ("true", "false"):
            row = result["trials"]["candidate-close-" + close]
            require(row["outcomes"] == ["Error(5)", "Error(5)"]
                    and len(set(row["guest"]["healthy_sha256"])) == 2,
                    "missing writeback or neighbor observation")
        linux = result["verdicts"]["linux"]
        ref = ("FAILED · Linux returned success with the original verifier after observed loss."
               if linux == "FAILED" else "Linux returned IO or a changed verifier.")
        resolved = resolved_deviation(result)
        if resolved:
            ref = ("Linux returned success with the original verifier after observed loss. " + resolved)
        facts[5] = facts["delayed"] = link("writeback.json",
            "GlideNFS returned IO on four fresh calls and their retries. " + ref)
        facts["loss"] = link("writeback.json", "GlideNFS refused the subsequent stable WRITE. " + ref)
        facts["neighbor"] = link("writeback.json",
            "Same PID, two devices. Separate logical server identities and distinct WRITE verifiers. "
            "The other export committed and read back 4096 bytes.")

    @section("overlap", ("overlap", "writeback"))
    def overlap(facts):
        detail = link("overlap.json", "With sync held across another client's WRITE on the same or a "
                      "second inode, both peers returned IO on the first COMMIT and retry. GlideNFS "
                      "kept returning IO. Linux returned a changed verifier to both clients.")
        for key in (5, "delayed", "loss"):
            facts[key] += " " + detail

    @section("restart", ("restart", "writeback"))
    def restart(facts):
        facts["restart"] = facts["unique"] = link("restart.json", "Three distinct GlideNFS verifiers under simulated loss.")
        facts["clean_loss"] = link("restart.json", clean_loss_observation(data["restart"]))
        returned = link("writeback.json", "After observed ext4 loss, the first COMMIT and retry on the "
                        "restarted server succeeded with a changed verifier. Same logical server and handle. "
                        "READ and direct file and device reads agreed on the original 8192 bytes before resend.")
        for key in ("restart", "clean_loss", "unique"):
            facts[key] += " " + returned

    @section("args", ("args",))
    def args(facts):
        partial = data["args"]["trials"]
        facts["args"] += " " + link("args.json", "All 12 partial lengths and the exact GETFH boundary, twice.")
        rpc = [str(r["bytes"]) for r in partial["linux"] if r["result"] == "GARBAGE_ARGS"]
        facts[10036] += " " + link("args.json",
            "GlideNFS returned BADXDR at COMMIT for 0–11 bytes. " +
            ("Linux rejected argument lengths " + ", ".join(rpc) + " at RPC and returned BADXDR for the rest."
             if rpc else "Linux matched at every length."))

    @section("budget", ("budget",))
    def budget(facts):
        for key, text in reply_observations(data["budget"]["trials"]["candidate"]).items():
            facts[key] = (facts.get(key, "") + " " + link("budget.json", text)).strip()
        for code in (10066, 10067):
            facts[code] = link("budget.json", budget_error(data["budget"]["trials"], code))

    @section("uncached", ("uncached",))
    def uncached(facts):
        linux_retry = data["uncached"]["trials"]["linux"]["retry"]
        result = "RETRY_UNCACHED_REP" if linux_retry == 10068 else "NOFILEHANDLE"
        facts[10068] = link("uncached.json", "Both original COMMITs returned NOFILEHANDLE. "
                            f"After reconnect GlideNFS returned RETRY_UNCACHED_REP and Linux returned {result}. "
                            "Neither returned GETFH. Both accepted the next sequence.")

    @section("stale", ("stale",))
    def stale(facts):
        for key, text in stale_observations(data["stale"]["trials"]).items():
            facts[key] = link("stale.json", text)

    @section("limits", ("limits",))
    def limits(facts):
        for key, text in request_observations(data["limits"]["trials"]).items():
            facts[key] = (facts.get(key, "") + " " + link("limits.json", text)).strip()

    @section("placements", ("commit",))
    def placements(facts):
        facts["placements"] = commit_errors.placements(data)

    if 70 not in facts and "saved_lifetime" in facts:
        facts[70] = facts["saved_lifetime"]
    return facts


def render(facts=None, *, verified=None, persistence=None):
    attached = facts is not None
    facts = facts or {}
    # Loss without restart is fail-closed (the refusal is the observation). The sessions lacked
    # persistence, so the DEADSESSION replay condition was never exercised.
    context = {10078}
    present = {key for key, value in facts.items() if isinstance(value, str) and value.strip()}
    witnessed = present - context
    verified = verified or {}
    require(verified.keys() <= witnessed & SERVER.keys() and all(verified.values()),
            "unobserved COMMIT behavior cannot be verified")

    def observed(key):
        if key in witnessed:
            return facts[key]
        note = f". {facts[key]}" if key in present else ""
        return "Open · no observation" + note

    def source(offset):
        return f"§{RELATED[offset][0]} · {offset}" if offset in RELATED else str(offset)

    placement = facts.get("placements", {"candidate": {}, "linux": {}})
    codes = {code for _, code in ERRORS}
    require(placement.keys() == {"candidate", "linux"} and
            all(rows.keys() <= codes & witnessed and all(op in commit_errors.OPS.values() for op in rows.values())
                for rows in placement.values()), "unobserved COMMIT error placement")
    lines = ["### COMMIT pilot · open", ""]
    if attached:
        behaviors = len(witnessed & SERVER.keys())
        lines += [
            f"- Server behaviors observed · {behaviors}/{len(SERVER)} · {len(SERVER) - behaviors} unobserved",
            f"- Server behaviors verified · {len(verified)}/{len(SERVER)} · {len(SERVER) - len(verified)} open",
        ]
        for peer, label in (("candidate", "GlideNFS"), ("linux", "Linux")):
            rows = placement[peer]
            direct = sum(op == "COMMIT" for op in rows.values())
            lines.append(f"- Direct COMMIT errors · {label} · {direct}/{len(ERRORS)} · "
                         f"{len(rows)-direct} seen only at other operations · {len(ERRORS)-len(rows)} unobserved")
    else:
        lines.append(f"- Evidence unavailable · inventory only · {len(SERVER)} server behaviors, "
                     f"{len(ERRORS)} error conditions")
    lines += [
        f"- {len(CLIENT)} client dispositions tracked separately", "",
        "Corrected RFC 8881 byte offsets refer to §18.3 unless another section is named. "
        "Each observation covers the stated case only and does not establish conformance. "
        "Open rows need the listed evidence. "
        "The [server path](../../crates/glidenfs/src/volume/writeback.rs) delegates batch selection "
        "and storage status mapping to [the kernel functions](../../crates/kernels/src/commit.rs). "
        "The [compound encoder](../../crates/glidenfs/src/nfs/request.rs) handles operation errors. "
        "See [session admission](../../crates/glidenfs/src/session.rs), "
        "[reply space](../../crates/glidenfs/src/nfs/budget.rs) and "
        "[reply tests](../../verify/methodology.md#commit-reply-limits) for the channel rules.", "",
        "| RFC byte | Server behavior | Rechecked observation | Decision or remaining check |",
        "| --- | --- | --- | --- |",
    ]
    for key, (sources, behavior, remaining) in SERVER.items():
        offsets = ", ".join(map(source, sources))
        if key in verified:
            remaining = "**Verified for this build** · " + verified[key]
        lines.append(f"| {offsets} | {behavior} | {observed(key)} | {remaining} |")
    if "saved_lifetime" in facts:
        lines += ["", "**Saved handle after last-link removal** · " + facts["saved_lifetime"]]
    lines += ["", "**Neighboring export** · " + observed("neighbor") +
              " This isolation check is separate from §18.3.", "",
              "#### Client responsibilities", "",
              "These decisions belong to the client. Server observations cannot establish them.", ""]
    for offset, reason in CLIENT.items():
        detail = " " + facts["mounted"] if offset == 1126457 and "mounted" in facts else ""
        lines.append(f"- {source(offset)} · {reason}{detail}")
    if "resend" in facts:
        lines += ["", "**Client observations · 1124102, 1127384, 1127898, §18.32.3 · 1271128**", "",
                  facts["resend"], "",
                  "The resends show the bytes were available. Buffer eviction, cache internals, "
                  "single-buffer recovery and repeated mismatches remain unobserved."]
    lines += ["", "#### COMMIT errors · Tables 12 and 14", "",
              "The condition count includes request limits enforced at SEQUENCE. An earlier failure at "
              "SEQUENCE or PUTFH does not count as a COMMIT result. Same-connection pair counts "
              "exclude reconnect and storage trials.", "",
              "Each peer column shows COMMIT when directly observed and otherwise the operation "
              "where the error was seen. A dash means no wire observation. Counts are distinct statuses.", "",
              "| Status | Code | GlideNFS | Linux | Condition | Rechecked observation | Disposition or remaining check |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for (name, code), (condition, remaining) in sorted(ERRORS.items()):
        candidate, linux = (placement[k].get(code, "—") for k in ("candidate", "linux"))
        observation = observed(code)
        if code == 10078 and persistence:
            require(attached and candidate == linux == "—", "contradictory persistence evidence")
            observation = "No dead persistent session in the checked profiles."
            remaining = persistence
        lines.append(f"| {name} | {code} | {candidate} | {linux} | {condition} | {observation} | {remaining} |")
    lines += ["", "#### Persistent sessions and DEADSESSION", "",
              f"- {source(1330013)} · A server without a persistent reply cache must leave PERSIST clear.",
              f"- {source(57805)}, {source(942817)}, {source(1431700)} · A dead persistent session "
              "can replay cached results. It cannot perform new operations after restart.",
              f"- {source(153455)}, {source(153861)} · New requests fail at SEQUENCE if only the "
              "slot table and session ID survive. Reanimation needs additional persistent state.",
              f"- {source(1432538)} · COMMIT itself can return DEADSESSION when replay reaches "
              "a previously unexecuted COMMIT in a partially executed compound on such a session."]
    if "reopen" in facts:
        lines += ["", "**Local storage errors · excluded from wire counts** · " + facts["reopen"]]
    lines += ["", "**File layouts (§§12.5.7 and 13.7)** · " + observed("pnfs") +
              " Layout routing and coordinated verifier changes remain conditional.", "",
              "Related WRITE, replay, negotiated features, client observations, proof boundaries "
              "and outstanding discrepancies remain in the [protocol notes](../../verify/protocol.md#commit-obligations)."]
    return "\n".join(lines)
