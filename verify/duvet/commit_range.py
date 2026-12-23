"""Independent read-only check of the persistent range and blocked COMMIT cuts."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import (SERVER_THREAD, decode, open_file, pairs, require, sequenced, server_id, stateid,
                         words, write_attrs)
from ext4_time import recovered_linked, recovered_mtime
from reclaim_disk import tree
import commit_linked

SIZE, BLOCK = 1 << 20, 4096
OFFSET = SIZE + 37
MIDDLE = SIZE // 2
START = MIDDLE + 37
TAIL = SIZE - 2 * BLOCK
ITEM = b"x" * 31
CUTS = {"RangeCommit": (OFFSET, BLOCK), "EofCommit": (OFFSET, 0), "BlockedCommit": (0, 0),
        "InteriorCommit": (START, BLOCK), "PrefixCommit": (0, BLOCK + 37),
        "SuffixCommit": (TAIL + 37, 0), "SharedCommit": (0, 0), "SelectedCommit": (0, 0),
        "LinkedCommit": (OFFSET, BLOCK)}
WRITERS = tuple(f"writer-{i}.wire" for i in range(16))
WRITER_ROSTER = {"SharedCommit": WRITERS, "SelectedCommit": WRITERS[:2]}
OVERWRITES = {"InteriorCommit": MIDDLE, "PrefixCommit": 0, "SuffixCommit": TAIL}
EDGES = ("PrefixCommit", "SuffixCommit")
PEERS = ("linux", "candidate")


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def modifications(before, after):
    def fields(raw):
        # write_attrs already checked the bitmaps and the 48-byte XDR body.
        _, size, inode, maximum, mode, seconds, nanos = struct.unpack(">QQQQIqI", raw)
        require(maximum >= size == SIZE and mode == 0o644 and inode != 0, "snapshot attributes")
        require(nanos < 10**9, "snapshot nanoseconds")
        return str(inode), [seconds, nanos]

    inode, old = fields(before)
    current, new = fields(after)
    require(current == inode, "snapshot fileid")
    require(new != old, "unchanged time_modify")
    return {"fileid": inode, "before": old, "after": new}


def verify_mtime(times, inode, recovered):
    require(times["fileid"] == inode, "recovered fileid")
    require(list(recovered) == times["after"], "recovered time_modify")


def wire(stream, candidate, nonce, cut, original=None):
    start, count = CUTS[cut]
    if cut == "LinkedCommit":
        require(original is None, "retry request")
        return commit_linked.wire(stream, candidate, nonce)
    held = cut == "BlockedCommit"
    shift = int(cut in EDGES)
    base = OVERWRITES.get(cut)
    writes = [(OFFSET, b"Z")] if base is None else [(base, b"A"), (base + BLOCK, b"B")]
    require((original is not None) == held, "retry request")
    require(len(stream) >= 9 if held else len(stream) == 7 + len(writes) + 2 * shift, "RPC roster")
    if held:
        require(original == words(0) + stream[-1][0][4:]
                and all(call[4:] == original[4:] for call, _ in stream[7:-1]), "retry identity")
        for call, reply in stream[7:-1]:
            require(reply == call[:4] + words(1, 0, 0, 0, 0, 10008, 0, 1, 53, 10008),
                    "SEQUENCE DELAY")
    sid, handle, state = open_file(stream, candidate, nonce)
    flags = []
    payload, verifier, times = b"", None, None
    if shift:
        before = write_attrs(stream[6], sid, 5, candidate, handle, single_slot=True)
    for sequence, (offset, fill) in enumerate(writes, 5 + shift):
        args, res = sequenced(stream[sequence + 1], [22, 38], sid, sequence, candidate, flags)
        write, done = args[2].opwrite, res[2].opwrite.resok4
        block = fill * shift + nonce.to_bytes(8, "big") + fill * (BLOCK - 8 - shift)
        require(args[1].opputfh.object == handle and write.offset == offset
                and stateid(write.stateid) == state
                and write.stable == done.committed == 0 and done.count == BLOCK
                and write.data == block, "UNSTABLE WRITE")
        require(verifier is None or done.writeverf == verifier, "WRITE verifier")
        verifier = done.writeverf
        payload += write.data
    if shift:
        after = write_attrs(stream[9], sid, 8, candidate, handle, single_slot=True)
        times = modifications(before, after)
    return finish(stream[-1], sid, 5 + len(writes) + 2 * shift, candidate, handle,
                  (start, count), payload, verifier, times)


def finish(pair, sid, seq, candidate, handle, extent, payload, verifier, times):
    flags = []
    args, res = sequenced(pair, [22, 5, 10], sid, seq, candidate, flags)
    commit = args[2].opcommit
    require(args[1].opputfh.object == handle and (commit.offset, commit.count) == extent,
            "COMMIT range")
    require(res[2].opcommit.resok4.writeverf == verifier, "COMMIT verifier")
    require(res[3].opgetfh.resok4.object == handle, "COMMIT GETFH")
    return payload, verifier.hex(), flags[0], times


def writer_payload(cut, nonce, index):
    owner = (nonce + index + 1) % 2**64
    if cut == "SelectedCommit" and index == 1:
        return owner, b"item", 0, b"Y" * 31
    require(owner != 0, "shared stripe")
    return owner, b"data", index * 65536, owner.to_bytes(8, "big") * 512


def shared_wire(observer, writers, candidate, nonce, cut="SharedCommit"):
    """Reconstruct data from its writers only, independent of the Rust image and manifest."""
    require(len(observer) == 9 and len(writers) == len(WRITER_ROSTER[cut])
            and all(len(w) == 7 for w in writers),
            "shared roster")
    sessions, clients, servers = set(), set(), set()

    def opened(stream, owner, name=b"data"):
        sid, handle, state = open_file(stream, candidate, owner, name=name)
        exchange = decode(stream[0])[1].resarray[0].opexchange_id.eir_resok4
        servers.add(server_id(exchange))
        require(len(servers) == 1, "shared server")
        require(sid not in sessions and exchange.eir_clientid not in clients, "shared identities")
        sessions.add(sid)
        clients.add(exchange.eir_clientid)
        return sid, handle, state

    sid, handle, _ = opened(observer, nonce)
    before = write_attrs(observer[6], sid, 5, candidate, handle, single_slot=True)
    image, verifier = bytearray(SIZE), None
    for i, stream in enumerate(writers):
        owner, name, base, payload = writer_payload(cut, nonce, i)
        writer, target, state = opened(stream, owner, name)
        args, res = sequenced(stream[6], [22, 38], writer, 5, candidate, [])
        write, done = args[2].opwrite, res[2].opwrite.resok4
        require((target == handle) == (name == b"data") and args[1].opputfh.object == target
                and stateid(write.stateid) == state, "shared target")
        require(write.offset == base and write.data == payload,
                "selected item WRITE" if name == b"item" else "shared stripe")
        require(write.stable == done.committed == 0 and done.count == len(payload),
                "shared UNSTABLE WRITE")
        require(verifier is None or done.writeverf == verifier, "shared WRITE verifier")
        verifier = done.writeverf
        if name == b"data":
            image[base:base + BLOCK] = write.data
    after = write_attrs(observer[7], sid, 6, candidate, handle, single_slot=True)
    return finish(observer[8], sid, 7, candidate, handle, (0, 0), bytes(image), verifier,
                  modifications(before, after))


def committed(cut, payload):
    start, count = CUTS[cut]
    base = OVERWRITES[cut]
    # RFC 8881 §18.3.3. A zero count extends from the offset through EOF.
    end = start + count if count else SIZE
    require(base <= start < end <= base + len(payload) <= SIZE, "invalid committed extent")
    return payload[start - base:end - base]


def recovered(entries, data, item, payload, cut="RangeCommit"):
    base = OVERWRITES.get(cut)
    length = SIZE
    if cut in WRITER_ROSTER:
        require(len(data) == SIZE and data == payload, "shared recovered data")
    elif base is not None:
        start, _ = CUTS[cut]
        require(len(data) == SIZE and len(payload) == 2 * BLOCK, "overwrite lengths")
        expected = committed(cut, payload)
        require(data[start:start + len(expected)] == expected, "committed slice")
        require(not any(data[:base]) and not any(data[base + 2 * BLOCK:]), "clean guard")
        # RFC 8881 §18.32.3 permits persistence of a subset of other UNSTABLE bytes.
        actual = data[base:base + 2 * BLOCK]
        require(all(got in (0, sent) for got, sent in zip(actual, payload, strict=True)),
                "unexpected side bytes")
    else:
        length = OFFSET + BLOCK
        require(data == bytes(OFFSET) + payload, "recovered data")
    if cut == "SelectedCommit":
        # Each byte of the other file may independently have reached stable storage.
        require(len(item) == 31 and all(byte in b"xY" for byte in item), "recovered item")
    else:
        require(item == ITEM, "recovered item")
    alias = rf"/\4/100644/1000/1000/alias/{length}/\n" if cut == "LinkedCommit" else ""
    rows = re.fullmatch(
        rf"/(\d+)/040700/1000/1000/\.//\n/(\d+)/040700/1000/1000/\.\.//\n"
        rf"/([1-9]\d*)/100644/1000/1000/item/31/\n/([1-9]\d*)/100644/1000/1000/data/{length}/\n{alias}\n*",
        entries)
    require(rows and len(set(rows.groups())) == 4, "recovered metadata")
    _, _, mode, uid, gid, _, size, _ = entries.splitlines()[3].split("/")
    return rows[4], {"mode": mode, "uid": int(uid), "gid": int(gid), "size": int(size)}


def disk(store, payload, cut):
    hashes = {name: digest(store / name)
              for name in ("replay/read.img", "replay.img", "entries", "data", "item")}
    require((store / "hashes").read_text().splitlines() ==
            [f"{value}  {name}" for name, value in hashes.items()], "disk hashes")
    require("GLIDENFS_UNMOUNTED" in (store / "journal.log").read_text().splitlines()
            and "Pass 5:" in (store / "fsck.log").read_text(), "journal recovery")

    # Read the same recovered filesystem again, independently of the Rust model.
    def extract(name, command):
        raw = subprocess.check_output(["/usr/sbin/debugfs", "-R", command, store / "replay.img"],
                                      stderr=subprocess.PIPE)
        require(sha256(raw).hexdigest() == hashes[name], f"image differs from {name}")
        return raw

    root = tree(store / "replay.img")
    entries = extract("entries", f"ls -p {root}").decode()
    inode, attributes = recovered(entries, extract("data", f"cat {root}/data"),
                                  extract("item", f"cat {root}/item"), payload, cut)
    item_inode = entries.splitlines()[2].split("/")[1]
    return inode, item_inode, attributes, hashes


def reconnect(ports):
    match = re.fullmatch(r"([1-9]\d{0,4}) ([1-9]\d{0,4}) held_peek=would_block\n", ports)
    require(match and match[1] != match[2] and max(map(int, match.groups())) <= 65535, "TCP ports")
    return list(map(int, match.groups()))


def sync_trace(trace, candidate, inode, held, item_inode=None):
    actor = SERVER_THREAD if candidate else "nfsd"
    sync = re.findall(r"^EXT4_SYNC (dev \d+,\d+) ino (\d+) +enter 1 exit 1 failed 0 intact 1$",
                      trace, re.M)
    require(len(sync) == 1 and sync[0][1] == inode, "ext4 sync")
    if item_inode is not None:
        selection = [line for line in trace.splitlines() if line.startswith("EXT4_SELECTED")]
        require(item_inode != inode and selection == [
            f"EXT4_SELECTED {sync[0][0]} data {inode} item {item_inode}"], "selected inode pair")
        # sync.awk prints the first entry and exit for data. The kernel's total
        # also covers item, even if no events for that inode were printed.
        counts = re.findall(r"^# entries-in-buffer/entries-written: (\d+/\d+) ", trace, re.M)
        require(counts == ["2/2"] and trace.count("ext4_sync_file_") == 2
                and trace.count("EXT4_SYNC ") == 1, "selected sync count")
    key = f"{sync[0][0]} ino {inode}"
    events = re.findall(rf"^ *({actor}-\d+) .*? (\d+\.\d{{6}}:) ext4_sync_file_(enter|exit): "
                        rf"{key} (.+)$", trace, re.M)
    require(len(events) == 2 and events[0][0] == events[1][0] and events[0][2] == "enter"
            and re.fullmatch(r"parent \d+ datasync 0 *", events[0][3])
            and events[1][2:] == ("exit", "ret 0"), "ext4 trace")
    entry = f"HELD_ENTRY {events[0][0]} {events[0][1]} {key}"
    snapshots = [line.rstrip() for line in trace.splitlines() if line.startswith("HELD_ENTRY")]
    require(snapshots == ([entry, entry] if held else []), "held sync snapshots")


def retry_within_window(delays, elapsed_ns):
    # A shorter final sleep consumes the remaining budget and precludes another poll.
    return 0 < elapsed_ns < 3_000_000_000 and elapsed_ns >= delays * 10_000_000


def blocked_timing(line, rpc_count):
    match = re.fullmatch(r"post_resume_polls=([0-9]+) post_resume_delays=([0-9]+) "
                         r"resumed_to_validated_ns=([0-9]+)", line)
    require(match, "post-resume timing")
    polls, delays, elapsed = map(int, match.groups())
    # Seven setup RPCs and one DELAY while held precede the polls. Only the last poll succeeds.
    require(polls == rpc_count - 8 and polls > 0, "post-resume polls")
    require(delays == polls - 1, "post-resume delays")
    require(retry_within_window(delays, elapsed), "post-resume deadline")
    return {"post_resume_polls": polls, "post_resume_delays": delays, "resumed_to_validated_ns": elapsed}


def storage_phases(storage, cut):
    killed = "Storage QEMU exited 137 after SIGKILL"
    blocked = ["HELD", "RESUMED"]
    journal = ["journal JOURNAL_READY", killed, "JOURNAL_INTERRUPTED"]
    expected = ["ARMED"]
    if cut == "BlockedCommit":
        expected.extend(blocked)
    expected.extend([killed, "DEAD"])
    if cut == "PrefixCommit":
        expected.extend(journal)
    expected.extend(["replay READY", "replay STOPPED"])
    markers = set(expected + blocked + journal) | {"journal READY", "journal DRAINED", "journal STOPPED"}
    require([s for s in storage if s in markers] == expected, "storage cut")


def cache_snapshot(serial):
    # dumpe2fs precedes the mount. stat and sha256sum follow ext4 journal recovery.
    header = re.match(
        rb"Filesystem UUID: +([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\n"
        rb"Filesystem features: +([a-z0-9_ ]+)\n"
        rb"CACHE /cache/state/fixture\.cache bytes=67108864 blocks=\d+ inode=([1-9]\d*)\n"
        rb"CACHE /cache/state/fixture\.wal bytes=([1-9]\d*) blocks=\d+ inode=([1-9]\d*)\n"
        rb"([a-f0-9]{64})  /cache/state/fixture\.wal\n", serial)
    require(header and {b"has_journal", b"needs_recovery"} <= set(header[2].split())
            and header[3] != header[5] and int(header[4]) >= 8, "cache header")
    uuid, _, cache_inode, size, wal_inode, checksum = header.groups()
    return (uuid, cache_inode, size, wal_inode, checksum), serial[header.end():]


def journal_recovery(store):
    logs = {name: (store / name).read_bytes() for name in ("journal/serial.log", "replay/serial.log")}
    first, boundary = cache_snapshot(logs["journal/serial.log"])
    second, replay = cache_snapshot(logs["replay/serial.log"])
    require(first == second, "cache identity")
    require(boundary == b"JOURNAL_READY\n", "journal boundary")
    require(b"cache opened, transitioning to Recovering" in replay
            and replay.endswith(b"\nREADY\nDRAINED\nSTOPPED\n"), "cache replay")
    return {name: sha256(raw).hexdigest() for name, raw in logs.items()}


def cut_timing(line):
    fields = ("captured_to_validated_ns", "validated_to_cut_request_ns", "captured_to_death_observed_ns")
    match = re.fullmatch(" ".join(key + r"=([1-9][0-9]*)" for key in fields), line)
    require(match, "cut timing")
    validation, command, observed = map(int, match.groups())
    require(validation + command < observed, "cut timing")
    return dict(zip(fields, (validation, command, observed), strict=True))


def trial(directory, candidate, nonce, cut, server, glide):
    held = cut == "BlockedCommit"
    start, count = CUTS[cut]
    extra = ("ports", "original.rpc")
    require(all((directory / name).exists() == held for name in extra), "reconnect artifacts")
    ports = reconnect((directory / "ports").read_text()) if held else []
    original = (directory / "original.rpc").read_bytes() if held else None
    log = (directory / "manifest").read_text().splitlines()
    require(len(log) >= 4, "trial manifest")
    first = re.fullmatch(r"store=(.+) owner=(\d+)", log[0])
    require(first and int(first[2]) == nonce, "peer nonce")
    store = Path(first[1]).resolve(strict=True)
    require(store.parent == directory.parents[2] and re.fullmatch(r"persistent\.\w{8}", store.name),
            "storage directory")
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    details = blocked_timing(log[3], len(stream)) if held else {}
    if held:
        details["held_peek"] = "would_block"
    writers = WRITER_ROSTER.get(cut, ())
    require({path.name for path in directory.glob("*.wire")} == {"rpc.wire", *writers}, "capture roster")
    if writers:
        captures = [list(pairs((directory / name).read_bytes())) for name in writers]
        payload, verifier, flags, times = shared_wire(stream, captures, candidate, nonce, cut)
        details["writers"] = len(captures)
    else:
        payload, verifier, flags, times = wire(stream, candidate, nonce, cut, original)
    inode, item_inode, attributes, hashes = disk(store, payload, cut)
    if cut == "SelectedCommit":
        details["item_inode"] = item_inode
    if times:
        if cut == "LinkedCommit":
            stamp, ctime = recovered_linked(store / "replay.img", inode, tree(store / "replay.img"))
            require(times["ctime"] == list(ctime), "recovered time_metadata")
            times["recovered_ctime"] = list(ctime)
        else:
            stamp = recovered_mtime(store / "replay.img", inode, tree(store / "replay.img"))
        verify_mtime(times, inode, stamp)
        details["time_modify"] = {**times, "recovered": list(stamp)}
    seed = f"OBSERVED data={sha256(bytes(SIZE)).hexdigest()} item={sha256(ITEM).hexdigest()}"
    details.update(cut_timing(log[2]))
    expected = (f"committed={sha256(committed(cut, payload)).hexdigest()}" if cut in OVERWRITES
                else f"expected={hashes['data']}")
    item = (f"seed={sha256(ITEM).hexdigest()}" if cut == "SelectedCommit"
            else f"expected={hashes['item']}")
    recovery = log[4:] if held else log[3:]
    names = '["alias", "data", "item"]' if cut == "LinkedCommit" else '["data", "item"]'
    require(log[1] == seed and recovery == [
        f"expected={names} actual={names}",
        f"data {expected} actual={hashes['data']}",
        f"item {item} actual={hashes['item']}"],
        "trial manifest")
    storage = (directory / "stdout").read_text().splitlines()
    storage_phases(storage, cut)
    require(storage[0] == f"Evidence {store} (minio nfs)" and storage[1].startswith(glide + "  ")
            and f"{hashes['replay/read.img']}  replay/read.img" in storage, "storage cut")
    if cut == "PrefixCommit":
        hashes.update(journal_recovery(store))
        details["journal_interrupted"] = True
    expected = ["READY", seed] + ["OBSERVED HELD"] * (2 if held else 0) + ["OBSERVED SYNC"]
    if cut == "LinkedCommit":
        expected.insert(2, "OBSERVED LINKED")
    require((directory / "vm/stdout").read_text().splitlines() == expected, "guest observations")
    trace = (directory / "vm/stderr").read_text()
    require(re.findall(r"^([a-f0-9]{64})  .*/root/bin/glidenfs$", trace, re.M)
            == ([server] if candidate else []), "guest server")
    if cut == "LinkedCommit":
        require(len(re.findall(r"^BEFORE_WRITE # entries-in-buffer/entries-written:", trace, re.M)) == 1,
                "missing pre-WRITE trace")
        trace = "\n".join(line for line in trace.splitlines() if not line.startswith("BEFORE_WRITE "))
        sync_trace(trace, candidate, inode, held, item_inode)
    else:
        sync_trace(trace, candidate, inode, held, details.get("item_inode"))
    files = ("manifest", "stdout", "rpc.wire", "vm/stdout", "vm/stderr") + writers + (extra if held else ())
    return {"owner": nonce, "offset": start, "count": count, "writeverf": verifier, "flags": flags,
            **details, "store": store.name, "disk": hashes,
            "inode": inode, "data_attributes": attributes, "delays": len(stream) - 8 if held else 0, "ports": ports,
            "captures": {name: digest(directory / name) for name in files}}


def reject(reason, function, *args):
    try:
        function(*args)
    except ValueError as error:
        require(str(error) == reason, f"unexpected failure for {reason}: {error}")
        return reason
    raise ValueError(f"accepted mutation: {reason}")


def held_controls(directory, nonce, inode):
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    original = (directory / "original.rpc").read_bytes()
    yield reject("RPC roster", wire, stream[:7] + stream[-1:], True, nonce, "BlockedCommit", original)
    yield reject("retry identity", wire, stream, True, nonce, "BlockedCommit", original[:-1])
    call, reply = stream[7]
    changed = stream.copy()
    changed[7] = (call, call[:4] + words(1, 0, 0, 0, 0, 10063, 0, 1, 53, 10063))
    yield reject("SEQUENCE DELAY", wire, changed, True, nonce, "BlockedCommit", original)
    changed[7] = (call[:-8] + words(1, 10), reply)
    yield reject("retry identity", wire, changed, True, nonce, "BlockedCommit", original)
    yield reject("TCP ports", reconnect, "3210 3210 held_peek=would_block\n")
    yield reject("TCP ports", reconnect, (directory / "ports").read_text().replace("would_block", "reply"))
    line = (directory / "manifest").read_text().splitlines()[3]
    yield reject("post-resume timing", blocked_timing, "", len(stream))
    for reason, key, value in (("polls", "post_resume_polls", len(stream)),
                               ("delays", "post_resume_delays", len(stream)),
                               ("deadline", "resumed_to_validated_ns", 3_000_000_000)):
        changed = re.sub(rf"{key}=[0-9]+", f"{key}={value}", line)
        yield reject(f"post-resume {reason}", blocked_timing, changed, len(stream))
    trace = (directory / "vm/stderr").read_text()
    yield reject("held sync snapshots", sync_trace, trace.replace("HELD_ENTRY", "HELD", 1),
                 True, inode, True)


def controls(directory, nonce, store):
    # Mutations stay in memory. A rejection at an unrelated check is a failure.
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    payload = wire(stream, True, nonce, "RangeCommit")[0]

    yield reject("RPC roster", wire, stream + [stream[-1]], True, nonce, "RangeCommit")
    for reason, pair, side, byte in (
            ("SEQUENCE identity", 7, 0, 84), ("UNSTABLE WRITE", 6, 1, 103),
            ("COMMIT range", 7, 0, -5), ("COMMIT verifier", 7, 1, 96),
            ("COMMIT GETFH", 7, 1, 116)):
        record = list(stream[pair])
        broken = bytearray(record[side])
        broken[byte] ^= 1
        record[side] = bytes(broken)
        changed = stream.copy()
        changed[pair] = tuple(record)
        yield reject(reason, wire, changed, True, nonce, "RangeCommit")
    entries = (store / "entries").read_text()
    data = (store / "data").read_bytes()
    broken = bytearray(data)
    broken[OFFSET - 1] ^= 1
    yield reject("recovered data", recovered, entries, broken, ITEM, payload)
    yield reject("recovered item", recovered, entries, data, ITEM[:-1], payload)
    yield reject("recovered metadata", recovered, entries.replace("100644", "100600"), data,
                 ITEM, payload)


def interior_controls(directory, nonce, store, rejected):
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    payload = wire(stream, True, nonce, "InteriorCommit")[0]
    entries = (store / "entries").read_text()
    # Construct the three permitted images independently of the observed
    # one. The old-side case must pass even on a whole-file-sync server.
    old = bytearray(SIZE)
    old[524325:528421] = payload[37:4133]
    new = bytearray(SIZE)
    new[524288:532480] = payload
    mixed = old.copy()
    mixed[524288:532480:2] = payload[::2]
    accepted = []
    for label, image in (("old sides", old), ("new sides", new), ("mixed sides", mixed)):
        recovered(entries, image, ITEM, payload, "InteriorCommit")
        accepted.append(label)
    for label, offset in (("first committed byte", 524325), ("last committed byte", 528420),
                          ("clean guard", 524287)):
        broken = new.copy()
        broken[offset] = 0 if offset != 524287 else 1
        reject("clean guard" if offset == 524287 else "committed slice",
               recovered, entries, broken, ITEM, payload, "InteriorCommit")
        rejected.append(label)
    return accepted


def edge_controls(directory, nonce, store, rejected, cut):
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    payload, _, _, times = wire(stream, True, nonce, cut)
    entries = (store / "entries").read_text()
    # Fix the expected endpoints here independently of the reader's range calculation.
    if cut == "PrefixCommit":
        edge, side = "prefix", "suffix"
        base, start, end = 0, 0, 4133
        corrupt, guard = 4133, 8192
    else:
        edge, side = "suffix", "prefix"
        base, start, end = 1040384, 1040421, 1048576
        corrupt, guard = 1040420, 1040383
    full = bytearray(SIZE)
    full[base:base + 8192] = payload
    old = bytearray(SIZE)
    old[start:end] = full[start:end]
    mixed = old.copy()
    mixed[base:base + 8192:2] = payload[::2]
    accepted = []
    for label, image in (("old", old), ("mixed", mixed), ("new", full)):
        recovered(entries, image, ITEM, payload, cut)
        accepted.append(f"{label} {side}")
    for label, index, reason in (
            (f"first {edge} byte", start, "committed slice"),
            (f"last {edge} byte", end - 1, "committed slice"),
            (f"corrupt {side}", corrupt, "unexpected side bytes"),
            (f"{edge} guard", guard, "clean guard")):
        bad = full.copy()
        bad[index] = 0 if start <= index < end else 255
        reject(reason, recovered, entries, bad, ITEM, payload, cut)
        rejected.append(label)

    if cut == "SuffixCommit":
        # The bounded equivalent covers the same bytes but does not exercise count zero.
        request, reply = stream[-1]
        bad = stream[:-1] + [(request[:-8] + words(8155, 10), reply)]
        reject("COMMIT range", wire, bad, True, nonce, cut)
        rejected.append("nonzero suffix count")

    # Replace only the timestamp in the second GETATTR, leaving all
    # other fields and RPC identity intact. Both use the same fixed bitmap.
    request, reply = stream[9]
    require(reply[148:160] == struct.pack(">qI", *times["after"]), "GETATTR mutation offset")
    frozen = reply[:148] + struct.pack(">qI", *times["before"]) + reply[160:]
    bad = stream.copy()
    bad[9] = request, frozen
    reject("unchanged time_modify", wire, bad, True, nonce, cut)
    if cut == "SuffixCommit":
        rejected.append("unchanged suffix time_modify")
        return accepted
    rejected.append("unchanged time_modify")
    # fileid precedes maxfilesize, mode and the final nfstime4 field.
    require(int.from_bytes(reply[128:136], "big") == int(times["fileid"]), "fileid mutation offset")
    bad[9] = request, reply[:128] + struct.pack(">Q", int(times["fileid"]) + 1) + reply[136:]
    reject("snapshot fileid", wire, bad, True, nonce, cut)
    rejected.append("prefix fileid")
    bad[9] = request[:112] + words(1) + request[116:], reply
    rejected.append(reject("snapshot slot or cachethis", wire, bad, True, nonce, cut))
    rejected.append(reject("recovered fileid", verify_mtime, times, "0", times["after"]))
    rejected.append(reject("recovered time_modify", verify_mtime, times, times["fileid"], times["before"]))
    return accepted


def changed(stream, side, index):
    record = list(stream[-1])
    raw = bytearray(record[side])
    raw[index] ^= 1
    record[side] = bytes(raw)
    return stream[:-1] + [tuple(record)]


def shared_controls(directory, nonce, store):
    observer = list(pairs((directory / "rpc.wire").read_bytes()))
    writers = [list(pairs((directory / name).read_bytes())) for name in WRITERS]
    image, _, _, times = shared_wire(observer, writers, True, nonce)
    yield reject("shared roster", shared_wire, observer, writers[:-1], True, nonce)
    yield reject("EXCHANGE_ID", shared_wire, observer, writers[:1] * 2 + writers[2:], True, nonce)

    # WRITE ends in offset, stable, count, payload. The reply ends in
    # count, committed, writeverf. Alter only one field per replay.
    for reason, side, byte in (("shared target", 0, -4113), ("shared stripe", 0, -4105),
                               ("shared stripe", 0, -1), ("shared UNSTABLE WRITE", 1, -13),
                               ("shared UNSTABLE WRITE", 1, -9), ("shared WRITE verifier", 1, -1)):
        bad = writers[:-1] + [changed(writers[-1], side, byte)]
        yield reject(reason, shared_wire, observer, bad, True, nonce)
    for reason, side, byte in (("COMMIT range", 0, -9), ("COMMIT range", 0, -5),
                               ("COMMIT verifier", 1, 96), ("COMMIT GETFH", 1, 116)):
        yield reject(reason, shared_wire, changed(observer, side, byte), writers, True, nonce)
    entries = (store / "entries").read_text()
    for offset in (0, 4096, 15 * 65536 + 4095, SIZE - 1):
        bad = bytearray(image)
        bad[offset] ^= 1
        yield reject("shared recovered data", recovered, entries, bad, ITEM, image, "SharedCommit")
    yield reject("recovered time_modify", verify_mtime, times, times["fileid"], times["before"])


def selected_controls(directory, trial, store, rejected):
    cut = "SelectedCommit"
    nonce = trial["owner"]
    observer = list(pairs((directory / "rpc.wire").read_bytes()))
    writers = [list(pairs((directory / name).read_bytes())) for name in WRITER_ROSTER[cut]]
    data, item = writers
    image = shared_wire(observer, writers, True, nonce, cut)[0]

    def wrong(label, reason, streams, reader=observer):
        reject(reason, shared_wire, reader, streams, True, nonce, cut)
        rejected.append("selected " + label)

    def retarget(stream, other):
        # Substitute the other file's PUTFH, including the XDR length and padding.
        def putfh(last):
            handle = decode(last)[0][1].opputfh.object
            return words(22, len(handle)) + handle + bytes(-len(handle) % 4)
        request, reply = stream[-1]
        old = putfh(stream[-1])
        require(request[116:].startswith(old), "PUTFH mutation offset")
        request = request[:116] + putfh(other[-1]) + request[116 + len(old):]
        return stream[:-1] + [(request, reply)]

    wrong("roster", "shared roster", [data])
    wrong("writer", "EXCHANGE_ID", [data, data])
    request, reply = item[5]
    require(request.endswith(b"item" + words(10)), "OPEN mutation offset")
    wrong("OPEN", "OPEN", [data, item[:5] + [(request[:-8] + b"data" + words(10), reply), item[6]]])
    wrong("target", "shared target", [data, retarget(item, data)])
    wrong("data WRITE", "shared stripe", [changed(data, 0, -1), item])
    # The 31-byte opaque payload has one trailing byte of XDR padding.
    wrong("item WRITE", "selected item WRITE", [data, changed(item, 0, -2)])
    wrong("UNSTABLE WRITE", "shared UNSTABLE WRITE", [data, changed(item, 1, -9)])
    wrong("WRITE verifier", "shared WRITE verifier", [data, changed(item, 1, -1)])
    wrong("COMMIT target", "COMMIT range", writers, retarget(observer, item))

    entries = (store / "entries").read_text()
    accepted = []
    for label, side in (("old", ITEM), ("mixed", b"xY" * 15 + b"x"), ("new", b"Y" * 31)):
        recovered(entries, image, side, image, cut)
        accepted.append(label + " item")
    for label, offset in (("recovered data", 0), ("data guard", SIZE - 1)):
        bad = bytearray(image)
        bad[offset] ^= 1
        reject("shared recovered data", recovered, entries, bad, ITEM, image, cut)
        rejected.append("selected " + label)
    for label, side in (("corrupt", b"?" + ITEM[1:]), ("short", ITEM[:-1])):
        reject("recovered item", recovered, entries, image, side, image, cut)
        rejected.append(f"selected {label} item")
    trace = (directory / "vm/stderr").read_text()
    inode, other = trial["inode"], trial["item_inode"]
    for label, reason, old, new in (
            ("item inode", "selected inode pair", f"item {other}", f"item {inode}"),
            ("sync target", "ext4 sync", f"ino {inode}", f"ino {other}"),
            ("extra sync", "selected sync count", "entries-written: 2/2", "entries-written: 4/4")):
        reject(reason, sync_trace, trace.replace(old, new), True, inode, False, other)
        rejected.append("selected " + label)
    return accepted


def check(build, root):
    files = {n: digest(build / n) for n in ("server", "verifier", "xdrdef/__init__.py",
             "xdrdef/nfs4_pack.py", "xdrdef/nfs4_type.py", "xdrdef/nfs4_const.py")}
    if (build / "results.json").exists():
        recorded = json.loads((build / "results.json").read_bytes())["files"]
        require(all(recorded[n] == h for n, h in files.items()), "changed build")
    sys.path.insert(0, str(build))
    verdict = (root / "verdict").read_text().splitlines()
    require(verdict[0].split()[0] == "verifier=" + files["verifier"], "verifier build")
    identity = re.fullmatch(r"candidate=([0-9a-f]{64}) glidefs=([0-9a-f]{64}) profile=nfs", verdict[1])
    require(identity and identity[1] == files["server"] == digest(root / "glidenfs"), "server build")
    require("storage_vm=true" in verdict[2].split() and verdict[3:] == [
        f"{peer}-{cut} PASS storage=PASS operations=PASS" for cut in CUTS for peer in PEERS],
        "incomplete storage verdict")
    results = {}
    for cut in CUTS:
        first = (root / f"linux-{cut}/manifest").read_text().splitlines()[0]
        nonce = int(first.rsplit("owner=", 1)[-1])
        for peer in PEERS:
            name = f"{peer}-{cut}"
            results[name] = trial(root / name, peer == "candidate", nonce, cut, *identity.groups())
    require(len({r["store"] for r in results.values()}) == len(results)
            and len({r["disk"]["replay/read.img"] for r in results.values()}) == len(results), "reused volume")
    control = results["candidate-RangeCommit"]
    rejected = list(controls(root / "candidate-RangeCommit", control["owner"],
                             root.parents[1] / control["store"]))
    held = results["candidate-BlockedCommit"]
    rejected.extend(held_controls(root / "candidate-BlockedCommit", held["owner"], held["inode"]))
    case = results["candidate-InteriorCommit"]
    accepted = interior_controls(root / "candidate-InteriorCommit", case["owner"],
                                 root.parents[1] / case["store"], rejected)
    for cut in EDGES:
        case = results[f"candidate-{cut}"]
        accepted.extend(edge_controls(root / f"candidate-{cut}", case["owner"],
                                      root.parents[1] / case["store"], rejected, cut))
    shared = results["candidate-SharedCommit"]
    rejected.extend(shared_controls(root / "candidate-SharedCommit", shared["owner"],
                                    root.parents[1] / shared["store"]))
    selected = results["candidate-SelectedCommit"]
    accepted.extend(selected_controls(root / "candidate-SelectedCommit", selected,
                                      root.parents[1] / selected["store"], rejected))
    linked = results["candidate-LinkedCommit"]
    stream = list(pairs((root / "candidate-LinkedCommit/rpc.wire").read_bytes()))
    rejected.extend(commit_linked.controls(stream, True, linked["owner"]))
    store = root.parents[1] / linked["store"]
    entries = (store / "entries").read_text()
    changed = entries.replace(f"/{linked['inode']}/100644/1000/1000/alias/", "/0/100644/1000/1000/alias/")
    payload = commit_linked.wire(stream, True, linked["owner"])[0]
    rejected.append(reject("recovered metadata", recovered, changed, (store / "data").read_bytes(),
                           ITEM, payload, "LinkedCommit"))
    return {"controls": rejected, "positive_controls": accepted, "build": files,
            "glidefs": identity[2], "verdict": digest(root / "verdict"), "trials": results}


if __name__ == "__main__":
    build, root = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    print(json.dumps(check(build, root), sort_keys=True))
