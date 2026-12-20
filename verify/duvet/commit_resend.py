"""Read one Linux client's fsync across a simulated loss and two server processes."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys
from zlib import crc32

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import require, stateid, words
from resend_frames import frames
import resend_guest

BASE = b"client A creation\n"
BLOCKS = {0: b"9" * 65536, 65536: b"S" * 65536}
FULL = BLOCKS[0] + BLOCKS[65536]
EXPECTED = {"baseline": BASE, "dirty": FULL, "rollback": BASE, "synced": FULL}


def readbacks(obs, data, mode, marks):
    ports, pids = obs["connections"], obs["pids"]
    require(obs["mode"] == mode and len(ports) == len(set(ports)) == (2 if mode == "disconnect" else 1)
            and all(type(n) is int and 1024 <= n <= 65535 for n in [*ports, obs["port"]]),
            "relay connections")
    require(len(pids) == len(set(pids)) == 2 and all(type(n) is int and n > 0 for n in pids),
            "server processes")
    snapshots = obs["snapshots"]
    require(data == EXPECTED, "backing bytes")
    require(set(snapshots) == set(EXPECTED) == set(marks), "readback roster")
    identities = {(row["device"], row["inode"]) for row in snapshots.values()}
    require(len(identities) == 1 and all(type(v) is int and v > 0 for v in next(iter(identities))),
            "same inode")
    for name, row in snapshots.items():
        require(row["boundary"] == marks[name] and all(type(n) is int for n in row["boundary"]),
                "readback order")


@dataclass
class Exchange:
    start: int
    call: bytes
    args: list
    end: int | None = None
    reply: bytes | None = None
    res: list | None = None
    status: int | None = None

    @property
    def ops(self):
        return tuple(a.argop for a in self.args)


def exchanges(raw, sources, phase, mode):
    from xdrdef.nfs4_pack import NFS4Unpacker
    result, probes, pending = [], [], {}
    for start, end, src, body in frames(raw, sources, phase, mode):
        xid = body[:4]
        if body[4:8] == words(0):
            if src == "S":  # CB_NULL, checked independently of the forechannel XID space.
                probes.append(int.from_bytes(body[12:16], "big"))
                continue
            if phase == "before" and start == 0:
                require(body[4:] == words(0, 2, 100003, 4, 0, 0, 0, 0, 0), "NFS NULL")
                pending[xid] = None
                continue
            require(body[4:32] == words(0, 2, 100003, 4, 1, 1, 28)
                    and body[36:68] == words(8) + b"client-a" + bytes(20), "Linux AUTH_SYS")
            x = NFS4Unpacker(body[68:])
            req = x.unpack_COMPOUND4args()
            x.done()
            require(req.minorversion == 1 and not req.tag and req.argarray, "Linux COMPOUND")
            pending[xid] = rpc = Exchange(start, body, req.argarray)
            result.append(rpc)
        elif src == "S":
            require(body[4:24] == words(1, 0, 0, 0, 0), "Linux RPC reply")
            rpc = pending.pop(xid)
            if rpc is None:
                require(len(body) == 24, "NFS NULL reply")
                continue
            y = NFS4Unpacker(body[24:])
            reply = y.unpack_COMPOUND4res()
            y.done()
            codes = []
            for op in reply.resarray:
                status, = (value for key, value in vars(op.switch).items()
                           if key == "status" or key.endswith("_status"))
                codes.append(status)
            count = len(codes)
            require(not reply.tag and 0 < count <= len(rpc.args)
                    and tuple(op.resop for op in reply.resarray) == rpc.ops[:count]
                    and codes == [0] * (count - 1) + [reply.status]
                    and (reply.status or count == len(rpc.args)), "COMPOUND results")
            rpc.end, rpc.reply, rpc.res, rpc.status = end, body, reply.resarray, reply.status
    return result, probes


def ordered(*groups):
    # Only the two WRITEs within a group may issue and complete in either order.
    for previous, current in zip(groups, groups[1:]):
        require(max(e.end for e in previous) <= min(e.start for e in current), "Linux RPC order")


def operations(stream, op):
    return [e for e in stream if op in e.ops]


def grants(open_id, lock_id):
    # Both are first grants in this fixture, including after reclaim.
    require(open_id.seqid == lock_id.seqid == 1 and open_id.other != lock_id.other
            and all(len(other) == 12 and other not in (bytes(12), b"\xff"*12)
                    for other in (open_id.other, lock_id.other)), "stateid grants")


def lock(opened, locked, client, reclaim, fh):
    req = opened.args[2].opopen
    grant = opened.res[2].opopen.resok4
    require(req.owner.clientid == client and req.share_access == 3 and req.share_deny == 0
            and req.openhow.opentype == 0 and req.claim.claim == (1 if reclaim else 4)
            and (not reclaim or req.claim.delegate_type == 0) and grant.delegation.delegation_type == 0
            and opened.args[1].opputfh.object == fh, "OPEN reclaim")
    arg = locked.args[2].oplock
    require(locked.args[1].opputfh.object == fh and arg.locker.new_lock_owner
            and arg.reclaim == reclaim and (arg.locktype, arg.offset, arg.length) == (2, 0, 2**64 - 1),
            "LOCK reclaim")
    claim = arg.locker.open_owner
    require(claim.lock_owner.clientid == client and stateid(claim.open_stateid) == stateid(grant.stateid),
            "lock state")
    lock_id = locked.res[2].oplock.resok4.lock_stateid
    grants(grant.stateid, lock_id)
    return (req.owner.owner, claim.lock_owner.owner), lock_id


def writes(group, fh, state, verifier):
    require(len(group) == 2 and {e.args[2].opwrite.offset for e in group} == BLOCKS.keys(),
            "Linux WRITE offsets")
    for rpc in group:
        sent, done = rpc.args[2].opwrite, rpc.res[2].opwrite.resok4
        require(rpc.args[1].opputfh.object == fh and sent.stateid.other == state.other
                and sent.stateid.seqid in (0, state.seqid), "Linux WRITE state")
        require(sent.data == BLOCKS[sent.offset] and done.count == 65536, "Linux WRITE bytes")
        require(sent.stable == done.committed == 0 and done.writeverf == verifier,
                "Linux WRITE stability or verifier")


def reads(group, fh, opened, start, end):
    # Linux may serve all or part of the probe from its page cache.
    results = []
    for rpc in group:
        require(rpc.ops == (53, 22, 25) and start <= rpc.start < rpc.end <= end, "reopen READ order")
        req, reply = rpc.args[2].opread, rpc.res[2].opread.resok4
        require(rpc.args[1].opputfh.object == fh and req.stateid.other == opened.other
                and req.stateid.seqid in (0, opened.seqid), "reopen READ state")
        expected = FULL[req.offset:req.offset + req.count]
        eof = req.offset + len(expected) == len(FULL)
        require(expected and reply.data == expected and reply.eof == eof, "reopen READ bytes")
        results.append([req.offset, req.count, len(expected), eof])
    return results


def recovery(before, after, old_client, new_client, cutoff):
    # Project only the state, data and durability operations of this mounting program.
    allowed = {3, 4, 5, 6, 9, 10, 12, 14, 15, 18, 22, 24, 25, 38, 41, 42, 43, 44, 45, 53, 57, 58}
    require(all(set(e.ops) <= allowed for e in before + after), "unexpected Linux operation")
    expected = {5: (53, 22, 5), 12: (53, 22, 12), 14: (53, 22, 14),
                38: (53, 22, 38, 9), 58: (53, 58)}
    for op, shape in expected.items():
        require(all(e.ops == shape for e in operations(before + after, op)), "Linux call shape")
    held, = operations(before, 5)
    retry, changed, final = operations(after, 5)
    require(before[-1] is held and held.end is None
            and retry.status == 10052 and len(retry.res) == 1, "old COMMIT reached server")
    require(all(e.status == 0 for e in before[:-1] + after
                if e is not retry and e.ops[0] == 53 and len(e.ops) > 1), "Linux file operation failed")
    created, opened = operations(before, 18)
    reclaimed, reopened = operations(after, 18)
    require(created.ops == (53, 22, 18, 10, 3, 9) and created.args[2].opopen.claim.file == b"first"
            and created.args[2].opopen.openhow.opentype == 1
            and created.res[2].opopen.resok4.delegation.delegation_type == 0
            and opened.ops == reopened.ops == (53, 22, 18, 3, 9)
            and reclaimed.ops == (53, 22, 18, 9), "OPEN program")
    handle = created.res[3].opgetfh.resok4.object
    require(handle and all(e.args[1].opputfh.object == handle and
                           e.args[2].opcommit.offset == e.args[2].opcommit.count == 0
                           for e in (held, retry, changed, final)), "whole file COMMIT")
    seed, *original = operations(before, 38)
    resent = operations(after, 38)
    sent, done = seed.args[2].opwrite, seed.res[2].opwrite.resok4
    require(seed.args[1].opputfh.object == handle and sent.offset == 0 and sent.data == BASE
            and sent.stateid.other == created.res[2].opopen.resok4.stateid.other
            and sent.stable == done.committed == 2 and done.count == len(BASE), "stable seed")
    locked, = operations(before, 12)
    relocked, = operations(after, 12)
    owners, old_lock = lock(opened, locked, old_client, False, handle)
    again, new_lock = lock(reclaimed, relocked, new_client, True, handle)
    require(owners == again and all(owners), "owner continuity")
    complete, = operations(after, 58)
    require(not complete.args[1].opreclaim_complete.rca_one_fs, "reclaim scope")
    old, new = done.writeverf, changed.res[2].opcommit.resok4.writeverf
    require(new != old and final.res[2].opcommit.resok4.writeverf == new, "resend verifier")
    writes(original, handle, old_lock, old)
    writes(resent, handle, new_lock, new)
    unlock, = operations(before + after, 14)
    arg = unlock.args[2].oplocku
    require(unlock.args[1].opputfh.object == handle and stateid(arg.lock_stateid) == stateid(new_lock)
            and (arg.locktype, arg.offset, arg.length) == (2, 0, 2**64 - 1), "unlock state")
    seed_close, = operations(before, 4)
    close, last = operations(after, 4)
    for e, start in ((seed_close, created), (close, reclaimed), (last, reopened)):
        require(e.ops == (53, 22, 9, 4) and e.args[1].opputfh.object == handle
                and stateid(e.args[3].opclose.open_stateid) == stateid(start.res[2].opopen.resok4.stateid),
                "CLOSE state")
    require(reopened.args[1].opputfh.object == handle, "reopened file")
    ordered([created], [seed], [seed_close], [opened], [locked], original, [held])
    ordered([retry], [reclaimed], [relocked], [complete], [changed], resent, [final],
            [unlock], [close], [reopened], [last])
    marks = {"baseline": [locked.end, 0], "dirty": [cutoff, 0],
             "rollback": [cutoff, 0], "synced": [cutoff, final.end]}
    require(not operations(before, 25), "READ before reopen")
    req, grant = reopened.args[2].opopen, reopened.res[2].opopen.resok4
    require(req.owner.clientid == new_client and req.claim.claim == 4 and req.openhow.opentype == 0
            and req.share_access == 1 and req.share_deny == grant.delegation.delegation_type == 0
            and grant.stateid.seqid == 1 and grant.stateid.other not in (bytes(12), b"\xff" * 12),
            "read-only reopen")
    readback = reads(operations(after, 25), handle, grant.stateid, reopened.end, last.start)
    return [old.hex(), new.hex()], marks, readback


def controls(raw, obs, before, after, old, new, data, marks):
    import copy
    rejected = []

    def reject(name, reason, function, *args):
        try:
            function(*args)
        except ValueError as exc:
            require(str(exc) == reason, f"wrong rejection of {name}: {exc}")
            rejected.append(name)
        else:
            raise ValueError(f"accepted {name}")

    mode = obs["mode"]
    reject("missing rollback", "backing bytes", readbacks, obs, dict(data, rollback=FULL), mode, marks)
    for label, step, field, value, reason in (
        ("new inode", "synced", "inode", 0, "same inode"),
        ("early fsync", "synced", "boundary", marks["dirty"], "readback order"),
    ):
        changed = copy.deepcopy(obs)
        changed["snapshots"][step][field] = value
        reject(label, reason, readbacks, changed, data, mode, marks)
    reject("relay source", "relay source order", frames, raw["after"],
           ("C" if mode == "hold" else "R") + obs["after"][1:], "after", mode)
    first, = operations(after, 12)
    sent, = [w for w in operations(after, 38) if w.args[2].opwrite.offset == 0]
    last = operations(after, 5)[-1]
    pos = sent.call.index(BLOCKS[0])
    # Marker plus RPC envelope, COMPOUND header, SEQUENCE and PUTFH.
    lock_start = first.start + 4 + 116 + 8 + len(first.args[1].opputfh.object)
    owner = first.args[2].oplock.locker.open_owner.lock_owner.owner
    for label, at, reason in (
        ("lock reclaim", lock_start + 11, "LOCK reclaim"),
        ("lock owner", first.start + 4 + first.call.index(owner), "owner continuity"),
        ("resend offset", sent.start + 4 + pos - 9, "Linux WRITE offsets"),
        ("resend payload", sent.start + 4 + pos + 65535, "Linux WRITE bytes"),
        ("final verifier", last.end - 1, "resend verifier"),
        ("final range", last.start + 4 + len(last.call) - 1, "whole file COMMIT"),
    ):
        bad = bytearray(raw["after"])
        bad[at] ^= 1
        changed, _ = exchanges(bytes(bad), obs["after"], "after", mode)
        reject(label, reason, recovery, before, changed, old, new, len(raw["before"]))
    return rejected


def trial(root, mode, kernel, server, probe):
    import resend_session
    name = f"resend-{mode}"
    paths = {}

    def read(path):
        raw = (root / path).read_bytes()
        paths[path] = sha256(raw).hexdigest()
        return raw

    lines = read(name + ".log").decode().splitlines()
    require([row.split()[:2] for row in lines[:2]] == [["SHA-256", server], ["SHA-256", probe]]
            and lines[-1] == "PASS Linux recovered both unstable blocks during fsync"
            and [line for line in lines if line.startswith("client-a ") and " took " not in line]
            == ["client-a " + op for op in ("create", "hold-lock", "sync-two-blocks", "unlock",
                                              "check-two-blocks", "quit")], "resend driver")
    transport = ["Closed first connection before COMMIT", "Client reconnected"]
    require([line for line in lines if line in transport] == (transport if mode == "disconnect" else []),
            "resend connection log")
    obs = json.loads(read(name + "/observations.json"))
    raw = {ph: read(f"{name}/{ph}.wire") for ph in ("before", "after")}
    before, cb1 = exchanges(raw["before"], obs["before"], "before", mode)
    after, cb2 = exchanges(raw["after"], obs["after"], "after", mode)
    old, new, first, second, session = resend_session.check(before, after, mode)
    require(cb1 == [first] and cb2 == [second], "callback program")
    verifiers, marks, readback = recovery(before, after, old, new, len(raw["before"]))
    data = {step: read(f"{name}/{step}") for step in EXPECTED}
    readbacks(obs, data, mode, marks)
    handle = operations(before, 18)[0].res[3].opgetfh.resok4.object
    guest = resend_guest.check(read(name + ".log.stderr").decode(), mode, kernel, probe, obs["port"],
                               obs["snapshots"]["baseline"]["inode"], crc32(handle),
                               int(session["held_xid"], 16), int(session["retry_xid"], 16), readback)
    rejected = controls(raw, obs, before, after, old, new, data, marks)
    rejected += resend_session.controls(before, after, mode)
    return {"reads": readback, "session": session, "guest": guest, "verifiers": verifiers, "boundaries": marks,
            "connections": len(obs["connections"]), "controls": rejected, "files": paths}


def check(root, kernel):
    sys.path.insert(0, str(root))
    server, probe = [sha256((root / name).read_bytes()).hexdigest() for name in ("server", "mount-probe")]
    trials = {mode: trial(root, mode, kernel, server, probe) for mode in ("hold", "disconnect")}
    require(len({sid for t in trials.values() for sid in t["session"]["session_ids"]}) == 4,
            "reused resend session")
    return {"server": server, "probe": probe, "kernel": kernel, "trials": trials}


if __name__ == "__main__":
    directory, release, image = sys.argv[1:]
    print(json.dumps(check(Path(directory).resolve(strict=True), dict(release=release, image=image)),
                     sort_keys=True))
