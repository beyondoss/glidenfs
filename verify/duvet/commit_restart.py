"""Recheck AUTH_SYS exchanges and backing observations from restart.py --unstable."""

from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_resend import grants
from commit_wire import checked, decode, pairs, require, stateid, words


def channel(attrs):
    return (attrs.ca_headerpadsize, attrs.ca_maxrequestsize, attrs.ca_maxresponsesize,
            attrs.ca_maxresponsesize_cached, attrs.ca_maxoperations, attrs.ca_maxrequests,
            attrs.ca_rdma_ird)


def grant(stream, start):
    args, result = decode(stream[start])
    require([a.argop for a in args] == [r.resop for r in result.resarray] == [42]
            and result.status == result.resarray[0].opexchange_id.eir_status == 0, "EXCHANGE_ID")
    offer, client = args[0].opexchange_id, result.resarray[0].opexchange_id.eir_resok4
    require(offer.eia_clientowner.co_ownerid == b"client"
            and offer.eia_flags == offer.eia_state_protect.spa_how == 0
            and client.eir_flags == 0x10000 and client.eir_state_protect.spr_how == 0
            and client.eir_server_owner.so_major_id and client.eir_server_scope, "identity")
    args, result = decode(stream[start + 1])
    require([a.argop for a in args] == [r.resop for r in result.resarray] == [43]
            and result.status == result.resarray[0].opcreate_session.csr_status == 0, "CREATE_SESSION")
    req, session = args[0].opcreate_session, result.resarray[0].opcreate_session.csr_resok4
    require(req.csa_clientid == client.eir_clientid
            and req.csa_sequence == client.eir_sequenceid == session.csr_sequence
            and req.csa_flags == session.csr_flags == 0
            and channel(req.csa_fore_chan_attrs) == channel(session.csr_fore_chan_attrs)
            == (0, 65536, 65536, 2128, 8, 2, [])
            and channel(req.csa_back_chan_attrs) == channel(session.csr_back_chan_attrs)
            == (0, 4096, 4096, 0, 2, 1, []),
            "session grant")
    identity = (offer.eia_clientowner.co_verifier, client.eir_server_owner.so_major_id,
                client.eir_server_scope)
    return identity, client.eir_clientid, session.csr_sessionid


def writer_lock(client, opened, owner, locked):
    require(owner.lock_owner.clientid == client and owner.lock_owner.owner == b"writer-lock"
            and stateid(owner.open_stateid) == stateid(opened), "LOCK state")
    # §8.2.2–3. Validate the grants themselves before comparing their later uses.
    grants(opened, locked)
    return stateid(locked)


# The random bits each start draws (glidenfs_kernels::change::START_MASK).
START_MASK = (1 << 39) - 1


def check_epochs(*verifiers):
    # A verifier is (epoch << 40 | random 39 bits) under one export mask
    # (change::seed, commit::encode_epoch). These fixtures start with fresh recovery
    # state and no warm-up process, so the nth start has epoch n. Removing it must
    # leave one mask over the 25 bits above the random part, bit 39 included.
    require(all(len(value) == 8 for value in verifiers), "verifier epoch")
    values = [int.from_bytes(value, "big") for value in verifiers]
    masks = {(value >> 39) ^ (start << 1) for start, value in enumerate(values, 1)}
    require(len(masks) == 1, "verifier epoch")
    # Each start draws its own random part.
    require(len({value & START_MASK for value in values}) == len(values), "verifier start")


def drift(stream, positions):
    # Alter every verifier in one start alike. Changing a high bit preserves
    # both within-start agreement and distinctness across the three starts.
    changed = list(stream)
    for index, offset in positions:
        request, response = stream[index]
        reply = bytearray(response)
        reply[offset] ^= 0x80
        changed[index] = request, bytes(reply)
    return changed


def same_start(stream, positions, earlier):
    # Give one later start the earlier verifier's random part and keep its counter,
    # as a server that drew the part once would answer.
    changed = list(stream)
    kept = int.from_bytes(earlier, "big") & START_MASK
    for index, offset in positions:
        request, response = stream[index]
        at = offset % len(response)
        value = int.from_bytes(response[at:at + 8], "big") & ~START_MASK | kept
        changed[index] = request, response[:at] + value.to_bytes(8, "big") + response[at + 8:]
    return changed


def check(stream, backing):
    require(len(stream) == 23, "RPC roster")
    for xid, (call, _) in enumerate(stream, 1):
        require(call[:4] == words(xid) and call[32:60] == words(0, 7) + b"restart\0"
                + words(1000, 1000, 0), "AUTH_SYS")

    identities, sessions, verifiers = set(), set(), []
    for boot, start in enumerate((0, 8, 16)):
        identity, client, sid = grant(stream, start)
        identities.add(identity)
        sessions.add(sid)

        def call(sequence, *ops):
            args, res = checked(stream[start + 1 + sequence], [53, *ops], sid, sequence, True, [],
                                reclaim=boot > 0 and sequence <= 3)
            seq = res[0].opsequence.sr_resok4
            require(args[0].opsequence.sa_cachethis and args[0].opsequence.sa_highest_slotid
                    == seq.sr_highest_slotid == seq.sr_target_highest_slotid == 1, "slot grant")
            if ops[0] == 22:
                require(args[1].opputfh.object == handle, "filehandle")
            return args, res

        args, _ = call(1 if boot == 0 else 3, 58)
        require(not args[1].opreclaim_complete.rca_one_fs, "RECLAIM_COMPLETE")
        if boot == 0:
            args, res = call(2, 24, 15, 15, 15, 10)
            handle = res[-1].opgetfh.resok4.object
            require(handle and [a.oplookup.objname for a in args[2:5]] == [b"v000", b"old", b"item"],
                    "lookup")

        seq = 3 if boot == 0 else 1
        args, res = call(seq, 22, 18)
        op, opened = args[2].opopen, res[2].opopen.resok4
        require(op.owner.clientid == client and op.owner.owner == b"writer"
                and op.share_access == 3 and op.share_deny == op.openhow.opentype == 0
                and not (opened.rflags & 2) and opened.delegation.delegation_type == 0
                and op.claim.claim == (1 if boot else 4)
                and (not boot or op.claim.delegate_type == 0), "OPEN reclaim")
        args, res = call(seq + 1, 22, 12)
        lock = args[2].oplock
        require((lock.locktype, lock.offset, lock.length) == (2, 3, 11)
                and lock.reclaim == bool(boot) and lock.locker.new_lock_owner, "LOCK reclaim")
        lock_id = writer_lock(client, opened.stateid, lock.locker.open_owner,
                              res[2].oplock.resok4.lock_stateid)

        def write(sequence, level):
            args, res = call(sequence, 22, 38)
            req, done = args[2].opwrite, res[2].opwrite.resok4
            require(stateid(req.stateid) == lock_id, "WRITE state")
            require(req.offset == 0 and done.count == len(req.data) == 32, "WRITE range")
            require(req.stable == done.committed == level, "WRITE stability")
            return req.data, done.writeverf

        def commit(sequence, expected=None):
            args, res = (call(sequence, 22, 5) if expected is None
                         else call(sequence, 22, 25, 5))
            require(args[-1].opcommit.offset == args[-1].opcommit.count == 0, "COMMIT range")
            if expected is not None:
                read, done = args[2].opread, res[2].opread.resok4
                require(stateid(read.stateid) == (0, bytes(12)) and read.offset == 0
                        and read.count == 4096 and done.eof and done.data == expected,
                        "pre-resend READ" if boot == 1 else "READ payload")
            return res[-1].opcommit.resok4.writeverf

        if boot == 0:
            baseline, first = write(5, 2)
            pending, verifier = write(6, 0)
            require(baseline != pending, "distinct overwrite")
            require(first == verifier, "WRITE verifier")
        elif boot == 1:
            verifier = commit(4)
            require(verifier != first, "lost WRITE verifier")
            require(commit(5, baseline) == verifier, "empty COMMIT verifier")
            resent, stable = write(6, 2)
            require(resent == pending, "resend payload")
            require(stable == verifier, "resend verifier")
            clean_loss = dict(commit_xid=start+6, read_commit_xid=start+7,
                              resend_xid=start+8, verifier=verifier.hex())
        else:
            verifier = commit(4, pending)
            args, _ = call(5, 22, 14)
            unlock = args[2].oplocku
            require(stateid(unlock.lock_stateid) == lock_id
                    and (unlock.locktype, unlock.offset, unlock.length) == (2, 3, 11), "LOCKU")
        verifiers.append(verifier)

    require(len(identities) == 1 and len(sessions) == 3, "restart identities")
    require(len(set(verifiers)) == 3, "verifier reuse")
    check_epochs(*verifiers)
    inode = backing["baseline"][0]
    initial = [inode, sha256(baseline).hexdigest()]
    updated = [inode, sha256(pending).hexdigest()]
    require(type(inode) is int and inode > 0 and backing == {
        "baseline": initial, "pending": updated, "rollback": initial,
        "before_commit": initial, "before_resend": initial, "resent": updated, "recovered": updated,
    }, "backing observations")
    return [value.hex() for value in verifiers], clean_loss


def controls(stream, backing):
    def reject(reason, test, observed=backing):
        try:
            check(test, observed)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    yield reject("RPC roster", stream[:-1])
    for reason, index, side, offset in (
        ("SEQUENCE identity", 13, 1, 44), ("filehandle", 15, 0, 124),
        ("LOCK reclaim", 11, 0, 151), ("WRITE state", 15, 0, -61),
        ("WRITE stability", 7, 1, -9), ("WRITE verifier", 7, 1, -1),
        ("resend payload", 15, 0, -1), ("COMMIT range", 13, 0, -1),
        ("pre-resend READ", 14, 1, -17), ("empty COMMIT verifier", 14, 1, -1),
        ("READ payload", 21, 1, -17),
    ):
        bad = list(stream)
        pair = list(bad[index])
        frame = bytearray(pair[side])
        frame[offset] ^= 1
        pair[side] = bytes(frame)
        bad[index] = tuple(pair)
        yield reject(reason, bad)
    bad = list(stream)
    request, response = bad[13]
    bad[13] = request, response[:-8] + stream[7][1][-8:]
    yield reject("lost WRITE verifier", bad)
    # An empty flush returning IO has no verifier payload.
    bad[13] = request, response[:24] + words(5) + response[28:-12] + words(5)
    yield reject("operation results", bad)
    # A -> B -> A would pass a check of adjacent verifier pairs.
    bad = list(stream)
    request, response = bad[21]
    bad[21] = request, response[:-8] + stream[7][1][-8:]
    yield reject("verifier reuse", bad)
    # Both COMMIT replies and the FILE_SYNC resend end in the second verifier.
    second = (13, -8), (14, -8), (15, -8)
    yield reject("verifier epoch", drift(stream, second))
    yield reject("verifier start", same_start(stream, second, stream[7][1][-8:]))
    for stage in ("rollback", "before_commit", "before_resend"):
        yield reject("backing observations", stream, {**backing, stage: backing["pending"]})


def main(run):
    sys.path.insert(0, str(run))
    bindings = {str(p.relative_to(run)): sha256(p.read_bytes()).hexdigest()
                for p in (run / "xdrdef").glob("*.py")}
    files = {name: (run / name).read_bytes()
             for name in ("restart.log", "restart.wire", "restart-observations.json")}
    captures = {name: sha256(data).hexdigest() for name, data in files.items()}
    server = sha256((run / "server").read_bytes()).hexdigest()
    require(files["restart.log"].decode().splitlines() == [
        f"Server SHA-256 {server}",
        "PASS simulated UNSTABLE loss, COMMIT verifier change, FILE_SYNC retry and second restart",
    ], "restart log")
    record = json.loads(files["restart-observations.json"])
    require(record["server"] == server and record["wire"] == captures["restart.wire"], "restart build")
    stream = list(pairs(files["restart.wire"]))
    verifiers, clean_loss = check(stream, record["backing"])
    rejected = list(controls(stream, record["backing"]))
    print(json.dumps({"server": server, "bindings": bindings, "captures": captures,
                      "verifiers": verifiers, "clean_loss": clean_loss, "controls": rejected, "exchanges": len(stream)},
                     sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
