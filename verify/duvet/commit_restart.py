"""Recheck AUTH_SYS exchanges and backing observations from restart.py --unstable."""

from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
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


def check(stream, backing):
    require(len(stream) == 22, "RPC roster")
    for xid, (call, _) in enumerate(stream, 1):
        require(call[:4] == words(xid) and call[32:60] == words(0, 7) + b"restart\0"
                + words(1000, 1000, 0), "AUTH_SYS")

    identities, sessions, verifiers = set(), set(), []
    for boot, start in enumerate((0, 8, 15)):
        identity, client, sid = grant(stream, start)
        identities.add(identity)
        sessions.add(sid)

        def call(sequence, *ops):
            args, res = checked(stream[start + 1 + sequence], [53, *ops], sid, sequence, True, [])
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
        owner = lock.locker.open_owner
        require(owner.lock_owner.clientid == client and owner.lock_owner.owner == b"writer-lock"
                and stateid(owner.open_stateid) == stateid(opened.stateid), "LOCK state")
        lock_id = stateid(res[2].oplock.resok4.lock_stateid)

        def write(sequence, level):
            args, res = call(sequence, 22, 38)
            req, done = args[2].opwrite, res[2].opwrite.resok4
            require(stateid(req.stateid) == lock_id, "WRITE state")
            require(req.offset == 0 and done.count == len(req.data) == 32, "WRITE range")
            require(req.stable == done.committed == level, "WRITE stability")
            return req.data, done.writeverf

        if boot == 0:
            baseline, first = write(5, 2)
            pending, verifier = write(6, 0)
            require(baseline != pending, "distinct overwrite")
            require(first == verifier, "WRITE verifier")
        else:
            args, res = call(4, 22, 5) if boot == 1 else call(4, 22, 25, 5)
            require(args[-1].opcommit.offset == args[-1].opcommit.count == 0, "COMMIT range")
            verifier = res[-1].opcommit.resok4.writeverf
            if boot == 1:
                resent, stable = write(5, 2)
                require(resent == pending, "resend payload")
                require(stable == verifier, "resend verifier")
            else:
                read, done = args[2].opread, res[2].opread.resok4
                require(stateid(read.stateid) == (0, bytes(12)) and read.offset == 0
                        and read.count == 4096 and done.eof and done.data == pending, "READ payload")
                args, _ = call(5, 22, 14)
                unlock = args[2].oplocku
                require(stateid(unlock.lock_stateid) == lock_id
                        and (unlock.locktype, unlock.offset, unlock.length) == (2, 3, 11), "LOCKU")
        verifiers.append(verifier.hex())

    require(len(identities) == 1 and len(sessions) == 3, "restart identities")
    require(len(set(verifiers)) == 3, "verifier reuse")
    inode = backing["baseline"][0]
    initial = [inode, sha256(baseline).hexdigest()]
    updated = [inode, sha256(pending).hexdigest()]
    require(type(inode) is int and inode > 0 and backing == {
        "baseline": initial, "pending": updated, "rollback": initial,
        "before_resend": initial, "resent": updated, "recovered": updated,
    }, "backing observations")
    return verifiers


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
        ("SEQUENCE identity", 13, 1, 44), ("filehandle", 14, 0, 124),
        ("LOCK reclaim", 11, 0, 151), ("WRITE state", 14, 0, -61),
        ("WRITE stability", 7, 1, -9), ("WRITE verifier", 7, 1, -1),
        ("resend payload", 14, 0, -1), ("COMMIT range", 13, 0, -1),
        ("READ payload", 20, 1, -17),
    ):
        bad = list(stream)
        pair = list(bad[index])
        frame = bytearray(pair[side])
        frame[offset] ^= 1
        pair[side] = bytes(frame)
        bad[index] = tuple(pair)
        yield reject(reason, bad)
    # A -> B -> A would pass a check of adjacent verifier pairs.
    bad = list(stream)
    request, response = bad[20]
    bad[20] = request, response[:-8] + stream[7][1][-8:]
    yield reject("verifier reuse", bad)
    yield reject("backing observations", stream, {**backing, "rollback": backing["pending"]})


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
    verifiers = check(stream, record["backing"])
    rejected = list(controls(stream, record["backing"]))
    print(json.dumps({"server": server, "bindings": bindings, "captures": captures,
                      "verifiers": verifiers, "controls": rejected, "exchanges": len(stream)},
                     sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
