"""Decode both boots of the same-client COMMIT reclaim trial with pynfs."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reclaim_disk

from commit_restart import channel, check_epochs, drift, same_start
from commit_wire import checked, decode, pairs, require, server_id, stateid, words


BASE = b"A" * 4096
PENDING = b"B" * 4096


def grant(stream, candidate, owner):
    args, res = decode(stream[0])
    require([a.argop for a in args] == [r.resop for r in res.resarray] == [42]
            and res.status == res.resarray[0].opexchange_id.eir_status == 0, "EXCHANGE_ID")
    offer, exchange = args[0].opexchange_id, res.resarray[0].opexchange_id.eir_resok4
    require(offer.eia_clientowner.co_ownerid == b"client" and offer.eia_clientowner.co_verifier == owner
            and offer.eia_flags == offer.eia_state_protect.spa_how == exchange.eir_state_protect.spr_how == 0
            and not offer.eia_client_impl_id and exchange.eir_flags == (0x10000 if candidate else 0x20001),
            "reclaim identity")
    args, res = decode(stream[1])
    require([a.argop for a in args] == [r.resop for r in res.resarray] == [43]
            and res.status == res.resarray[0].opcreate_session.csr_status == 0, "CREATE_SESSION")
    req, session = args[0].opcreate_session, res.resarray[0].opcreate_session.csr_resok4
    require(req.csa_clientid == exchange.eir_clientid
            and req.csa_sequence == exchange.eir_sequenceid == session.csr_sequence
            and req.csa_flags == session.csr_flags == req.csa_cb_program == 0
            and [sec.cb_secflavor for sec in req.csa_sec_parms] == [0]
            and channel(req.csa_fore_chan_attrs) == channel(session.csr_fore_chan_attrs)
            == (0, 65536, 65536, 2128, 8, 2, [])
            and channel(req.csa_back_chan_attrs) == channel(session.csr_back_chan_attrs)
            == (0, 4096, 4096, 0, 2, 1, []), "session grant")
    return server_id(exchange)[:2], exchange.eir_clientid, session.csr_sessionid


def readback(req, done, opened, resent):
    require(stateid(req.stateid) == opened and req.offset == 0 and req.count == 4096 and not done.eof,
            "READ request")
    if resent:
        require(done.data == PENDING, "resend READ")
    else:
        # Before the resend, any subset of the UNSTABLE overwrite may have survived.
        require(len(done.data) == 4096 and set(done.data) <= set(b"AB"), "recovered READ")
    return done.data


def wire(first, second, candidate, owner):
    require(len(first) == 7 and len(second) in (9, 10), "RPC roster")
    returned = len(second) - 9
    start = int.from_bytes(first[0][0][:4], "big")
    for xid, (req, res) in enumerate(first + second, start):
        require(req[:4] == res[:4] == words(xid) and req[32:60] == words(0, 7) + b"restart\0"
                + words(1000, 1000, 0), "RPC identity")

    for reboot, stream in enumerate((first, second)):
        identity, client, sid = grant(stream, candidate, owner)
        if reboot:
            require(identity == previous and sid != previous_sid, "restart identities")
        else:
            previous, previous_sid = identity, sid

        def call(seq, *ops):
            args, res = checked(stream[seq + 1], [53, *ops], sid, seq, candidate, [],
                                reclaim=bool(reboot) and seq <= 2 + returned)
            req, done = args[0].opsequence, res[0].opsequence.sr_resok4
            require(req.sa_highest_slotid == done.sr_highest_slotid == done.sr_target_highest_slotid == 1
                    and req.sa_cachethis == (25 not in ops), "slot grant")
            if ops[0] == 22:
                require(args[1].opputfh.object == handle, "filehandle")
            return args, res

        def complete(seq):
            args, _ = call(seq, 58)
            require(not args[1].opreclaim_complete.rca_one_fs, "RECLAIM_COMPLETE")

        if not reboot:
            complete(1)
            args, res = call(2, 24, 15, 15, 15, 10)
            handle = res[-1].opgetfh.resok4.object
            require(0 < len(handle) <= 128 and [a.oplookup.objname for a in args[2:5]]
                    == [b"v000", b"d000", b"data"], "lookup")

        args, res = call(1 if reboot else 3, 22, 18)
        op, result = args[2].opopen, res[2].opopen.resok4
        require(op.owner.clientid == client and op.owner.owner == b"writer"
                and op.share_access == 3 and op.seqid == op.share_deny == op.openhow.opentype == 0
                and op.claim.claim == (1 if reboot else 4) and (not reboot or op.claim.delegate_type == 0)
                and not (result.rflags & 2)
                and result.stateid.seqid == 1 and result.stateid.other not in (bytes(12), b"\xff"*12),
                "OPEN reclaim")
        opened = stateid(result.stateid)
        delegation = result.delegation
        if reboot and returned:
            require(not candidate and delegation.delegation_type == 2 and delegation.write.recall,
                    "immediate recall")
            grant_id = stateid(delegation.write.stateid)
            args, _ = call(2, 22, 8)
            require(grant_id != opened and grant_id[1] not in (bytes(12), b"\xff"*12)
                    and stateid(args[2].opdelegreturn.deleg_stateid) == grant_id, "DELEGRETURN")
        else:
            require(delegation.delegation_type == 0, "unexpected delegation")

        def write(seq, data, stability):
            args, res = call(seq, 22, 38)
            req, done = args[2].opwrite, res[2].opwrite.resok4
            require(stateid(req.stateid) == opened and req.offset == 0 and done.count == 4096
                    and req.data == data, "WRITE payload or state")
            require(req.stable == done.committed == stability, "WRITE stability")
            return done.writeverf

        def commit(seq):
            args, res = call(seq, 22, 5, 10)
            require(args[2].opcommit.offset == args[2].opcommit.count == 0, "COMMIT range")
            require(res[3].opgetfh.resok4.object == handle, "COMMIT GETFH")
            return res[2].opcommit.resok4.writeverf

        def read(seq, resent):
            args, res = call(seq, 22, 25)
            return readback(args[2].opread, res[2].opread.resok4, opened, resent)

        if not reboot:
            old = write(4, BASE, 2)
            require(write(5, PENDING, 0) == old, "WRITE verifier")
        else:
            complete(2 + returned)
            new = commit(3 + returned)
            require(new != old, "unchanged verifier")
            recovered = read(4 + returned, False)
            require(write(5 + returned, PENDING, 2) == new, "resend verifier")
            require(commit(6 + returned) == new, "COMMIT verifier")
            read(7 + returned, True)
    if candidate:
        check_epochs(old, new)
    return dict(returned=bool(returned), old_verifier=old.hex(), new_verifier=new.hex(), intact=recovered == PENDING,
                recovered_sha256=sha256(recovered).hexdigest(), fh_sha256=sha256(handle).hexdigest())


def controls(first, second, candidate, owner):
    """Run on the original pairs, changing only scratch copies of individual frames."""
    def reject(reason, streams):
        try:
            wire(*streams, candidate, owner)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    returned = wire(first, second, candidate, owner)["returned"]
    yield reject("RPC roster", (first, second[:-2]))
    if returned:
        call, reply = second[3]
        broken = call[:-1] + bytes([call[-1] ^ 1])
        yield reject("DELEGRETURN", (first, second[:3] + [(broken, reply)] + second[4:]))
    for reason, boot, index, side, offset in (
        ("RPC identity", 1, 0, 0, 0), ("reclaim identity", 1, 0, 0, 84),
        ("restart identities", 1, 0, 1, 76), ("SEQUENCE identity", 1, 2, 1, 44),
        ("OPEN reclaim", 1, 2, 0, -1), ("RECLAIM_COMPLETE", 1, 3, 0, -1),
        ("WRITE stability", 0, 6, 1, -9), ("WRITE verifier", 0, 6, 1, -1),
        ("filehandle", 1, 4, 0, 124), ("COMMIT range", 1, 4, 0, -5),
        ("COMMIT GETFH", 1, 4, 1, 116), ("slot grant", 1, 5, 0, 115),
        ("READ request", 1, 5, 0, -13), ("recovered READ", 1, 5, 1, -1),
        ("WRITE payload or state", 1, 6, 0, -1), ("resend verifier", 1, 6, 1, -1),
        ("COMMIT verifier", 1, 7, 1, 96), ("resend READ", 1, 8, 1, -1),
    ):
        if returned and boot == 1 and index >= 3:
            index += 1
        streams = list(first), list(second)
        pair = list(streams[boot][index])
        frame = bytearray(pair[side])
        frame[offset] ^= 1
        pair[side] = bytes(frame)
        streams[boot][index] = tuple(pair)
        yield reject(reason, streams)
    # Accepted RPC and compound headers (36), SEQUENCE (44), PUTFH (8), COMMIT op/status (8).
    changed = list(second)
    req, res = changed[4 + returned]
    changed[4 + returned] = req, res[:96] + first[6][1][-8:] + res[104:]
    yield reject("unchanged verifier", (first, changed))
    if candidate:
        # Both COMMIT replies have GETFH after the verifier. WRITE ends with it.
        positions = (4, 96), (6, -8), (7, 96)
        yield reject("verifier epoch", (first, drift(second, positions)))
        yield reject("verifier start", (first, same_start(second, positions, first[6][1][-8:])))


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def boot_identity(trace, volume):
    pattern = r"^RECLAIM_STATE ([a-f0-9-]{36}) ([a-f0-9-]{36}) ([a-f0-9-]{36}) ([a-f0-9]{64})$"
    records = list(re.finditer(pattern, trace, re.M))
    stop = "Server QEMU exited 137 after SIGKILL"
    require(len(records) == 2 and trace.count(stop) == 1 and
            records[0].end() < trace.index(stop) < records[1].start(), "reclaim boots")
    first, second = [r.groups() for r in records]
    require(first[0] != second[0] and first[1:] == second[1:]
            and first[1] != first[2] == volume, "reclaim volume or state")
    return [first[0], second[0]]


def check_reservations(trace, boots, candidate):
    # Before power loss, after reboot before service, and after reattachment.
    # The first two state digests must also agree, including the full epoch record.
    events = [s for s in trace.splitlines() if s.startswith(("RECLAIM_STATE", "RECLAIM_EPOCH"))]
    expected = [f"RECLAIM_STATE {boot}" for boot in boots]
    if candidate:
        expected = [f"RECLAIM_EPOCH {boots[0]} 0000000000000001", expected[0],
                    f"RECLAIM_EPOCH {boots[1]} 0000000000000001", expected[1],
                    f"RECLAIM_EPOCH {boots[1]} 0000000000000002"]
    require([" ".join(s.split()[:2]) if s.startswith("RECLAIM_STATE ") else s for s in events] == expected,
            "reclaim epoch record")


def storage_directory(output, target, glide):
    lines = output.splitlines()
    match = re.fullmatch(r"Evidence (.+) \(minio nfs\)", lines[0])
    require(match and lines[1].startswith(glide + "  "), "reclaim storage build")
    store = Path(match[1])
    require(store.parent == target and store.resolve(strict=True) == store
            and re.fullmatch(r"persistent\.\w{8}", store.name), "reclaim store")
    markers = ["first READY", "first DRAINED", "READY", "ARMED",
               "Storage QEMU exited 137 after SIGKILL", "DEAD", "replay READY", "REPLAYED",
               "RESTORED", "replay DRAINED", "replay STOPPED", "replay multipart cleanup verified"]
    require([s for s in lines if s in markers] == markers and
            lines.index("replay READY") < lines.index("first/before.img: OK") < lines.index("REPLAYED")
            < lines.index("restored.img: OK") < lines.index("RESTORED"), "reclaim storage phases")
    return store


def trial(directory, candidate, target, server, glide, kernel):
    manifest = re.fullmatch(r"owner=([0-9a-f]{16}) validated_to_cut_request_ns=(\d+)\n",
                            (directory / "manifest").read_text())
    require(manifest, "reclaim manifest")
    args = [list(pairs((directory / name).read_bytes())) for name in ("before.wire", "after.wire")]
    owner = bytes.fromhex(manifest[1])
    result = wire(*args, candidate, owner)
    rejected = list(controls(*args, candidate, owner))
    logs = (directory / "server.log").read_text().splitlines()
    require(len(logs) == 8 and [logs[n] for n in (0, 2, 4, 7)]
            == ["READY", "OBSERVED NFS_DEAD", "READY", "OBSERVED STOPPED"], "reclaim guest order")
    output = (directory / "storage.log").read_text()
    store = storage_directory(output, target, glide)
    disk = reclaim_disk.check(store, [logs[i] for i in (1, 3, 5, 6)], result["recovered_sha256"])
    require(result["intact"] == (disk["lost_bytes"] == 0) and
            f"{disk['disk']['replay/read.img']}  replay/read.img" in output.splitlines(), "reclaim image")
    trace = (directory / "server.stderr").read_text()
    boots = boot_identity(trace, disk["volume_uuid"])
    check_reservations(trace, boots, candidate)

    def hashes(suffix):
        return re.findall(r"^([0-9a-f]{64})  .+" + re.escape(suffix) + "$", trace, re.M)

    require(re.findall(r"^([0-9a-f]{64})  /boot/vmlinuz-[^/\n]+$", trace, re.M) == [kernel]
            and hashes("/root/bin/glidenfs") == ([server] if candidate else [])
            and all(hashes("/root/" + name) == [digest(HERE.parent / "linux" / name)]
                    for name in ("init", "reclaim")), "reclaim guest build")
    return {**result, **disk, "controls": rejected, "owner": manifest[1], "boots": boots,
            "validated_to_cut_request_ns": int(manifest[2]), "store": store.name,
            "captures": {name: digest(directory / name) for name in
                         ("manifest", "before.wire", "after.wire", "storage.log", "storage.stderr",
                          "server.log", "server.stderr")}}


def check(build, directory, target, kernel):
    sys.path.insert(0, str(build))
    server = digest(build / "server")
    verdict = re.fullmatch(r"server=([a-f0-9]{64}) glidefs=([a-f0-9]{64})\n",
                           (directory / "verdict").read_text())
    require(verdict and verdict[1] == server, "reclaim server")
    trials = {peer: trial(directory / peer, peer == "candidate", target, server, verdict[2], kernel)
              for peer in ("linux", "candidate")}
    left, right = trials.values()
    require(left["owner"] == right["owner"] and left["volume_uuid"] != right["volume_uuid"]
            and left["store"] != right["store"] and len(set(left["boots"] + right["boots"])) == 4,
            "reused reclaim trial")
    return {"server": server, "glidefs": verdict[2], "kernel": kernel, "trials": trials}


if __name__ == "__main__":
    build, directory, target = [Path(p).resolve(strict=True) for p in sys.argv[1:4]]
    print(json.dumps(check(build, directory, target, sys.argv[4]), sort_keys=True))
