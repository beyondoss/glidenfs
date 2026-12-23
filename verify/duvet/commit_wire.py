"""Decode the paired COMMIT windows with the pinned pynfs XDR bindings.

Only the fixture RPC envelopes and the framing are local to this reader.
Other windows deliberately contain malformed NFS requests.
"""
from hashlib import sha256
from itertools import permutations
import json
import re
from pathlib import Path
import struct
import sys


# The names of the server threads that run requests, which is how ext4 trace
# lines name the caller of fsync: a connection's reader keeps its export
# process's name (server/child.rs), a worker has its own (rpc/workers.rs). Which
# of the two runs a request is the server's choice (nfs/placement.rs).
SERVER_THREAD = "(?:glidenfs|nfs-worker)"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def words(*values):
    return struct.pack(f">{len(values)}I", *values)


def pairs(raw):
    pos = 0

    def frame():
        nonlocal pos
        n, = struct.unpack_from(">I", raw, pos)
        pos += 4
        require(0 < n <= len(raw) - pos, "invalid frame length")
        pos += n
        return raw[pos-n:pos]

    while pos < len(raw):
        call, reply = frame(), frame()
        require(len(call) >= 8 and len(reply) >= 8 and call[:4] == reply[:4]
                and call[4:8] == words(0) and reply[4:8] == words(1), "RPC pair")
        yield call, reply


def decode(pair, *, invalid_write=False):
    from xdrdef.nfs4_pack import NFS4Unpacker, XDRError
    call, reply = pair
    require(call[4:32] == words(0, 2, 100003, 4, 1, 1, 28) and call[60:68] == words(0, 0)
            and reply[4:24] == words(1, 0, 0, 0, 0), "RPC envelope")
    x, y = NFS4Unpacker(call[68:]), NFS4Unpacker(reply[24:])
    if invalid_write:
        # Relax just the signed stable_how4 discriminator. Require its
        # exact out-of-domain value below, with all other XDR checks on.
        x.unpack_stable_how4 = x.unpack_int
    req, res = x.unpack_COMPOUND4args(), y.unpack_COMPOUND4res()
    x.done()
    try:
        y.done()
    except XDRError as error:
        raise ValueError("error payload" if res.status else "success payload") from error
    require(req.minorversion == 1 and req.tag == res.tag == b"", "COMPOUND header")
    return req.argarray, res


RANGES = [(37, 601), (4097, 0), (0, 0)]
WRITES = [(0, 0x45), (1048576 - 4096, 0xab), (1048576 - 4096, 0)]


def positions(stream):
    # Identify candidate request forms before decoding. The separate
    # whole-file COMMIT with no GETFH is outside the measured window.
    typed, main = [], []
    for i, (q, _) in enumerate(stream):
        if q[80:84] != words(53):
            continue
        n = int.from_bytes(q[76:80], "big")
        head = q[116:120]
        pos = 116
        if head == words(22):
            size = int.from_bytes(q[120:124], "big")
            pos = 124 + ((size + 3) & ~3)
        elif head == words(24):
            pos = 120
        if q[pos:pos+8] == words(32, 22):
            # SAVEFH, PUTFH and optionally RESTOREFH before COMMIT.
            size = int.from_bytes(q[pos+8:pos+12], "big")
            pos += 12 + ((size + 3) & ~3)
            if q[pos:pos+4] == words(5) or q[pos:pos+8] == words(31, 5):
                main.append(i)
        elif q[pos:pos+16] == words(9, 1, 2, 5):
            typed.append(i)
        elif q[pos:pos+4] == words(5) and (n == 4 or head == words(5) or len(q) < pos + 16):
            main.append(i)
    return typed, main


def window(stream, writer):
    typed, main = positions(stream)
    require(len(typed) == (6 if writer else 0) and len(main) == (50 if writer else 12),
            "COMMIT roster")
    start = main[0] - int(writer)
    require(start > 0, "missing setup")
    # Writer interleaves three WRITE, COMMIT, retry, READ groups.
    indices = [1, 2, 5, 6, 9, 10, *range(12, 56)] if writer else range(12)
    require(main == [start + i for i in indices], "COMMIT order")
    require(all(0 < i == j - 1 < start - 1 for i, j in zip(typed[::2], typed[1::2])),
            "typed request order")
    return typed[::2], stream[start:main[-1]+1], start


def stateid(value):
    return value.seqid, value.other


def server_id(exchange):
    # §2.10.4. Compare the minor ID only within a live profile. It may
    # change on restart. Use the scope and major ID for logical identity.
    owner = exchange.eir_server_owner
    require(exchange.eir_server_scope and owner.so_major_id, "empty server identity")
    return exchange.eir_server_scope, owner.so_major_id, owner.so_minor_id


def setup(stream, session, writer, candidate, *, min_ops=0):
    client = state = None
    exchanges = {}
    handles = {}
    # Decode only successful exchanges, grants and lookup/open shapes used
    # to assign the handles. Ignore other sessions in the same capture.
    for pair in stream:
        call = pair[0]
        if call[76:84] == words(1, 42) and pair[1][24:28] == words(0):
            args, res = decode(pair)
            require([a.argop for a in args] == [r.resop for r in res.resarray] == [42]
                    and res.status == res.resarray[0].opexchange_id.eir_status == 0, "EXCHANGE_ID")
            exchange = res.resarray[0].opexchange_id.eir_resok4
            exchanges[exchange.eir_clientid] = args[0].opexchange_id, exchange
        if call[76:84] == words(1, 43):
            args, res = decode(pair)
            if res.status:
                continue
            require([a.argop for a in args] == [r.resop for r in res.resarray] == [43]
                    and res.resarray[0].opcreate_session.csr_status == 0, "CREATE_SESSION")
            grant = res.resarray[0].opcreate_session.csr_resok4
            if grant.csr_sessionid == session:
                req = args[0].opcreate_session
                require(client is None and req.csa_flags == grant.csr_flags == 0, "session grant")
                require(grant.csr_fore_chan_attrs.ca_maxoperations >= min_ops, "COMMIT operation grant")
                client = req.csa_clientid
                require(client in exchanges, "missing EXCHANGE_ID")
                offer, matched = exchanges[client]
                role = matched.eir_flags & 0x70000
                require(offer.eia_flags == 0 and role == (0x10000 if candidate else 0x20000), "server role")
                negotiation = {"requested": req.csa_flags, "granted": grant.csr_flags, "role": role}
                require(matched.eir_sequenceid == req.csa_sequence == grant.csr_sequence,
                        "EXCHANGE_ID sequence")
                identity = server_id(matched)
        if not writer or call[76:84] != words(4, 53) or call[84:100] != session:
            continue
        if not call.endswith(words(10)) or call[116:120] not in (words(22), words(24)):
            continue
        args, res = decode(pair)
        if res.status or args[3].argop != 10 or args[2].argop not in (15, 18):
            continue
        name = args[2].oplookup.objname if args[2].argop == 15 else args[2].opopen.claim.file
        if name not in (b"v000", b"d000", b"item", b"data") or name in handles:
            continue
        parent = {b"d000": b"v000", b"item": b"d000", b"data": b"d000"}.get(name)
        if parent is None:
            require(args[1].argop == 24, "wrong volume parent")
        else:
            require(args[1].opputfh.object == handles[parent], "wrong file parent")
        require([a.argop for a in args] == [r.resop for r in res.resarray]
                and res.resarray[0].opsequence.sr_resok4.sr_sessionid == session, "grant result")
        handles[name] = res.resarray[3].opgetfh.resok4.object
        if name == b"data" and args[2].argop == 18 and args[2].opopen.share_access == 3:
            state = stateid(res.resarray[2].opopen.resok4.stateid)
    require(client is not None, "missing session grant")
    if writer:
        require(len(set(handles.values())) == 4 and all(handles.values()), "missing handles")
    return client, handles, state, identity, negotiation


def checked(pair, ops, sid, seq, candidate, flags, status=0, retry=None, short=None, file=None, stop=None,
            reclaim=False):
    if short is None:
        args, result = decode(pair, invalid_write=status == 10036 and 38 in ops)
    else:
        # Require exact original bytes including the end of the RPC.
        # Complete only a scratch copy for the generated XDR reader.
        prefix = words(22, len(file)) + file + bytes(-len(file) % 4)
        require(pair[0][116:] == prefix + words(5) + bytes(short), "short COMMIT")
        args, result = decode((pair[0] + bytes(12-short), pair[1]))
    res = result.resarray
    expected_ops = ops[:stop] if stop else (ops[:-1] if status and ops[-1] == 10 else ops)
    require([a.argop for a in args] == ops and result.status == status
            and [r.resop for r in res] == expected_ops
            and res[0].opsequence.sr_status == 0
            and all((r.optest_stateid.tsr_status if r.resop == 55 else r.switch.status) == 0
                    for r in res[1:-1]), "operation results")
    terminal = res[-1].switch
    require((terminal.rcr_status if res[-1].resop == 58 else terminal.status) == status, "terminal status")
    a, r = args[0].opsequence, res[0].opsequence.sr_resok4
    require(a.sa_sessionid == r.sr_sessionid == sid and a.sa_slotid == r.sr_slotid == 0
            and a.sa_sequenceid == r.sr_sequenceid == seq, "SEQUENCE identity")
    # SEQ4_STATUS_CB_PATH_DOWN is always set on the candidate (no callback path). Until the client's
    # global RECLAIM_COMPLETE, SEQ4_STATUS_RESTART_RECLAIM_NEEDED is also set (RFC 8881 18.46.3).
    require(r.sr_status_flags in ((1 | 0x100 * reclaim,) if candidate else (0, 1)), "callback flags")
    if 5 in ops:
        require(a.sa_cachethis, "cachethis")
        flags.append(r.sr_status_flags)
    # 24-byte accepted RPC header, 12-byte compound header and
    # 44-byte SEQUENCE result with a fixed-width session ID.
    if retry:
        require(pair[0][:4] != retry[0][:4] and pair[0][4:] == retry[0][4:]
                and pair[1][80:] == retry[1][80:], "different retry")
    return args, res


def sequenced(pair, ops, sid, seq, candidate, flags, status=0, retry=None, reclaim=False):
    args, res = checked(pair, [53, *ops], sid, seq, candidate, flags, status, retry, reclaim=reclaim)
    a, r = args[0].opsequence, res[0].opsequence.sr_resok4
    require(a.sa_highest_slotid == r.sr_highest_slotid == r.sr_target_highest_slotid == 0
            and a.sa_cachethis == (25 not in ops), "slot limits or cachethis")
    return args, res


def open_file(stream, candidate, nonce, *, name=b"data", reclaim=False):
    # reclaim: the client re-attached after a restart, so its RECLAIM_COMPLETE SEQUENCE still
    # carries SEQ4_STATUS_RESTART_RECLAIM_NEEDED (RFC 8881 18.46.3).
    require(len(stream) >= 6, "RPC roster")
    for xid, (request, reply) in enumerate(stream, 1):
        require(request[:4] == reply[:4] == words(xid) and request[32:60] ==
                words(0, 5) + b"bench\0\0\0" + words(1000, 1000, 0), "RPC identity")

    args, res = decode(stream[0])
    require([a.argop for a in args] == [r.resop for r in res.resarray] == [42]
            and res.status == res.resarray[0].opexchange_id.eir_status == 0, "EXCHANGE_ID")
    offer, client = args[0].opexchange_id, res.resarray[0].opexchange_id.eir_resok4
    owner = f"bench-{nonce}-0".encode()
    require(offer.eia_clientowner.co_ownerid == owner
            and offer.eia_clientowner.co_verifier == nonce.to_bytes(8, "big")
            and offer.eia_flags == offer.eia_state_protect.spa_how == 0, "EXCHANGE_ID")
    require(client.eir_flags & 0x70000 == (0x10000 if candidate else 0x20000)
            and client.eir_state_protect.spr_how == 0, "server role")
    args, res = decode(stream[1])
    require([a.argop for a in args] == [r.resop for r in res.resarray] == [43]
            and res.status == res.resarray[0].opcreate_session.csr_status == 0, "CREATE_SESSION")
    req, grant = args[0].opcreate_session, res.resarray[0].opcreate_session.csr_resok4
    fore = grant.csr_fore_chan_attrs
    require(req.csa_clientid == client.eir_clientid
            and req.csa_sequence == client.eir_sequenceid == grant.csr_sequence
            and req.csa_flags == grant.csr_flags == 0
            and req.csa_fore_chan_attrs.ca_maxrequests == fore.ca_maxrequests == 1
            and 4 <= fore.ca_maxoperations <= req.csa_fore_chan_attrs.ca_maxoperations == 16,
            "CREATE_SESSION")
    sid = grant.csr_sessionid

    def call(seq, *ops):
        return sequenced(stream[seq+1], ops, sid, seq, candidate, [], reclaim=reclaim and seq == 1)

    args, _ = call(1, 58)
    require(not args[1].opreclaim_complete.rca_one_fs, "RECLAIM_COMPLETE")
    args, res = call(2, 24, 15, 10)
    volume = res[3].opgetfh.resok4.object
    require(args[2].oplookup.objname == b"v000", "volume")
    args, res = call(3, 22, 15, 10)
    directory = res[3].opgetfh.resok4.object
    require(args[1].opputfh.object == volume and args[2].oplookup.objname == b"d000", "directory")
    args, res = call(4, 22, 18, 10)
    op, opened = args[2].opopen, res[2].opopen.resok4
    handle = res[3].opgetfh.resok4.object
    require(args[1].opputfh.object == directory and op.owner.clientid == client.eir_clientid
            and op.owner.owner == owner and op.share_access == 3 and op.share_deny == 0
            and op.seqid == op.openhow.opentype == op.claim.claim == 0 and op.claim.file == name
            and opened.stateid.seqid == 1 and opened.stateid.other not in (bytes(12), b"\xff"*12)
            and not (opened.rflags & 2)
            and all((volume, directory, handle)) and len({volume, directory, handle}) == 3, "OPEN")
    return sid, handle, stateid(opened.stateid)


def check_access(directory, reader, writer, candidate):
    """Match the two RPC histories and the guest's ten inode observations."""
    from xdrdef.nfs4_pack import NFS4Unpacker
    require(len(reader) == 29 and len(writer) == 43, "access roster")
    manifest = (directory / "manifest").read_text().splitlines()
    nonce = int(manifest[0].split()[0].removeprefix("owner="))
    guest = [line for line in (directory / "stdout").read_text().splitlines()
             if line.startswith("OBSERVED ")]
    require(guest[:1] == [f"OBSERVED SEED suite-{nonce:016x} owners"], "access trial")
    sessions, clients = set(), set()
    for stream, owner in ((reader, nonce), (writer, nonce ^ (2**64-1))):
        ident = decode(stream[0])[0][0].opexchange_id.eia_clientowner
        require(ident.co_ownerid == f"bench-{owner}-0".encode(), "access client")
        sid = decode(stream[2])[0][0].opsequence.sa_sessionid
        client, handles, *_ = setup(stream[:7], sid, stream is reader, candidate)
        sessions.add(sid)
        clients.add(client)
        if stream is reader:
            objects, observer = handles, sid
    require(len(clients) == len(sessions) == 2, "access sessions")
    item, data = objects[b"item"], objects[b"data"]
    flags = []
    peer = "GlideNfs" if candidate else "Linux"
    index, seq = 7, 6
    inodes, markers = {}, []
    for step, mode in enumerate([0o644, 0o644, 0o400, 0o644, 0o400, 0o644,
                                 0o400, 0o644, 0o666, 0o400, 0o666, 0o644], -1):
        obj = item if step in (-1, 1, 2) else data
        if 1 <= step <= 4:
            for retry in [None, reader[index]]:
                args, res = checked(reader[index], [53, 22, 34, 9, 10], observer, seq,
                                    candidate, flags, retry=retry)
                change = args[2].opsetattr.obj_attributes
                require(args[1].opputfh.object == res[-1].opgetfh.resok4.object == obj
                        and change.attrmask == [0, 2] and change.attr_vals == words(mode), "access SETATTR")
                index += 1
            seq += 1
        args, res = checked(reader[index], [53, 22, 9], observer, seq, candidate, flags)
        attr = res[2].opgetattr.resok4.obj_attributes
        require(args[1].opputfh.object == obj
                and args[2].opgetattr.attr_request == attr.attrmask == [0x10000a, 50], "access bitmap")
        x = NFS4Unpacker(attr.attr_vals)
        require(x.unpack_fattr4_type() == 1, "access regular file")
        x.unpack_fattr4_change()
        ino = x.unpack_fattr4_fileid()
        uid, gid = ("1111", "37") if 7 <= step <= 9 else ("1000", "1000")
        require(inodes.setdefault(obj, ino) == ino and x.unpack_fattr4_mode() == mode
                and x.unpack_fattr4_owner() == uid.encode()
                and x.unpack_fattr4_owner_group() == gid.encode(), "access ownership")
        x.done()
        if step > 0:
            markers.append(f"OBSERVED COMMIT {peer} {step} {ino} {uid}:{gid} {mode:o} 1")
        seq += 1
        index += 1
    require(len(set(inodes.values())) == 2 and guest[1:] == markers, "guest ownership")
    index, seq, verifier = 5, 4, None
    outcomes = []
    # The owner may commit whatever the mode now says, as Linux nfsd allows.
    owner_status = 0
    rows = []

    def next_call(ops, status=0, repeat=False):
        nonlocal index, seq
        result = checked(writer[index], [53, 22, *ops], sid, seq, candidate, flags, status,
                         writer[index-1] if repeat else None)
        index += 1
        if repeat or 5 not in ops:
            seq += 1
        return result

    def commits(target, statuses):
        for status in statuses:
            for repeat in (False, True):
                args, res = next_call([5, 10], status, repeat)
                arg, reply = args[2].opcommit, res[2].opcommit
                outcomes.append(reply.status)
                require(args[1].opputfh.object == target and arg.offset == arg.count == 0
                        and reply.status == status, "access COMMIT")
                if not status:
                    require(reply.resok4.writeverf == verifier
                            and res[3].opgetfh.resok4.object == target, "access verifier or handle")

    for case, byte, restricted in [("setattr", 0x49, owner_status), ("chmod", 0x51, owner_status),
                                    ("nonowner", 0x61, 13)]:
        args, res = next_call([18, 10])
        require(args[1].opputfh.object == objects[b"d000"] and args[2].opopen.claim.file == b"data"
                and res[3].opgetfh.resok4.object == data, "access OPEN")
        state = stateid(res[2].opopen.resok4.stateid)
        args, res = next_call([38])
        w, done = args[2].opwrite, res[2].opwrite.resok4
        block = bytes([byte]) * 4096
        require(args[1].opputfh.object == data and w.offset == w.stable == done.committed == 0
                and w.data == block and done.count == 4096 and stateid(w.stateid) == state, "access WRITE")
        if verifier is None:
            verifier = done.writeverf
            commits(item, (0, owner_status, 0))
        require(done.writeverf == verifier, "access WRITE verifier")
        commits(data, (restricted, restricted, 0))
        args, res = next_call([25])
        read = args[2].opread
        require(args[1].opputfh.object == data and stateid(read.stateid) == state
                and read.offset == 0 and read.count == 4096 and res[2].opread.resok4.data == block,
                "access READ")
        args, _ = next_call([4])
        require(args[1].opputfh.object == data and stateid(args[2].opclose.open_stateid) == state, "access CLOSE")
        rows.append(f"COMMIT {case} restricted={restricted} restored=0")
    peer = "GlideNfs" if candidate else "Linux"
    require(manifest[1:] == [f"peer {peer}", *rows], "access manifest")
    return flags, outcomes


def write_attrs(pair, sid, seq, candidate, file, *, single_slot=False):
    args, res = checked(pair, [53, 22, 9, 10], sid, seq, candidate, [])
    if single_slot:
        call, grant = args[0].opsequence, res[0].opsequence.sr_resok4
        require(not call.sa_cachethis and call.sa_highest_slotid == grant.sr_highest_slotid
                == grant.sr_target_highest_slotid == 0, "snapshot slot or cachethis")
    attrs = res[2].opgetattr.resok4.obj_attributes
    # change, size, fileid, maxfilesize, mode and time_modify.
    mask = [24 | (1 << 20) | (1 << 27), 2 | (1 << 21)]
    require(args[1].opputfh.object == res[-1].opgetfh.resok4.object == file
            and args[2].opgetattr.attr_request == attrs.attrmask == mask
            and len(attrs.attr_vals) == 48, "WRITE attributes")
    return attrs.attr_vals


def valid_writes(probes, sid, seq, candidate, file, state):
    # Six calls in request order, interleaved with metadata or byte checks.
    # This readback fixture requires a full one-byte write.
    require(len(probes) == 13 and state is not None, "valid WRITE roster")
    before = write_attrs(probes[0], sid, seq, candidate, file)
    verifier, levels = None, []
    for n, payload in enumerate((b"", b"", b"", b"A", b"B", bytes(1))):
        index = n * 2 + 1
        args, res = checked(probes[index], [53, 22, 38], sid, seq+index, candidate, [])
        w, done = args[2].opwrite, res[2].opwrite.resok4
        require(args[1].opputfh.object == file and stateid(w.stateid) == state
                and w.stable == n % 3 and w.offset == (0 if payload else 1048613)
                and w.data == payload and done.count == len(payload), "valid WRITE arguments")
        require(done.committed in ((2, 1, 0), (2, 1), (2,))[w.stable], "WRITE stability")
        levels.append(done.committed)
        if verifier is None:
            verifier = done.writeverf
        require(done.writeverf == verifier, "valid WRITE verifier")
        pair = probes[index+1]
        if not payload:
            require(write_attrs(pair, sid, seq+index+1, candidate, file) == before,
                    "empty WRITE metadata")
            continue
        args, res = checked(pair, [53, 22, 25], sid, seq+index+1, candidate, [])
        r, data = args[2].opread, res[2].opread.resok4
        require(args[1].opputfh.object == file and stateid(r.stateid) == state and r.offset == 0
                and r.count == 4096 and not data.eof and data.data == payload + bytes(4095),
                "single-byte WRITE data")
    return verifier, levels


def verifier_totals(streams):
    # Decode every reply, including prefixes of failed compounds, without
    # selecting on the shape or decodability of the original requests.
    from xdrdef.nfs4_pack import NFS4Unpacker

    values, totals = set(), {}
    for role, stream in zip(("writer", "observer"), streams, strict=True):
        counts = {"WRITE": 0, "COMMIT": 0}
        for _, reply in stream:
            require(reply[4:24] == words(1, 0, 0, 0, 0), "verifier RPC envelope")
            x = NFS4Unpacker(reply[24:])
            result = x.unpack_COMPOUND4res()
            x.done()
            for op in result.resarray:
                if op.resop in (38, 5) and op.switch.status == 0:
                    values.add(op.switch.resok4.writeverf)
                    counts["WRITE" if op.resop == 38 else "COMMIT"] += 1
        totals[role] = counts
    require(len(values) == 1, "single instance verifier")
    require(totals == {"writer": {"WRITE": 54, "COMMIT": 35},
                       "observer": {"WRITE": 0, "COMMIT": 12}}, "verifier result counts")
    return totals


def continuity_controls(streams):
    writer, observer = streams
    i = next(i for i, (q, r) in enumerate(writer)
             if q[-4104:-4096] == words(2, 4096) and r[80:96] == words(22, 0, 38, 0))
    q, r = writer[i]
    for reason in ("stable WRITE result", "stable WRITE verifier",
                   "single instance verifier", "verifier result counts"):
        altered = writer.copy()
        if reason == "verifier result counts":
            del altered[i]
        elif reason == "stable WRITE result":
            altered[i] = q, r[:-12] + words(1) + r[-8:]
        else:
            altered[i] = q, r[:-1] + bytes([r[-1] ^ 1])
        try:
            if reason.startswith("stable"):
                check([altered, observer], True)
            else:
                verifier_totals([altered, observer])
        except ValueError as error:
            require(str(error) == reason, f"unexpected verifier failure for {reason}: {error}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


def stable_file_writes(stream, sid, client, directory, verifier, candidate):
    # Exclusive creation and resize issue six full FILE_SYNC writes on
    # other files in the writer session, two before COMMIT and four after.
    names = (b"exclusive-write", b"resize", b"exclusive2", b"exclusive3",
             b"exclusive-all", b"exclusive-sized")
    latest_open = None
    writes = []
    for i, (q, r) in enumerate(stream):
        if q[84:100] != sid:
            continue
        # After SEQUENCE, retain the most recent successful PUTFH and OPEN.
        if q[76:84] == words(4, 53) and r[80:96] == words(22, 0, 18, 0):
            latest_open = i
        # FILE_SYNC4 and opaque length precede the terminal 4096-byte payload.
        if q[76:84] == words(3, 53) and q[-4104:-4096] == words(2, 4096):
            writes.append((i, latest_open))
    require(len(writes) == 2 * len(names), "stable WRITE roster")
    for name, (i, previous), (j, _) in zip(names, writes[::2], writes[1::2], strict=True):
        require(j == i+1 and previous is not None, "stable WRITE pair")
        opened = decode(stream[previous])[0][0].opsequence.sa_sequenceid
        args, res = sequenced(stream[previous], [22, 18, 10], sid, opened, candidate, [])
        op = args[2].opopen
        handle = res[3].opgetfh.resok4.object
        state = stateid(res[2].opopen.resok4.stateid)
        require(args[1].opputfh.object == directory and op.owner.clientid == client
                and op.claim.claim == 0 and op.claim.file == name and op.share_access & 2,
                "stable WRITE OPEN")
        seq = decode(stream[i])[0][0].opsequence.sa_sequenceid
        args, res = sequenced(stream[i], [22, 38], sid, seq, candidate, [])
        w, done = args[2].opwrite, res[2].opwrite.resok4
        require(seq > opened and handle and args[1].opputfh.object == handle and stateid(w.stateid) == state
                and w.offset == 0 and len(w.data) == done.count == 4096, "stable WRITE target")
        require(w.stable == done.committed == 2, "stable WRITE result")
        require(done.writeverf == verifier, "stable WRITE verifier")
        sequenced(stream[j], [22, 38], sid, seq, candidate, [], retry=stream[i])


def invalid_writes(probes, sid, seq, candidate, file, state):
    # READ and GETATTR before the probes and after each duplicate pair.
    # Each duplicate is a robustness check, not a simulated lost reply.
    require(state is not None, "missing read-write OPEN")
    require(len(probes) == 10, "invalid WRITE roster")
    for i, stable in [(2, 3), (6, 2**32-1)]:
        suffix = words(stable, 4096) + b"a" * 4096 + words(10)
        require(probes[i][0].endswith(suffix), "invalid WRITE roster")
    # Ten exchanges consume eight sequence IDs on slot zero.
    seq -= 8

    def snapshot(index, seq):
        args, res = checked(probes[index], [53, 22, 25], sid, seq, candidate, [])
        r, data = args[2].opread, res[2].opread.resok4
        require(args[1].opputfh.object == file and stateid(r.stateid) == state
                and r.offset == 0 and r.count == 4096 and not data.eof
                and data.data == bytes(4096), "invalid WRITE bytes")
        return write_attrs(probes[index+1], sid, seq+1, candidate, file)

    before = snapshot(0, seq)
    for index, stable in [(2, 3), (6, -1)]:
        seq += 2
        for i in [index, index+1]:
            args, _ = checked(probes[i], [53, 22, 38, 10], sid, seq, candidate, [], 10036,
                              probes[index] if i != index else None)
            w = args[2].opwrite
            require(args[0].opsequence.sa_cachethis and args[1].opputfh.object == file
                    and stateid(w.stateid) == state and w.offset == 0 and w.stable == stable
                    and w.data == b"a" * 4096, "invalid WRITE arguments")
        seq += 1
        require(snapshot(index+2, seq) == before, "invalid WRITE metadata")


def saved_commits(call, file, item, directory, verifier, names, witnesses):
    # §§16.2.3.1.1 and 18.3.3. A directory distinguishes target selection
    # by status. GETFH witnesses the current and restored handles on success.
    for restore in (False, True):
        for saved, current in permutations((file, item, directory), 2):
            target = saved if restore else current
            status = 21 if target == directory else 0
            ops = [53, 22, 32, 22]
            if restore:
                ops.append(31)
            index = len(ops)
            ops.extend([5, 10])
            if not restore and not status:
                ops.extend([31, 10])
            original = None
            for _ in range(2):
                args, res, original = call(ops, status, original)
                require(args[1].opputfh.object == saved and args[3].opputfh.object == current,
                        "saved pair")
                arg = args[index].opcommit
                require(arg.offset == arg.count == 0, "saved range")
                if not status:
                    require(res[index].opcommit.resok4.writeverf == verifier, "saved verifier")
                    require(res[index+1].opgetfh.resok4.object == target,
                            "restored GETFH" if restore else "current GETFH")
                    witnesses["restored" if restore else "current"].append(names[res[index+1].opgetfh.resok4.object])
                    if not restore:
                        require(res[-1].opgetfh.resok4.object == saved, "saved GETFH")
                        witnesses["saved"].append(names[res[-1].opgetfh.resok4.object])


def termination(streams, candidate, manifest, guest):
    """§16.2.3. Observe the effect of an identical CREATE with and without COMMIT."""
    writer, observer = streams
    child = b"child"
    tail = words(6, 2, 5) + b"child\0\0\0" + words(2, 0, 2, 4, 0o700, 10)
    hits = [i for i, (q, _) in enumerate(writer) if q[76:84] == words(5, 53)
            and q.endswith(words(5, 0, 0, 0) + tail)]
    require(len(hits) == 2 and hits[0] >= 3 and hits[1] == hits[0]+1
            and hits[0]+9 < len(writer) and len(observer) >= 14, "COMMIT CREATE roster")
    i = hits[0]
    first = decode(writer[i])[0][0].opsequence
    sid, seq = first.sa_sessionid, first.sa_sequenceid
    name = b"commit-parent-" + sid.hex().encode()
    client, handles, *_ = setup(writer[:window(writer, True)[2]-23], sid, True, candidate, min_ops=8)
    other = decode(observer[2])[0][0].opsequence.sa_sessionid
    second, *_ = setup(observer[:2], other, False, candidate, min_ops=4)
    require(sid != other and client != second, "COMMIT CREATE clients")
    root = handles[b"d000"]

    def create(index, number, fh, entry):
        before, revision = sequenced(writer[index-1], [22, 9], sid, number-1, candidate, [])
        attrs = revision[2].opgetattr.resok4.obj_attributes
        require(before[1].opputfh.object == fh and before[2].opgetattr.attr_request ==
                attrs.attrmask == [8] and len(attrs.attr_vals) == 8, "CREATE change")
        for n in range(2):
            args, res = sequenced(writer[index+n], [22, 6, 10], sid, number, candidate, [],
                                  retry=writer[index] if n else None)
            op, result = args[2].opcreate, res[2].opcreate.resok4
            require(args[1].opputfh.object == fh and op.objtype.type == 2 and op.objname == entry
                    and op.createattrs.attrmask == [0, 2] and op.createattrs.attr_vals == words(0o700)
                    and result.attrset == [0, 2] and result.cinfo.before == int.from_bytes(attrs.attr_vals, "big")
                    and result.cinfo.after != result.cinfo.before, "positive CREATE")
        return res[3].opgetfh.resok4.object, result.cinfo

    parent, _ = create(i-2, seq-1, root, name)
    require(parent and parent not in handles.values(), "new parent handle")
    for duplicate in range(2):
        args, res = checked(writer[i+duplicate], [53, 22, 5, 6, 10], sid, seq, candidate, [],
                            status=21, retry=writer[i] if duplicate else None, stop=3)
        require(args[1].opputfh.object == parent and res[-1].opcommit.status == 21,
                "directory COMMIT before CREATE")
    created, change = create(i+3, seq+2, parent, child)
    require(created and created != parent and created not in handles.values()
            and writer[i+3][0].endswith(tail), "positive CREATE target")

    def lookup(index, fh, entry, result):
        args, res = sequenced(observer[index], [22, 15, 10], other, index-1,
                              candidate, [], 0 if result else 2)
        require(args[1].opputfh.object == fh and args[2].oplookup.objname == entry
                and (not result or res[3].opgetfh.resok4.object == result), "CREATE observer")

    def snapshot(index, fh):
        args, res = checked(observer[index], [53, 22, 9, 10], other, index-1, candidate, [])
        attrs = res[2].opgetattr.resok4.obj_attributes
        require(not args[0].opsequence.sa_cachethis and args[1].opputfh.object ==
                res[3].opgetfh.resok4.object == fh and args[2].opgetattr.attr_request ==
                attrs.attrmask == [0x08100018, 0x00200002] and len(attrs.attr_vals) == 48,
                "CREATE observer attributes")
        values = struct.unpack(">QQQQIqI", attrs.attr_vals)
        require(values[2] > 0 and values[4] == 0o700 and values[-1] < 10**9, "CREATE metadata")
        return values

    lookup(5, root, name, parent)
    snapshots = []
    for index in (6, 8, 10):
        lookup(index, parent, child, None)
        snapshots.append(snapshot(index+1, parent))
    require(len(set(snapshots)) == 1 and snapshots[0][0] == change.before, "failed COMMIT changed parent")
    lookup(12, parent, child, created)
    parent_ino, child_ino = snapshots[0][2], snapshot(13, created)[2]
    require(parent_ino != child_ino, "CREATE inode identity")
    prefix = f"OBSERVED COMMIT-CREATE {name.decode()} {parent_ino} "
    observations = [prefix + "absent"] * 3 + [prefix + str(child_ino)]

    def xid(stream, pos):
        return int.from_bytes(stream[pos][0][:4], "big")

    # XIDs restart for each Trace. Require consecutive values only within
    # this operation window. The earlier pending-client probe has its own.
    for stream, start, count in ((writer, i-3, 8), (observer, 5, 9)):
        initial = xid(stream, start)
        require(all(xid(stream, start+n) == initial+n for n in range(count)), "CREATE XID progression")

    # The driver samples the last completed request on each connection.
    marks = [(i-1, 7), (i, 9), (i+1, 11), (i+4, 13)]
    expected = [f"{line} writer={xid(writer, w)} observer={xid(observer, o)}"
                for line, (w, o) in zip(observations, marks, strict=True)]
    for log, lines in [(manifest, expected), (guest, observations)]:
        if log is not None:
            require([line for line in log.splitlines() if line.startswith("OBSERVED COMMIT-CREATE")] ==
                    lines, "COMMIT CREATE backing")
    return {"parent": parent_ino, "child": child_ino, "before": list(snapshots[0]), "after": change.after,
            "backing": "guest" if guest is not None else "local"}


def termination_controls(streams, manifest):
    writer, observer = streams
    i = next(pos for pos, (q, _) in enumerate(writer)
             if q[76:84] == words(5, 53) and q.endswith(words(5, 0, 0, 0, 6, 2, 5) +
                                                        b"child\0\0\0" + words(2, 0, 2, 4, 0o700, 10)))
    for label, stream, pos, reply, offset, expected in (
        ("COMMIT CREATE status", 0, i+1, 1, -1, "terminal status"),
        ("COMMIT CREATE tail", 0, i+3, 0, -5, "positive CREATE"),
        ("COMMIT CREATE observer", 1, 8, 0, -12, "CREATE observer"),
        ("COMMIT CREATE XID", 0, i+1, None, None, "CREATE XID progression"),
        ("COMMIT CREATE backing", None, None, None, None, "COMMIT CREATE backing"),
    ):
        edited = [writer.copy(), observer.copy()]
        log = manifest
        if stream is None:
            log = manifest.replace("OBSERVED COMMIT-CREATE ", "MISSING ", 1)
        elif reply is None:
            reused = writer[i-1][0][:4]
            call, result = writer[pos]
            edited[stream][pos] = (reused + call[4:], reused + result[4:])
        else:
            pair = list(edited[stream][pos])
            raw = bytearray(pair[reply])
            raw[offset] ^= 1
            pair[reply] = bytes(raw)
            edited[stream][pos] = tuple(pair)
        try:
            termination(edited, True, log, None)
        except ValueError as error:
            require(str(error) == expected, f"wrong rejection for {label}: {error}")
            yield label
        else:
            raise ValueError(f"accepted mutation: {label}")


def current_position(stream):
    # GETFH, COMMIT and CLOSE are a fixed 44-byte tail after OPEN.
    hits = [i for i, (q, _) in enumerate(stream) if q[76:84] == words(6, 53)
            and q[-44:-36] == words(10, 5) and q[-24:-20] == words(4)]
    require(len(hits) == 1 and 0 < hits[0] < len(stream) - 1, "current stateid roster")
    return hits[0]


def current_stateid(stream, sid, client, handles, previous, verifier, candidate):
    # Outside the paired window. The original data OPEN was explicitly closed.
    i = current_position(stream)
    seq = decode(stream[i])[0][0].opsequence.sa_sequenceid
    file = handles[b"data"]
    args, _ = sequenced(stream[i-1], [22, 4], sid, seq-1, candidate, [])
    require(args[1].opputfh.object == file and args[2].opclose.seqid == 0
            and stateid(args[2].opclose.open_stateid) == previous, "previous data CLOSE")

    args, res = sequenced(stream[i], [22, 18, 10, 5, 4], sid, seq, candidate, [])
    op, opened = args[2].opopen, res[2].opopen.resok4
    fresh = stateid(opened.stateid)
    require(args[1].opputfh.object == handles[b"d000"] and op.owner.clientid == client
            and op.owner.owner == b"commit-current" and op.share_access == 3
            and op.seqid == op.share_deny == op.openhow.opentype == op.claim.claim == 0
            and op.claim.file == b"data" and res[3].opgetfh.resok4.object == file
            and fresh != previous and fresh[0] == 1 and fresh[1] not in (bytes(12), b"\xff"*12)
            and not (opened.rflags & 2) and opened.delegation.delegation_type == 0, "current OPEN")
    require(args[4].opcommit.offset == args[4].opcommit.count == 0
            and res[4].opcommit.resok4.writeverf == verifier, "current COMMIT")
    require(args[5].opclose.seqid == 0 and stateid(args[5].opclose.open_stateid) == (1, bytes(12)),
            "current CLOSE stateid")
    closed = stateid(res[5].opclose.open_stateid)
    invalid = (0xffffffff, bytes(12))
    require(closed in (invalid, (2, fresh[1])), "current CLOSE result")

    args, res = sequenced(stream[i+1], [55, 24], sid, seq+1, candidate, [])
    retired = res[1].optest_stateid.tsr_resok4.tsr_status_codes
    require([stateid(s) for s in args[1].optest_stateid.ts_stateids] ==
            [fresh, (0, fresh[1]), (0, bytes(12)), (0xffffffff, b"\xff"*12)]
            and retired == [10025]*4, "retired OPEN stateid")
    return {"close": "invalid" if closed == invalid else "incremented", "retired": retired}


def later_failure(stream, sid, file, verifier, candidate):
    # The preceding OPEN and TEST_STATEID are validated by current_stateid.
    i = current_position(stream) + 2
    tail = words(5, 0, 37, 601, 10, 15, 5) + b"child" + bytes(3) + words(10)
    require([j for j, (q, _) in enumerate(stream) if q[76:84] == words(6, 53)
             and q.endswith(tail)] == [i, i+1], "COMMIT LOOKUP roster")
    seq = decode(stream[i-1])[0][0].opsequence.sa_sequenceid + 1
    results = []
    for j in (i, i+1):
        args, res = sequenced(stream[j], [22, 5, 10, 15, 10], sid, seq, candidate, [],
                              status=20, retry=stream[i] if j != i else None)
        require(args[1].opputfh.object == res[3].opgetfh.resok4.object == file
                and (args[2].opcommit.offset, args[2].opcommit.count) == (37, 601)
                and res[2].opcommit.resok4.writeverf == verifier
                and args[4].oplookup.objname == b"child", "COMMIT LOOKUP prefix")
        results.append(res[-1].oplookup.status)
    return results


def check(streams, candidate):
    # Writer and observer have independent transports. Only per-stream
    # ordering is observable. Tie the two together by filehandle and verifier.
    clients, sessions, flags, outcomes = set(), set(), [], []
    identities, negotiation = set(), {}
    witnesses = {k: [] for k in ("writer", "observer", "current", "restored", "saved")}
    verifier = None
    for writer, stream in zip((True, False), streams, strict=True):
        typed, script, start = window(stream, writer)
        first = decode(script[0])[0][0].opsequence
        sid, seq = first.sa_sessionid, first.sa_sequenceid
        # 13 successful exchanges, then 10 invalid-input probes including
        # two duplicates. Together they use 21 consecutive sequence IDs.
        setup_end = start - 23 if writer else start
        # §18.36.3 counts the entire request, even after a failing operation.
        client, handles, state, identity, grant = setup(
            stream[:setup_end], sid, writer, candidate, min_ops=8 if writer else 4)
        negotiation["writer" if writer else "observer"] = grant
        sessions.add(sid)
        clients.add(client)
        identities.add(identity)
        if writer:
            file, item, directory = (handles[n] for n in (b"data", b"item", b"d000"))
            names = {handle: name.decode() for name, handle in handles.items()}
            invalid_writes(stream[start-10:start], sid, seq, candidate, file, state)
            verifier, levels = valid_writes(stream[setup_end:start-10], sid, seq-21, candidate, file, state)
            stable_file_writes(stream, sid, client, directory, verifier, candidate)

        def call(ops, status=0, retry=None, short=None):
            nonlocal seq
            pair = next(pending)
            args, res = checked(pair, ops, sid, seq, candidate, flags, status, retry, short, file)
            if 5 in ops:
                outcomes.append(res[ops.index(5)].opcommit.status)
            if retry or 5 not in ops:
                seq += 1
            return args, res, pair

        def commit(handle, bounds, status=0, kind=None):
            prefix = [] if handle is None else [24] if handle == b"" else [22]
            if kind:
                prefix.append(9)
            original = None
            for _ in range(2):
                args, res, original = call([53, *prefix, 5, 10], status, original)
                if kind:
                    attrs = res[2].opgetattr.resok4.obj_attributes
                    require(args[2].opgetattr.attr_request == attrs.attrmask == [2]
                            and attrs.attr_vals == words(kind), "type")
                arg, reply = args[-2].opcommit, res[len(args)-2].opcommit
                require((arg.offset, arg.count) == bounds and reply.status == status, "range or status")
                if handle:
                    require(args[1].opputfh.object == handle, "target")
                elif handle == b"":
                    require(res[1].opputrootfh.status == 0, "root")
                if not status:
                    require(reply.resok4.writeverf == verifier, "verifier")
                    found = res[-1].opgetfh.resok4.object
                    require(found == handle, "GETFH")
                    witnesses["writer" if writer else "observer"].append([names[found], arg.offset, arg.count])

        if writer:
            fifo = None
            for index, kind in zip(typed, [5, 7, 6], strict=True):
                # Bind each special object to its immediately preceding
                # CREATE, before any rename, replacement or unlink.
                pending = iter(stream[index-1:index+2])
                seq = decode(stream[index-1])[0][0].opsequence.sa_sequenceid
                args, res, _ = call([53, 22, 6, 10] if kind == 5 else [53, 22, 6, 9, 10])
                create = args[2].opcreate
                require(args[1].opputfh.object == directory and create.objtype.type == kind
                        and create.objname == (b"link" if kind == 5 else b"pipe"), "CREATE type")
                target = res[-1].opgetfh.resok4.object
                require(target and target not in handles.values(), "special handle")
                if kind == 7:
                    fifo = target
                elif kind == 6:
                    require(target != fifo, "live FIFO and socket share a handle")
                commit(target, (0, 0), 10029 if kind == 5 else 10083, kind)
        pending = iter(script)
        seq = first.sa_sequenceid
        for bounds, (offset, byte) in zip(RANGES, WRITES, strict=True):
            if not writer:
                commit(item, (0, 0))
                commit(file, bounds)
                continue
            args, res, _ = call([53, 22, 38])
            w, done = args[2].opwrite, res[2].opwrite.resok4
            require(args[1].opputfh.object == file and w.offset == offset and w.data == bytes([byte]) * 4096
                    and w.stable == done.committed == 0 and done.count == 4096, "unstable WRITE")
            require(done.writeverf == verifier and stateid(w.stateid) == state, "WRITE verifier or state")
            commit(file, bounds)
            args, res, _ = call([53, 22, 25])
            read = args[2].opread
            require(args[1].opputfh.object == file and read.offset == offset and read.count == 4096
                    and res[2].opread.resok4.data == w.data, "READ")
        if writer:
            from xdrdef.nfs4_const import NFS4_MAXFILEOFF
            for bounds in [(NFS4_MAXFILEOFF, 1), (NFS4_MAXFILEOFF, 0),
                           (0, 2**32-1), (2**64-1, 2**32-1)]:
                commit(file, bounds)
            for size in (0, 4, 8):
                original = None
                for _ in range(2):
                    _, res, original = call([53, 22, 5], 10036, original, size)
                    require(res[-1].opcommit.status == 10036, "BADXDR")
            commit(None, (0, 0), 10020)
            commit(directory, (0, 0), 21)
            commit(b"", (0, 0), 21)
            saved_commits(call, file, item, directory, verifier, names, witnesses)
            stateids = current_stateid(stream, sid, client, handles, state, verifier, candidate)
            later = later_failure(stream, sid, file, verifier, candidate)
        require(next(pending, None) is None, "extra calls")
    require(len(clients) == len(sessions) == 2, "not two clients")
    require(len(identities) == 1, "COMMIT server identity")
    return flags, levels, outcomes, witnesses, stateids, later, negotiation


def duplicate_control(streams, candidate):
    # Change only the duplicate's GETFH after a valid (37, 601) COMMIT.
    writer, observer = streams
    _, _, start = window(writer, True)
    bad = writer.copy()
    call, reply = bad[start+2]
    handle = decode((call, reply))[1].resarray[-1].opgetfh.resok4.object
    altered = bytearray(reply)
    altered[-((len(handle) + 3) & ~3)] ^= 1
    bad[start+2] = call, bytes(altered)
    try:
        check([bad, observer], candidate)
    except ValueError as error:
        require(str(error) == "different retry", "wrong duplicate GETFH rejection")
        return True
    raise ValueError("accepted changed duplicate GETFH")


def controls(streams):
    # Mutate candidate requests and replies in memory.
    writer, observer = streams
    typed, _, start = window(writer, True)
    # The final GETFH returns a variable-length, XDR-padded handle.
    saved = decode(writer[start+32])[1].resarray[-1].opgetfh.resok4.object
    for reason, index, byte in [
        ("verifier", 1, 96), ("GETFH", 1, 116), ("SEQUENCE identity", 1, 44),
        ("callback flags", 2, 79), ("operation results", 30, 27),
        ("error payload", 30, None),
        ("type", typed[0] - start, -9), ("short COMMIT", 22, None),
        ("boundary", 12, None), ("different retry", 2, None), ("COMMIT roster", 2, None),
        ("empty WRITE metadata", -21, 114), ("single-byte WRITE data", -15, -1),
        ("WRITE stability", -12, None),
        ("invalid WRITE roster", -8, None), ("invalid WRITE status", -4, None),
        ("saved pair", 32, 124), ("saved range", 32, -13), ("saved verifier", 32, 112),
        ("current GETFH", 32, 132), ("saved GETFH", 32, -((len(saved) + 3) & ~3)),
        ("restored GETFH", 44, 140), ("saved directory", 52, None),
        ("current CLOSE stateid", current_position(writer) - start, None),
        ("COMMIT LOOKUP compound", current_position(writer) + 2 - start, None),
        ("COMMIT LOOKUP operation", current_position(writer) + 3 - start, None),
        ("COMMIT LOOKUP roster", current_position(writer) + 3 - start, None),
    ]:
        bad = writer.copy()
        pos = start + index
        request, reply = bad[pos]
        if reason in ("COMMIT roster", "COMMIT LOOKUP roster"):
            del bad[pos]
        elif reason == "COMMIT LOOKUP compound":
            bad[pos] = request, reply[:24] + words(0) + reply[28:]
        elif reason == "COMMIT LOOKUP operation":
            bad[pos] = request, reply[:-4] + words(21)
        elif reason == "current CLOSE stateid":
            # A successful explicit CLOSE would say nothing about the current stateid.
            explicit = decode((request, reply))[1].resarray[2].opopen.resok4.stateid
            bad[pos] = request[:-16] + words(explicit.seqid) + explicit.other, reply
        elif reason == "invalid WRITE roster":
            del bad[pos:pos+2]
        elif reason == "WRITE stability":
            bad[pos] = request, reply[:-12] + words(1) + reply[-8:]
        elif reason == "invalid WRITE status":
            # Reproduce GlideNFS's original INVAL in both status fields.
            bad[pos] = request, reply[:24] + words(22) + reply[28:-4] + words(22)
        elif reason == "saved directory":
            # Replace ISDIR with NOTDIR in both the compound and COMMIT results.
            bad[pos] = request, reply[:24] + words(20) + reply[28:-4] + words(20)
        elif reason == "short COMMIT":
            bad[pos] = request[:-4], reply
        elif reason == "error payload":
            bad[pos] = request, reply + bytes(8)
        elif reason == "boundary":
            bad[pos] = request[:-8] + words(2, 10), reply
        elif reason == "different retry":
            xid = writer[pos-1][0][:4]
            bad[pos] = xid + request[4:], xid + reply[4:]
        else:
            edit_call = reason in ("saved pair", "saved range")
            changed = bytearray(request if edit_call else reply)
            changed[byte] ^= 1
            bad[pos] = (bytes(changed), reply) if edit_call else (request, bytes(changed))
        try:
            check([bad, observer], True)
        except ValueError as error:
            expected = {"COMMIT LOOKUP compound": "operation results", "COMMIT LOOKUP operation": "terminal status",
                        "boundary": "range or status", "saved directory": "operation results",
                        "invalid WRITE status": "operation results"}.get(reason, reason)
            require(str(error) == expected, f"unexpected control failure for {reason}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")

    # Lower only the matched CREATE_SESSION fore channel's ca_maxoperations.
    grants = []
    for source, (role, maximum) in enumerate((("writer", 8), ("observer", 4))):
        stream = streams[source]
        sid = decode(stream[positions(stream)[1][0]])[0][0].opsequence.sa_sessionid
        i, = [i for i, (q, r) in enumerate(stream)
              if q[76:84] == words(1, 43) and r[44:60] == sid]
        grants.append((role, i))
        request, reply = stream[i]
        bad = [stream.copy() for stream in streams]
        bad[source][i] = request, reply[:84] + words(maximum - 1) + reply[88:]
        try:
            check(bad, True)
        except ValueError as error:
            require(str(error) == "COMMIT operation grant", "unexpected grant failure")
            yield f"{role} operation grant"
        else:
            raise ValueError("accepted undersized grant")

    # Change one field of the COMMIT session at a time. The writer
    # exchanges other IDs in this capture, so locate the exact grant.
    for source, (role, i) in enumerate(grants):
        stream = streams[source]
        client = stream[i][0][84:92]
        j, = [j for j, (q, r) in enumerate(stream[:i])
              if q[76:84] == words(1, 42) and r[44:52] == client]
        for name, index, side, offset, mask, reason in (
                ("session request", i, 0, 96, 1, "session grant"),
                ("session grant", i, 1, 64, 1, "session grant"),
                ("server role", j, 1, 56, 0x30000, "server role")):
            pair = list(stream[index])
            raw = pair[side]
            value = int.from_bytes(raw[offset:offset+4], "big") ^ mask
            pair[side] = raw[:offset] + words(value) + raw[offset+4:]
            bad = [s.copy() for s in streams]
            bad[source][index] = tuple(pair)
            try:
                check(bad, True)
            except ValueError as error:
                require(str(error) == reason, f"wrong {role} {name} rejection")
                yield f"{role} {name}"
            else:
                raise ValueError(f"accepted changed {role} {name}")

    # Change only the observer’s successful EXCHANGE_ID. Neither the
    # CREATE_SESSION nor any WRITE or COMMIT result changes.
    from xdrdef.nfs4_pack import NFS4Packer
    request, reply = observer[0]
    for name in ("scope", "major", "minor", "sequence"):
        result = decode(observer[0])[1]
        exchange = result.resarray[0].opexchange_id.eir_resok4
        owner = exchange.eir_server_owner
        if name == "scope":
            exchange.eir_server_scope += b"x"
        elif name == "major":
            owner.so_major_id += b"x"
        elif name == "minor":
            owner.so_minor_id ^= 1
        else:
            exchange.eir_sequenceid ^= 1
        packer = NFS4Packer()
        packer.pack_COMPOUND4res(result)
        bad = [(request, reply[:24] + packer.get_buffer()), *observer[1:]]
        try:
            check([writer, bad], True)
        except ValueError as error:
            expected = "EXCHANGE_ID sequence" if name == "sequence" else "COMMIT server identity"
            require(str(error) == expected, f"wrong observer {name} rejection")
            yield "observer " + name
        else:
            raise ValueError(f"accepted changed observer {name}")

    # Drop each original together with its retry, including the observer.
    # A different error could mask a hole in the roster itself.
    for source, stream in enumerate(streams):
        for indices in positions(stream):
            for i in indices[::2]:
                changed = list(streams)
                changed[source] = stream[:i] + stream[i+2:]
                try:
                    check(changed, True)
                except ValueError as error:
                    require(str(error) == "COMMIT roster", "unexpected omission failure")
                else:
                    raise ValueError("accepted missing COMMIT pair")
    yield "missing COMMIT pairs"


def access_controls(directory, reader, writer):
    for reason in ("access roster", "access COMMIT", "access READ", "terminal status"):
        bad = writer.copy()
        if reason == "access roster":
            del bad[35:37]
        elif reason == "access COMMIT":
            request, response = bad[33]
            bad[33] = request[:-8] + words(1, 10), response
        elif reason == "terminal status":
            request, response = bad[40]
            require(response[-24:-16] == words(4, 0), "missing CLOSE result")
            bad[40] = request, response[:-20] + words(13)
        else:
            request, response = bad[39]
            bad[39] = request, response[:-1] + bytes([response[-1] ^ 1])
        try:
            check_access(directory, reader, bad, True)
        except ValueError as error:
            require(str(error) == reason, f"unexpected control failure for {reason}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


# What LOOKUP finds of RENAME's (item, moved) before and after it.
UNMOVED, MOVED = (True, False), (False, True)


def judge_watch(before, after, sightings):
    """What a watcher may see of a directory while one RENAME changes it from
    `before` to `after`. A read beside the RENAME cannot know which names it
    saw, so it may report a value of its own between the two (RFC 8881
    5.8.1.4). Each sighting is (change, names, change); the names belong to a
    value only when both reads gave it (10.8.1). Values never go down or leave
    the range, and no value is seen with two different contents, counting the
    renaming client's own reads."""
    values = [v for opened, _, closed in sightings for v in (opened, closed)]
    require(values == sorted(values), "reconnect observer order")
    require(all(before <= v <= after for v in values), "reconnect observer range")
    require(sightings and sightings[-1][1] == MOVED, "reconnect observer move")
    contents = {before: UNMOVED, after: MOVED}
    for opened, names, closed in sightings:
        require(opened != closed or contents.setdefault(opened, names) == names,
                "reconnect observer contents")


def observer_start(stream, start, end):
    """The watcher's EXCHANGE_ID. After its five setup calls come rounds of
    GETATTR, LOOKUP moved, LOOKUP item, GETATTR, then two teardown calls."""
    grants = [i for i in range(start, end) if stream[i][0][76:84] == words(1, 42)]
    require(len(grants) == 1 and grants[0] >= start+4 and end >= grants[0]+11
            and (end - grants[0] - 7) % 4 == 0, "reconnect observer roster")
    return grants[0]


def reconnect(stream, manifest, candidate):
    # Only the fixture can report when it closed its first socket. The
    # original request is recorded without a response. Match it byte for
    # byte except for the XID against the reply-bearing stream.
    pattern = (r"^RENAME sent unread seq=(\d+) slot=0 call=\[([0-9a-f, ]+)\]\n"
               r"RENAME witnessed item absent, moved original FH, directory before (\d+)\n"
               r"RENAME disconnected after witness without reading\n"
               r"COMMIT reconnect ports (\d+) (\d+)\n"
               r"((?:RENAME SEQUENCE DELAY xid=\d+\n)*)"
               r"RENAME reconnected, COMMIT replay, status=0 completed=7 directory unchanged at (\d+)$")
    entries = re.findall(pattern, manifest, re.M)
    require(len(entries) == 1, "reconnect log")
    seq, raw, before, old, new, waits, after = entries[0]
    require(0 < int(old) <= 65535 and 0 < int(new) <= 65535 and int(old) != int(new),
            "reconnect transport")
    seq, before, after = int(seq), int(before), int(after)
    require(0 <= before < after < 2**64, "reconnect directory")
    original = bytes.fromhex(raw.replace(",", ""))
    require(original[:4] == words(0) and original[76:84] == words(7, 53), "unanswered call")
    positions = [i for i, (q, _) in enumerate(stream) if q[4:] == original[4:]]
    delays = [int(s) for s in re.findall(r"xid=(\d+)", waits)]
    require(len(positions) == 1 + len(delays) and positions[-1] - positions[0] == len(delays),
            "reconnect retry roster")
    retry = positions[-1]
    xids = [int.from_bytes(stream[i][0][:4], "big") for i in positions]
    require(xids[:-1] == delays and 0 not in xids and len(set(xids)) == len(xids), "reconnect XIDs")
    for index in positions[:-1]:
        require(stream[index][1][4:] == words(1, 0, 0, 0, 0, 10008, 0, 1, 53, 10008),
                "reconnect DELAY")
    sid = original[84:100]
    flags = []
    a, r = checked(stream[retry], [53, 22, 5, 10, 22, 32, 29], sid, seq, candidate, flags)
    _, _, start = window(stream, True)
    client, handles, state, *_ = setup(stream[:start-23], sid, True, candidate)
    file, item, directory = (handles[n] for n in (b"data", b"item", b"d000"))
    require(a[1].opputfh.object == r[3].opgetfh.resok4.object == file
            and (a[2].opcommit.offset, a[2].opcommit.count) == (37, 601)
            and a[4].opputfh.object == directory and a[6].oprename.oldname == b"item"
            and a[6].oprename.newname == b"moved", "reconnect compound")
    rename = r[6].oprename.resok4
    for change in (rename.source_cinfo, rename.target_cinfo):
        require((change.before, change.after) == (before, after), "reconnect change info")

    # The second client is created after dispatch and destroyed before
    # disconnect. It watches the directory until the move is visible, which
    # may be while RENAME is still in progress.
    end = positions[0]
    begin = observer_start(stream, start, end)
    observer = decode(stream[end-3])[0][0].opsequence.sa_sessionid
    other, *_ = setup(stream[begin:end], observer, False, candidate)
    require(other != client and sid != observer, "reconnect observer identity")
    checked(stream[begin+2], [53, 58], observer, 1, candidate, [])
    for offset, name, op in [(3, b"v000", 24), (4, b"d000", 22)]:
        args, res = checked(stream[begin+offset], [53, op, 15, 10], observer, offset-1, candidate, [])
        require((op == 24 or args[1].opputfh.object == handles[b"v000"])
                and args[2].oplookup.objname == name and res[3].opgetfh.resok4.object == handles[name],
                "reconnect observer path")
    args, res = checked(stream[begin-4], [53, 22, 38], sid, seq-4, candidate, [])
    w, done = args[2].opwrite, res[2].opwrite.resok4
    require(args[1].opputfh.object == file and stateid(w.stateid) == state
            and w.offset == w.stable == done.committed == 0 and w.data == b"y" * 4096
            and done.count == 4096, "reconnect WRITE")
    require(done.writeverf == r[2].opcommit.resok4.writeverf, "reconnect verifier")

    def value(i, session, number):
        args, res = checked(stream[i], [53, 22, 9], session, number, candidate, [])
        attrs = res[2].opgetattr.resok4.obj_attributes
        require(args[1].opputfh.object == directory and args[2].opgetattr.attr_request ==
                attrs.attrmask == [8] and len(attrs.attr_vals) == 8, "reconnect revision")
        return int.from_bytes(attrs.attr_vals, "big")

    def revision(i, session, number, expected):
        require(value(i, session, number) == expected, "reconnect revision")

    def entry(i, session, number, name, expected):
        args, res = checked(stream[i], [53, 22, 15, 10], session, number, candidate, [],
                            0 if expected else 2)
        require(args[1].opputfh.object == directory and args[2].oplookup.objname == name
                and (not expected or res[-1].opgetfh.resok4.object == item), "reconnect entry")

    def found(i, session, number, name):
        hit = stream[i][1][24:28] == words(0)
        entry(i, session, number, name, hit)
        return hit

    revision(begin-3, sid, seq-3, before)
    entry(begin-2, sid, seq-2, b"moved", False)
    revision(begin-1, sid, seq-1, before)
    sightings = []
    for first in range(begin+5, end-2, 4):
        number = first - begin - 1
        opened = value(first, observer, number)
        moved = found(first+1, observer, number+1, b"moved")
        names = found(first+2, observer, number+2, b"item"), moved
        sightings.append((opened, names, value(first+3, observer, number+3)))
    judge_watch(before, after, sightings)
    entry(retry+1, sid, seq+1, b"moved", True)
    entry(retry+2, sid, seq+2, b"item", False)
    for index, op, field, expected in [(end-2, 44, "dsa_sessionid", observer),
                                       (end-1, 57, "dca_clientid", other)]:
        args, res = decode(stream[index])
        require([o.argop for o in args] == [op] and getattr(args[0].switch, field) == expected
                and res.status == 0 and [o.resop for o in res.resarray] == [op]
                and getattr(res.resarray[0].switch, "dsr_status" if op == 44 else "dcr_status") == 0,
                "reconnect observer teardown")
    revision(retry+3, sid, seq+3, after)
    args, _ = checked(stream[retry+4], [53, 22, 32, 29], sid, seq+4, candidate, [])
    require(args[1].opputfh.object == directory and args[3].oprename.oldname == b"moved"
            and args[3].oprename.newname == b"item", "reconnect restore")
    args, res = checked(stream[retry+5], [53, 22, 25], sid, seq+5, candidate, [])
    read = args[2].opread
    require(args[1].opputfh.object == file and stateid(read.stateid) == state
            and read.offset == 0 and read.count == 4096 and res[2].opread.resok4.data == w.data,
            "reconnect readback")

    # file_changes on the replacement connection. The cached reply alone
    # cannot establish what a fresh WRITE or COMMIT would return.
    verifier = done.writeverf
    pos = retry + 6
    current = current_position(stream)
    # current_stateid separately ties this later COMMIT to valid_writes.
    require(decode(stream[current])[1].resarray[4].opcommit.resok4.writeverf == verifier,
            "reconnect original verifier")

    def fresh(op):
        nonlocal pos
        require(pos < current, "reconnect overwrite roster")
        args, res = checked(stream[pos], [53, 22, op], sid, seq + pos - retry, candidate, [])
        require(args[1].opputfh.object == (directory if op == 26 else file), "reconnect target")
        pos += 1
        return args[2], res[2]

    fresh(9)  # initial change
    for value in (*range(1, 32), 0):
        arg, result = fresh(38)
        write, written = arg.opwrite, result.opwrite.resok4
        require(stateid(write.stateid) == state and write.offset == write.stable == 0
                and write.data == bytes([value]) * 4096 and written.count == 4096
                and written.committed in (0, 1, 2), "reconnect fresh WRITE")
        require(written.writeverf == verifier, "reconnect fresh WRITE verifier")
        for op in (25, 9, 26):  # READ, GETATTR, READDIR
            fresh(op)
    arg, result = fresh(5)
    require(arg.opcommit.offset == arg.opcommit.count == 0, "reconnect fresh COMMIT")
    require(result.opcommit.resok4.writeverf == verifier, "reconnect fresh COMMIT verifier")
    require(pos + 1 == current, "reconnect CLOSE position")
    return flags[0]


def reconnect_controls(stream, manifest):
    retry, = [i for i, (q, r) in enumerate(stream)
              if q[76:84] == words(7, 53) and q[116:120] == words(22)
              and q.endswith(words(5) + b"moved\0\0\0") and r[24:28] == words(0)]
    first = retry - manifest.split("COMMIT reconnect ports ")[1].split("RENAME reconnected")[0].count("DELAY")
    for reason in ("reconnect log", "reconnect transport", "reconnect retry roster",
                   "reconnect verifier", "reconnect entry", "reconnect revision",
                   "reconnect fresh WRITE verifier", "reconnect fresh COMMIT verifier"):
        log, bad = manifest, stream.copy()
        if reason == "reconnect log":
            log =  manifest.replace("RENAME disconnected after witness without reading", "")
        elif reason == "reconnect transport":
            log = re.sub(r"COMMIT reconnect ports \d+ \d+", "COMMIT reconnect ports 1 1", log)
        elif reason == "reconnect retry roster":
            del bad[retry]
        else:
            index, offset = {"reconnect verifier": (retry, 96), "reconnect entry": (first-5, -1),
                             "reconnect revision": (retry+3, -1),
                             "reconnect fresh WRITE verifier": (retry+7, -1),
                             "reconnect fresh COMMIT verifier": (current_position(stream)-2, -1)}[reason]
            req, res = bad[index]
            changed = bytearray(res)
            changed[offset] ^= 1
            bad[index] = req, bytes(changed)
        try:
            reconnect(bad, log, True)
        except ValueError as error:
            require(str(error) == reason, f"unexpected control failure for {reason}: {error}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


def observer_controls(stream, manifest):
    """Break each rule of `judge_watch` in the captured bytes."""
    retry, = [i for i, (q, r) in enumerate(stream)
              if q[76:84] == words(7, 53) and q[116:120] == words(22)
              and q.endswith(words(5) + b"moved\0\0\0") and r[24:28] == words(0)]
    end = retry - manifest.split("COMMIT reconnect ports ")[1].split("RENAME reconnected")[0].count("DELAY")
    # The watcher's EXCHANGE_ID is the last one before the retries.
    begin = max(i for i in range(end) if stream[i][0][76:84] == words(1, 42))
    before = int(manifest.split("directory before ")[1].split()[0])
    after = int(manifest.split("directory unchanged at ")[1].split()[0])
    rounds = range(begin+5, end-2, 4)
    last = rounds[-1]

    def put(bad, index, change):
        # The change value is the reply's last eight bytes.
        req, res = bad[index]
        bad[index] = req, res[:-8] + change.to_bytes(8, "big")

    def lose(bad, index):
        # The last round's LOOKUP item found nothing. Give LOOKUP moved the
        # same result behind its own XID and SEQUENCE result.
        req, res = bad[index]
        miss = bad[index+1][1]
        bad[index] = req, res[:4] + miss[4:36] + res[36:80] + miss[80:]

    for rule in ("order", "range", "move", "contents"):
        bad = stream.copy()
        if rule == "order":
            put(bad, begin+5, after)
            put(bad, begin+8, before)
        elif rule == "range":
            put(bad, last+3, after+1)
        elif rule == "move":
            lose(bad, last+1)
        else:
            # The new names under the value the renaming client held.
            for first in rounds:
                put(bad, first, before)
                put(bad, first+3, before)
        reason = "reconnect observer " + rule
        try:
            reconnect(bad, manifest, True)
        except ValueError as error:
            require(str(error) == reason, f"unexpected control failure for {reason}: {error}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


def first_commit(stream):
    # This call is deliberately outside a slot. Do not count it as a
    # SEQUENCE failure or pair it with an unrelated session retry.
    require(len(stream) >= 3 and [i for i, (q, _) in enumerate(stream) if q[80:84] == words(5)]
            == [len(stream) - 2, len(stream) - 1], "first COMMIT roster")
    previous, result = decode(stream[-3])
    require([arg.argop for arg in previous] == [53, 22, 32, 29] and result.status == 0,
            "first COMMIT predecessor")
    xid = int.from_bytes(stream[-3][0][:4], "big")
    statuses = []
    for (request, reply), ops in zip(stream[-2:], ([5], [5, 10]), strict=True):
        xid += 1
        require(int.from_bytes(request[:4], "big") == xid
                and request[32:60] == words(0, 5) + b"bench\0\0\0" + words(1000, 1000, 0),
                "first COMMIT transport")
        args, result = decode((request, reply))
        require([arg.argop for arg in args] == ops and args[0].opcommit.offset == 37
                and args[0].opcommit.count == 601, "first COMMIT arguments")
        require([op.resop for op in result.resarray] == [5]
                and result.status == result.resarray[0].opcommit.status == 10071,
                "first COMMIT status")
        statuses.append(result.status)
    return statuses


def first_controls(stream):
    request, reply = stream[-1]
    single, one = stream[-2]
    wrong = words(10020, 0, 1, 5, 10020)
    for reason, bad in (
            ("first COMMIT roster", stream[:-1]),
            ("first COMMIT arguments", stream[:-1] + [(request[:-8] + words(0, 10), reply)]),
            ("first COMMIT status", stream[:-1] + [(request, reply[:24] + wrong)]),
            ("single COMMIT status", stream[:-2] + [(single, one[:24] + wrong), stream[-1]])):
        try:
            first_commit(bad)
        except ValueError as error:
            expected = "first COMMIT status" if reason == "single COMMIT status" else reason
            require(str(error) == expected, f"unexpected failure for {reason}: {error}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


def main(run):
    sys.path.insert(0, str(run))
    generated = {str(p.relative_to(run)): sha256(p.read_bytes()).hexdigest()
                 for p in (run / "xdrdef").glob("*.py")}
    captures, checks, levels, reconnects, statuses, first, handles = {}, {}, {}, {}, {}, {}, {}
    stateids, stopped, later, totals, negotiation = {}, {}, {}, {}, {}
    for profile in ("conformance", "live_ext4_operations-capture"):
        for peer in ("linux", "candidate"):
            directory = f"{profile}/{peer}"
            streams = []
            for name in ("conformance", "guard-observer"):
                path = f"{directory}/{name}.wire"
                raw = (run / path).read_bytes()
                captures[path] = sha256(raw).hexdigest()
                streams.append(list(pairs(raw)))
            totals[directory] = verifier_totals(streams)
            (flags, stability, outcomes, observations, stateids[directory], later[directory],
             negotiation[directory]) = check(streams, peer == "candidate")
            checks[directory], levels[directory], statuses[directory] = flags, stability, outcomes
            observations["duplicate_rejected"] = duplicate_control(streams, peer == "candidate")
            handles[directory] = observations
            path = f"{directory}/manifest"
            raw = (run / path).read_bytes()
            captures[path] = sha256(raw).hexdigest()
            guest = None
            if directory != "conformance/candidate":
                log = f"{directory}/stdout"
                data = (run / log).read_bytes()
                captures[log] = sha256(data).hexdigest()
                guest = data.decode()
            stopped[directory] = termination(streams, peer == "candidate", raw.decode(), guest)
            first[directory] = first_commit(streams[0])
            reconnects[directory] = reconnect(streams[0], raw.decode(), peer == "candidate")
            if directory == "conformance/candidate":
                rejected = list(controls(streams))
                rejected.extend(continuity_controls(streams))
                rejected.extend(first_controls(streams[0]))
                rejected.extend(termination_controls(streams, raw.decode()))
                rejected.extend(reconnect_controls(streams[0], raw.decode()))
                rejected.extend(observer_controls(streams[0], raw.decode()))
    for peer in ("linux", "candidate"):
        directory = f"live_ext4_commit_access-capture/{peer}"
        for name in ("reader.wire", "writer.wire", "manifest", "stdout"):
            path = f"{directory}/{name}"
            captures[path] = sha256((run / path).read_bytes()).hexdigest()
        reader, writer = [list(pairs((run / directory / name).read_bytes()))
                          for name in ("reader.wire", "writer.wire")]
        checks[directory], statuses[directory] = check_access(run / directory, reader, writer, peer == "candidate")
        if peer == "candidate":
            rejected.extend(access_controls(run / directory, reader, writer))
    print(json.dumps({"server": sha256((run / "server").read_bytes()).hexdigest(),
                      "verifier": sha256((run / "verifier").read_bytes()).hexdigest(),
                      "bindings": generated, "captures": captures,
                      "checks": checks, "statuses": statuses, "controls": rejected, "levels": levels,
                      "verifier_totals": totals, "negotiation": negotiation,
                      "reconnect": reconnects, "first": first, "handles": handles,
                      "stateids": stateids, "stopped": stopped, "later": later}, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
