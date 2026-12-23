"""Observe a closed file's saved handle through REMOVE, then use it in a new RPC."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_limits import backing, paired_capture
from commit_wire import decode, require, sequenced, stateid, words

NAME = b"commit-stale"
SAVED = [53, 22, 32, 22, 28, 31, 5, 10]


def placement(codes, status):
    """Return the operation reporting STALE and the COMMIT status, None if skipped."""
    n = len(codes)
    require((n == 8 and status == 0 or 6 <= n <= 8 and status == 70)
            and codes == [(op, 0) for op in SAVED[:n-1]] + [(SAVED[n-1], status)],
            "stale placement")
    where = {31: "RESTOREFH", 5: "COMMIT", 10: "GETFH"}[codes[-1][0]] if status else None
    return where, codes[6][1] if n >= 7 else None


def expiration(request, returned, raw):
    # type, fh_expire_type, numlinks before removing the only name. Both servers
    # keep recovery state, so both handles are persistent (RFC 8881 section 4.2.3).
    require(request == returned == [6, 8] and raw == words(1, 0, 1), "stale attributes")
    return 0


def session(stream, candidate, nonce):
    for xid, (call, reply) in enumerate(stream, 1):
        require(call[:4] == reply[:4] == words(xid) and call[32:60] ==
                words(0, 5) + b"bench\0\0\0" + words(1000, 1000, 0), "stale RPC identity")
    args, result = decode(stream[0])
    require([a.argop for a in args] == [r.resop for r in result.resarray] == [42]
            and result.status == result.resarray[0].opexchange_id.eir_status == 0, "stale exchange")
    offer = args[0].opexchange_id
    client = result.resarray[0].opexchange_id.eir_resok4
    owner = f"bench-{nonce}-0".encode()
    require(offer.eia_clientowner.co_ownerid == owner
            and offer.eia_clientowner.co_verifier == nonce.to_bytes(8, "big")
            and offer.eia_flags == offer.eia_state_protect.spa_how == client.eir_state_protect.spr_how == 0
            and client.eir_flags & 0x70000 == (0x10000 if candidate else 0x20000), "stale owner")
    args, result = decode(stream[1])
    require([a.argop for a in args] == [r.resop for r in result.resarray] == [43]
            and result.status == result.resarray[0].opcreate_session.csr_status == 0, "stale session")
    create = args[0].opcreate_session
    grant = result.resarray[0].opcreate_session.csr_resok4
    offer, fore = create.csa_fore_chan_attrs, grant.csr_fore_chan_attrs
    require(create.csa_clientid == client.eir_clientid
            and create.csa_sequence == grant.csr_sequence == client.eir_sequenceid
            and create.csa_flags == grant.csr_flags == 0
            and offer.ca_maxrequests == fore.ca_maxrequests == 1
            and 8 <= fore.ca_maxoperations <= offer.ca_maxoperations == 16
            and 8192 <= fore.ca_maxrequestsize <= offer.ca_maxrequestsize == 1048576
            and 66000 <= fore.ca_maxresponsesize <= offer.ca_maxresponsesize == 1048576
            and 512 <= fore.ca_maxresponsesize_cached <= offer.ca_maxresponsesize_cached == 4096,
            "stale grant")
    return grant.csr_sessionid, client.eir_clientid, owner


def check(stream, candidate, nonce, log):
    require(len(stream) == 13, "stale roster")
    sid, client, owner = session(stream, candidate, nonce)

    def call(xid, ops, status=0):
        return sequenced(stream[xid-1], ops, sid, xid-2, candidate, [], status)

    args, _ = call(3, [58])
    require(not args[1].opreclaim_complete.rca_one_fs, "stale reclaim")
    args, res = call(4, [24, 15, 10])
    volume = res[3].opgetfh.resok4.object
    require(volume and args[2].oplookup.objname == b"v000", "stale volume")
    args, res = call(5, [22, 15, 10])
    directory = res[3].opgetfh.resok4.object
    require(directory and directory != volume and args[1].opputfh.object == volume
            and args[2].oplookup.objname == b"d000", "stale directory")
    args, res = call(6, [22, 18, 10])
    op, opened = args[2].opopen, res[2].opopen.resok4
    handle = res[3].opgetfh.resok4.object
    state = stateid(opened.stateid)
    require(args[1].opputfh.object == directory and op.owner.clientid == client and op.owner.owner == owner
            and op.share_access == 3 and op.share_deny == op.seqid == op.claim.claim == 0
            and op.claim.file == NAME and op.openhow.opentype == op.openhow.how.mode == 1
            and op.openhow.how.createattrs.attrmask == [0, 2]
            and op.openhow.how.createattrs.attr_vals == words(0o600), "stale guarded create")
    require(handle and handle not in (directory, volume) and state[0] == 1
            and state[1] not in (bytes(12), b"\xff"*12) and not opened.rflags & 2
            and opened.delegation.delegation_type == 0 and opened.attrset == [0, 2]
            and opened.cinfo.before != opened.cinfo.after, "stale OPEN")
    args, res = call(7, [22, 4])
    close = args[2].opclose
    require(args[1].opputfh.object == handle and close.seqid == 0
            and stateid(close.open_stateid) == state
            and stateid(res[2].opclose.open_stateid) in ((2, state[1]), (2**32-1, bytes(12))),
            "stale CLOSE")
    args, res = call(8, [22, 9, 5, 10])
    attrs = res[2].opgetattr.resok4.obj_attributes
    expiry = expiration(args[2].opgetattr.attr_request, attrs.attrmask, attrs.attr_vals)
    require(args[1].opputfh.object == res[4].opgetfh.resok4.object == handle
            and args[3].opcommit.offset == args[3].opcommit.count == 0, "stale baseline")
    verifier = res[3].opcommit.resok4.writeverf

    # Inspect the whole result prefix. A successful REMOVE does not tell
    # us whether RESTOREFH, COMMIT or GETFH still had a usable object.
    args, result = decode(stream[8])
    res = result.resarray
    require([a.argop for a in args] == SAVED and [r.resop for r in res] == SAVED[:len(res)]
            and res and res[0].opsequence.sr_status == 0, "stale operations")
    codes = [(53, 0)] + [(r.resop, r.switch.status) for r in res[1:]]
    stale_at, commit = placement(codes, result.status)
    a, s = args[0].opsequence, res[0].opsequence.sr_resok4
    require(a.sa_sessionid == s.sr_sessionid == sid and a.sa_sequenceid == s.sr_sequenceid == 7
            and a.sa_slotid == a.sa_highest_slotid == s.sr_slotid == s.sr_highest_slotid ==
            s.sr_target_highest_slotid == 0 and a.sa_cachethis and stream[8][0][112:116] == words(1)
            and s.sr_status_flags in ((1,) if candidate else (0, 1)), "stale slot")
    require(args[1].opputfh.object == handle and args[3].opputfh.object == directory
            and args[4].opremove.target == NAME
            and args[6].opcommit.offset == args[6].opcommit.count == 0, "stale saved request")
    change = res[4].opremove.resok4.cinfo
    require(opened.cinfo.after == change.before != change.after, "stale REMOVE change")
    if commit == 0:
        require(res[6].opcommit.resok4.writeverf == verifier, "stale verifier")
    if not result.status:
        require(res[7].opgetfh.resok4.object == handle, "stale saved handle")

    args, _ = call(10, [22, 10], 70)
    require(args[1].opputfh.object == handle, "stale fresh PUTFH")
    args, _ = call(11, [22, 15, 10], 2)
    require(args[1].opputfh.object == directory and args[2].oplookup.objname == NAME, "stale LOOKUP")
    for (q, r), op, target in zip(stream[11:], (44, 57), (sid, client.to_bytes(8, "big")), strict=True):
        decode((q, r))
        require(q[76:] == words(1, op) + target and r[24:] == words(0, 0, 1, op, 0), "stale destroy")
    terminal = codes[-1][0]
    require(len(log) == 3 and log[1] == f"STALE expire={expiry} terminal={terminal} "
            f"status={result.status} putfh=70 lookup=2", "stale manifest")
    return dict(fh_expire_type=expiry, terminal=terminal, status=result.status, stale_at=stale_at,
                commit_status=commit, putfh=70, lookup=2), bytes(1 << 20)


def controls(stream, nonce, log, stdout):
    # Do not assume which operation, if any, observed STALE in the saved compound.
    for name, xid, reason in (
            ("roster", 0, "stale roster"), ("guarded", 6, "stale guarded create"),
            ("closed stateid", 7, "stale CLOSE"), ("expiry", 8, "stale attributes"),
            ("link count", 8, "stale attributes"), ("saved file", 9, "stale saved request"),
            ("removed name", 9, "stale saved request"), ("placement", 9, "stale placement"),
            ("fresh handle", 10, "stale fresh PUTFH"), ("fresh error payload", 10, "error payload"),
            ("missing name", 11, "stale LOOKUP"), ("manifest", 0, "stale manifest"),
            ("backing", 0, "limits backing data")):
        bad, lines = stream.copy(), log.copy()
        if xid:
            q, r = map(bytearray, stream[xid-1])
            if name == "guarded":
                q[-48:-44] = words(0)  # replace GUARDED4 with UNCHECKED4
            elif name == "closed stateid":
                q[-1] ^= 1
            elif name == "expiry":
                r[119] ^= 2
            elif name == "link count":
                r[123] ^= 1
            elif name in ("saved file", "fresh handle"):
                q[124] ^= 1
            elif name in ("removed name", "missing name"):
                q[q.index(NAME)] ^= 1
            elif name == "placement":
                r[24:28] = words(70 if r[24:28] == words(0) else 0)
            elif name == "fresh error payload":
                r.extend(words(0))
            bad[xid-1] = bytes(q), bytes(r)
        elif name == "roster":
            bad.pop(9)
        elif name == "manifest":
            lines[1] = lines[1].replace("terminal=", "terminal=0")
        else:
            lines[-1] += " changed"
        try:
            _, image = check(bad, True, nonce, lines)
            backing(lines, stdout, image)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected {name} rejection: {exc}")
            yield name
        else:
            raise ValueError(f"accepted stale mutation {name}")


if __name__ == "__main__":
    paired_capture(Path(sys.argv[1]), sys.argv[2], "stale", check, controls)
