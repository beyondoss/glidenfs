"""Check the session history of the synthetic Linux resend client."""
from copy import copy

from commit_wire import require


def retry_order(after, mode):
    """Indices of COMMIT and the optional stale SEQUENCE in relay order."""
    first, second = (row.ops for row in after[:2])
    if first == (53, 22, 5):
        require(second in ((53,), (44,)), "retry order")
        return 0, 1 if second == (53,) else None
    # Only a new connection can carry a lease probe before the COMMIT.
    require(mode == "disconnect" and first == (53,) and second == (53, 22, 5), "retry order")
    return 1, 0


def controls(before, after, mode):
    """Re-decode changed records without mutating generated pynfs objects."""
    from xdrdef.nfs4_pack import NFS4Unpacker

    retry, _ = retry_order(after, mode)
    grant = next(i for i, row in enumerate(after) if row.args[0].argop == 43 and row.status == 0)
    first_seq = next(i for i in range(grant+1, len(after)) if after[i].ops[0] == 53)
    rejected = []
    changes = [
        ("retry principal", retry, False, 48, 1),
        ("retry identity", retry, False, 100, 1),
        ("retry handle", retry, False, 124, 1),
        ("retry range", retry, False, -4, 1),
        ("highest slot", retry, False, 108, 128),
        ("CREATE_SESSION identity", grant, False, 84, 1),
        ("backchannel grant", grant, True, 64, 2),
        ("fore grant", grant, True, 84, 128),
        ("session identity", first_seq, False, 84, 1),
        ("slot progression", first_seq, False, 100, 1),
        ("SEQUENCE echo", first_seq, True, 64, 1)]
    if mode == "hold":
        # Even a different AUTH_SYS timestamp would disprove verbatim forwarding.
        changes.append(("held release", retry, False, 32, 1))
    for reason, index, reply, offset, mask in changes:
        bad = list(after)
        row = bad[index]
        clone = copy(row)
        raw = bytearray(row.reply if reply else row.call)
        raw[offset + 3] ^= mask
        decoder = NFS4Unpacker(bytes(raw[24 if reply else 68:]))
        if reply:
            clone.reply = bytes(raw)
            clone.res = decoder.unpack_COMPOUND4res().resarray
        else:
            clone.call = bytes(raw)
            clone.args = decoder.unpack_COMPOUND4args().argarray
        decoder.done()
        bad[index] = clone
        try:
            check(before, bad, mode)
        except ValueError as error:
            require(str(error) == reason, f"{reason} rejected for {error}")
            rejected.append(reason)
        else:
            raise ValueError(f"accepted altered {reason}")
    return rejected


def exchange(row):
    offer = row.args[0].opexchange_id
    ok = row.res[0].opexchange_id.eir_resok4
    owner = offer.eia_clientowner
    server = ok.eir_server_owner
    require(owner.co_ownerid == b"Linux NFSv4.1 client-a/client-a" and offer.eia_flags == 257
            and offer.eia_state_protect.spa_how == ok.eir_state_protect.spr_how == 0
            and ok.eir_flags == 0x10000 and server.so_major_id and ok.eir_server_scope, "exchange role")
    return (owner.co_verifier, server.so_major_id, server.so_minor_id, ok.eir_server_scope), ok


def channel(attrs):
    require(attrs.ca_headerpadsize == 0 and not attrs.ca_rdma_ird, "TCP channel")
    return [attrs.ca_maxrequestsize, attrs.ca_maxresponsesize, attrs.ca_maxresponsesize_cached,
            attrs.ca_maxoperations, attrs.ca_maxrequests]


def session(row, client):
    arg = row.args[0].opcreate_session
    grant = row.res[0].opcreate_session.csr_resok4
    require(arg.csa_clientid == client.eir_clientid
            and arg.csa_sequence == client.eir_sequenceid == grant.csr_sequence
            and arg.csa_flags == 3, "CREATE_SESSION identity")
    # §18.36.3. CREATE_SESSION already associated this TCP connection
    # with both channels. The reader also requires a matching CB_NULL.
    require(grant.csr_flags == 2, "backchannel grant")
    fore, offer = channel(grant.csr_fore_chan_attrs), channel(arg.csa_fore_chan_attrs)
    require(all(0 < n <= limit for n, limit in zip(fore, offer, strict=True))
            and fore[2] <= fore[1], "fore grant")
    sec, = arg.csa_sec_parms
    require(channel(arg.csa_back_chan_attrs) == channel(grant.csr_back_chan_attrs)
            == [4096, 4096, 0, 2, 16] and sec.cb_secflavor == 1
            and sec.cbsp_sys_cred.machinename == b"client-a"
            and sec.cbsp_sys_cred.uid == sec.cbsp_sys_cred.gid == 0
            and not sec.cbsp_sys_cred.gids, "back grant")
    return grant.csr_sessionid, arg.csa_cb_program, fore


# SEQ4_STATUS_CB_PATH_DOWN and SEQ4_STATUS_RESTART_RECLAIM_NEEDED (RFC 8881 18.46.3).
CB_PATH_DOWN, RECLAIM_NEEDED = 0x1, 0x100


def reclaim_flag(row, complete):
    """Whether `row`'s SEQUENCE must (True), must not (False) or may (None) carry RESTART_RECLAIM_NEEDED.

    RFC 8881 18.46.3: "Until the client sends a global RECLAIM_COMPLETE, every SEQUENCE operation
    will return" the flag, so it is set on every SEQUENCE of a reclaiming client up to and including
    the one carrying RECLAIM_COMPLETE (the flag is computed before that operation runs). A call that
    overlaps the RECLAIM_COMPLETE call may see either state.
    """
    if complete is None:
        return False
    if row.end is not None and row.end <= complete.start or row is complete:
        return True
    return False if row.start >= complete.end else None


def sequence(row, sid, fore, reclaim=False):
    request, response, cached, operations, slots = fore
    seq = row.args[0].opsequence
    require(seq.sa_sessionid == sid, "session identity")
    require(seq.sa_slotid <= seq.sa_highest_slotid < slots, "highest slot")
    require(len(row.args) <= operations and len(row.call) <= request, "request grant")
    if row.reply is None:
        return seq
    require(len(row.reply) <= response and (not seq.sa_cachethis or len(row.reply) <= cached),
            "response grant")
    if row.status == 10052:
        require(len(row.res) == 1 and row.res[0].opsequence.sr_status == 10052, "old BADSESSION")
    else:
        require(row.status == row.res[0].opsequence.sr_status == 0, "SEQUENCE status")
        ok = row.res[0].opsequence.sr_resok4
        require(ok.sr_sessionid == sid and ok.sr_slotid == seq.sa_slotid
                and ok.sr_sequenceid == seq.sa_sequenceid
                and (ok.sr_status_flags & ~RECLAIM_NEEDED) in (0, CB_PATH_DOWN)
                and (reclaim is None or bool(ok.sr_status_flags & RECLAIM_NEEDED) == reclaim)
                and ok.sr_highest_slotid == ok.sr_target_highest_slotid == slots - 1,
                "SEQUENCE echo")
    return seq


def traffic(rows, sid, fore, reclaiming=False):
    # Track only completed calls. The withheld request has no server response.
    slots, ends, binds = {}, {}, 0
    # Only the restarted server reclaims; the first boot has no state to reclaim.
    complete = next((r for r in rows if r.ops[0] == 53 and 58 in r.ops and r.status == 0), None)
    complete = complete if reclaiming else None
    for row in rows:
        if row.ops == (41,):
            arg = row.args[0].opbind_conn_to_session
            ok = row.res[0].opbind_conn_to_session.bctsr_resok4
            require(arg.bctsa_sessid == ok.bctsr_sessid == sid and arg.bctsa_dir == ok.bctsr_dir == 3
                    and not arg.bctsa_use_conn_in_rdma_mode and not ok.bctsr_use_conn_in_rdma_mode,
                    "session binding")
            binds += 1
            continue
        require(row.ops[0] == 53 and row.ops.count(53) == 1, "session operation")
        seq = row.args[0].opsequence
        slot = seq.sa_slotid
        require(seq.sa_sequenceid == slots.get(slot, 0) + 1 and row.start >= ends.get(slot, 0),
                "slot progression")
        sequence(row, sid, fore, reclaim_flag(row, complete))
        if row.end is not None:
            slots[slot], ends[slot] = seq.sa_sequenceid, row.end
    # §18.34.3 permits redundant successful binds. Count every one.
    return slots, binds


def check(before, after, mode):
    require(mode in ("hold", "disconnect") and len(before) >= 5 and len(after) >= 8, "boot roster")
    retry_index, probe_index = retry_order(after, mode)
    held, retry = before[-1], after[retry_index]
    optional = int(probe_index is not None)
    cut = 1 + optional
    require(len(after) >= cut + 8, "replacement roster")
    setup = after[cut:cut+4]
    old_destroy, stale, replacement, create = setup
    destroy, release = after[-2:]
    require([r.ops for r in before[:3]] == [(42,), (42,), (43,)]
            and [r.ops for r in setup] == [(44,), (43,), (42,), (43,)]
            and [destroy.ops, release.ops] == [(44,), (57,)]
            and held.ops == retry.ops == (53, 22, 5)
            and after[0].start == 0 and held.end is held.reply is held.res is None, "boot operations")
    require([r.status for r in before] == [0] * (len(before) - 1) + [None]
            and [r.status for r in after] == [10052] * (cut + 1) + [10022] + [0] * (len(after) - cut - 2),
            "boot statuses")
    # The extra stale-session SEQUENCE may overlap the reissued COMMIT.
    for chain in (before[:4], [*setup, after[cut + 4]], [destroy, release]):
        require(all(a.end <= b.start for a, b in zip(chain, chain[1:])), "setup order")
    require(retry.end <= old_destroy.start
            and max(r.end for r in after[cut+4:-2]) <= destroy.start, "destroy order")

    identities, clients = zip(*(exchange(r) for r in [before[0], before[1], replacement]))
    _, old, new = clients
    require(len(set(identities)) == 1 and len({c.eir_clientid for c in clients}) == 3, "restart identities")
    sid, program, fore = session(before[2], old)
    fresh, callback, limits = session(create, new)
    reset = stale.args[0].opcreate_session
    require(fresh != sid and old_destroy.args[0].opdestroy_session.dsa_sessionid == sid
            and reset.csa_clientid == old.eir_clientid and reset.csa_sequence == old.eir_sequenceid + 1
            and destroy.args[0].opdestroy_session.dsa_sessionid == fresh
            and release.args[0].opdestroy_clientid.dca_clientid == new.eir_clientid, "restart binding")
    slots, old_binds = traffic(before[3:], sid, fore)
    current, new_binds = traffic(after[cut+4:-2], fresh, limits, reclaiming=True)
    a = held.args[0].opsequence
    b = sequence(retry, sid, fore)
    if probe_index is not None:
        probe = sequence(after[probe_index], sid, fore)
        require(probe.sa_sequenceid == slots.get(probe.sa_slotid, 0) + 1
                and probe.sa_slotid != b.sa_slotid, "stale slot progression")
    # An AUTH_SYS timestamp is not a principal. The held case checks all bytes below.
    require(held.call[24:32] == retry.call[24:32] and held.call[36:68] == retry.call[36:68],
            "retry principal")
    require(a.sa_slotid == b.sa_slotid and a.sa_sequenceid == b.sa_sequenceid
            and a.sa_cachethis == b.sa_cachethis, "retry identity")
    require(held.args[1].opputfh.object == retry.args[1].opputfh.object, "retry handle")
    for row in (held, retry):
        commit = row.args[2].opcommit
        require(commit.offset == commit.count == 0, "retry range")
    require(mode == "disconnect" or held.call == retry.call, "held release")
    return old.eir_clientid, new.eir_clientid, program, callback, {
        "extra_binds": [old_binds, new_binds],
        "session_ids": [sid.hex(), fresh.hex()], "fore_grant": [fore, limits],
        "slot_sequences": [{str(k): v for k, v in s.items()} for s in (slots, current)],
        "old_sequence_only": optional, "held_xid": held.call[:4].hex(), "retry_xid": retry.call[:4].hex(),
        "highest_slotids": [a.sa_highest_slotid, b.sa_highest_slotid],
    }
