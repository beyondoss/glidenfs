"""Match the LINK, extension and COMMIT to one open file before checking its recovered inode."""
import struct

from commit_wire import checked, decode, open_file, require, sequenced, stateid

SIZE, BLOCK = 1 << 20, 4096
OFFSET = SIZE + 37
# change, size, fileid, mode, numlinks, time_metadata and time_modify.
MASK = [0x100018, 0x30000a]
ATTRS = struct.Struct(">QQQIIqIqI")


def observations(before, linked, written):
    rows = []
    for raw in (before, linked, written):
        require(len(raw) == ATTRS.size, "linked attributes")
        change, size, inode, mode, links, cs, cn, ms, mn = ATTRS.unpack(raw)
        require(inode != 0 and mode == 0o644, "linked file")
        require(cn < 10**9 and mn < 10**9, "linked nanoseconds")
        rows.append((change, size, inode, links, [cs, cn], [ms, mn]))
    changes, sizes, inodes, links, ctimes, mtimes = zip(*rows, strict=True)
    require(len(set(inodes)) == 1, "linked fileid")
    require(links == (1, 2, 2), "linked numlinks")
    require(sizes == (SIZE, SIZE, OFFSET + BLOCK), "linked size")
    require(len(set(changes)) == 3, "linked change")
    # A fast WRITE can share a clock tick with LINK, even when change differs.
    require(ctimes[0] != ctimes[2], "linked time_metadata")
    require(mtimes[0] == mtimes[1] != mtimes[2], "linked time_modify")
    return {"fileid": str(inodes[0]), "before": mtimes[0], "after": mtimes[2],
            "ctime": ctimes[2], "links": list(links)}


def wire(stream, candidate, nonce):
    from commit_range import finish

    require(len(stream) == 12, "linked roster")
    sid, handle, state = open_file(stream, candidate, nonce)
    session = decode(stream[1])[1].resarray[0].opcreate_session.csr_resok4
    require(session.csr_fore_chan_attrs.ca_maxoperations >= 8, "LINK operation grant")
    setup, opened = decode(stream[5])
    directory = setup[1].opputfh.object
    prior = opened.resarray[2].opopen.resok4.cinfo

    def snapshot(seq):
        args, res = checked(stream[seq + 1], [53, 22, 9], sid, seq, candidate, [])
        call, grant = args[0].opsequence, res[0].opsequence.sr_resok4
        require(not call.sa_cachethis and call.sa_highest_slotid == grant.sr_highest_slotid
                == grant.sr_target_highest_slotid == 0, "linked snapshot slot or cachethis")
        attrs = res[2].opgetattr.resok4.obj_attributes
        require(args[1].opputfh.object == handle
                and args[2].opgetattr.attr_request == attrs.attrmask == MASK, "linked GETATTR")
        return attrs.attr_vals

    before = snapshot(5)
    args, res = sequenced(stream[7], [22, 32, 22, 11, 10, 31, 10], sid, 6, candidate, [])
    require(args[4].oplink.newname == b"alias", "LINK name")
    require(args[1].opputfh.object == res[7].opgetfh.resok4.object == handle
            and args[3].opputfh.object == res[5].opgetfh.resok4.object == directory, "LINK handles")
    info = res[4].oplink.resok4.cinfo
    require(prior.before == prior.after == info.before
            and (not info.atomic or info.before != info.after), "LINK directory change")
    linked = snapshot(7)
    args, res = sequenced(stream[9], [22, 38], sid, 8, candidate, [])
    write, done = args[2].opwrite, res[2].opwrite.resok4
    require(args[1].opputfh.object == handle and write.offset == OFFSET
            and stateid(write.stateid) == state and write.stable == done.committed == 0
            and done.count == BLOCK and write.data == nonce.to_bytes(8, "big") + b"Z" * (BLOCK - 8),
            "linked UNSTABLE WRITE")
    times = observations(before, linked, snapshot(9))
    return finish(stream[11], sid, 10, candidate, handle, (OFFSET, BLOCK),
                  write.data, done.writeverf, times)


def controls(stream, candidate, nonce):
    from commit_range import reject

    call, reply = stream[7]
    # The LINK name is padded to eight bytes and followed by GETFH, RESTOREFH, GETFH.
    require(call[-20:-15] == b"alias", "LINK name position")
    changed = stream.copy()
    changed[7] = (call[:-20] + b"other" + call[-15:], reply)
    yield reject("LINK name", wire, changed, candidate, nonce)
    changed[7] = stream[7]

    # GETATTR is the terminal operation. Replace exactly one field by its previous value.
    for reason, index, offset, width in (("linked numlinks", 8, 28, 4), ("linked size", 10, 8, 8),
                                         ("linked change", 10, 0, 8)):
        call, reply = stream[index]
        start = offset - ATTRS.size
        previous = stream[index - 2][1]
        changed[index] = call, reply[:start] + previous[start:start + width] + reply[start + width:]
        yield reject(reason, wire, changed, candidate, nonce)
        changed[index] = stream[index]
