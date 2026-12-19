"""Decode the paired COMMIT windows with the pinned pynfs XDR bindings.

Only the fixture RPC envelopes and the framing are local to this reader.
Other windows deliberately contain malformed NFS requests.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys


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


def decode(pair):
    from xdrdef.nfs4_pack import NFS4Unpacker
    call, reply = pair
    require(call[4:32] == words(0, 2, 100003, 4, 1, 1, 28) and call[60:68] == words(0, 0)
            and reply[4:24] == words(1, 0, 0, 0, 0), "RPC envelope")
    x, y = NFS4Unpacker(call[68:]), NFS4Unpacker(reply[24:])
    req, res = x.unpack_COMPOUND4args(), y.unpack_COMPOUND4res()
    x.done()
    y.done()
    require(req.minorversion == 1 and req.tag == res.tag == b"", "COMPOUND header")
    return req.argarray, res


RANGES = [(37, 601), (4097, 0), (0, 0)]
WRITES = [(0, 0x45), (1048576 - 4096, 0xab), (1048576 - 4096, 0)]


def window(stream, writer):
    # Locate the first request, then require the complete contiguous script.
    # The older whole-file COMMIT has no GETFH and is outside this window.
    matches = [i for i, (call, _) in enumerate(stream)
               if any(call.endswith(words(5, 0, off, count, 10)) for off, count in RANGES)]
    require(len(matches) == 12, "COMMIT roster")
    start = matches[0] - int(writer)
    require(start > 0, "missing setup")
    return start, stream[start:start + (18 if writer else 12)]


def setup(stream, session, writer, candidate):
    client = None
    roles = {}
    handles = {}
    # Decode only successful exchanges, grants and lookup/open shapes used
    # to assign the handles. Ignore other sessions in the same capture.
    for pair in stream:
        call = pair[0]
        if call[76:84] == words(1, 42) and pair[1][24:28] == words(0):
            _, res = decode(pair)
            exchange = res.resarray[0].opexchange_id.eir_resok4
            roles[exchange.eir_clientid] = exchange.eir_flags & 0x70000
        if call[76:84] == words(1, 43):
            args, res = decode(pair)
            if res.status:
                continue
            grant = res.resarray[0].opcreate_session.csr_resok4
            if grant.csr_sessionid == session:
                req = args[0].opcreate_session
                require(client is None and req.csa_flags == grant.csr_flags == 0, "session grant")
                client = req.csa_clientid
                require(roles.get(client) == (0x10000 if candidate else 0x20000), "server role")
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
    require(client is not None, "missing session grant")
    if writer:
        require(len(set(handles.values())) == 4 and all(handles.values()), "missing handles")
    return client, handles


def check(streams, candidate):
    # Writer and observer have independent transports. Only per-stream
    # ordering is observable. Tie the two together by filehandle and verifier.
    clients, sessions, flags = set(), set(), []
    verifier = None
    for writer, stream in zip((True, False), streams, strict=True):
        start, script = window(stream, writer)
        first = decode(script[0])[0][0].opsequence
        sid, seq = first.sa_sessionid, first.sa_sequenceid
        client, handles = setup(stream[:start], sid, writer, candidate)
        sessions.add(sid)
        clients.add(client)
        if writer:
            file, item, directory = (handles[n] for n in (b"data", b"item", b"d000"))
        pending = iter(script)

        def call(ops, status=0, retry=None):
            nonlocal seq
            pair = next(pending)
            args, result = decode(pair)
            res = result.resarray
            require([a.argop for a in args] == ops and result.status == status
                    and [r.resop for r in res] == (ops[:-1] if status else ops), "operation results")
            a, r = args[0].opsequence, res[0].opsequence.sr_resok4
            require(a.sa_sessionid == r.sr_sessionid == sid and a.sa_slotid == r.sr_slotid == 0
                    and a.sa_sequenceid == r.sr_sequenceid == seq, "SEQUENCE identity")
            if args[1].argop == 22:
                require(res[1].opputfh.status == 0, "PUTFH")
            if candidate:
                require(r.sr_status_flags == 1, "callback flags")
            if 5 in ops:
                require(a.sa_cachethis, "cachethis")
                flags.append(r.sr_status_flags)
            # 24-byte accepted RPC header, 12-byte compound header and
            # 44-byte SEQUENCE result with a fixed-width session ID.
            if retry:
                require(pair[0][:4] != retry[0][:4] and pair[0][4:] == retry[0][4:]
                        and pair[1][80:] == retry[1][80:], "different retry")
            if retry or 5 not in ops:
                seq += 1
            return args, res, pair

        def commit(handle, bounds, status=0):
            prefix = [] if handle is None else [24] if handle == b"" else [22]
            original = None
            for _ in range(2):
                args, res, original = call([53, *prefix, 5, 10], status, original)
                arg, reply = args[-2].opcommit, res[len(args)-2].opcommit
                require((arg.offset, arg.count) == bounds and reply.status == status, "range or status")
                if handle:
                    require(args[1].opputfh.object == handle, "target")
                elif handle == b"":
                    require(res[1].opputrootfh.status == 0, "root")
                if not status:
                    require(reply.resok4.writeverf == verifier, "verifier")
                    require(res[-1].opgetfh.resok4.object == handle, "GETFH")

        for bounds, (offset, byte) in zip(RANGES, WRITES, strict=True):
            if not writer:
                commit(item, (0, 0))
                commit(file, bounds)
                continue
            args, res, _ = call([53, 22, 38])
            w, done = args[2].opwrite, res[2].opwrite.resok4
            require(args[1].opputfh.object == file and w.offset == offset and w.data == bytes([byte]) * 4096
                    and w.stable == done.committed == 0 and done.count == 4096, "unstable WRITE")
            if verifier is None:
                verifier = done.writeverf
            require(done.writeverf == verifier, "WRITE verifier")
            commit(file, bounds)
            args, res, _ = call([53, 22, 25])
            read = args[2].opread
            require(args[1].opputfh.object == file and read.offset == offset and read.count == 4096
                    and res[2].opread.resok4.data == w.data, "READ")
        if writer:
            commit(None, (0, 0), 10020)
            commit(directory, (0, 0), 21)
            commit(b"", (0, 0), 21)
        require(next(pending, None) is None, "extra calls")
    require(len(clients) == len(sessions) == 2, "not two clients")
    return flags


def controls(streams):
    # Mutate the first candidate successes and the last failure in memory.
    writer, observer = streams
    start, _ = window(writer, True)
    for reason, index, byte in [
        ("verifier", 1, 96), ("GETFH", 1, 116), ("SEQUENCE identity", 1, 44),
        ("callback flags", 2, 79), ("operation results", 16, 27),
        ("different retry", 2, None), ("COMMIT roster", 2, None),
    ]:
        bad = writer.copy()
        pos = start + index
        request, reply = bad[pos]
        if reason == "COMMIT roster":
            del bad[pos]
        elif reason == "different retry":
            xid = writer[pos-1][0][:4]
            bad[pos] = xid + request[4:], xid + reply[4:]
        else:
            changed = bytearray(reply)
            changed[byte] ^= 1
            bad[pos] = request, bytes(changed)
        try:
            check([bad, observer], True)
        except ValueError as error:
            require(str(error) == reason, f"unexpected control failure for {reason}")
            yield reason
        else:
            raise ValueError(f"accepted mutation: {reason}")


def main(run):
    sys.path.insert(0, str(run))
    generated = {str(p.relative_to(run)): sha256(p.read_bytes()).hexdigest()
                 for p in (run / "xdrdef").glob("*.py")}
    captures, checks = {}, {}
    for profile in ("conformance", "live_ext4_operations-capture"):
        for peer in ("linux", "candidate"):
            directory = f"{profile}/{peer}"
            streams = []
            for name in ("conformance", "guard-observer"):
                path = f"{directory}/{name}.wire"
                raw = (run / path).read_bytes()
                captures[path] = sha256(raw).hexdigest()
                streams.append(list(pairs(raw)))
            checks[directory] = check(streams, peer == "candidate")
            if directory == "conformance/candidate":
                rejected = list(controls(streams))
    print(json.dumps({"server": sha256((run / "server").read_bytes()).hexdigest(),
                      "verifier": sha256((run / "verifier").read_bytes()).hexdigest(),
                      "bindings": generated, "captures": captures,
                      "checks": checks, "controls": rejected}, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
