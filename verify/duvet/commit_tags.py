"""Independently check tagged COMMITs and the previous slot reply (§2.10.6.4)."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_limits import backing, paired_capture
from commit_wire import checked, decode, open_file, pairs, require, sequenced, stateid, words


def tagged(pair, sid, serial, handle, state, grant, extra, candidate):
    """Check every request byte after the RPC credentials, even on RPC rejection."""
    call, reply = pair
    n = ((grant - 44) // 4) * 4 + int(extra)
    tag = words(n) + b"t" * n + bytes(-n % 4)
    request = tag + words(1, 4, 53) + sid + words(serial, 0, 0, 0)
    request += words(22, len(handle)) + handle + bytes(-len(handle) % 4)
    request += words(38, state[0]) + state[1] + words(0, 32, 0, 32) + b"X" * 32 + words(5, 0, 0, 0)
    require(call[4:32] == words(0, 2, 100003, 4, 1, 1, 28)
            and call[60:] == words(0, 0) + request, "tags request")
    if not candidate and grant == 512 and reply[4:] == words(1, 0, 0, 0, 4):
        return n, "GARBAGE_ARGS"
    header = words(1, 0, 0, 0, 0, 10066) + tag
    if not candidate and grant == 128 and extra and reply[4:] == header + words(3, 53):
        # Three results declared, not even the first status supplied.
        # Preserve this exact failure. Never complete a reply for decoding.
        return n, "INCOMPLETE"
    require(reply[4:] == header + words(1, 53, 10066)
            and (len(reply) > grant) == extra, "tags response")
    return n, "REP_TOO_BIG"


def check(stream, candidate, nonce, log):
    sid, handle, state = open_file(stream, candidate, nonce)
    pos = 6
    errors, manifest, rows = [], [], []
    sessions = set()
    create = decode(stream[1])[0][0].opcreate_session

    def take():
        nonlocal pos
        require(pos < len(stream), "tags roster")
        pos += 1
        return stream[pos-1]

    def grant(pair, offset, size):
        args, reply = decode(pair)
        require([a.argop for a in args] == [r.resop for r in reply.resarray] == [43]
                and reply.status == reply.resarray[0].opcreate_session.csr_status == 0, "tags CREATE_SESSION")
        arg, result = args[0].opcreate_session, reply.resarray[0].opcreate_session.csr_resok4
        offer, fore = arg.csa_fore_chan_attrs, result.csr_fore_chan_attrs
        require(arg.csa_clientid == create.csa_clientid and arg.csa_flags == result.csr_flags == 0
                and arg.csa_sequence == result.csr_sequence == (create.csa_sequence + offset) % (1 << 32)
                and offer.ca_maxrequests == fore.ca_maxrequests == 1
                and 4 <= fore.ca_maxoperations <= offer.ca_maxoperations == 16
                and 8192 <= fore.ca_maxrequestsize <= offer.ca_maxrequestsize == 1048576
                and offer.ca_maxresponsesize == offer.ca_maxresponsesize_cached == size
                and fore.ca_maxresponsesize == fore.ca_maxresponsesize_cached == size
                and result.csr_sessionid not in sessions, "tags grant")
        sessions.add(result.csr_sessionid)
        return result.csr_sessionid

    def destroy(op, identifier):
        pair = take()
        decode(pair)
        require(pair[0][76:] == words(1, op) + identifier
                and pair[1][24:] == words(0, 0, 1, op, 0), "tags destroy")

    def commit(pair, session, serial):
        args, res = sequenced(pair, [22, 5], session, serial, candidate, [])
        op = args[2].opcommit
        require(args[1].opputfh.object == handle and op.offset == op.count == 0
                and res[2].opcommit.resok4.writeverf == verifier, "tags corrected COMMIT")

    def probe(session, serial, limit, extra, prior):
        pair = take()
        n, result = tagged(pair, session, serial, handle, state, limit, extra, candidate)
        if result == "INCOMPLETE":
            errors.append("Linux incomplete SEQUENCE result")
            replay = "NONE"
        elif prior is None:
            replay = "DIRECT"
        else:
            retry = take()
            require(retry[0][4:] == prior[0][4:], "tags prior call")
            if limit == 128 and retry[1][4:] == words(1, 0, 0, 0, 0, 10063, 0, 1, 53, 10063):
                errors.append(f"Linux SEQ_MISORDERED on prior replay after tag {n}")
                replay = "SEQ_MISORDERED"
            else:
                checked(retry, [53, 24] if limit != 512 else [53, 22, 25, 38],
                        session, serial-1, candidate, [], retry=prior)
                replay = "OK"
        manifest.append(f"TAG result={result} grant={limit} len={n} bytes={len(pair[1])} "
                        f"seq={serial-1} replay={replay}")
        rows.append(dict(tag=n, grant=limit, result=result, size=len(pair[1]), replay=replay))
        return result

    require(grant(stream[1], 0, 512) == sid, "tags session")
    prior = take()
    args, res = checked(prior, [53, 22, 25, 38], sid, 5, candidate, [])
    a, b = args[2].opread, args[3].opwrite
    read, write = res[2].opread.resok4, res[3].opwrite.resok4
    require(args[0].opsequence.sa_cachethis and args[1].opputfh.object == handle
            and stateid(a.stateid) == stateid(b.stateid) == state
            and a.offset == b.offset == b.stable == write.committed == 0
            and a.count == write.count == 32 and b.data == b"P"*32
            and not read.eof and read.data == bytes(32), "tags initial READ and WRITE")
    verifier = write.writeverf
    for extra in (False, True):
        probe(sid, 6, 512, extra, prior)
    commit(take(), sid, 6)
    serials = {}
    limit = 256 if candidate else 128
    for offset, mode in enumerate(("control", "direct", "replay", "overflow"), 1):
        session = grant(take(), offset, limit)
        root = take()
        sequenced(root, [24], session, 1, candidate, [])
        sequenced(take(), [24], session, 1, candidate, [], retry=root)
        if mode != "control":
            previous = None if mode == "direct" else root
            if probe(session, 2, limit, mode == "overflow", previous) == "INCOMPLETE":
                serials[mode] = None
                destroy(44, session)
                continue
        corrected = take()
        serial = 2
        if not candidate and mode != "control" and corrected[1][4:] == words(1, 0, 0, 0, 0, 10076, 0, 1, 53, 10076):
            errors.append(f"Linux SEQ_FALSE_RETRY on corrected serial 2 ({mode.title()})")
            following = take()
            require(corrected[0][4:100] == following[0][4:100]
                    and corrected[0][100:] == words(2) + following[0][104:], "tags serial")
            corrected = following
            serial = 3
        commit(corrected, session, serial)
        serials[mode] = serial
        destroy(44, session)
    args, res = sequenced(take(), [22, 25], sid, 7, candidate, [])
    r, done = args[2].opread, res[2].opread.resok4
    image = (b"P"*32).ljust(1 << 20, bytes(1))
    require(args[1].opputfh.object == handle and stateid(r.stateid) == state and r.offset == 0
            and r.count == 64 and not done.eof and done.data == image[:64], "tags readback")
    args, res = sequenced(take(), [22, 4], sid, 8, candidate, [])
    close = args[2].opclose
    require(args[1].opputfh.object == handle and close.seqid == 0 and stateid(close.open_stateid) == state
            and stateid(res[2].opclose.open_stateid) in ((2, state[1]), (2**32 - 1, bytes(12))), "tags CLOSE")
    destroy(44, sid)
    destroy(57, create.csa_clientid.to_bytes(8, "big"))
    require(pos == len(stream) and manifest == log[1:-1], "tags manifest")
    return dict(rows=rows, serials=serials, errors=errors, verdict="FAILED" if errors else "PASS"), image


def controls(stream, nonce, log, stdout):
    # Make a fresh copy for each check. The two captures of the original
    # READ must remain distinct from the final read of the modified file.
    for name, xid, reason in (
            ("grant", 2, "tags grant"), ("tag", 8, "tags request"),
            ("echo", 8, "tags response"), ("status", 8, "tags response"),
            ("replayed read", 9, "different retry"), ("missing status", 10, "tags response"),
            ("prior serial", 11, "tags prior call"), ("correction", 12, "SEQUENCE identity"),
            ("control serial", 16, "SEQUENCE identity"), ("direct serial", 22, "SEQUENCE identity"),
            ("direct replay", 22, "operation results"), ("replay session", 27, "tags request"),
            ("readback", len(stream)-3, "tags readback"), ("cleanup", len(stream), "tags roster"),
            ("manifest", 0, "tags manifest"), ("backing", 0, "limits backing data")):
        bad, lines = stream.copy(), log.copy()
        if xid:
            q, r = bad[xid-1]
            if name == "grant":
                r = r[:76] + words(508) + r[80:]
            elif name == "tag":
                q = q[:72] + b"z" + q[73:]
            elif name == "echo":
                r = r[:32] + b"z" + r[33:]
            elif name == "status":
                r = r[:-4] + words(10067)
            elif name == "replayed read":
                r = r[:104] + b"P"*32 + r[136:]
            elif name == "missing status":
                r = r[:-4]
            elif name in ("prior serial", "correction", "control serial", "direct serial"):
                q = q[:100] + words(42) + q[104:]
            elif name == "direct replay":
                root, reply = bad[19]
                q, r = q[:4] + root[4:], r[:4] + reply[4:]
            elif name == "replay session":
                q = q[:296] + bad[20][0][296:312] + q[312:]
            elif name == "readback":
                r = r[:-1] + b"X"
            if name == "cleanup":
                bad.pop()
            else:
                bad[xid-1] = q, r
        elif name == "manifest":
            del lines[1]
        else:
            lines[-1] = lines[0]
        try:
            _, image = check(bad, True, nonce, lines)
            backing(lines, stdout, image)
        except ValueError as error:
            require(str(error) == reason, f"wrong rejection for {name}: {error}")
            yield name
        else:
            raise ValueError(f"accepted tags mutation {name}")


if __name__ == "__main__":
    paired_capture(Path(sys.argv[1]), sys.argv[2], "tags", check, controls)
