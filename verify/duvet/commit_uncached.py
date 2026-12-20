"""Verify the paired reconnect retry of an uncached COMMIT without a current FH."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_limits import backing, paired_capture
from commit_wire import decode, open_file, require, sequenced, stateid, words


def error_arm(tail, status, candidate, retry):
    # §2.10.6.1.3 permits the original result if the server retained it.
    # GlideNFS's policy here is RETRY_UNCACHED_REP at the second operation.
    expected = 10068 if retry else 10020
    retained = retry and not candidate and status == 10020
    require((status == expected or retained) and tail == words(5, status), "uncached error")


def commit(pair, sid, candidate, retry):
    args, result = decode(pair)
    res = result.resarray
    require([a.argop for a in args] == [53, 5, 10] and [r.resop for r in res] == [53, 5]
            and res[0].opsequence.sr_status == 0, "uncached operations")
    a, s = args[0].opsequence, res[0].opsequence.sr_resok4
    require(a.sa_sessionid == s.sr_sessionid == sid and a.sa_sequenceid == s.sr_sequenceid == 5
            and a.sa_slotid == a.sa_highest_slotid == s.sr_slotid == s.sr_highest_slotid ==
            s.sr_target_highest_slotid == 0 and s.sr_status_flags in ((1,) if candidate else (0, 1)),
            "uncached SEQUENCE")
    require(not a.sa_cachethis and pair[0][112:116] == words(0), "uncached cachethis")
    op = args[1].opcommit
    require((op.offset, op.count) == (37, 601), "uncached range")
    require(res[1].opcommit.status == result.status, "uncached error")
    # RPC header, empty-tag COMPOUND and successful SEQUENCE occupy 80 bytes.
    error_arm(pair[1][80:], result.status, candidate, retry)
    return result.status


def witness(log, original, retry):
    require(len(log) == 3, "uncached manifest")
    match = re.fullmatch(r"UNCACHED ports=([1-9][0-9]{0,4}),([1-9][0-9]{0,4}) "
                         rf"original={original} retry={retry} next=6", log[1])
    require(match, "uncached manifest")
    ports = list(map(int, match.groups()))
    require(ports[0] != ports[1] and max(ports) <= 65535, "uncached ports")
    return dict(ports=ports, original=original, retry=retry, next=6)


def check(stream, candidate, nonce, log):
    require(len(stream) == 11, "uncached roster")
    sid, handle, state = open_file(stream, candidate, nonce)
    args, result = decode(stream[1])
    create = args[0].opcreate_session
    offer = create.csa_fore_chan_attrs
    grant = result.resarray[0].opcreate_session.csr_resok4.csr_fore_chan_attrs
    require(8192 <= grant.ca_maxrequestsize <= offer.ca_maxrequestsize == 1048576
            and 66000 <= grant.ca_maxresponsesize <= offer.ca_maxresponsesize == 1048576
            and 512 <= grant.ca_maxresponsesize_cached <= offer.ca_maxresponsesize_cached == 4096,
            "uncached grant")
    original = commit(stream[6], sid, candidate, False)
    require(stream[7][0][4:] == stream[6][0][4:], "uncached retry")
    retry = commit(stream[7], sid, candidate, True)
    args, res = sequenced(stream[8], [22, 4], sid, 6, candidate, [])
    close = args[2].opclose
    require(args[1].opputfh.object == handle and close.seqid == 0
            and stateid(close.open_stateid) == state
            and stateid(res[2].opclose.open_stateid) in ((2, state[1]), (2**32-1, bytes(12))),
            "uncached CLOSE")
    for (call, reply), op, target in zip(stream[9:], (44, 57),
                                         (sid, create.csa_clientid.to_bytes(8, "big")), strict=True):
        decode((call, reply))
        require(call[76:] == words(1, op) + target and reply[24:] == words(0, 0, 1, op, 0),
                "uncached destroy")
    return witness(log, original, retry), bytes(1 << 20)


def controls(stream, nonce, log, stdout):
    for name, xid, reason in (
            ("roster", 0, "uncached roster"), ("cachethis", 7, "uncached cachethis"),
            ("range", 7, "uncached range"), ("original status", 7, "uncached error"),
            ("error payload", 7, "error payload"), ("trailing GETFH", 8, "uncached operations"),
            ("retry identity", 8, "uncached retry"), ("retry status", 8, "uncached error"),
            ("next sequence", 9, "SEQUENCE identity"), ("ports", 0, "uncached ports"),
            ("manifest", 0, "uncached manifest"), ("backing", 0, "limits backing data")):
        bad, lines = stream.copy(), log.copy()
        if xid:
            q, r = bad[xid-1]
            if name == "cachethis":
                q = q[:112] + words(1) + q[116:]
            elif name in ("range", "retry identity"):
                q = q[:-8] + words(602, 10)
            elif name.endswith("status"):
                status = words(10068 if xid == 7 else 10020)
                r = r[:24] + status + r[28:-4] + status
            elif name == "error payload":
                r += bytes(8)
            elif name == "trailing GETFH":
                r = r[:32] + words(3) + r[36:] + words(10, 10068)
            elif name == "next sequence":
                q = q[:100] + words(7) + q[104:]
            bad[xid-1] = q, r
        elif name == "roster":
            bad.pop(7)
        elif name == "ports":
            lines[1] = re.sub(r"ports=\d+,\d+", "ports=23001,23001", lines[1])
        elif name == "manifest":
            lines[1] = lines[1].replace("next=6", "next=7")
        else:
            lines[-1] = lines[-1].replace("item=", "item=0")
        try:
            _, image = check(bad, True, nonce, lines)
            backing(lines, stdout, image)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected {name} rejection: {exc}")
            yield name
        else:
            raise ValueError(f"accepted uncached mutation {name}")


if __name__ == "__main__":
    paired_capture(Path(sys.argv[1]), sys.argv[2], "uncached", check, controls)
