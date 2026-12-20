"""Check the paired ext4 COMMIT argument boundaries with the pinned pynfs XDR."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import decode, open_file, pairs, require, sequenced, stateid, words

SEED = (f"OBSERVED data={sha256(bytes(1048576)).hexdigest()} "
        f"item={sha256(b'x'*31).hexdigest()}")
GARBAGE = words(1, 0, 0, 0, 4)  # MSG_ACCEPTED, AUTH_NONE, GARBAGE_ARGS, no payload


def short_call(body, sid, seq, handle, n):
    # Even an RPC rejection must have exactly this NFS request, including
    # the last partial word. No XDR padding follows the truncated argument.
    prefix = (words(0, 1, 3, 53) + sid + words(seq, 0, 0, 1, 22, len(handle))
              + handle + bytes(-len(handle) % 4) + words(5))
    require(len(body) == len(prefix) + n, "args length")
    require(body == prefix + bytes(range(1, n+1)), "args prefix")


def garbage(replies, candidate, n):
    """Classify both RPC replies without the XID. NFS success envelopes need decoding."""
    for reply in replies:
        require(reply == GARBAGE or reply[:20] == words(1, 0, 0, 0, 0), "args RPC")
    if GARBAGE not in replies:
        return False
    require(not candidate, "args candidate RPC")
    require(n % 4, "args aligned RPC")
    require(all(reply == GARBAGE for reply in replies), "args RPC duplicate")
    return True


def check(stream, candidate, nonce, log):
    require(len(stream) == 35, "args roster")
    sid, handle, state = open_file(stream, candidate, nonce)
    args, result = decode(stream[1])
    create = args[0].opcreate_session
    offer = create.csa_fore_chan_attrs
    grant = result.resarray[0].opcreate_session.csr_resok4.csr_fore_chan_attrs
    require(8192 <= grant.ca_maxrequestsize <= offer.ca_maxrequestsize == 1048576
            and 66000 <= grant.ca_maxresponsesize <= offer.ca_maxresponsesize == 1048576
            and 512 <= grant.ca_maxresponsesize_cached <= offer.ca_maxresponsesize_cached == 4096,
            "args grant")
    seq, rows = 5, []
    for n in range(13):
        original, duplicate = batch = stream[6+2*n:8+2*n]
        for call, reply in batch:
            require(call[4:68] == stream[0][0][4:68] and len(call) <= grant.ca_maxrequestsize
                    and len(reply) <= grant.ca_maxresponsesize_cached, "args envelope")
            if n < 12:
                short_call(call[68:], sid, seq, handle, n)
        rpc = garbage(tuple(reply[4:] for _, reply in batch), candidate, n)
        outcome = "GARBAGE_ARGS" if rpc else "BADXDR" if n < 12 else "OK"
        rows.append(dict(bytes=n, seq=seq, result=outcome))
        if rpc:
            # No SEQUENCE result. The next call must reuse this sequence ID.
            continue
        for call, reply in batch:
            # Only after checking every original byte, complete a private
            # copy so pynfs can decode the envelope and the actual reply.
            pair = (call + bytes(12-n), reply)
            ops = [22, 5] if n < 12 else [22, 5, 10]
            args, res = sequenced(pair, ops, sid, seq, candidate, [], 10036 if n < 12 else 0)
            if n == 12:
                op = args[2].opcommit
                require((op.offset, op.count) == (37, 601), "args range")
                require(args[1].opputfh.object == res[3].opgetfh.resok4.object == handle,
                        "args GETFH")
        # The SEQUENCE result can be refreshed. The cached suffix cannot.
        require(original[0][4:] == duplicate[0][4:] and original[1][80:] == duplicate[1][80:],
                "args replay")
        seq += 1

    args, res = sequenced(stream[32], [22, 4], sid, seq, candidate, [])
    close = args[2].opclose
    require(args[1].opputfh.object == handle and close.seqid == 0
            and stateid(close.open_stateid) == state
            and stateid(res[2].opclose.open_stateid) in ((2, state[1]), (2**32-1, bytes(12))),
            "args CLOSE")
    for (call, reply), op, target in zip(stream[33:], (44, 57),
                                         (sid, create.csa_clientid.to_bytes(8, "big")), strict=True):
        decode((call, reply))
        require(call[76:] == words(1, op) + target and reply[24:] == words(0, 0, 1, op, 0),
                "args destroy")
    lines = ["COMMIT bytes={bytes} seq={seq} result={result}".format(**row) for row in rows]
    require(log == [SEED, *lines, SEED], "args manifest")
    return rows


def images(stderr, kernel, server):
    init = Path(__file__).resolve().parents[1] / "linux/init"
    require(re.fullmatch("[0-9a-f]{64}", kernel), "args kernel")
    for name, expected in (("init", sha256(init.read_bytes()).hexdigest()),
                           ("bin/glidenfs", server), ("kernel", kernel)):
        path = r"/boot/vmlinuz-\S+" if name == "kernel" else rf".*/root/{name}"
        hashes = re.findall(rf"^(\S+)  {path}$", stderr, re.M)
        require(hashes == ([] if expected is None else [expected]), f"args guest {name}")


def backing(stdout):
    require(stdout.splitlines() == ["READY", SEED, SEED], "args backing")


def controls(streams, nonce, log, stdout):
    # Keep the expected failure specific to each mutation. Linux alone
    # permits an RPC error, and only for the non-aligned lengths.
    for name, xid, reason in (
            ("roster", 0, "args roster"), ("prefix", 29, "args prefix"),
            ("length", 29, "args length"), ("cachethis", 31, "cachethis"),
            ("terminal", 7, "terminal status"), ("payload", 7, "error payload"),
            ("candidate RPC", 9, "args candidate RPC"), ("aligned RPC", 7, "args aligned RPC"),
            ("RPC duplicate", 9, "args RPC duplicate"), ("range", 31, "args range"),
            ("GETFH", 32, "args GETFH"), ("verifier", 32, "args replay"),
            ("manifest", 0, "args manifest"), ("backing", 0, "args backing")):
        candidate = name not in ("aligned RPC", "RPC duplicate")
        bad = streams["candidate" if candidate else "linux"].copy()
        if xid:
            call, reply = map(bytearray, bad[xid-1])
            if name == "prefix":
                call[-1] ^= 1
            elif name == "length":
                call.append(12)
            elif name == "cachethis":
                call[115] = 0
            elif name == "terminal":
                reply[-4:] = words(10020)
            elif name == "payload":
                reply.extend(words(0))
            elif name.endswith("RPC"):
                reply[4:] = GARBAGE
            elif name == "RPC duplicate":
                reply[4:] = bad[6][1][4:] if reply[4:] == GARBAGE else GARBAGE
            elif name == "range":
                call[-9] ^= 1
            elif name == "GETFH":
                reply[116] ^= 1
            elif name == "verifier":
                reply[96] ^= 1
            bad[xid-1] = bytes(call), bytes(reply)
        try:
            if name == "backing":
                backing(stdout.replace("item=", "item=0", 1))
            else:
                check(bad[:-1] if name == "roster" else bad, candidate, nonce,
                      log[:-1] if name == "manifest" else log)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected {name} rejection: {exc}")
            yield name
        else:
            raise ValueError(f"accepted args mutation {name}")


def main(run, kernel):
    sys.path.insert(0, str(run))
    server = sha256((run / "server").read_bytes()).hexdigest()
    captures, trials, streams = {}, {}, {}
    nonce = None
    for peer in ("linux", "candidate"):
        def read(name):
            path = f"live_ext4_commit_args-capture/{peer}/{name}"
            data = (run / path).read_bytes()
            captures[path] = sha256(data).hexdigest()
            return data

        header, *log = read("manifest").decode().splitlines()
        match = re.fullmatch(rf"owner=(0|[1-9][0-9]*) candidate_sha256={server}", header)
        require(match and int(match[1]) < 2**64 and nonce in (None, int(match[1])), "args trial")
        nonce = int(match[1])
        stdout = read("stdout").decode()
        backing(stdout)
        images(read("stderr").decode(), kernel, server if peer == "candidate" else None)
        streams[peer] = list(pairs(read("client.wire")))
        trials[peer] = check(streams[peer], peer == "candidate", nonce, log)
    rejected = list(controls(streams, nonce, log, stdout))
    print(json.dumps(dict(server=server, kernel=kernel, captures=captures, controls=rejected,
                          trials=trials), sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
