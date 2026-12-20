"""Verify negotiated COMMIT input boundaries and slot use from retained RPCs."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import decode, open_file, pairs, require, stateid, words


def images(stderr, kernel, server):
    init = Path(__file__).resolve().parents[1] / "linux/init"
    require(re.fullmatch("[0-9a-f]{64}", kernel), "limits kernel")
    for path, digest in ((r"/boot/vmlinuz-\S+", kernel), (".*/root/init", sha256(init.read_bytes()).hexdigest()),
                         (".*/root/bin/glidenfs", server), (".*/root/trace-budget", None)):
        found = re.findall(rf"^(\S+)  {path}$", stderr, re.M)
        require(found == ([] if digest is None else [digest]), f"limits guest {path}")


def disposition(ops, results, error, seq, candidate):
    """§2.10.6.1.2. A SEQUENCE failure preserves the previous slot."""
    n = len(results)
    require(1 <= n <= len(ops) and results == [(op, 0) for op in ops[:n-1]] + [(ops[n-1], error)],
            "limits terminal")
    require(not candidate or n == 1, "limits candidate placement")
    stored = seq - int(n == 1)
    return ops[n-1], stored, stored + 1


def check(stream, candidate, nonce, log):
    require(len(stream) == 19, "limits roster")
    sid, handle, state = open_file(stream, candidate, nonce)
    args, result = decode(stream[1])
    create = args[0].opcreate_session
    offer = create.csa_fore_chan_attrs
    g = result.resarray[0].opcreate_session.csr_resok4.csr_fore_chan_attrs
    request, response = g.ca_maxrequestsize, g.ca_maxresponsesize
    cached, ops = g.ca_maxresponsesize_cached, g.ca_maxoperations
    # AUTH_SYS RPC, empty-tag COMPOUND, SEQUENCE, PUTFH, WRITE and COMMIT.
    # The RPC record marker is excluded by §18.36.3.
    padded = (len(handle) + 3) & ~3
    fixed = 68 + 12 + 36 + 8 + padded + 36 + 16
    require(request == offer.ca_maxrequestsize == 8192
            and 66000 <= response <= offer.ca_maxresponsesize == 1048576
            and 512 <= cached <= offer.ca_maxresponsesize_cached == 2048
            and 104 + (ops - 2) * (12 + padded) <= cached, "limits grant")
    report = {"grant": dict(request=request, response=response, cached=cached, ops=ops, slots=1)}
    manifest = [f"LIMITS request={request} response={response} cached={cached} ops={ops} slots=1"]
    verifier = None

    def call(xid, seq, expected, error=0, payload=None):
        nonlocal verifier
        pair = stream[xid-1]
        args, reply = decode(pair)
        results = reply.resarray
        n = len(results)
        size = len(pair[0])
        require([a.argop for a in args] == expected, "limits operations")
        require((len(args) == ops+1 if error == 10070 else len(args) <= ops) and
                (size == request+4 if error == 10065 else size <= request), "limits boundary")
        a = args[0].opsequence
        require(a.sa_sessionid == sid and a.sa_sequenceid == seq and a.sa_slotid == a.sa_highest_slotid == 0
                and a.sa_cachethis == (25 not in expected)
                and pair[0][112:116] == words(a.sa_cachethis), "limits SEQUENCE")
        require(len(pair[1]) <= (cached if a.sa_cachethis else response), "limits response")
        require(args[1].opputfh.object == handle, "limits file")
        require(reply.status == error and n, "limits status")
        codes = [(r.resop, r.opsequence.sr_status if r.resop == 53 else r.switch.status) for r in results]
        slot = disposition(expected, codes, error, seq, candidate) if error else None
        if not error:
            require(codes == [(op, 0) for op in expected], "limits success")
        if not codes[0][1]:
            s = results[0].opsequence.sr_resok4
            require(s.sr_sessionid == sid and s.sr_sequenceid == seq and s.sr_slotid == 0
                    and s.sr_highest_slotid == s.sr_target_highest_slotid == 0
                    and s.sr_status_flags in ((1,) if candidate else (0, 1)), "limits slot")
        if payload is not None:
            write = args[2].opwrite
            require(stateid(write.stateid) == state and write.stable == 0
                    and write.offset == (8192 if error == 10065 else 0)
                    and write.data == payload, "limits WRITE")
            if n >= 3 and not codes[2][1]:
                done = results[2].opwrite.resok4
                require(done.count == len(payload) and done.committed == 0
                        and verifier in (None, done.writeverf), "limits WRITE result")
                verifier = done.writeverf
        if expected[-1] == 5:
            commit = args[-1].opcommit
            require(commit.offset == commit.count == 0, "limits COMMIT")
            if not error:
                require(results[-1].opcommit.resok4.writeverf == verifier, "limits verifier")
        for r in results:
            if r.resop == 10 and not r.opgetfh.status:
                require(r.opgetfh.resok4.object == handle, "limits GETFH")
        return args, results, slot

    def replay(xid, original):
        req, reply = stream[xid-1]
        prior, res = stream[original-1]
        require(req[4:] == prior[4:] and reply[80:] == res[80:], "limits replay")

    initial = [53, 22, 38]
    previous = (7, initial, 0, b"Q"*4096)
    call(7, 5, initial, payload=previous[3])
    seq = 6
    for kind, xid, error, bad, large, fit in (
            ("ops", 8, 10070, [53, 22] + [10]*(ops-2) + [5], None, None),
            ("bytes", 12, 10065, [53, 22, 38, 5], b"R"*(request+4-fixed), b"S"*(request-fixed))):
        _, results, (terminal, stored, corrected) = call(xid, seq, bad, error, large)
        size = len(stream[xid-1][0])
        require(size < request if kind == "ops" else size == request+4, "limits input size")
        source = previous if stored < seq else (xid, bad, error, large)
        original, order, status, payload = source
        replay(xid+1, original)
        call(xid+1, stored, order, status, payload)
        manifest.append(f"LIMITS kind={kind} seq={seq} bytes={size} ops={len(bad)} error={error} "
                        f"results={len(results)} replay={original} next={corrected}")
        report["operations" if kind == "ops" else "request"] = dict(
            seq=seq, value=len(bad) if kind == "ops" else size, status=error,
            terminal=terminal, completed=len(results), replayed=stored, corrected=corrected)
        exact = [53, 22] + [10]*(ops-3) + [5] if kind == "ops" else bad
        call(xid+2, corrected, exact, payload=fit)
        require(len(exact) == ops if kind == "ops" else len(stream[xid+1][0]) == request,
                "limits exact fit")
        replay(xid+3, xid+2)
        call(xid+3, corrected, exact, payload=fit)
        previous = (xid+2, exact, 0, fit)
        seq = corrected+1

    # The oversized WRITE targets a separate 8 KiB window. A later
    # correction at zero cannot erase any evidence of partial execution.
    prefix = report["request"]["terminal"] == 5
    expected = (b"S"*(request-fixed)).ljust(8192, b"\0")
    if prefix:
        expected += b"R"*(request+4-fixed)
    image = expected.ljust(1 << 20, b"\0")
    args, result, _ = call(16, seq, [53, 22, 25])
    read, done = args[2].opread, result[2].opread.resok4
    require(stateid(read.stateid) == state and read.offset == 0 and read.count == 16384
            and not done.eof and done.data == image[:16384], "limits readback")
    args, result, _ = call(17, seq+1, [53, 22, 4])
    close = args[2].opclose
    require(close.seqid == 0 and stateid(close.open_stateid) == state
            and stateid(result[2].opclose.open_stateid) in ((2, state[1]), (2**32 - 1, bytes(12))),
            "limits CLOSE")
    cleanup = [(44, sid), (57, create.csa_clientid.to_bytes(8, "big"))]
    for (req, res), (op, value) in zip(stream[17:], cleanup, strict=True):
        decode((req, res))
        require(req[76:] == words(1, op) + value and res[24:] == words(0, 0, 1, op, 0), "limits destroy")
    require(log[1:-1] == manifest, "limits manifest")
    report.update(prefix_offset=8192, prefix_write=prefix, verifier=verifier.hex())
    return report, image


def backing(log, stdout, image):
    sibling = sha256(b"x"*31).hexdigest()
    expected = [f"OBSERVED data={sha256(data).hexdigest()} item={sibling}"
                for data in (bytes(1 << 20), image)]
    require([log[0], log[-1]] == expected and stdout.splitlines() == ["READY", *expected],
            "limits backing data")


def controls(stream, nonce, log, stdout):
    # Change one fact at a time. Shorter requests are still well-formed.
    for name, xid, reason in (
            ("grant", 2, "grant"),
            ("operation count", 8, "operations"),
            ("operations error", 8, "status"),
            ("saved slot", 9, "replay"),
            ("exact operation verifier", 10, "verifier"),
            ("size error", 12, "status"),
            ("request length", 12, "boundary"),
            ("overlapping prefix", 12, "WRITE"),
            ("partial prefix", 16, "readback"),
            ("corrected sequence", 14, "SEQUENCE"),
            ("readback", 16, "readback"),
            ("backing data", 0, "backing data"),
            ("manifest", 0, "manifest")):
        bad, lines = stream.copy(), log.copy()
        if xid:
            q, r = bad[xid-1]
            if name == "grant":
                r = r[:72] + words(8188) + r[76:]
            elif name == "operation count":
                q = q[:76] + words(int.from_bytes(q[76:80], "big")-1) + q[80:-20] + q[-16:]
            elif name == "request length":
                n = len(decode((q, r))[0][2].opwrite.data)
                q = q[:-20-n] + words(n-4) + q[-16-n:-20] + q[-16:]
            elif name == "overlapping prefix":
                n = len(decode((q, r))[0][2].opwrite.data)
                # Low offset word, stable_how, length, payload, COMMIT.
                q = q[:-28-n] + words(0) + q[-24-n:]
            elif name == "partial prefix":
                r = r[:-8192] + b"R" + r[-8191:]
            elif name.endswith("error"):
                wrong = words(10070 if xid == 12 else 10065)
                r = r[:24] + wrong + r[28:-4] + wrong
            elif name == "corrected sequence":
                q = q[:100] + words(42) + q[104:]
            else:
                r = r[:-1] + bytes([r[-1] ^ 1])
            bad[xid-1] = q, r
        elif name == "manifest":
            del lines[1]
        else:
            lines[-1] = lines[0]
        try:
            _, image = check(bad, True, nonce, lines)
            backing(lines, stdout, image)
        except ValueError as exc:
            require(str(exc) == "limits " + reason, f"unexpected failure for {name}: {exc}")
            yield name
        else:
            raise ValueError(f"accepted limits mutation {name}")


def paired_capture(run, kernel, profile, reader, negatives):
    sys.path.insert(0, str(run))
    server = sha256((run / "server").read_bytes()).hexdigest()
    captures, trials = {}, {}
    nonce = None
    for peer in ("linux", "candidate"):
        def read(name):
            path = f"live_ext4_commit_{profile}-capture/{peer}/{name}"
            data = (run / path).read_bytes()
            captures[path] = sha256(data).hexdigest()
            return data

        candidate = peer == "candidate"
        images(read("stderr").decode(), kernel, server if candidate else None)
        header, *log = read("manifest").decode().splitlines()
        m = re.fullmatch(rf"owner=(\d+) candidate_sha256={server}", header)
        require(m and int(m[1]) < 2**64 and nonce in (None, int(m[1])), f"{profile} trial")
        nonce = int(m[1])
        stream = list(pairs(read("client.wire")))
        trials[peer], image = reader(stream, candidate, nonce, log)
        stdout = read("stdout").decode()
        backing(log, stdout, image)
        if candidate:
            rejected = list(negatives(stream, nonce, log, stdout))
    print(json.dumps(dict(server=server, kernel=kernel, captures=captures,
                          controls=rejected, trials=trials), sort_keys=True))


if __name__ == "__main__":
    paired_capture(Path(sys.argv[1]), sys.argv[2], "limits", check, controls)
