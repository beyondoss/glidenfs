"""Check the AUTH_SYS exchanges for the delayed-writeback fixture with pynfs."""

from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import decode, server_id, open_file, pairs, require, sequenced, stateid, words
from writeback_guest import guest, guest_controls


def logical_server(stream):
    # open_file binds this EXCHANGE_ID to the granted session.
    scope, major, _ = server_id(decode(stream[0])[1].resarray[0].opexchange_id.eir_resok4)
    return [scope.hex(), major.hex()]


class Writer:
    """One open file and its RPC history in a delayed-writeback trial."""

    def __init__(self, stream, candidate, nonce, name=b"data"):
        self.stream = stream
        self.candidate = candidate
        self.sid, self.handle, self.state = open_file(stream, candidate, nonce, name=name)
        self.flags = []

    def call(self, index, seq, ops, status=0, retry=None):
        args, res = sequenced(self.stream[index], [22, *ops], self.sid, seq, self.candidate,
                              self.flags, status, retry)
        require(args[1].opputfh.object == self.handle, "filehandle")
        return args[2].switch, res[2:]

    def write(self, offset, payload):
        write, res = self.call(6, 5, [38])
        done = res[0].opwrite.resok4
        require(stateid(write.stateid) == self.state and write.offset == offset
                and write.stable == done.committed == 0
                and write.data == payload and done.count == len(payload), "UNSTABLE WRITE")
        return done.writeverf

    def write_and_read(self, payload=b"M" * 4096):
        verifier = self.write(0, payload)
        read, res = self.call(7, 6, [25])
        data = res[0].opread.resok4
        require(stateid(read.stateid) == self.state and read.offset == 0 and read.count == 4096
                and not data.eof and data.data == payload, "READ payload")
        return verifier

    def commit(self, index, seq):
        # For the reference, classify only IO or a complete successful COMMIT and GETFH.
        original = self.stream[index]
        status = int.from_bytes(original[1][24:28], "big")
        require(status == 5 or (not self.candidate and status == 0), "COMMIT status")
        for i in range(2):
            commit, res = self.call(index+i, seq, [5, 10], status, original if i else None)
            require(commit.offset == commit.count == 0, "COMMIT range")
            if not status:
                require(res[1].opgetfh.resok4.object == self.handle, "COMMIT GETFH")
        return None if status else res[0].opcommit.resok4.writeverf


def outcome(commitverf, writeverf):
    if commitverf is None:
        return "Error(5)"
    return "SameVerifier" if commitverf == writeverf else "NewVerifier"


def wire(stream, candidate, nonce, close):
    require(len(stream) == 12 + int(close) + int(candidate), "RPC roster")
    writer = Writer(stream, candidate, nonce)
    verifier = writer.write_and_read()
    if close:
        op, res = writer.call(8, 7, [4])
        state = writer.state
        closed = stateid(res[0].opclose.open_stateid)
        require(op.seqid == 0 and stateid(op.open_stateid) == state
                and closed in ((0xffffffff, bytes(12)), (state[0] % 0xffffffff + 1, state[1])), "CLOSE")

    outcomes = [outcome(writer.commit(8 + int(close) + 2*n, 7 + int(close) + n), verifier)
                for n in range(2)]
    if candidate:
        fenced, _ = writer.call(-1, 9 + int(close), [38, 10], 5)
        require(stateid(fenced.stateid) == (0, bytes(12)) and fenced.offset == 4096
                and fenced.stable == 2 and fenced.data == b"next", "fenced WRITE")
    return {"identity": logical_server(stream), "session": writer.sid.hex(), "fh": writer.handle.hex(),
            "writeverf": verifier.hex(), "flags": writer.flags, "outcomes": outcomes,
            "verdict": "FAIL" if "SameVerifier" in outcomes else "PASS"}


def wire_controls(stream, nonce):
    # Candidate with CLOSE. Each mutation must reach its intended check.
    def reject(reason, bad, seed=nonce):
        try:
            wire(bad, True, seed, True)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    request, reply = stream[5]
    for label, change in (("OPEN sequence", words(8) + reply[100:112]),
                          ("OPEN state", words(1) + b"\xff"*12)):
        reject("OPEN", stream[:5] + [(request, reply[:96] + change + reply[112:])] + stream[6:])
        yield label
    yield reject("RPC roster", stream[:12] + stream[13:])
    yield reject("EXCHANGE_ID", stream, nonce ^ 1)
    bad = stream.copy()
    request, reply = stream[1]
    bad[1] = request, reply[:84] + words(3) + reply[88:]
    yield reject("CREATE_SESSION", bad)
    for reason, index, side, offset in (
        ("UNSTABLE WRITE", 6, 1, -9), ("READ payload", 7, 1, -1), ("CLOSE", 8, 0, -1),
        ("filehandle", 9, 0, 124), ("COMMIT range", 9, 0, -5), ("different retry", 10, 0, -5),
        ("SEQUENCE identity", 11, 0, 103), ("COMMIT status", 11, 1, 27), ("cachethis", 9, 0, 115),
        ("fenced WRITE", 13, 0, -17), ("terminal status", 13, 1, -1),
    ):
        bad = stream.copy()
        pair = list(bad[index])
        frame = bytearray(pair[side])
        frame[offset] ^= 4 if reason in ("terminal status", "COMMIT status") else 1
        pair[side] = bytes(frame)
        bad[index] = tuple(pair)
        yield reject(reason, bad)
    bad = stream.copy()
    request, reply = stream[9]
    bad[9] = request, reply + bytes(8)
    yield reject("error payload", bad)
    for index, label in ((9, "COMMIT sentinel"), (13, "WRITE sentinel")):
        bad = stream.copy()
        request, reply = stream[index]
        bad[index] = request[:76] + words(3) + request[80:-4], reply
        reject("operation results", bad)
        yield label
    bad = stream.copy()
    request, reply = stream[9]
    bad[9] = request, reply[:32] + words(4) + reply[36:] + words(10, 5)
    reject("operation results", bad)
    yield "result after IO"


def split_stream(stream, close):
    # Two six-RPC opens precede WRITE, READ, optional CLOSE, COMMIT and
    # duplicate. The neighbor's three operations precede the fresh COMMIT.
    require(len(stream) == 22 + int(close), "interleaved roster")
    pos = 16 + int(close)
    return stream[:6] + stream[12:pos] + stream[pos+3:], stream[6:12] + stream[pos:pos+3]


def neighbor(stream, seed, primary):
    sid, handle, state = open_file(stream, True, seed)
    require(logical_server(stream) != primary["identity"], "neighbor server identity")
    require(sid.hex() != primary["session"] and handle.hex() != primary["fh"], "neighbor export")

    def call(seq, *ops):
        args, res = sequenced(stream[seq+1], [22, *ops], sid, seq, True, [])
        require(args[1].opputfh.object == handle, "neighbor handle")
        return args[2].switch, res[2:]

    write, res = call(5, 38)
    done = res[0].opwrite.resok4
    require(write.offset == write.stable == done.committed == 0 and done.count == 4096
            and stateid(write.stateid) == state
            and write.data == seed.to_bytes(8, "big") + b"r"*4088, "neighbor WRITE")
    require(done.writeverf.hex() != primary["writeverf"], "neighbor verifier")
    commit, res = call(6, 5, 10)
    require(commit.offset == commit.count == 0 and res[1].opgetfh.resok4.object == handle
            and res[0].opcommit.resok4.writeverf == done.writeverf, "neighbor COMMIT")
    read, res = call(7, 25)
    data = res[0].opread.resok4
    require(read.offset == 0 and read.count == 4096 and stateid(read.stateid) == state
            and not data.eof and data.data == write.data, "neighbor READ")
    return data.data


def neighbor_controls(stream, seed, primary):
    def reject(reason, bad):
        try:
            neighbor(bad, seed, primary)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    for reason, index, side, offset in [
        ("neighbor WRITE", 6, 0, -1), ("neighbor handle", 7, 0, 124),
        ("neighbor COMMIT", 7, 1, 96), ("neighbor READ", 8, 1, -1)
    ]:
        bad = stream.copy()
        pair = list(bad[index])
        altered = bytearray(pair[side])
        altered[offset] ^= 1
        pair[side] = bytes(altered)
        bad[index] = tuple(pair)
        yield reject(reason, bad)

    # Keep the neighboring grant and its WRITE/COMMIT agreement intact.
    # Change only the advertised logical server or the verifier it uses.
    from xdrdef.nfs4_pack import NFS4Packer

    def repack(index, result):
        out = NFS4Packer()
        out.pack_COMPOUND4res(result)
        return stream[index][0], stream[index][1][:24] + out.get_buffer()

    bad = stream.copy()
    result = decode(stream[0])[1]
    exchange = result.resarray[0].opexchange_id.eir_resok4
    exchange.eir_server_scope, exchange.eir_server_owner.so_major_id = map(bytes.fromhex, primary["identity"])
    bad[0] = repack(0, result)
    yield reject("neighbor server identity", bad)
    bad = stream.copy()
    for index in (6, 7):
        result = decode(stream[index])[1]
        result.resarray[2].switch.resok4.writeverf = bytes.fromhex(primary["writeverf"])
        bad[index] = repack(index, result)
    yield reject("neighbor verifier", bad)


def check_return(primary, identity, sid, handle, verifier, data):
    require(identity == primary["identity"], "reattached identity")
    require(sid.hex() != primary["session"], "reattached session")
    require(handle.hex() == primary["fh"], "reattached handle")
    require(verifier != bytes.fromhex(primary["writeverf"]), "reattached verifier")
    require(data == bytes(8192), "reattached READ bytes")


def reattached(stream, seed, primary):
    # Six setup RPCs, the first COMMIT and its replay, then READ. No resend.
    require(len(stream) == 9, "reattached roster")
    sid, handle, state = open_file(stream, True, seed, reclaim=True)
    identity = logical_server(stream)
    for i in (6, 7):
        args, res = sequenced(stream[i], [22, 5, 10], sid, 5, True, [],
                              retry=stream[6] if i == 7 else None)
        op = args[2].opcommit
        require(args[1].opputfh.object == res[3].opgetfh.resok4.object == handle, "reattached handle")
        require(op.offset == op.count == 0, "reattached range")
        if i == 6:
            verifier = res[2].opcommit.resok4.writeverf
    args, res = sequenced(stream[8], [22, 25], sid, 6, True, [])
    read, done = args[2].opread, res[2].opread.resok4
    require(args[1].opputfh.object == handle and stateid(read.stateid) == state, "reattached READ state")
    require(read.offset == 0 and read.count == 8192 and not done.eof, "reattached READ range")
    check_return(primary, identity, sid, handle, verifier, done.data)
    return dict(identity=identity, session=sid.hex(), fh=handle.hex(), writeverf=verifier.hex(),
                read_sha256=sha256(done.data).hexdigest(), commit_xid=7, retry_xid=8, read_xid=9)


def return_controls(stream, seed, primary):
    def reject(reason, bad, expected=primary):
        try:
            reattached(bad, seed, expected)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    yield reject("reattached roster", stream[:7] + stream[8:])
    # Change one side of each cross-trace comparison without invalidating
    # either session's internal consistency.
    for i, part in enumerate(("scope", "major")):
        identity = primary["identity"].copy()
        identity[i] += "00"
        reject("reattached identity", stream, dict(primary, identity=identity))
        yield "reattached " + part
    sid, _, _ = open_file(stream, True, seed, reclaim=True)
    yield reject("reattached session", stream, dict(primary, session=sid.hex()))
    yield reject("reattached handle", stream, dict(primary, fh=primary["fh"] + "00"))
    bad = stream.copy()
    for i in (6, 7):
        q, r = stream[i]
        bad[i] = q[:-8] + words(1, 10), r
    yield reject("reattached range", bad)
    # Preserve replay equality when reusing the failed WRITE's verifier.
    for i in (6, 7):
        q, r = stream[i]
        bad[i] = q, r[:96] + bytes.fromhex(primary["writeverf"]) + r[104:]
    yield reject("reattached verifier", bad)
    for label, index, side, offset, reason in (
            ("reattached retry", 7, 1, 96, "different retry"),
            ("reattached READ state", 8, 0, -13, "reattached READ state"),
            ("reattached READ bytes", 8, 1, -4096, "reattached READ bytes")):
        bad = stream.copy()
        pair = list(bad[index])
        altered = bytearray(pair[side])
        altered[offset] ^= 1
        pair[side] = bytes(altered)
        bad[index] = tuple(pair)
        reject(reason, bad)
        yield label


def readback(run, kernel):
    sys.path.insert(0, str(run))
    server = sha256((run / "server").read_bytes()).hexdigest()
    trials, verdicts, controls, captures = {}, {}, [], {}

    def record(path):
        raw = path.read_bytes()
        captures[str(path.relative_to(run))] = sha256(raw).hexdigest()
        return raw

    for name, peer in (("live_delayed_writeback", "candidate"), ("linux_delayed_writeback", "linux")):
        candidate = peer == "candidate"
        base = run / (name + "-capture")
        lines = record(base / "manifest").decode().splitlines()
        if candidate:
            require(lines and lines.pop(0) == "candidate_sha256=" + server, "writeback build")
        require(len(lines) == 3 and re.fullmatch(r"nonce=\d+", lines[0]), "writeback manifest")
        nonce = int(lines[0][6:])
        require(0 <= nonce < 2**64, "writeback nonce")
        outcomes = []
        for close in (False, True):
            label = f"{peer}-close-{str(close).lower()}"
            directory = base / label
            seed = nonce ^ int(close)
            stream = list(pairs(record(directory / "client.wire")))
            trial = f"{seed}-{str(close).lower()}"
            if candidate and close:
                # Move the fresh COMMIT and retry ahead of the neighboring I/O.
                bad = stream[:17] + stream[20:22] + stream[17:20] + stream[22:]
                try:
                    wire(split_stream(bad, True)[0], True, seed, True)
                except ValueError as error:
                    require(str(error) == "RPC identity", "unexpected interleaving failure")
                    controls.append("neighbor ordering")
                else:
                    raise ValueError("accepted reordered neighbor")
            payload = None
            if candidate:
                stream, other = split_stream(stream, close)
            row = wire(stream, candidate, seed, close)
            outcomes.extend(row["outcomes"])
            require(lines[1 + int(close)] == f"{label} Ok([{', '.join(row['outcomes'])}])",
                    "writeback outcome")
            if candidate:
                healthy_seed = seed ^ (2**64 - 1)
                payload = neighbor(other, healthy_seed, row)
            for path in ("stdout", "stderr"):
                record(directory / path)
            row["guest"] = guest(directory, server if candidate else None, kernel, payload, trial)
            trials[label] = row
            recovered = directory / "reattached.wire"
            require(recovered.is_file() == (candidate and close), "reattached capture")
            if candidate and close:
                after = list(pairs(record(recovered)))
                row["reattached"] = reattached(after, seed, row)
                require(row["reattached"]["read_sha256"] == row["guest"]["direct_sha256"],
                        "reattached backing")
                controls.extend(wire_controls(stream, seed))
                controls.extend(neighbor_controls(other, healthy_seed, row))
                controls.extend(guest_controls(directory, server, kernel, payload, trial))
                controls.extend(return_controls(after, seed, row))
        # Only a complete, independently explained reference failure is
        # reportable. Never infer it from a nonzero test exit.
        if "SameVerifier" in outcomes:
            require(not candidate and outcomes == ["SameVerifier"]*4, "mixed writeback failure")
            verdicts[peer] = "FAILED"
        else:
            verdicts[peer] = "PASS"
    require(len({row["guest"]["boot"] for row in trials.values()}) == 4,
            "reused writeback guest")
    require(len({v for k, v in captures.items() if k.endswith(".wire")}) == 5, "reused writeback capture")
    return {"server": server, "kernel": kernel, "verdicts": verdicts, "trials": trials,
            "controls": controls, "captures": captures}


if __name__ == "__main__":
    print(json.dumps(readback(Path(sys.argv[1]), sys.argv[2]), sort_keys=True))
