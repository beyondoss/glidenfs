"""Read the paired ext4 COMMIT budget probe from RPCs and guest sync snapshots."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import SERVER_THREAD, decode, open_file, pairs, require, sequenced, stateid, words


def boundary(cached, response, cache, tail, overflow):
    """Predict GlideNFS policy, including its choice when both limits are hit."""
    # RPC, COMPOUND, SEQUENCE, PUTFH, READ (excluding data), COMMIT.
    fixed = 24 + 12 + 44 + 8 + 16 + 16
    reserve = {0: 0, 10: 8, 34: 12}[tail]
    limit = cached if cache else response
    read = ((limit - fixed - reserve) & ~3) + 4 * overflow
    error = 10067 if cache and cached <= response else 10066
    if overflow:
        return read, 5, error, fixed + read - 8
    return read, tail or 5, error if tail else 0, fixed + read + reserve


def probe(pair, sid, seq, candidate, handle, state, payload, verifier, cache, tail, requested):
    args, reply = decode(pair)
    ops = [53, 22, 25, 5] + ([tail] if tail else [])
    res = reply.resarray
    require([arg.argop for arg in args] == ops and 1 <= len(res) <= len(args)
            and [r.resop for r in res] == ops[:len(res)], "budget operations")
    a = args[0].opsequence
    require(a.sa_sessionid == sid and a.sa_sequenceid == seq and a.sa_cachethis == cache
            and a.sa_slotid == a.sa_highest_slotid == 0, "budget SEQUENCE")
    read, commit = args[2].opread, args[3].opcommit
    require(args[1].opputfh.object == handle and stateid(read.stateid) == state
            and read.offset == 0 and read.count == requested, "budget READ")
    require(commit.offset == commit.count == 0, "budget range")
    if tail == 34:
        change = args[4].opsetattr
        require(stateid(change.stateid) == state and change.obj_attributes.attrmask == [16]
                and change.obj_attributes.attr_vals == bytes(8), "budget SETATTR")
    codes = [res[0].opsequence.sr_status] + [r.switch.status for r in res[1:]]
    require(not any(codes[:-1]) and codes[-1] == reply.status
            and (reply.status == 10066 or (cache and reply.status == 10067)
                 or (reply.status == 0 and not tail and len(res) == len(args))), "budget status")
    if not codes[0]:
        s = res[0].opsequence.sr_resok4
        require(s.sr_sessionid == sid and s.sr_sequenceid == seq and s.sr_slotid ==
                s.sr_highest_slotid == s.sr_target_highest_slotid == 0
                and s.sr_status_flags in ((1,) if candidate else (0, 1)), "budget slot")
    size = 0
    if len(res) >= 3 and not codes[2]:
        got = res[2].opread.resok4
        size = len(got.data)
        require(0 < size <= requested and not got.eof and got.data == payload[:size], "budget data")
    if len(res) >= 4 and not codes[3]:
        require(res[3].opcommit.resok4.writeverf == verifier, "budget verifier")
    if len(res) == 5 and tail == 34:
        require(res[4].opsetattr.attrsset == [], "budget attrsset")
    return size, res[-1].resop, reply.status, len(pair[1])


def check(stream, candidate, nonce, counts, log):
    cursor = cumulative = 0
    rows, differences, output = [], [], []
    verifier = None
    sessions = set()
    syncs = iter(counts)

    def snapshot(label, expected):
        nonlocal cumulative
        delta = next(syncs) - cumulative
        require(delta == expected, "budget sync " + label)
        cumulative += delta
        output.append(f"BUDGET snapshot={label} xid={cursor} sync={cumulative}")
        return delta

    for xid, (req, res) in enumerate(stream, 1):
        require(req[:4] == res[:4] == words(xid) and req[32:60] ==
                words(0, 5) + b"bench\0\0\0" + words(1000, 1000, 0), "budget RPC identity")

    for index, caps in enumerate(((512, 4096), (512, 512), (512, 515))):
        # open_file expects XIDs starting at 1. Original XIDs checked above.
        setup = [(words(i) + q[4:], words(i) + r[4:])
                 for i, (q, r) in enumerate(stream[cursor:cursor+6], 1)]
        sid, handle, state = open_file(setup, candidate, (nonce + index) % 2**64)
        require(sid not in sessions, "budget repeated session")
        sessions.add(sid)
        args, res = decode(setup[1])
        create = args[0].opcreate_session
        grant = res.resarray[0].opcreate_session.csr_resok4.csr_fore_chan_attrs
        offer = create.csa_fore_chan_attrs
        cached, response = grant.ca_maxresponsesize_cached, grant.ca_maxresponsesize
        require((offer.ca_maxresponsesize_cached, offer.ca_maxresponsesize) == caps
                and 256 <= cached <= caps[0] and cached <= response <= caps[1]
                and (index or response >= cached + 4) and grant.ca_maxoperations >= 5
                and 8192 <= grant.ca_maxrequestsize <= offer.ca_maxrequestsize == 1048576,
                "budget grant")
        if (cached, response) != caps:
            require(not candidate, "budget grant changed")
            differences.append(f"session {index} grant={cached}/{response}")
        output.append(f"BUDGET offered={caps[0]}/{caps[1]} granted={cached}/{response} "
                      f"request={grant.ca_maxrequestsize} ops={grant.ca_maxoperations} slots=1")
        cursor += 2
        seq = 4

        def take(cache=True):
            nonlocal cursor
            require(cursor < len(stream), "budget roster")
            req, reply = stream[cursor]
            cursor += 1
            require(len(req) <= grant.ca_maxrequestsize and
                    len(reply) <= (cached if cache else response), "budget negotiated size")
            return req, reply

        for _ in range(4):
            take()

        def simple(op):
            nonlocal seq
            seq += 1
            a, r = sequenced(take(), [22, op], sid, seq, candidate, [])
            require(a[1].opputfh.object == handle, "budget file")
            return a[2].switch, r[2].switch

        def dirty(payload):
            nonlocal verifier
            write, result = simple(38)
            done = result.resok4
            require(write.offset == write.stable == done.committed == 0
                    and stateid(write.stateid) == state and write.data == payload
                    and done.count == len(payload) and verifier in (None, done.writeverf),
                    "budget UNSTABLE WRITE")
            verifier = done.writeverf

        def control():
            commit, result = simple(5)
            require(commit.offset == commit.count == 0 and result.resok4.writeverf == verifier,
                    "budget control COMMIT")

        if not index:
            dirty(bytes(4096))
            control()
            snapshot("warmup", 1)
        modes = (True, False) if not index else (True,)
        for cache, tail, overflow in product(modes, (0, 10, 34), (True, False)):
            row = len(rows)
            payload = bytes([row + 1]) * 4096
            dirty(payload)
            snapshot(f"row-{row}-before", 0)
            requested, op, status, length = boundary(cached, response, cache, tail, overflow)
            seq += 1
            pair = take(cache)
            params = sid, seq, candidate, handle, state, payload, verifier, cache, tail, requested
            actual = probe(pair, *params)
            read, last, code, size = actual
            if actual != (requested, op, status, length):
                require(not candidate, "budget outcome")
                differences.append(f"row {row} read={read} op={last} status={code} bytes={size}")
            after = snapshot(f"row-{row}-after", int(last in (10, 34) or code == 0))
            replay = None
            if cache:
                retry = take()
                require(retry[0][4:] == pair[0][4:] and retry[1][80:] == pair[1][80:]
                        and probe(retry, *params) == actual, "budget replay")
                replay = snapshot(f"row-{row}-replay", 0)
            if last == 53:
                seq -= 1
            control()
            fresh = snapshot(f"row-{row}-control", 1)
            output.append(f"BUDGET row={row} cache={str(cache).lower()} tail={tail} "
                          f"overflow={str(overflow).lower()} requested={requested} read={read} "
                          f"op={last} status={code} bytes={size}")
            rows.append(dict(row=row, cached=cached, response=response, cache=cache, tail=tail,
                             overflow=overflow, requested=requested, read=read, op=last,
                             status=code, bytes=size, sync=[after, replay, fresh]))
        close, closed = simple(4)
        require(close.seqid == 0 and stateid(close.open_stateid) == state
                and stateid(closed.open_stateid) in ((2, state[1]), (2**32 - 1, bytes(12))),
                "budget CLOSE")
        for op, identity in ((44, sid), (57, create.csa_clientid.to_bytes(8, "big"))):
            require(cursor < len(stream), "budget roster")
            req, reply = stream[cursor]
            cursor += 1
            decode((req, reply))
            require(req[76:] == words(1, op) + identity and reply[24:] == words(0, 0, 1, op, 0),
                    "budget destroy")
    require(len(stream) == cursor and next(syncs, None) is None, "budget roster")
    require(log == output, "budget manifest")
    return rows, differences


def images(stderr, kernel, server):
    guest = Path(__file__).resolve().parents[1] / "linux"
    require(re.fullmatch("[0-9a-f]{64}", kernel), "budget kernel")
    for name, expected in (("trace-budget", sha256((guest / "sync.awk").read_bytes()).hexdigest()),
                           ("init", sha256((guest / "init").read_bytes()).hexdigest()),
                           ("bin/glidenfs", server), ("kernel", kernel)):
        path = r"/boot/vmlinuz-\S+" if name == "kernel" else rf".*/root/{name}"
        hashes = re.findall(rf"^(\S+)  {path}$", stderr, re.M)
        require(hashes == ([] if expected is None else [expected]), f"budget guest {name}")


def events(lines, actor, key):
    pattern = re.compile(rf"({actor}-\d+)\s+\[\d+\]\s+\S+\s+(\d+)\.(\d{{6}}): "
                         rf"ext4_sync_file_(enter|exit): {key} (.+)")
    end = 0
    totals = [0]
    for before, after in zip(lines[::2], lines[1::2], strict=True):
        first, last = (pattern.fullmatch(line.strip()) for line in (before, after))
        require(first and last and first[1] == last[1] and first[4] == "enter"
                and re.fullmatch(r"parent \d+ datasync 0", first[5])
                and last[4] == "exit" and last[5] == "ret 0", "budget event pair")
        start, finish = (int(m[2] + m[3]) for m in (first, last))
        require(end <= start <= finish, "budget event ordering")
        totals.append(totals[-1] + finish - start)
        end = finish
    return totals


def snapshots(stdout, stderr, nonce, candidate):
    # Serial command protocol on stdout, inode-filtered trace on stderr.
    status = stdout.splitlines()
    markers = [line for line in stderr.splitlines() if line.startswith(
        ("BUDGET ", "EXT4_", "# entries-in-buffer/entries-written:"))]
    # Warmup, 24 triples (before, after, control), and 18 cached duplicates.
    require(len(status) == 93 and status[0] == "READY" and status[-1] == "OBSERVED BUDGET END"
            and len(markers) > 1 + 4 * 91,
            "budget trace roster")
    seed = re.fullmatch(rf"BUDGET SEED {nonce} (dev \d+,\d+ ino [1-9]\d*)", markers[0])
    require(seed, "budget seed")
    counts, times = [], []
    # Each write replaces the first page of the seeded 1 MiB file.
    zero_tail = bytes((1 << 20) - 4096)
    hashes = [sha256(bytes([b]) * 4096 + zero_tail).hexdigest() for b in range(25)]
    expected = [0] + [byte for byte in range(1, 25) for _ in range(3 if 7 <= byte <= 12 else 4)]
    for i, (label, byte) in enumerate(zip(status[1:-1], expected, strict=True)):
        data, entries, sync, time = markers[1 + i*4:5 + i*4]
        require(data == f"BUDGET DATA {hashes[byte]}", "budget backing data")
        m = re.fullmatch(rf"EXT4_SYNC {seed[1]} +enter (\d+) exit \1 failed 0 intact 1", sync)
        require(m and label == f"OBSERVED BUDGET {m[1]}" and
                re.fullmatch(r"EXT4_TIME total_us \d+ max_us \d+ p50_us \d+ p95_us \d+ p99_us \d+",
                             time), "budget trace")
        count = int(m[1])
        require(entries.split()[2:3] == [f"{2 * count}/{2 * count}"], "budget event count")
        counts.append(count)
        times.append(int(time.split()[2]))
    final = markers[1 + 4 * len(counts):]
    require(len(final) == 2 * counts[-1] > 0 and all(s.startswith("BUDGET EVENT ") for s in final),
            "budget full trace")
    raw = [s.removeprefix("BUDGET EVENT ").strip() for s in final]
    totals = events(raw, SERVER_THREAD if candidate else "nfsd", seed[1])
    require(all(n < len(totals) and totals[n] == t for n, t in zip(counts, times, strict=True)),
            "budget event totals")
    # sync.awk reprints the first completed pair at every snapshot.
    warmup = [s.strip() for s in stderr.splitlines()
              if "ext4_sync_file_" in s and not s.startswith("BUDGET EVENT ")]
    require(warmup == raw[:2] * len(counts), "budget warmup trace")
    return counts


def controls(stream, nonce, counts, log):
    # One field changed in a copy of a retained candidate exchange, except
    # that both status words must agree for a well-formed COMPOUND error.
    for reason, xid, request, offsets in (
            ("grant", 2, False, ((84, 4),)),
            ("SEQUENCE", 10, True, ((112, 0),)),
            ("READ", 10, True, ((-20, 392),)),
            ("range", 10, True, ((-4, 1),)),
            ("data", 10, False, ((104, 0),)),
            ("outcome", 10, False, ((24, 10066), (-4, 10066))),
            ("replay", 11, False, ((-4, 10066),)),
            ("verifier", 14, False, ((-4, None),)),
            ("sync row-0-after", 0, False, ()),
            ("sync row-0-replay", 0, False, ()),
            ("sync row-1-after", 0, False, ()),
            ("manifest", 0, False, ()),
            ("equal outcome", 61, False, ((24, 10066), (-4, 10066)))):
        bad, trace = stream.copy(), counts.copy()
        if xid:
            call, reply = bad[xid - 1]
            raw = bytearray(call if request else reply)
            for pos, val in offsets:
                if val is None:
                    raw[pos] ^= 1
                else:
                    pos %= len(raw)
                    raw[pos:pos+4] = words(val)
            bad[xid - 1] = (bytes(raw), reply) if request else (call, bytes(raw))
        elif reason.startswith("sync"):
            at = {"sync row-0-after": 2, "sync row-0-replay": 3, "sync row-1-after": 6}[reason]
            trace[at] += -1 if at == 6 else 1
        try:
            check(bad, True, nonce, trace, log[:-1] if reason == "manifest" else log)
        except ValueError as exc:
            expected = "outcome" if reason == "equal outcome" else reason
            require(str(exc) == "budget " + expected, f"unexpected {reason} rejection: {exc}")
            yield reason
        else:
            raise ValueError(f"accepted budget mutation {reason}")


def backing_control(stdout, stderr, nonce):
    # Replay the warmup digest at the first post-probe observation only.
    fields = stderr.splitlines()
    data = [i for i, line in enumerate(fields) if line.startswith("BUDGET DATA ")]
    fields[data[2]] = fields[data[0]]
    try:
        snapshots(stdout, "\n".join(fields), nonce, True)
    except ValueError as exc:
        require(str(exc) == "budget backing data", "unexpected backing rejection")
        return "backing data"
    raise ValueError("accepted wrong backing data")


def main(run, kernel):
    sys.path.insert(0, str(run))
    server = sha256((run / "server").read_bytes()).hexdigest()
    captures, trials, differences = {}, {}, {}
    nonce = None
    for peer in ("linux", "candidate"):
        def read(name):
            path = f"live_ext4_commit_budget-capture/{peer}/{name}"
            data = (run / path).read_bytes()
            captures[path] = sha256(data).hexdigest()
            return data

        header, *log = read("manifest").decode().splitlines()
        m = re.fullmatch(rf"owner=(\d+) candidate_sha256={server}", header)
        require(m and int(m[1]) < 2**64 and nonce in (None, int(m[1])), "budget trial")
        nonce = int(m[1])
        stdout, stderr = read("stdout").decode(), read("stderr").decode()
        images(stderr, kernel, server if peer == "candidate" else None)
        counts = snapshots(stdout, stderr, nonce, peer == "candidate")
        stream = list(pairs(read("client.wire")))
        trials[peer], differences[peer] = check(stream, peer == "candidate", nonce, counts, log)
        if peer == "candidate":
            rejected = list(controls(stream, nonce, counts, log))
            rejected.append(backing_control(stdout, stderr, nonce))
    print(json.dumps(dict(server=server, kernel=kernel, captures=captures, controls=rejected,
                          trials=trials, differences=differences), sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
