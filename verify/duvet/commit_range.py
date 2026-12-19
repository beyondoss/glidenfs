"""Independent read-only check of the four persistent range-commit cuts."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commit_wire import checked, decode, pairs, require, words

SIZE, BLOCK = 1 << 20, 4096
OFFSET = SIZE + 37
ITEM = b"x" * 31
CUTS = {"RangeCommit": BLOCK, "EofCommit": 0}
PEERS = ("linux", "candidate")


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def wire(stream, candidate, nonce, count):
    require(len(stream) == 8, "RPC roster")
    for xid, (call, _) in enumerate(stream, 1):
        require(call[:4] == words(xid) and call[32:60] == words(0, 5) + b"bench\0\0\0"
                + words(1000, 1000, 0), "RPC identity")

    def initial(index, ops):
        args, reply = decode(stream[index])
        require([a.argop for a in args] == [r.resop for r in reply.resarray] == ops
                and reply.status == 0, "setup operations")
        return args, reply.resarray

    args, res = initial(0, [42])
    owner = f"bench-{nonce}-0".encode()
    identity, exchange = args[0].opexchange_id, res[0].opexchange_id
    require(identity.eia_clientowner.co_ownerid == owner
            and identity.eia_clientowner.co_verifier == nonce.to_bytes(8, "big")
            and identity.eia_state_protect.spa_how == exchange.eir_status == 0, "EXCHANGE_ID")
    grant = exchange.eir_resok4
    require(grant.eir_flags & 0x70000 == (0x10000 if candidate else 0x20000)
            and grant.eir_state_protect.spr_how == 0, "server role")
    args, res = initial(1, [43])
    req, reply = args[0].opcreate_session, res[0].opcreate_session
    session = reply.csr_resok4
    require(req.csa_clientid == grant.eir_clientid
            and req.csa_sequence == grant.eir_sequenceid == session.csr_sequence
            and req.csa_flags == session.csr_flags == reply.csr_status == 0
            and session.csr_fore_chan_attrs.ca_maxrequests == 1, "CREATE_SESSION")
    sid = session.csr_sessionid
    args, res = initial(2, [53, 58])
    a, r = args[0].opsequence, res[0].opsequence.sr_resok4
    require(a.sa_sessionid == sid == r.sr_sessionid and a.sa_sequenceid == r.sr_sequenceid == 1
            and a.sa_slotid == r.sr_slotid == res[0].opsequence.sr_status == 0
            and not args[1].opreclaim_complete.rca_one_fs
            and res[1].opreclaim_complete.rcr_status == 0, "RECLAIM_COMPLETE")
    flags = []

    def call(sequence, *ops):
        return checked(stream[sequence + 1], [53, *ops], sid, sequence, candidate, flags)

    args, res = call(2, 24, 15, 10)
    volume = res[3].opgetfh.resok4.object
    require(args[2].oplookup.objname == b"v000", "volume")
    args, res = call(3, 22, 15, 10)
    directory = res[3].opgetfh.resok4.object
    require(args[1].opputfh.object == volume and args[2].oplookup.objname == b"d000", "directory")
    args, res = call(4, 22, 18, 10)
    op, state = args[2].opopen, res[2].opopen.resok4.stateid
    handle = res[3].opgetfh.resok4.object
    require(args[1].opputfh.object == directory and op.owner.clientid == grant.eir_clientid
            and op.owner.owner == owner and op.share_access == 3 and op.share_deny == 0
            and op.openhow.opentype == op.claim.claim == 0 and op.claim.file == b"data"
            and all((volume, directory, handle)) and len({volume, directory, handle}) == 3, "OPEN")
    args, res = call(5, 22, 38)
    write, done = args[2].opwrite, res[2].opwrite.resok4
    require(args[1].opputfh.object == handle and write.offset == OFFSET
            and (write.stateid.seqid, write.stateid.other) == (state.seqid, state.other)
            and write.stable == done.committed == 0 and done.count == BLOCK
            and write.data == nonce.to_bytes(8, "big") + b"Z" * (BLOCK - 8), "UNSTABLE WRITE")
    args, res = call(6, 22, 5, 10)
    commit = args[2].opcommit
    require(args[1].opputfh.object == handle and (commit.offset, commit.count) == (OFFSET, count),
            "COMMIT range")
    require(res[2].opcommit.resok4.writeverf == done.writeverf, "COMMIT verifier")
    require(res[3].opgetfh.resok4.object == handle, "COMMIT GETFH")
    return write.data, done.writeverf.hex(), flags[0]


def recovered(entries, data, item, payload):
    require(data == bytes(OFFSET) + payload, "recovered data")
    require(item == ITEM, "recovered item")
    rows = re.fullmatch(
        rf"/(\d+)/040700/1000/1000/\.//\n/(\d+)/040700/1000/1000/\.\.//\n"
        rf"/(\d+)/100644/1000/1000/item/31/\n/(\d+)/100644/1000/1000/data/{OFFSET + BLOCK}/\n+",
        entries)
    require(rows and len(set(rows.groups())) == 4, "recovered metadata")
    return rows[4]


def disk(store, payload):
    hashes = {name: digest(store / name)
              for name in ("replay/read.img", "replay.img", "entries", "data", "item")}
    require((store / "hashes").read_text().splitlines() ==
            [f"{value}  {name}" for name, value in hashes.items()], "disk hashes")
    require("GLIDENFS_UNMOUNTED" in (store / "journal.log").read_text().splitlines()
            and "Pass 5:" in (store / "fsck.log").read_text(), "journal recovery")

    # Read the same recovered filesystem again, independently of the Rust model.
    def extract(name, command):
        raw = subprocess.check_output(["/usr/sbin/debugfs", "-R", command, store / "replay.img"],
                                      stderr=subprocess.PIPE)
        require(sha256(raw).hexdigest() == hashes[name], f"image differs from {name}")
        return raw

    inode = recovered(extract("entries", "ls -p /d000").decode(), extract("data", "cat /d000/data"),
                      extract("item", "cat /d000/item"), payload)
    return inode, hashes


def trial(directory, candidate, nonce, count, server, glide):
    log = (directory / "manifest").read_text().splitlines()
    first = re.fullmatch(r"store=(.+) owner=(\d+)", log[0])
    require(first and int(first[2]) == nonce, "peer nonce")
    store = Path(first[1]).resolve(strict=True)
    require(store.parent == directory.parents[2] and re.fullmatch(r"persistent\.\w{8}", store.name),
            "storage directory")
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    payload, verifier, flags = wire(stream, candidate, nonce, count)
    inode, hashes = disk(store, payload)
    seed = f"OBSERVED data={sha256(bytes(SIZE)).hexdigest()} item={sha256(ITEM).hexdigest()}"
    delay = re.fullmatch(r"validated_to_cut_request_ns=(\d+)", log[2])
    require(log[1] == seed and delay and log[3:] == [
        'expected=["data", "item"] actual=["data", "item"]',
        *[f"{n} expected={hashes[n]} actual={hashes[n]}" for n in ("data", "item")]],
        "trial manifest")
    storage = (directory / "stdout").read_text().splitlines()
    require(storage[0] == f"Evidence {store} (minio nfs)" and storage[1].startswith(glide + "  ")
            and [s for s in storage if s in ("ARMED", "DEAD", "Storage QEMU exited 137 after SIGKILL",
                                              "replay READY", "replay STOPPED")] ==
            ["ARMED", "Storage QEMU exited 137 after SIGKILL", "DEAD", "replay READY", "replay STOPPED"]
            and f"{hashes['replay/read.img']}  replay/read.img" in storage, "storage cut")
    require((directory / "vm/stdout").read_text().splitlines() == ["READY", seed, "OBSERVED SYNC"],
            "guest observations")
    trace = (directory / "vm/stderr").read_text()
    require(re.findall(r"^([a-f0-9]{64})  .*/root/bin/glidenfs$", trace, re.M)
            == ([server] if candidate else []), "guest server")
    sync = re.findall(r"^EXT4_SYNC (dev \d+,\d+) ino (\d+) +enter 1 exit 1 failed 0 intact 1$",
                      trace, re.M)
    require(len(sync) == 1 and sync[0][1] == inode, "ext4 sync")
    actor = "glidenfs" if candidate else "nfsd"
    events = re.findall(rf"^ *({actor}-\d+) .*ext4_sync_file_(enter|exit): "
                        rf"{sync[0][0]} ino {inode} (.+)$", trace, re.M)
    require(len(events) == 2 and events[0][0] == events[1][0] and events[0][1] == "enter"
            and re.fullmatch(r"parent \d+ datasync 0 *", events[0][2])
            and events[1][1:] == ("exit", "ret 0"), "ext4 trace")
    return {"owner": nonce, "offset": OFFSET, "count": count, "writeverf": verifier, "flags": flags,
            "validated_to_cut_request_ns": int(delay[1]), "store": store.name, "disk": hashes,
            "captures": {name: digest(directory / name) for name in
                         ("manifest", "stdout", "rpc.wire", "vm/stdout", "vm/stderr")}}


def controls(directory, nonce, store):
    # Mutations stay in memory. A rejection at an unrelated check is a failure.
    stream = list(pairs((directory / "rpc.wire").read_bytes()))
    payload = wire(stream, True, nonce, BLOCK)[0]

    def reject(reason, function, *args):
        try:
            function(*args)
        except ValueError as error:
            require(str(error) == reason, f"unexpected failure for {reason}: {error}")
            return reason
        raise ValueError(f"accepted mutation: {reason}")

    yield reject("RPC roster", wire, stream + [stream[-1]], True, nonce, BLOCK)
    for reason, pair, side, byte in (
            ("SEQUENCE identity", 7, 0, 84), ("UNSTABLE WRITE", 6, 1, 103),
            ("COMMIT range", 7, 0, -5), ("COMMIT verifier", 7, 1, 96),
            ("COMMIT GETFH", 7, 1, 116)):
        record = list(stream[pair])
        broken = bytearray(record[side])
        broken[byte] ^= 1
        record[side] = bytes(broken)
        changed = stream.copy()
        changed[pair] = tuple(record)
        yield reject(reason, wire, changed, True, nonce, BLOCK)
    entries = (store / "entries").read_text()
    data = (store / "data").read_bytes()
    broken = bytearray(data)
    broken[OFFSET - 1] ^= 1
    yield reject("recovered data", recovered, entries, broken, ITEM, payload)
    yield reject("recovered item", recovered, entries, data, ITEM[:-1], payload)
    yield reject("recovered metadata", recovered, entries.replace("100644", "100600"), data,
                 ITEM, payload)


def check(build, root):
    files = {n: digest(build / n) for n in ("server", "verifier", "xdrdef/__init__.py",
             "xdrdef/nfs4_pack.py", "xdrdef/nfs4_type.py", "xdrdef/nfs4_const.py")}
    if (build / "results.json").exists():
        recorded = json.loads((build / "results.json").read_bytes())["files"]
        require(all(recorded[n] == h for n, h in files.items()), "changed build")
    sys.path.insert(0, str(build))
    verdict = (root / "verdict").read_text().splitlines()
    require(verdict[0].split()[0] == "verifier=" + files["verifier"], "verifier build")
    identity = re.fullmatch(r"candidate=([0-9a-f]{64}) glidefs=([0-9a-f]{64}) profile=nfs", verdict[1])
    require(identity and identity[1] == files["server"] == digest(root / "glidenfs"), "server build")
    require("storage_vm=true" in verdict[2].split() and verdict[3:] == [
        f"{peer}-{cut} PASS storage=PASS operations=PASS" for cut in CUTS for peer in PEERS],
        "incomplete storage verdict")
    results = {}
    for cut, count in CUTS.items():
        first = (root / f"linux-{cut}/manifest").read_text().splitlines()[0]
        nonce = int(first.rsplit("owner=", 1)[-1])
        for peer in PEERS:
            name = f"{peer}-{cut}"
            results[name] = trial(root / name, peer == "candidate", nonce, count, *identity.groups())
    require(len({r["store"] for r in results.values()}) == 4
            and len({r["disk"]["replay/read.img"] for r in results.values()}) == 4, "reused volume")
    control = results["candidate-RangeCommit"]
    rejected = list(controls(root / "candidate-RangeCommit", control["owner"],
                             root.parents[1] / control["store"]))
    return {"controls": rejected, "build": files, "glidefs": identity[2], "verdict": digest(root / "verdict"), "trials": results}


if __name__ == "__main__":
    build, root = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    print(json.dumps(check(build, root), sort_keys=True))
