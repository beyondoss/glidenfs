"""Reconcile both NFS peers with the cache VM, NBD and recovered ext4 files."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cache_guest
import cache_nfs
import cache_recovery
import nbd_fault
from commit_wire import pairs, require
from commit_writeback import Writer, outcome
from reclaim_disk import ITEM, SIZE


def wire(stream, candidate, nonce):
    require(len(stream) == 12, "cache RPC roster")
    writer = Writer(stream, candidate, nonce)
    verifier = writer.write_and_read(nonce.to_bytes(8, "big") + b"M" * 4088)
    outcomes = [outcome(writer.commit(i, seq), verifier) for i, seq in ((8, 7), (10, 8))]
    require(outcomes == ["Error(5)", "Error(5)" if candidate else "NewVerifier"],
            "cache COMMIT result")
    return dict(outcomes=outcomes, writeverf=verifier.hex(), flags=writer.flags)


def controls(stream, candidate, nonce, verifier):
    def reject(changed, reason):
        try:
            wire(changed, candidate, nonce)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected cache control failure: {exc}")
            return reason
        raise ValueError(f"accepted cache control: {reason}")

    yield reject(stream[:-1], "cache RPC roster")
    for index, side, offset, reason in ((6, 0, -1, "UNSTABLE WRITE"), (7, 1, -1, "READ payload"),
                                        (8, 0, -5, "COMMIT range"), (9, 0, -5, "different retry")):
        changed = stream.copy()
        pair = list(changed[index])
        frame = bytearray(pair[side])
        frame[offset] ^= 1
        pair[side] = bytes(frame)
        changed[index] = tuple(pair)
        yield reject(changed, reason)
    if not candidate:
        # Keep both successful fresh replies identical after SEQUENCE.
        # Substitute the WRITE verifier for the new one on both calls.
        changed = stream.copy()
        for i in (10, 11):
            request, reply = changed[i]
            changed[i] = request, reply[:96] + bytes.fromhex(verifier) + reply[104:]
        yield reject(changed, "cache COMMIT result")


def phases(output, store, glide, image):
    markers = ["first READY", "Images are identical.", "first DRAINED", "READY",
               "first WRITEBACK_ARMED", "ARMED", "HELD", "RESUMED", "first WRITEBACK_RESTORED",
               "RESTORED_MAPPING", "Storage QEMU exited 137 after SIGKILL", "DEAD", "replay READY",
               image + "  replay/read.img", "first/before.img: OK", "replay/read.img: OK",
               "JOURNAL_IO_ERROR", "replay/read.img: OK", "replay DRAINED", "replay STOPPED",
               "replay multipart cleanup verified", f"{store}/first/cache.img: OK"]
    lines = output.splitlines()
    require(lines[0] == f"Evidence {store} (minio nfs-writeback)" and lines[1].startswith(glide + "  "),
            "cache storage identity")
    start = lines.index(markers[0])
    require([line for line in lines[start:] if not re.fullmatch(
        r"(first|replay) cache bytes 536870912 allocated [0-9]+|CACHE_IO uptime=\d+\.\d+ dev=vda stat=[0-9 ]+",
        line)] == markers and not set(lines[:start]).intersection(markers), "cache storage phases")


def load(path, name=None):
    """Read an evidence file; a missing one is a named failure, not FileNotFoundError."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise ValueError(f"cache evidence missing: {name or path.name}") from None


def frames(raw, name):
    """The RPC call and reply pairs of a capture; a cut-off frame is a named failure."""
    try:
        return list(pairs(raw))
    except struct.error:
        pass
    except ValueError as exc:
        if str(exc) != "invalid frame length":
            raise
    raise ValueError(f"cache capture truncated: {name}")


def check(build, directory, target, kernel):
    sys.path.insert(0, str(build))
    server = sha256(load(build / "server", "server")).hexdigest()
    manifest = load(directory / "manifest", "manifest")
    lines = manifest.decode().splitlines()
    header = re.fullmatch(rf"candidate={server} storage=([0-9a-f]{{64}})", lines[0])
    require(len(lines) == 13 and header, "cache build")
    glide = header[1]
    trials = {}
    captures = {"manifest": sha256(manifest).hexdigest()}
    for index, peer in enumerate(("candidate", "linux")):
        row = lines[1+6*index:7+6*index]
        origin = re.fullmatch(r"store=(.+) owner=(\d+)", row[0])
        extent = re.fullmatch(r"offset=(\d+) start=(\d+)", row[2])
        require(origin and extent and row[1] == f"OBSERVED data={sha256(bytes(SIZE)).hexdigest()} "
                f"item={sha256(ITEM).hexdigest()}" and row[4:] ==
                ["recovered=true changed_bytes=0 retained=false", f"{peer} Ok(())"], "cache manifest")
        store, nonce = Path(origin[1]), int(origin[2])
        require(store.parent == target and store.resolve(strict=True) == store
                and re.fullmatch(r"persistent\.\w{8}", store.name), "cache store")
        base = directory / peer
        candidate = peer == "candidate"
        stream = frames(load(base / "client.wire", f"{peer}/client.wire"), f"{peer}/client.wire")
        rpc = wire(stream, candidate, nonce)
        rpc["controls"] = list(controls(stream, candidate, nonce, rpc["writeverf"]))
        require(row[3] == "outcomes=[" + ", ".join(rpc["outcomes"]) + "]", "cache RPC manifest")
        guest = cache_nfs.check(load(base / "vm/stdout", f"{peer}/vm/stdout").decode(),
                                load(base / "vm/stderr", f"{peer}/vm/stderr").decode(),
                                kernel, server if candidate else None)
        offset = guest["offset"]
        require(int(extent[1]) == offset, "cache extent mismatch")
        cache = cache_guest.check(load(store / "first/serial.log", "first/serial.log").decode(),
                                  load(store / "first/glide.log", "first/glide.log").decode(), offset)
        trace = load(base / "nbd.before-cut", f"{peer}/nbd.before-cut")
        require(load(base / "vm/nbd.trace", f"{peer}/vm/nbd.trace").startswith(trace), "cache NBD prefix")
        nbd = nbd_fault.check(trace.decode("ascii"), offset, int(extent[2]), exact=True, linux=not candidate)
        require(nbd["seed_requests"] > 0, "cache seed missing")
        disk = cache_recovery.disk(store, guest["inode"], guest["item_inode"])
        phases(load(base / "stdout", f"{peer}/stdout").decode(), store, glide, disk["hashes"]["replay/read.img"])
        for root, names in ((base, ("client.wire", "stdout", "vm/stdout", "vm/stderr", "nbd.before-cut",
                                    "vm/nbd.trace")),
                            (store, ("first/glide.log", "first/serial.log", "journal.log", "fsck.log"))):
            for name in names:
                captures[f"{peer}/{name}"] = sha256(load(root / name, f"{peer}/{name}")).hexdigest()
        trials[peer] = dict(owner=nonce, store=store.name, rpc=rpc,
                            guest=guest, cache=cache, nbd=nbd, disk=disk)
    a, b = trials.values()
    require(a["owner"] == b["owner"] and a["store"] != b["store"] and captures["candidate/client.wire"] != captures["linux/client.wire"]
            and a["cache"]["boot"] != b["cache"]["boot"] and a["disk"]["volume"] != b["disk"]["volume"],
            "cache paired identity")
    return dict(server=server, glidefs=glide, kernel=kernel, trials=trials, captures=captures)


if __name__ == "__main__":
    paths = [Path(p).resolve(strict=True) for p in sys.argv[1:4]]
    print(json.dumps(check(*paths, sys.argv[4]), sort_keys=True))
