"""Reconstruct a disposable shared-file cut from its 16 captured NFS conversations."""

import argparse
import hashlib
from pathlib import Path
import re

from rpcwire import Xdr, require


def read_writer(capture, index, owner):
    wire = Xdr(capture)
    # The Rust driver checks setup. Here only check the pairing of
    # those six exchanges, then decode the last two calls independently.
    for xid in range(1, 7):
        for direction in (0, 1):
            Xdr(wire.opaque()).expect(xid, direction)

    session = handle = verifier = None
    for xid, op in ((7, 38), (8, 5)):
        call = Xdr(wire.opaque())
        call.expect(xid, 0, 2, 100003, 4, 1, 1)
        call.opaque()
        call.expect(0, 0, 0, 1, 3, 53)
        sid = call.take(16)
        call.expect(xid - 2, 0, 0, 1, 22)
        fh = call.opaque()
        require(fh and len(fh) <= 128, "bad filehandle")
        call.expect(op)
        if op == 38:
            session, handle = sid, fh
            call.take(16)
            call.expect(0, index * 65536, 0)
            data = call.opaque()
            tag = ((owner + index) % (1 << 64)).to_bytes(8, "big")
            require(data == tag * 512, "wrong stripe bytes")
        else:
            require(sid == session and fh == handle, "COMMIT changed session or file")
            call.expect(0, 0, 0)
        call.end()

        reply = Xdr(wire.opaque())
        reply.expect(xid, 1, 0, 0, 0, 0, 0, 0, 3, 53, 0)
        require(reply.take(16) == sid, "wrong response session")
        reply.expect(xid - 2, 0)
        reply.take(12)
        reply.expect(22, 0, op, 0)
        if op == 38:
            reply.expect(4096, 0)
            verifier = reply.take(8)
        else:
            require(reply.take(8) == verifier, "changed COMMIT verifier")
        reply.end()
    wire.end()
    return session, handle, verifier, data


def check(directory):
    manifest = (directory / "manifest").read_text().splitlines()
    require(manifest, "empty manifest")
    match = re.fullmatch(r"store=(.+) owner=([0-9]+)", manifest[0])
    require(match, "missing store or owner")
    store = Path(match[1]).resolve(strict=True)
    require(store.parent == directory.parents[2] and re.fullmatch(r"persistent\.[a-zA-Z0-9]+", store.name),
            "expected a sibling disposable store under target")
    files = [directory / f"writer-{i}.wire" for i in range(16)]
    require(set(files) == set(directory.glob("writer-*.wire")), "expected 16 captures")
    sessions, targets = set(), set()
    image = bytearray()
    for index, path in enumerate(files):
        require(0 < path.stat().st_size <= 65536, "unexpected capture size")
        session, handle, verifier, data = read_writer(path.read_bytes(), index, int(match[2]))
        sessions.add(session)
        targets.add((handle, verifier))
        image.extend(data.ljust(65536, b"\0"))
    require(len(sessions) == 16 and len(targets) == 1, "wrong sessions, handles or verifiers")
    recovered = store / "data"
    require(recovered.is_file() and recovered.stat().st_size == len(image), "wrong recovered file size")
    require(recovered.read_bytes() == image, "recovered data differs from the writes")
    digest = hashlib.sha256(image).hexdigest()
    require(f"data expected={digest} actual={digest}" in manifest, "manifest mismatch")
    print("PASS", directory, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="+")
    for root in parser.parse_args().directory:
        check(root.resolve(strict=True))
