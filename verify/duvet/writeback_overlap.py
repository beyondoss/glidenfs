"""Decode a second writer's RPC nested inside the first writer's COMMIT."""

from commit_wire import decode, require, server_id, words
from commit_writeback import Writer, outcome


def frames(raw):
    # Length-prefixed RPCs, as in commit_wire.pairs, but calls and replies
    # are not adjacent while both clients have requests outstanding.
    result = []
    pos = 0
    while pos < len(raw):
        size = int.from_bytes(raw[pos:pos+4], "big")
        pos += 4
        require(8 <= size <= len(raw) - pos, "overlap frame length")
        result.append(raw[pos:pos+size])
        pos += size
    return result


def streams(records):
    require(len(records) == 42, "overlap roster")
    # A and B each issue six setup RPCs. A writes and reads, then issues
    # XID 9. B completes XID 7 before the client reads A's response.
    require([r[:8] for r in records[28:32]] ==
            [words(9, 0), words(7, 0), words(7, 1), words(9, 1)], "overlap order")

    def paired(parts):
        return list(zip(parts[::2], parts[1::2], strict=True))

    # A retries, issues a fresh COMMIT and retries it. B commits and retries.
    a = records[:12] + records[24:29] + records[31:38]
    b = records[12:24] + records[29:31] + records[38:]
    return paired(a), paired(b)


def post_verifier(fresh, other):
    # Two independently changed verifiers would yield the same outcome
    # labels. Compare the actual values returned after the initial COMMIT.
    if fresh is not None and other is not None:
        require(fresh == other, "overlap post-COMMIT verifier")
    value = other if fresh is None else fresh
    return value.hex() if value is not None else None


def wire(raw: bytes, candidate: bool, nonce: int, same: bool) -> dict:
    primary, other = streams(frames(raw))
    a = Writer(primary, candidate, nonce)
    b = Writer(other, candidate, nonce ^ (2**64 - 1), b"data" if same else b"item")
    # Both OPENs are live. Require the same minor ID as well as scope and
    # major, and compare the client IDs bound to the granted sessions.
    first, second = [decode(s[0])[1].resarray[0].opexchange_id.eir_resok4 for s in (primary, other)]
    scope, major, minor = server_id(first)
    require(server_id(second) == (scope, major, minor), "overlap server")
    require(first.eir_clientid != second.eir_clientid, "overlap client")
    require(a.sid != b.sid, "overlap session")
    require(a.state != b.state, "overlap stateid")
    require((a.handle == b.handle) == same, "overlap handles")

    verifier = a.write_and_read()
    concurrent = b.write(4096, b"B" * 4096) if same else b.write(0, b"B" * 31)
    require(concurrent == verifier, "overlap verifier")
    commits = [a.commit(8, 7), a.commit(10, 8), b.commit(7, 6)]
    outcomes = [outcome(v, verifier) for v in commits]
    return dict(identity=[scope.hex(), major.hex()], minor=minor,
                clients=[first.eir_clientid, second.eir_clientid],
                sessions=[a.sid.hex(), b.sid.hex()], handles=[a.handle.hex(), b.handle.hex()],
                writeverf=verifier.hex(), post_writeverf=post_verifier(*commits[1:]),
                flags=a.flags + b.flags, outcomes=outcomes)


def controls(raw, nonce, same):
    """Check that candidate mutations reach the intended rejection."""
    from xdrdef.nfs4_pack import NFS4Packer

    records = frames(raw)
    rejected = []

    def reject(label, changed, reason):
        altered = b"".join(words(len(frame)) + frame for frame in changed)
        try:
            wire(altered, True, nonce, same)
        except ValueError as error:
            require(str(error) == reason, f"unexpected {label} rejection: {error}")
            rejected.append(label)
        else:
            raise ValueError(f"accepted overlap mutation: {label}")

    reject("missing B retry", records[:-2], "overlap roster")
    for label, order in (("B before A", (29, 30, 28, 31)),
                         ("B after A", (28, 31, 29, 30)),
                         ("A replied first", (28, 29, 31, 30))):
        reject(label, records[:28] + [records[i] for i in order] + records[32:], "overlap order")

    # Both OPENs are still valid separately. Alias the returned stateid
    # or reverse the handle relationship before either is used for I/O.
    bad = records.copy()
    bad[23] = records[23][:96] + records[11][96:112] + records[23][112:]
    reject("shared OPEN stateid", bad, "overlap stateid")
    primary = decode(records[10:12])[1].resarray[3].opgetfh.resok4.object
    result = decode(records[22:24])[1]
    other = result.resarray[3].opgetfh.resok4.object
    result.resarray[3].opgetfh.resok4.object = b"other" if same else primary
    out = NFS4Packer()
    out.pack_COMPOUND4res(result)
    bad[23] = records[23][:24] + out.get_buffer()
    reject("wrong B handle", bad, "overlap handles")

    # Substitute a complete successful COMMIT and GETFH on both attempts.
    # The unchanged verifier is reportable only for the reference peer.
    verifier = decode(records[24:26])[1].resarray[2].opwrite.resok4.writeverf
    for label, first, retry, handle in (("A first", 31, 33, primary), ("A fresh", 35, 37, primary),
                                       ("B", 39, 41, other)):
        bad = records.copy()
        for index in (first, retry):
            reply = records[index]
            bad[index] = (reply[:24] + words(0, 0, 4) + reply[36:-4] + words(0) + verifier
                          + words(10, 0, len(handle)) + handle + bytes(-len(handle) % 4))
        reject(label + " COMMIT success", bad, "COMMIT status")

    # The stateid and offset precede the padded opaque WRITE payload.
    padded = 4096 if same else 32
    for label, index, offset, reason in (
            ("different live server", 13, 71, "overlap server"),
            ("A READ data", 27, -1, "READ payload"),
            ("B WRITE stateid", 29, -padded-17, "UNSTABLE WRITE"),
            ("B WRITE offset", 29, -padded-9, "UNSTABLE WRITE"),
            ("B WRITE payload", 29, -2, "UNSTABLE WRITE"),
            ("B WRITE stability", 30, -9, "UNSTABLE WRITE"),
            ("B WRITE verifier", 30, -1, "overlap verifier"),
            ("A first retry", 32, -5, "different retry"),
            ("A fresh sequence", 34, 103, "SEQUENCE identity"),
            ("A fresh retry", 36, -5, "different retry"),
            ("B COMMIT handle", 38, 124, "filehandle"),
            ("B COMMIT range", 38, -5, "COMMIT range"),
            ("B retry", 40, -5, "different retry"),
            ("B retry result", 41, -1, "terminal status")):
        bad = records.copy()
        changed = bytearray(bad[index])
        changed[offset] ^= 4 if reason == "terminal status" else 1
        bad[index] = bytes(changed)
        reject(label, bad, reason)
    return rejected
