"""Build synthetic NFSv4.1 captures for tests of wirecap.py and rowev.py. Never used to decide a row."""
import json
import struct

import wirecap


def u32(*v):
    return b"".join(struct.pack(">I", x) for x in v)


def opaque(b):
    return u32(len(b)) + b + bytes(-len(b) % 4)


def seq_args(sid, seqid, slot, highest, cache=0):
    return u32(53) + sid + u32(seqid, slot, highest, cache)


def call(xid, *ops, tag=b""):
    head = u32(xid, 0, 2, 100003, 4, 1, 1) + opaque(b"") + u32(0) + opaque(b"")
    return head + opaque(tag) + u32(0, len(ops)) + b"".join(ops)


def result(op, status, body=b""):
    return u32(wirecap.NAME_OF_OP[op], wirecap.NAME_OF_STATUS[status]) + body


def reply(xid, *ops, tag=b""):
    """`ops` are (name, status, body). The COMPOUND status is the last operation's."""
    last = ops[-1][1] if ops else "OK"
    return (u32(xid, 1, 0, 0) + opaque(b"") + u32(0, wirecap.NAME_OF_STATUS[last]) + opaque(tag) +
            u32(len(ops)) + b"".join(result(*o) for o in ops))


def capture(*messages):
    return b"".join(u32(len(m)) + m for m in messages)


def seq_res(sid, seqid, slot, highest=0, target=0, flags=0):
    return sid + u32(seqid, slot, highest, target, flags)


def manifest(case, peer, build, rows, captures=("client.wire",)):
    return {"case": case, "peer": peer, "build_sha256": build, "captures": list(captures), "rows": rows}


def dump(m):
    return json.dumps(m)
