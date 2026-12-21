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


def gss_cred(procedure="DATA", seq=1, service="none", handle=b"H" * 8, version=1):
    """An RPCSEC_GSS credential body (RFC 2203 §5.1, RFC 5403 §2.2)."""
    return u32(version, list(wirecap.GSS_PROCEDURES.values()).index(procedure), seq,
               {v: k for k, v in wirecap.GSS_SERVICES.items()}[service]) + opaque(handle)


def gss_call(xid, cred, args=b"", verifier=b"MIC-OF-HEADER", verifier_flavor=6, procedure=1):
    """A CALL with an RPCSEC_GSS credential; `args` follow the verifier exactly as given."""
    return (u32(xid, 0, 2, 100003, 4, procedure, 6) + opaque(cred) + u32(verifier_flavor) + opaque(verifier) + args)


def compound_args(*ops, tag=b""):
    return opaque(tag) + u32(0, len(ops)) + b"".join(ops)


def integrity(seq, body, checksum=b"CHECKSUM"):
    """rpc_gss_integ_data (RFC 2203 §5.3.2.2): databody_integ = seq_num + body, then the checksum."""
    return opaque(u32(seq) + body) + opaque(checksum)


def gss_reply(xid, results=b"", verifier=b"MIC-OF-SEQ", verifier_flavor=6, accept=0):
    return u32(xid, 1, 0, verifier_flavor) + opaque(verifier) + u32(accept) + results


def compound_results(*ops, tag=b""):
    last = ops[-1][1] if ops else "OK"
    return u32(wirecap.NAME_OF_STATUS[last]) + opaque(tag) + u32(len(ops)) + b"".join(result(*o) for o in ops)


def capture(*messages):
    """Frames of the capture format; a message wrapped by `back` is a server-originated exchange."""
    return b"".join(u32(len(m) | (wirecap.BACK if isinstance(m, Back) else 0)) + bytes(m) for m in messages)


class Back(bytes):
    """A message of a callback exchange (bit 31 of its frame length)."""


def rpc_call(xid, prog, vers, proc, body=b"", rpcvers=2, flavor=0, cred=b""):
    """Any RPC CALL of RFC 5531 §9, with AUTH_NONE verifier."""
    return u32(xid, 0, rpcvers, prog, vers, proc, flavor) + opaque(cred) + u32(0) + opaque(b"") + body


def cb_call(xid, program, *ops, minor=1):
    """CB_COMPOUND (RFC 8881 §20.1) to callback `program`; `ops` are (opcode, body)."""
    body = opaque(b"") + u32(minor, 0, len(ops)) + b"".join(u32(n) + b for n, b in ops)
    return Back(rpc_call(xid, program, 1, 1, body))


def cb_reply(xid, status, *ops):
    """CB_COMPOUND reply; `ops` are (opcode, status, body)."""
    return Back(u32(xid, 1, 0, 0) + opaque(b"") + u32(0, status) + opaque(b"") + u32(len(ops)) +
                b"".join(u32(n, st) + b for n, st, b in ops))


def accepted(xid, accept_stat, body=b""):
    return u32(xid, 1, 0, 0) + opaque(b"") + u32(accept_stat) + body


def denied(xid, reject_stat, *detail):
    return u32(xid, 1, 1, reject_stat, *detail)


def seq_res(sid, seqid, slot, highest=0, target=0, flags=0):
    return sid + u32(seqid, slot, highest, target, flags)


def manifest(case, peer, build, rows, captures=("client.wire",)):
    return {"case": case, "peer": peer, "build_sha256": build, "captures": list(captures), "rows": rows}


def dump(m):
    return json.dumps(m)
