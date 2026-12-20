"""Read the relay's ordered, single-fragment RPC records for one server boot."""
import re
import struct

from commit_wire import require, words


def frames(raw: bytes, sources: str, phase: str, mode: str) -> list[tuple[int, int, str, bytes]]:
    """Return marker-inclusive byte bounds, relay source and unmodified RPC body."""
    require(phase in ("before", "after") and mode in ("hold", "disconnect"), "relay phase or mode")
    # H is the final withheld call. Only a held connection releases it as R.
    pattern = "[CS]*H" if phase == "before" else ("R[CS]*" if mode == "hold" else "C[CS]*")
    require(re.fullmatch(pattern, sources), "relay source order")
    pending = set()
    records = []
    start = 0
    for source in sources:
        require(start + 4 <= len(raw), "short RPC marker")
        marker, = struct.unpack_from(">I", raw, start)
        # Both the XID and the message direction are required.
        require(0x80000008 <= marker <= 0x80100000, "RPC fragment marker")
        end = start + 4 + (marker & 0x7fffffff)
        require(end <= len(raw), "short RPC body")
        body = raw[start + 4:end]
        xid, direction = struct.unpack_from(">II", body)
        require(direction in (0, 1) and (source not in "HR" or direction == 0), "RPC direction")
        # A server call can reuse an outstanding client XID. Permit only
        # this guest's AUTH_SYS CB_NULL and its accepted, void response.
        callback = source == "S" if direction == 0 else source == "C"
        if callback and direction == 0:
            # The session reader binds the callback program. The stamp varies.
            require(body[8:12] == words(2) and body[16:32] == words(1, 0, 1, 28)
                    and body[36:] == words(8) + b"client-a" + bytes(20), "CB_NULL probe")
        elif callback:
            require(body[8:] == bytes(16), "CB_NULL reply")
        key = callback, xid
        if direction == 1:
            require(key in pending, "unmatched RPC reply")
            pending.remove(key)
        else:
            require(key not in pending, "duplicate outstanding RPC XID")
            pending.add(key)
        records.append((start, end, source, body))
        start = end
    require(start == len(raw), "unlabelled RPC bytes")
    # H must have added a unique XID after all replies, so only it may remain.
    require(len(pending) == int(phase == "before"), "unanswered RPC call")
    return records
