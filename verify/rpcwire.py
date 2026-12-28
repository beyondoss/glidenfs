"""The XDR and RPC-over-TCP helpers of the Python verify clients."""

import itertools
import struct

HOST = "127.0.0.1"
XIDS = itertools.count(1)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def words(*values):
    return struct.pack(f"!{len(values)}I", *values)


def opaque(value):
    return words(len(value)) + value + bytes(-len(value) % 4)


class Xdr:
    def __init__(self, data):
        self.data = data

    def take(self, size):
        require(size <= len(self.data), "short XDR field")
        field, self.data = self.data[:size], self.data[size:]
        return field

    def word(self):
        return int.from_bytes(self.take(4), "big")

    def opaque(self):
        value = self.take(self.word())
        require(self.take(-len(value) % 4) == bytes(-len(value) % 4), "XDR padding")
        return value

    def expect(self, *expected):
        for value in expected:
            actual = self.word()
            require(actual == value, f"expected XDR word {value}, got {actual}")

    def end(self):
        require(not self.data, "trailing XDR data")


def header(procedure, flavor, credential):
    return words(next(XIDS), 0, 2, 100003, 4, procedure, flavor) + opaque(credential)


def exchange(sock, call):
    sock.sendall(words(0x80000000 | len(call)) + call)
    with sock.makefile("rb", buffering=0) as stream:
        def exact(size):
            data = bytearray()
            while len(data) < size:
                part = stream.read(size - len(data))
                require(part, "truncated RPC reply")
                data.extend(part)
            return data

        data = bytearray()
        for _ in range(256):
            mark = int.from_bytes(exact(4), "big")
            size = mark & 0x7fffffff
            require(len(data) + size <= 1 << 20, "oversized RPC reply")
            data.extend(exact(size))
            if mark >> 31:
                reply = Xdr(bytes(data))
                require(reply.take(4) == call[:4], "RPC XID changed")
                reply.expect(1)  # REPLY
                return reply
    raise ValueError("too many RPC fragments")
