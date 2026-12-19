"""Independent RFC 2203 integrity client for the disposable verify/kerberos.sh realm."""

from contextlib import ExitStack
import itertools
import os
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile



SERVICE = "nfs/localhost@GLIDENFS.TEST"
HOST = "127.0.0.1"
GSS, INTEGRITY = 6, 2
DATA, INIT, DESTROY = 0, 1, 3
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


def connect_context(sock, creds, allowed):
    import gssapi

    flags = gssapi.RequirementFlag
    ctx = gssapi.SecurityContext(
        name=gssapi.Name(SERVICE, gssapi.NameType.kerberos_principal),
        creds=creds, mech=gssapi.MechType.kerberos, usage="initiate",
        flags=[flags.mutual_authentication, flags.integrity],
    )
    token = ctx.step()
    require(token and not ctx.complete, "expected a Kerberos mutual-authentication exchange")
    call = header(0, GSS, words(1, INIT, 0, INTEGRITY, 0)) + words(0, 0) + opaque(token)
    reply = exchange(sock, call)
    if not allowed:
        reply.expect(1, 1, 1)  # MSG_DENIED, AUTH_ERROR, AUTH_BADCRED
        reply.end()
        return None
    reply.expect(0, GSS)
    verifier = reply.opaque()
    reply.expect(0)  # SUCCESS
    handle = reply.opaque()
    reply.expect(0, 0)  # GSS_S_COMPLETE, minor status
    window = reply.word()
    token = reply.opaque()
    reply.end()
    require(handle and window > 0 and token, "incomplete INIT response")
    require(not ctx.step(token) and ctx.complete, "Kerberos context incomplete")
    require(ctx.mech == gssapi.MechType.kerberos and flags.mutual_authentication in ctx.actual_flags
            and flags.integrity in ctx.actual_flags, "unexpected GSS mechanism or flags")
    require(ctx.verify_signature(words(window), verifier) == 0, "INIT verifier QOP")
    return Client(sock, ctx, handle)


class Client:
    def __init__(self, sock, ctx, handle):
        self.sock, self.ctx, self.handle = sock, ctx, handle
        self.sequence = 0

    def call(self, *ops, revoked=False, status=0):
        # A fresh RPCSEC_GSS sequence is required even for an NFS slot retry.
        self.sequence += 1
        seq = words(self.sequence)
        ctrl = DATA if ops else DESTROY
        cred = words(1, ctrl, self.sequence, INTEGRITY) + opaque(self.handle)
        prefix = header(1 if ops else 0, GSS, cred)
        request = prefix + words(GSS) + opaque(self.ctx.get_signature(prefix))
        if ops:
            body = seq + words(0, 1, len(ops)) + b"".join(ops)
            request += opaque(body) + opaque(self.ctx.get_signature(body))
        reply = exchange(self.sock, request)
        if revoked:
            reply.expect(1, 1, 1)
            reply.end()
            return None
        reply.expect(0, GSS)
        require(self.ctx.verify_signature(seq, reply.opaque()) == 0, "reply verifier QOP")
        reply.expect(0)
        if not ops:
            reply.end()
            return None
        body = reply.opaque()
        require(self.ctx.verify_signature(body, reply.opaque()) == 0, "reply body QOP")
        reply.end()
        result = Xdr(body)
        result.expect(self.sequence, status, 0, len(ops))
        return result

    def read(self, expected):
        # Both exports get the same owner and pathname, with independent bytes.
        r = self.call(words(42) + os.urandom(8) + opaque(b"kerberos") + words(0, 0, 0))
        r.expect(42, 0)
        client, first = r.take(8), r.word()
        r.expect(0x10000, 0)  # non-pNFS, SP4_NONE
        r.take(8)
        require(r.opaque() and r.opaque(), "missing server identity")
        r.expect(0)
        r.end()
        fore = words(0, 65536, 65536, 2128, 8, 2, 0)
        back = words(0, 4096, 4096, 0, 2, 1, 0)
        r = self.call(words(43) + client + words(first, 0) + fore + back + words(0, 1, 0))
        r.expect(43, 0)
        session = r.take(16)
        r.expect(first, 0)
        require(r.take(56) == fore + back, "unexpected channel grant")
        r.end()
        # RFC 8881 §18.51. Re-executing RECLAIM_COMPLETE instead of replaying
        # the slot would return COMPLETE_ALREADY, even if the file never changes.
        ops = (words(53) + session + words(1, 0, 1, 1), words(58, 0), words(24),
               words(15) + opaque(b"v000"), words(15) + opaque(b"payload"),
               words(25) + bytes(24) + words(128))
        for _ in range(2):
            r = self.call(*ops)
            r.expect(53, 0)
            require(r.take(16) == session, "session changed")
            r.expect(1, 0, 1, 1, 1)  # slot zero, no backchannel
            r.expect(58, 0, 24, 0, 15, 0, 15, 0, 25, 0, 1)
            require(r.opaque() == expected, "wrong export contents")
            r.end()
        return session

    def create_special(self, session, kind):
        # Slot one last committed WRITE sequence 1. A repeated CREATE
        # must return the cached change_info, never a fresh EXIST.
        ops = (words(53) + session + words(2, 1, 1, 1), words(24),
               words(15) + opaque(b"v000"),
               words(6, kind) + opaque(b"special") + words(2, 0, 2, 4, 0o666),
               words(9, 2, 2, 2))
        saved = None
        for _ in range(2):
            r = self.call(*ops)
            require(saved is None or saved == r.data, "special CREATE replay changed")
            saved = r.data
            r.expect(53, 0)
            require(r.take(16) == session, "session changed")
            r.expect(2, 1, 1, 1, 1, 24, 0, 15, 0, 6, 0, 1)
            require(r.take(8) != r.take(8), "unchanged directory after CREATE")
            r.expect(2, 0, 2, 9, 0, 2, 2, 2, 8, kind, 0o666)
            r.end()

    def secinfo(self, session):
        # SECINFO_NO_NAME on the current pseudo-root. The Kerberos mechanism
        # is 1.2.840.113554.1.2.2, encoded without the DER tag and length.
        r = self.call(words(53) + session + words(2, 0, 1, 1), words(24), words(52, 0))
        r.expect(53, 0)
        require(r.take(16) == session, "session changed")
        r.expect(2, 0, 1, 1, 1, 24, 0, 52, 0, 1, GSS)
        require(r.opaque() == bytes.fromhex("2a864886f712010202"), "SECINFO mechanism")
        r.expect(0, INTEGRITY)
        r.end()

    def write(self, session, serial, payload, *, slot=0, revoked=False):
        r = self.call(words(53) + session + words(serial, slot, 1, 1), words(24),
                      words(15) + opaque(b"v000"), words(15) + opaque(b"payload"),
                      words(38) + bytes(24) + words(2) + opaque(payload),
                      words(25) + bytes(24) + words(128), revoked=revoked)
        if revoked:
            return None
        r.expect(53, 0)
        require(r.take(16) == session, "session changed")
        r.expect(serial, slot, 1, 1, 1, 24, 0, 15, 0, 15, 0, 38, 0, len(payload), 2)
        verifier = r.take(8)
        r.expect(25, 0, 1)
        require(r.opaque() == payload, "read after signed write changed")
        r.end()
        return verifier


def verify(binary):
    import gssapi

    users = {}
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as connections:
        command = [binary, "--krb5i", SERVICE, "--control-stdin"]
        with ExitStack() as reserved:
            for user, cache in [("alice", "KRB5CCNAME"), ("bob", "GLIDENFS_BOB_CCACHE")]:
                principal = f"{user}@GLIDENFS.TEST"
                creds = gssapi.Credentials(usage="initiate", store={"ccache": os.environ[cache]})
                require(str(creds.name) == principal, "unexpected test identity")
                root = Path(tmp) / user
                (root / "v000").mkdir(parents=True)
                payload = os.urandom(37)
                (root / "v000/payload").write_bytes(payload)
                endpoint = reserved.enter_context(socket.socket())
                endpoint.bind((HOST, 0))
                port = endpoint.getsockname()[1]
                command.extend([HOST, str(port), str(root), principal])
                users[user] = (port, creds, payload)
        with subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.PIPE) as server:
            try:
                require(select.select([server.stdout], [], [], 10)[0] and
                        server.stdout.readline() == b"READY\n", "server did not become ready")
                clients = []
                for user, (port, creds, payload) in users.items():
                    sock = connections.enter_context(socket.create_connection((HOST, port), 10))
                    auth = words(0) + opaque(b"fixture") + words(1000, 1000, 0)
                    reply = exchange(sock, header(1, 1, auth) + words(0, 0, 0, 1, 0))
                    reply.expect(1, 1)
                    require(reply.word() in (1, 5), "expected AUTH_SYS denial")
                    reply.end()
                    for name, (_, peer, _) in users.items():
                        if name != user:
                            connect_context(sock, peer, False)
                    clients.append((connect_context(sock, creds, True), payload))
                require(len({c.handle for c, _ in clients}) == 2, "duplicate GSS handle")
                sessions = [c.read(payload) for c, payload in clients]
                require(len(set(sessions)) == 2, "duplicate NFS session")
                for (client, _), session in zip(clients, sessions, strict=True):
                    client.secinfo(session)
                paths = [Path(tmp) / name / "v000/payload" for name in users]
                expected = [data for _, data in clients]
                original = [os.urandom(37) for _ in clients]
                for i, (client, _) in enumerate(clients):
                    expected[i] = original[i]
                    verifier = client.write(sessions[i], 3, expected[i])
                    require([p.read_bytes() for p in paths] == expected, "wrong backing bytes")
                    # A second slot overwrites the file before retrying the first.
                    # Re-executing the first WRITE would undo this overwrite.
                    expected[i] = os.urandom(37)
                    client.write(sessions[i], 1, expected[i], slot=1)
                    require([p.read_bytes() for p in paths] == expected, "overwrite missing")
                    # Lose the TCP connection and establish a new GSS context.
                    # The NFS slot still belongs to the same authorized principal.
                    client.sock.close()
                    port, creds, _ = list(users.values())[i]
                    conn = connections.enter_context(socket.create_connection((HOST, port), 10))
                    rebound = connect_context(conn, creds, True)
                    require(rebound.handle != client.handle, "context handle reused")
                    require(rebound.write(sessions[i], 3, original[i]) == verifier, "verifier changed")
                    require([p.read_bytes() for p in paths] == expected, "replay rewrote the file")
                    clients[i] = (rebound, expected[i])
                for (client, _), sid, kind in zip(clients, sessions, (7, 6), strict=True):
                    client.create_special(sid, kind)
                for path, kind in zip(paths, (stat.S_IFIFO, stat.S_IFSOCK), strict=True):
                    mode = path.with_name("special").lstat().st_mode
                    require(mode == kind | 0o666, "wrong special inode or mode on backing export")
                port, creds, _ = users["alice"]
                server.stdin.write(f"REVOKE {port}\n".encode())
                server.stdin.flush()
                require(select.select([server.stdout], [], [], 10)[0] and
                        server.stdout.readline() == f"REVOKED {port}\n".encode(), "missing cutoff")
                # Even a cached NFS slot reply on the live connection requires a grant.
                clients[0][0].write(sessions[0], 3, original[0], revoked=True)
                clients[0][0].write(sessions[0], 4, os.urandom(37), revoked=True)
                with socket.create_connection((HOST, port), 10) as fresh:
                    connect_context(fresh, creds, False)
                expected[1] = os.urandom(37)
                clients[1][0].write(sessions[1], 4, expected[1])
                clients[1][0].call()  # DESTROY
                require([p.read_bytes() for p in paths] == expected, "post-revocation mismatch")
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    raise
            require(server.returncode == 0, "unclean server shutdown")
    print("PASS two Kerberos grants, two cross-export denials, AUTH_SYS refusals,"
          " signed reads and writes, reconnect replay, FIFO and socket CREATE replay,"
          " SECINFO_NO_NAME, live revocation and DESTROY")


def mounted(binary):
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        volume = Path(tmp) / "v000"
        volume.mkdir()
        (volume / "input").write_bytes(b"hello from the server\n")
        with socket.socket() as endpoint:
            endpoint.bind((HOST, 0))
            port = str(endpoint.getsockname()[1])
        command = [binary, "--krb5i", "nfs/server.glidenfs.test@GLIDENFS.TEST",
                   HOST, port, tmp, "nfs/client-a.glidenfs.test@GLIDENFS.TEST"]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as server:
            try:
                require(select.select([server.stdout], [], [], 10)[0] and
                        server.stdout.readline() == b"READY\n", "server did not become ready")
                subprocess.run(["bash", str(Path(__file__).with_name("client.sh")),
                                port, "client-a", "krb5i"], check=True, stdin=subprocess.DEVNULL)
                require((volume / "output").read_bytes() == b"hello from Linux\n", "wrong file")
                require((volume / "input").read_bytes() == b"hello from the server\n", "input changed")
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    raise
            require(server.returncode == 0, "unclean server shutdown")
    print("PASS mounted NFSv4.1 sec=krb5i, read, synced create, unmount and backing bytes")


if __name__ == "__main__":
    if sys.argv[1] == "--mount":
        mounted(str(Path(sys.argv[2]).resolve(strict=True)))
    else:
        verify(str(Path(sys.argv[1]).resolve(strict=True)))
