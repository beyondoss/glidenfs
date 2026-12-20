"""Check Linux client tracepoints during one fsync across a GlideNFS restart."""
from hashlib import sha256
from pathlib import Path
import re

from commit_wire import require
from mounted import mount_options


def check(text, mode, kernel, probe, port, inode, fhandle, held_xid, retry_xid, wire_reads=()):
    require(mode in ("hold", "disconnect") and 1024 <= port <= 65535, "resend mode or port")
    require(mode == "disconnect" or held_xid == retry_xid, "resend held XID")
    lines = text.splitlines()
    mount_options(lines, "client-a", "normal")
    host, = [i for i, line in enumerate(lines) if line.startswith("Linux ")]
    mount, = [i for i, line in enumerate(lines) if " /mnt " in line]
    release = kernel["release"]
    require(lines[host:host + 2] == [f"Linux {release}, TCP 127.0.0.1:{port}",
                                     f"{kernel['image']}  /boot/vmlinuz-{release}"], "resend kernel")
    init = sha256((Path(__file__).resolve().parents[1] / "linux/client-init").read_bytes()).hexdigest()
    image = re.fullmatch(init + r"  (.+/root)/init", lines[host + 2])
    require(image and [line for line in lines[host:mount] if line.endswith("/root/bin/probe")]
            == [f"{probe}  {image[1]}/bin/probe"] and ",wsize=65536," in lines[mount], "resend probe")

    trace = "\n".join(lines[mount + 1:lines.index("PROBE_OK")])
    (kept, written), = re.findall(r"^# entries-in-buffer/entries-written: (\d+)/(\d+) ", trace, re.M)
    rows = re.findall(r" \d+\.\d{6}: (\w+): (.*)", trace)
    require(kept == written == str(len(rows)), "incomplete guest trace")
    order, writes, errors, tcp, files = [], [], [], [], set()
    reads = []
    task = None
    for event, body in rows:
        if event in ("xprt_transmit", "xprt_retransmit", "nfs4_xdr_status"):
            # The replacement may also reject an unrelated stale SEQUENCE.
            rpc = re.match(r"task:([0-9a-f]+@[0-9a-f]+) xid=0x([0-9a-f]{1,8}) ", body)
            if not rpc or int(rpc[2], 16) not in (held_xid, retry_xid):
                continue
            # A single Linux RPC task spans the initial transmit and BADSESSION.
            expected = held_xid if task is None else retry_xid
            if task is None:
                task = rpc[1]
            require(rpc[1] == task and int(rpc[2], 16) == expected, "resend RPC identity")
            details = body[rpc.end():]
            if event == "xprt_transmit":
                require(details == "seqno=0 status=0", "resend transmit")
            elif event == "xprt_retransmit":
                require(re.fullmatch(r"nfsv4 COMMIT ntrans=2 timeout=\d+", details), "resend retransmit")
            else:
                require(details == "error=-10052 (BADSESSION) operation=53", "resend SEQUENCE status")
            order.append(event)
            continue
        if event == "inet_sock_set_state":
            state = re.search(r"oldstate=(\w+) newstate=(\w+)$", body)
            if state and state.groups() in (("TCP_ESTABLISHED", "TCP_CLOSE_WAIT"),
                                            ("TCP_SYN_SENT", "TCP_ESTABLISHED")):
                require("protocol=IPPROTO_TCP " in body and
                        " dport=2049 saddr=10.0.2.15 daddr=10.0.2.100 " in body, "resend TCP endpoint")
                tcp.append(state[2])
                order.append(state[2])
            continue
        op = event.removeprefix("nfs4_")
        if event != "nfs4_" + op or op not in ("write", "read", "set_lock", "commit", "open_reclaim",
                                             "state_lock_reclaim", "reclaim_complete", "unlock"):
            continue
        order.append(op)
        if op != "reclaim_complete":
            file, = re.findall(r"\bfileid=([0-9a-f]+:[0-9a-f]+:\d+) fhandle=(0x[0-9a-f]+)\b", body)
            files.add(file)
        if op == "state_lock_reclaim":
            require("lock_flags=INITIALIZED" in body.split(), "resend reclaimed lock")
            continue
        bad = op == "commit" and body.startswith("error=-10052 (BADSESSION) ")
        require(bad or body.startswith("error=0 (OK) "), "resend kernel status")
        if op in ("write", "read"):
            (offset, count, result), = re.findall(r"\boffset=(\d+) count=(\d+) res=(\d+)\b", body)
            if op == "read":
                reads.append([int(offset), int(count), int(result)])
                continue
            require(count == result == ("65536" if writes else "18"), "resend WRITE count")
            writes.append(int(offset))
        elif op == "commit":
            require(re.search(r"\boffset=0 count=0\b", body), "resend COMMIT extent")
            errors.append(-10052 if bad else 0)
        elif op in ("set_lock", "unlock"):
            kind = "WRLCK" if op == "set_lock" else "UNLCK"
            require(f"cmd=SETLK:{kind} range=0:9223372036854775807 " in body, "resend lock")
        elif op == "open_reclaim":
            require("fmode=READ|WRITE" in body.split() and "/first " in body + " ", "resend open")
        else:
            require("dstaddr=10.0.2.100" in body.split(), "resend reclaim complete")

    transitions = ["TCP_CLOSE_WAIT", "TCP_ESTABLISHED"] if mode == "disconnect" else []
    require(order == ["write", "set_lock", "write", "write", "xprt_transmit", *transitions,
                      *(["xprt_retransmit", "xprt_transmit"] if mode == "disconnect" else []),
                      "nfs4_xdr_status", "commit", "open_reclaim",
                      "set_lock", "state_lock_reclaim", "reclaim_complete", "commit", "write",
                      "write", "commit", "unlock",
                      *(["read"] * len(wire_reads))], "resend guest order")
    require(sorted(reads) == sorted(row[:3] for row in wire_reads), "reopen READ trace")
    # This kernel prints the backing inode and a CRC32 of the opaque filehandle.
    (fileid, handle), = files
    require(int(fileid.rsplit(":", 1)[1]) == inode and int(handle, 16) == fhandle, "resend file identity")
    # The first WRITE creates the 18-byte stable baseline. Either block may finish first.
    require(writes[0] == 0 and sorted(writes[1:3]) == sorted(writes[3:]) == [0, 65536], "resend offsets")
    require(errors == [-10052, 0, 0], "resend kernel COMMIT statuses")
    return {"write_offsets": writes[1:3], "resend_offsets": writes[3:], "tcp": tcp,
            "commit_errors": errors, "reclaimed": ["open", "write_lock", "complete"], "unlock": True}
