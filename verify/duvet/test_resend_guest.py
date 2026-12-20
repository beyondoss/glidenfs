"""Synthetic controls for the single-client resend trace."""
from hashlib import sha256
from pathlib import Path
import unittest

import resend_guest


KERNEL = {"release": "test", "image": "a" * 64}
PROBE = "b" * 64
INIT = sha256((Path(__file__).resolve().parents[1] / "linux/client-init").read_bytes()).hexdigest()
IDENTITY = (99, 0x01234567, 0x00abcdef, 0x00abcdef)
RETRY = "task:00000001@00000003 xid=0x00abcdef"


def trace(disconnect=False, reads=False):
    client = "client-a 10.0.2.100:/v000 /mnt nfs4 rw,vers=4.1,wsize=65536,hard,proto=tcp,sec=sys,local_lock=none 0 0"
    lines = ["Linux test, TCP 127.0.0.1:4000", f"{KERNEL['image']}  /boot/vmlinuz-test",
             f"{INIT}  /tmp/guest/root/init", f"{PROBE}  /tmp/guest/root/bin/probe", client]
    ok = "error=0 (OK)"
    file = "fileid=00:17:99 fhandle=0x01234567"
    span = "range=0:9223372036854775807"
    lock = f"nfs4_set_lock: {ok} cmd=SETLK:WRLCK {span} {file}"
    write = f"nfs4_write: {ok} {file} offset="
    blocks = [write + str(n) + " count=65536 res=65536" for n in (0, 65536)]
    commit = f"nfs4_commit: {ok} {file} offset=0 count=0"
    transmit = f"xprt_transmit: {RETRY} seqno=0 status=0"
    rows = [write + "0 count=18 res=18", lock, *reversed(blocks), transmit]
    if disconnect:
        tcp = ("inet_sock_set_state: family=AF_INET protocol=IPPROTO_TCP sport=800 dport=2049 "
               "saddr=10.0.2.15 daddr=10.0.2.100 ")
        rows += [tcp + "oldstate=TCP_ESTABLISHED newstate=TCP_CLOSE_WAIT",
                 tcp + "oldstate=TCP_SYN_SENT newstate=TCP_ESTABLISHED",
                 f"xprt_retransmit: {RETRY} nfsv4 COMMIT ntrans=2 timeout=0", transmit]
    # A stale SEQUENCE on another XID cannot stand in for the COMMIT request.
    other = "task:00000002@00000000 xid=0x00112233"
    rows += [f"xprt_retransmit: {other} nfsv4 SEQUENCE ntrans=2 timeout=0",
             f"nfs4_xdr_status: {other} error=-10052 (BADSESSION) operation=53",
             f"nfs4_xdr_status: {RETRY} error=-10052 (BADSESSION) operation=53"]
    rows += [commit.replace(ok, "error=-10052 (BADSESSION)"), "nfs4_exchange_id: " + ok,
             f"nfs4_open_reclaim: {ok} fmode=READ|WRITE {file} name=00:17:98/first", lock,
             f"nfs4_state_lock_reclaim: {file} lock_flags=INITIALIZED",
             f"nfs4_reclaim_complete: {ok} dstaddr=10.0.2.100", commit, *blocks, commit,
             f"nfs4_unlock: {ok} cmd=SETLK:UNLCK {span} {file}"]
    if reads:
        rows += [f"nfs4_read: {ok} {file} offset={pos} count=65536 res=65536" for pos in (65536, 0)]
    lines.append(f"# entries-in-buffer/entries-written: {len(rows)}/{len(rows)}   #P:2")
    lines.extend(f"task-7 [000] .....  {i}.000123: {event}" for i, event in enumerate(rows))
    return "\n".join([*lines, "PROBE_OK", ""])


class ResendGuest(unittest.TestCase):
    def test_guest_reopen_reads_match_wire_even_if_reordered(self):
        observed = trace(reads=True)
        ranges = [[0, 65536, 65536, False], [65536, 65536, 65536, True]]
        args = ("hold", KERNEL, PROBE, 4000, *IDENTITY)
        with self.assertRaises(ValueError):
            resend_guest.check(observed, *args)
        resend_guest.check(observed, *args, ranges)
        for bad in (trace(), observed.replace("res=65536", "res=0"),
                    observed.replace("offset=65536 count=65536 res=65536", "offset=0 count=65536 res=65536"),
                    observed.replace("nfs4_read: error=0", "nfs4_read: error=5")):
            with self.assertRaises(ValueError):
                resend_guest.check(bad, *args, ranges)

    def test_modes(self):
        for mode in ("hold", "disconnect"):
            value = resend_guest.check(trace(mode == "disconnect"), mode, KERNEL, PROBE, 4000, *IDENTITY)
            self.assertEqual(value, {"write_offsets": [65536, 0], "resend_offsets": [0, 65536],
                                     "tcp": [] if mode == "hold" else ["TCP_CLOSE_WAIT", "TCP_ESTABLISHED"],
                                     "commit_errors": [-10052, 0, 0],
                                     "reclaimed": ["open", "write_lock", "complete"], "unlock": True})
            with self.assertRaises(ValueError):
                resend_guest.check(trace(mode != "disconnect"), mode, KERNEL, PROBE, 4000, *IDENTITY)

    def test_wire_identity(self):
        for mode in ("hold", "disconnect"):
            text = trace(mode == "disconnect")
            for index in range(len(IDENTITY)):
                wrong = list(IDENTITY)
                wrong[index] += 1
                with self.subTest(mode=mode, index=index), self.assertRaises(ValueError):
                    resend_guest.check(text, mode, KERNEL, PROBE, 4000, *wrong)
            for bad in (text.replace(RETRY + " error", RETRY + " missing"),
                        text.replace(RETRY + " error=-10052 (BADSESSION) operation=53",
                                     RETRY + " error=-10052 (BADSESSION) operation=5"),
                        text.replace("nfs4_xdr_status: " + RETRY, "unrelated: " + RETRY)):
                with self.assertRaises(ValueError):
                    resend_guest.check(bad, mode, KERNEL, PROBE, 4000, *IDENTITY)

    def test_changed_xid_requires_a_matching_guest_transmit(self):
        # Only the disconnected client can send a new XID for the same RPC task.
        held = 0xdeadbeef
        for mode in ("hold", "disconnect"):
            text = trace(mode == "disconnect").replace("xid=0x00abcdef", "xid=0xdeadbeef", 1)
            args = (text, mode, KERNEL, PROBE, 4000, *IDENTITY[:2])
            if mode == "disconnect":
                resend_guest.check(*args, held, IDENTITY[-1])
            else:
                with self.assertRaises(ValueError):
                    resend_guest.check(*args, held, IDENTITY[-1])
            with self.assertRaises(ValueError):
                resend_guest.check(*args, IDENTITY[-1], held)

    def test_rpc_task(self):
        for mode in ("hold", "disconnect"):
            text = trace(mode == "disconnect")
            for i, row in enumerate(text.splitlines()):
                if RETRY not in row:
                    continue
                for field in ("00000001@", "@00000003", "00abcdef"):
                    rows = text.splitlines()
                    rows[i] = row.replace(field, field.replace("0", "2", 1))
                    with self.subTest(mode=mode, row=i, field=field), self.assertRaises(ValueError):
                        resend_guest.check("\n".join(rows), mode, KERNEL, PROBE, 4000, *IDENTITY)

    def test_retransmit(self):
        hold = trace().replace("task:00000002@00000000 xid=0x00112233 nfsv4 SEQUENCE", RETRY + " nfsv4 COMMIT")
        with self.assertRaises(ValueError):
            resend_guest.check(hold, "hold", KERNEL, PROBE, 4000, *IDENTITY)
        text = trace(True)
        for old, new in (("COMMIT ntrans=2", "COMMIT ntrans=3"), ("nfsv4 COMMIT", "nfsv4 SEQUENCE"),
                         ("xprt_retransmit: " + RETRY, "xprt_retransmit: task:1 xid=0x11223344")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                resend_guest.check(text.replace(old, new), "disconnect", KERNEL, PROBE, 4000, *IDENTITY)
        for marker in ("newstate=TCP_ESTABLISHED", "nfs4_xdr_status: " + RETRY):
            rows = text.splitlines()
            a, = [i for i, row in enumerate(rows) if "nfsv4 COMMIT" in row]
            b, = [i for i, row in enumerate(rows) if marker in row]
            rows[a], rows[b] = rows[b], rows[a]
            with self.assertRaises(ValueError):
                resend_guest.check("\n".join(rows), "disconnect", KERNEL, PROBE, 4000, *IDENTITY)

    def test_mutations(self):
        text = trace(True)
        for old, new in (("4000", "4010"), (KERNEL["image"], "d" * 64), (INIT, PROBE), (PROBE, INIT),
                         ("sec=sys", "sec=krb5i"), ("PROBE_OK", "PROBE_FAILED"),
                         ("entries-written: ", "entries-written: 1"),
                         ("res=65536", "res=65535"), ("offset=65536", "offset=0"),
                         ("dport=2049", "dport=80"), ("TCP_CLOSE_WAIT", "TCP_CLOSE"),
                         ("nfs4_commit: error=-10052 (BADSESSION)", "nfs4_commit: error=0 (OK)"),
                         ("offset=0 count=0", "offset=1 count=0"),
                         ("nfs4_open_reclaim:", "nfs4_open:"), ("WRLCK", "RDLCK"),
                         ("nfs4_state_lock_reclaim:", "unrelated:"), ("nfs4_reclaim_complete:", "unrelated:"),
                         ("nfs4_unlock:", "nfs4_commit:"), ("fileid=00:17:99", "fileid=00:17:98")):
            self.assertIn(old, text)
            with self.subTest(old=old), self.assertRaises(ValueError):
                resend_guest.check(text.replace(old, new, 1), "disconnect", KERNEL, PROBE, 4000, *IDENTITY)
        rows = text.splitlines()
        rows[-3], rows[-4] = rows[-4], rows[-3]
        with self.assertRaises(ValueError):
            resend_guest.check("\n".join(rows), "disconnect", KERNEL, PROBE, 4000, *IDENTITY)
