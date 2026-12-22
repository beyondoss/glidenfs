#!/usr/bin/env python3
"""A file created read-only (0444, as Git does), written UNSTABLE through the
open that made it, survives a server restart: the owner's reclaim is allowed,
the resent WRITE commits and the bytes are there.

RFC 8881 §8.4.2.1: after a restart a client reclaims its opens with
CLAIM_PREVIOUS. This server gives a reclaim the owner's allowance. Linux nfsd
(6.12, measured) does not: it refuses this reclaim with NFS4ERR_ACCESS.

    reclaim.py IP PORT EXPORT_PATH DIR 'RESTART COMMAND'

DIR is a directory under the export that uid 1000 may write."""
import subprocess
import sys
import time

import nfs
from nfs import *  # noqa: F403

nfs.server[0] = sys.argv[1]
port = int(sys.argv[2])
nfs.path_to_export[:] = sys.argv[3].split("/")
directory, restart = sys.argv[4], sys.argv[5]
name = f"file-{os.getpid()}"
# Small enough for one reply of the cached slot.
data = bytes(range(256)) * 4


def fail(what):
    print(f"FAIL reclaim of a read-only file: {what}")
    sys.exit(1)


def settled(c, ops):
    """Past a grace period: this client's, or one an earlier restart left."""
    for _ in range(150):
        st, r = c.call(OWNER, ops)
        if st != GRACE:
            break
        time.sleep(1)
    return st, r


def write_unstable(c, fh, sid):
    st, r = settled(c, [putfh(fh), u32(38) + sid + u64(0) + u32(0) + opq(data)])
    if st != OK:
        fail(f"write {st}")
    r.u32(), r.u32()
    return r.raw(8)


c = Client(port)
st, r = settled(c, walk(directory) + [opening(name, 2, create=1, attrs=fattr(mode=0o444), clientid=c.clientid)])
if st != OK:
    fail(f"create {st}")
sid = stateid_of(r)
st, r = c.call(OWNER, walk(f"{directory}/{name}") + [u32(10)])
fh = r.opq()
write_unstable(c, fh, sid)
# For comparison: a new open by handle, which is no reclaim.
st, _ = settled(c, [putfh(fh), opening(None, 2, clientid=c.clientid, owner=b"byfh")])
print(f"open by handle for write, not a reclaim: {st}")

subprocess.run(restart, shell=True, check=True)
for _ in range(100):
    try:
        c = Client(port, name=c.name, verifier=c.verifier, reclaimed=False)
        break
    except (OSError, ConnectionError):
        time.sleep(0.2)
else:
    fail("the server did not come back")
# CLAIM_PREVIOUS, no delegation.
reclaim = u32(18, 0, 2, 0) + u64(c.clientid) + opq(b"o") + u32(0, 1, 0)
st, r = c.call(OWNER, [putfh(fh), reclaim])
if st != OK:
    fail(f"reclaim {st}")
sid = stateid_of(r)
c.reclaim_complete()
verifier = write_unstable(c, fh, sid)
st, r = settled(c, [putfh(fh), commit()])
if st != OK:
    fail(f"commit {st}")
if r.raw(8) != verifier:
    fail("the verifier moved between WRITE and COMMIT")
st, r = settled(c, [putfh(fh), read(ANON, len(data))])
if st != OK:
    fail(f"read {st}")
eof, got = r.u32(), r.opq()
if got != data:
    fail(f"the content differs: {len(got)} bytes, eof {eof}, starts {got[:8]!r}")
print("PASS reclaim of a read-only file")
