#!/usr/bin/env python3
"""A file a user may execute and not read (0711), as that user sees it: what
ACCESS answers, and whether OPEN for read and a READ without a stateid are
allowed. One line, the same against this server and against Linux nfsd.

    execonly.py IP PORT EXPORT_PATH"""
import os
import sys
import time

import nfs
from nfs import *  # noqa: F403

nfs.server[0] = sys.argv[1]
port = int(sys.argv[2])
nfs.path_to_export[:] = sys.argv[3].split("/")
name = f"exec-only-{os.getpid()}"


def settled(c, auth, ops):
    """Past a grace period an earlier restart left."""
    for _ in range(150):
        st, r = c.call(auth, ops)
        if st != GRACE:
            break
        time.sleep(1)
    return st, r


c = Client(port)
st, r = settled(c, ROOT, root_fh() + [opening(name, 3, create=1, attrs=fattr(mode=0o711), clientid=c.clientid)])
assert st == OK, f"create {st}"
st, _ = settled(c, ROOT, walk(name) + [write(stateid_of(r), b"#!/bin/true\n")])
assert st == OK, f"write {st}"
st, _ = settled(c, ROOT, walk(name) + [setattr_(mode=0o711)])
assert st == OK, f"chmod {st}"
st, r = settled(c, STRANGER, walk(name) + [access()])
assert st == OK, f"access {st}"
granted = (r.u32(), r.u32())[1]
opened, _ = settled(c, STRANGER, root_fh() + [opening(name, 1, clientid=c.clientid, owner=b"x")])
read_st, _ = settled(c, STRANGER, walk(name) + [read(ANON)])
print(f"execute-only as another user: ACCESS={granted} OPEN(read)={opened} READ(anonymous)={read_st}")
