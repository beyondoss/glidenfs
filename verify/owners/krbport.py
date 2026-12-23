#!/usr/bin/env python3
"""A Kerberos export with real owners, called from an unprivileged source port,
as a stock rpc.gssd sets its context up: the port rule is AUTH_SYS's alone
(a claimed uid), so nothing of RPCSEC_GSS is refused for it, and AUTH_SYS is
refused as before.

    krbport.py IP PORT"""
import sys

import nfs
from nfs import *  # noqa: F403

nfs.server[0] = sys.argv[1]
PORT = int(sys.argv[2])
failed = False


def check(name, want, got):
    global failed
    print(f"{'PASS' if got == want else 'FAIL'} {name}: {got}, want {want}")
    failed |= got != want


# RFC 2203 section 5.2.2: a creation request is a NULL call with the INIT
# credential. The token is no token, so GSS refuses it inside an accepted reply
# (section 5.2.3.1): reaching GSS at all is what a refused port would prevent.
init = u32(1, 1, 0, 1) + opq(b"")
check("a NULL probe", "accepted 0", bare_call(PORT, 0, 0))
check("a context creation", "accepted 0", bare_call(PORT, 0, 6, init, opq(b"no token")))
check("an AUTH_SYS COMPOUND", "denied 1 5", bare_call(PORT, 1, 1, args=u32(0, 1, 1, 24)))
sys.exit(1 if failed else 0)
