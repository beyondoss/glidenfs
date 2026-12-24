#!/usr/bin/env python3
"""The known-good direction through a real mount: good.py MOUNT DISK TAG TOP."""
import os, sys

mount, disk, tag, top = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
d = f"{mount}/{tag}"
os.mkdir(d, 0o755)
body = os.urandom(1 << 20)
with open(f"{d}/f", "wb") as f:
    f.write(body)
    os.fsync(f.fileno())
assert open(f"{d}/f", "rb").read() == body
for owner in [o for o in (1000, 1516583083) if o <= top] + [top]:
    os.chown(f"{d}/f", owner, owner)
    assert os.stat(f"{d}/f").st_uid == owner, os.stat(f"{d}/f")
    st = os.stat(f"{disk}/{tag}/f")
    assert (st.st_uid, st.st_gid) == (owner, owner), ("on disk", st)
# As that user: its own file, made and read back.
os.chmod(d, 0o777)
if os.fork() == 0:
    os.setgroups([])
    os.setresgid(top, top, top)
    os.setresuid(top, top, top)
    fd = os.open(f"{d}/own", os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, b"mine")
    os.close(fd)
    os._exit(0 if open(f"{d}/own", "rb").read() == b"mine" else 1)
assert os.wait()[1] == 0, "as the highest id"
assert os.stat(f"{disk}/{tag}/own").st_uid == top
past = "not refused"
try:
    os.chown(f"{d}/f", top + 1, top + 1)
except OSError as e:
    past = f"refused {e.errno}"
assert past != "not refused" or os.stat(f"{disk}/{tag}/f").st_uid != top + 1, "past the window"
print("OK; past the top:", past)
