# Lent folder speed
Measures local ext4 in a guest (A), our client (B), the stock client on our
server (C) and the stock client on nfsd with delegations (D). `rig.sh` starts
the two spot machines, `image.sh` makes the guest's disk, `run.sh` runs it.
The client under test is mounted by `crates/client/examples/br_mount.rs`.

One command for the whole table: `table.sh` (config `table.conf`). It runs n=1
first, then n=N, then audit M3 (`m3.py`: a build with counters, for measuring
only). Side E (AWS EFS) is `efs.sh`, which creates nothing without `EFS_GO=yes`.
