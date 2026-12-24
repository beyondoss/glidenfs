# Lent folder speed
Measures local ext4 in a guest (A), our client (B), the stock client on our
server (C) and the stock client on nfsd with delegations (D). `rig.sh` starts
the two spot machines, `image.sh` makes the guest's disk, `run.sh` runs it.
The client under test is mounted by `crates/client/examples/br_mount.rs`.
