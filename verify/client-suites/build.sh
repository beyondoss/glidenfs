# On a throwaway machine, in ~/src: the server, and the client twice, the two
# differing only in the name their mount has in the mount table (test build).
set -e
cd ~/src && . ~/.cargo/env && export CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_TARGET_DIR=$HOME/tgt
mkdir -p ~/bin
cargo build -q --release --locked -p glidenfs
cargo build -q --release --locked -p glidenfs-prepare
cp $CARGO_TARGET_DIR/release/glidenfs $CARGO_TARGET_DIR/release/glidenfs-prepare ~/bin/
m=crates/client/src/fuse/mount.rs
cp $m /tmp/mount.rs.orig
for pair in gnfstest:eh_mount gnfsscr:eh_mount_scr; do
  sed "s/^const SOURCE: \&str = \"glidenfs\";/const SOURCE: \&str = \"${pair%:*}\";/" /tmp/mount.rs.orig >$m
  grep -q "\"${pair%:*}\"" $m
  cargo build -q --release --locked -p glidenfs-client --example eh_mount
  cp $CARGO_TARGET_DIR/release/examples/eh_mount ~/bin/${pair#*:}
done
cp /tmp/mount.rs.orig $m
sha256sum ~/bin/*; echo BUILT
