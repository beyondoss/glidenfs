# What runs on a volume

Ordinary programs, run on a Linux client with the volume mounted over NFS 4.1
(`hard`, otherwise default options), against GlideNFS with real file owners and
against Linux's own NFS server on the same machine and disk. AWS, December 2026.

## Runs, with the same result as Linux's NFS server

| Program | What was checked |
|---|---|
| Postgres 17 (Docker, data on the volume) | pgbench, Postgres restarted and killed, NFS server restarted under load: every acknowledged row, `pg_amcheck`, checksums |
| Redis 8, `appendfsync everysec` and `always` | killed twice and the NFS server restarted under load: no acknowledged write lost |
| SQLite, WAL mode, **one** machine | 12 writers and 4 readers for 4 minutes, 14 `kill -9`, NFS server restarted: every acknowledged commit, no uncommitted row, `integrity_check` |
| `apt-get` and `dnf` installs into a root on the volume | same owners, modes and files |
| `tar`, `cp -a` | owners, modes, set-ID bits, symlinks, hard links |
| git | clone, commits across a server restart, gc, fsck |
| npm | `npm ci` and express's tests (same passes and the same 2 failures) |
| Python | venv, `pip install`, click's tests |
| Rust | parallel `cargo build` and `cargo test` of ripgrep; every file read back unchanged from a fresh mount |
| `docker build` with the build context on the volume | the image holds the files as written |
| Two users sharing a setgid, sticky directory | permissions as on a local disk |
| vim | save with swap and backup files |

## Do not do these

**Do not share a SQLite database between machines.** With default mount
options it corrupts, on Linux's server too. One machine dies in the middle of
a write; another, which looked before and saw no journal file, goes on not
seeing it and reads the half-written rows (97 of 100 in this test). With both
machines writing, the index was left inconsistent.

Mounting with `lookupcache=none` fixes that case. It is not proof of safety:
with two machines writing and the server restarted, GlideNFS was clean in 3 of
3 runs, but Linux's server showed `database disk image is malformed` in 3 of 4
runs and lost a commit in one. Use a database server (Postgres) when more than
one machine writes.

**SQLite's WAL mode never works across machines.** It needs shared memory.

**File watchers do not see other machines.** `inotify` (dev servers, editors,
`tail -f`'s fast path) reports only what this machine did. Another machine's
write was visible after about 0.1 s to a program that reopened the file, but no
event arrived. Turn on your tool's polling mode.

**Docker's data directory does not belong on a volume.** overlayfs cannot use
NFS (`failed to mount overlay: invalid argument`). Docker falls back to the
`vfs` driver, which works but copies the whole image for every container.

## Slower than you might expect

SQLite, WAL, `synchronous=FULL`, commits per second:

| | 1 writer | 16 writers |
|---|---|---|
| Client's own disk (EBS gp3) | about 890 | about 890 |
| Linux NFS server | 255 | 162 |
| GlideNFS | 70 | 61 |

A database that commits one small transaction at a time feels this most. Per
commit the client sends about 15 requests to GlideNFS (locks, attributes,
reads, writes), each about 0.85 ms. With Linux's server it sends only the
writes and a commit: it lets the client keep the locks and cache to itself.

The cost of `lookupcache=none` (30 runs each, express with its
`node_modules`):

| GlideNFS, p50 / p95 | default | `lookupcache=none` |
|---|---|---|
| `git status` | 164 / 223 ms | 1.2 / 1.3 s (7x) |
| `find` over the tree | 1.8 / 7.2 s | 8.2 / 8.8 s (5x) |
| `npm ci` | 15.6 / 16.0 s | 51.3 / 51.7 s (3x) |

Linux's server with default options: 152 ms, 1.6 s, 14.3 s (p50).

git, against Linux's server (p50 / p95, 30 runs): committing 20 new files 836 /
979 ms against 649 / 774; a clone of express 2.3 / 2.4 s against 2.4 / 2.5.

## Not supported

Device nodes and FIFOs (`mknod`, `mkfifo` of a character device) are refused.
Linux's `protected_hardlinks` applies: a user cannot hard-link a file they
could not otherwise open.

## Run it again

On a throwaway server and two clients (`client-setup.sh real` and `second`):
`run.sh nfsd|owners SCRIPT` for each script here. `MOUNT_OPTS=lookupcache=none`
changes the mount. `run.sh red SCRIPT` uses a server built with
`faults/lost_write.patch`; `BREAK=local` (watch) and `BREAK=uncommitted` (wal)
show those checks fail.
