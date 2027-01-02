# GlideNFS architecture

## One process

One server process serves every volume. It listens on a Unix control socket
that only root can connect to, and volumes are added and stopped over it while
it runs. The volumes share the process's threads (one event loop and its
workers), its buffer and permit pools and its descriptor limit. Each has its
own listener, its own `Export` (handles, clients, opens, locks, records) and
its own panic fence.

What the volumes share can also fail for all of them: a crash of the process,
an abort, memory exhaustion, a deadlock of a shared lock, or code taken over
by a hostile client. A panic is not one of these
([it ends one volume](#a-panic-ends-one-volume)). After a crash the launcher
starts the server again and adds each volume, and clients reclaim as after any
restart.

The server's allocator is jemalloc, without its background thread (that thread
would start before the server confines itself). One process stays for every
volume, so what a burst of wakes took must be of use to the next one: with
glibc's arena a thread, memory at rest crept up for as long as volumes slept
and woke, with under 1 MiB of it in use.

### Starting it

```text
glidenfs [--handoff-from SOCKET.handoff] --control SOCKET --ids BASE[:COUNT] [--memory MIB] [--recovery] --attested [--owners]
```

The server starts as root and, before anyone can connect, gives up all it does
not need ([what hostile code in the server can do](#what-hostile-code-in-the-server-can-do)).
`--ids` is the window of host ids that volume ids are shifted into, one window
for the whole process (default count 2^20). It prints `READY`, then serves what
it is asked on `SOCKET`. Diagnostics go to stderr, each prefixed
`export PORT:`. Use `--recovery`: without it a reopened volume is a new server
and its clients' handles go stale.

A volume is added by a command that ends:

```text
glidenfs add --control SOCKET --ids BASE[:COUNT] ADDRESS PORT ROOT GRANT \
    [restored] [resume=TOKEN] [squash] [any-port] [identity=UID:GID[:GID,...]]...
```

It runs as root, checks the window holds no host user or group, checks the
volume root and that its file system keeps what it acknowledges, sets the
reserve, makes two idmapped mounts (`v000` and `private`, util-linux 2.39 or
later), and sends them to the server as descriptors of the `ADD` message. It
prints the server's answer and exits, 0 only for `READY`. The server checks the
descriptors itself and refuses (`invalid`) a mount that is not the root of a
detached `nodev,nosuid` mount, is not owned inside the window, is on another
file system than its pair. A volume is a file system of its own: an `ADD` of
one that another volume is served from, is opening from or is still stopping on
is refused (`exists`, or `stopping` once its stop was given up on). Whether a
mount is idmapped cannot be asked of a detached one, which is in no mount
table: the server sees only that its root's owner is inside the window.

A fixture build (never released) runs without `--ids`, unconfined, and also
takes `ADD ... direct` and `ADDRESS PORT ROOT GRANT` groups on its command line:
the tests use it without root.

### Handing over to a new server

A new binary takes over from the running one, and no client can tell: it is the
same instance going on, so there is no grace period, no `NFS4ERR_BADSESSION`
and nothing resent. `glidenfs upgrade`, given the running server's arguments,
starts the new binary as `glidenfs --handoff-from SOCKET.handoff ...`, where
`SOCKET` is the control socket (the door is mode 0600, root or the server's own
user), and returns 0 once it serves. The successor confines itself as at any
start. The server cannot start its successor itself: it can run no program.

Under systemd ([`deploy/glidenfs.service`](deploy/glidenfs.service)) that
command is `ExecReload=`, so `systemctl reload glidenfs` is the upgrade and the
successor is in the unit's cgroup. A server started from nothing says `READY=1`;
after a commit the old server says `MAINPID=` of its successor before it exits
([`server/service.rs`](crates/glidenfs/src/server/service.rs)), and systemd
follows that process and restarts it on failure. The unit needs
`NotifyAccess=exec`: with `main`, systemd gives the reload command no socket,
and the second upgrade ends the unit. An old server killed between its commit
and that message takes the unit down with it, to be started again.
After a reload systemd may not hold the successor for its own child, and would
then follow SIGTERM with SIGKILL at once: `ExecStop=` sends SIGTERM and waits.
[`verify/service/upgrade.sh`](verify/service/upgrade.sh) runs the unit under a
real systemd: five reloads under a writing client, a refused one, a kill, and 20
stops after a reload.
[`verify/service/handover.py`](verify/service/handover.py) does to the confined
server what a lab cannot make it do by chance: a volume on a frozen file system
(given up after 5 s, the old server goes on), `kill -9` of either side at every
step, and 30 handovers while volumes are added, stopped and put to sleep.

What moves, by `SCM_RIGHTS` and one memfd: the listeners, the control socket
and its clients, each volume's two mounts and the descriptor that holds its
tree lock (the lock is never let go), every connection with the part of a
record it had read and the replies not yet sent, every descriptor State holds
(with what it has been told of writeback errors), and State itself: clients,
sessions, slots with their cached replies, opens, locks, the callback paths,
the write verifier and the clock. Lease time does not pass while the server is
stopped. A grace period that runs goes on, with who has reclaimed.

Where folders are lent (`--owners`), ownership moves too
([`owner/takeover.rs`](crates/glidenfs/src/owner/takeover.rs)): the table of
grants and logs, waiting recalls and requests, what each owner's log made and
the batch under its mark, the applied positions, the connection each owner is
on, and the files an owner wrote that no sync covers, each with its descriptor
and any writeback error it has not been told of. A holder says no HELLO again,
claims nothing back, and no change of its log runs twice or is lost. What is
only looked up again is left behind, as after a restart: descriptors kept
between changes, folder chains and the indexes of lent folders.

Exactly one server serves at any moment.
[`handover`](crates/kernels/src/handover.rs) decides it, and its
[model](crates/kernels/tests/handover.rs) crashes either side at every step:

The successor takes the volumes up on a thread of their own: a volume that
recovers reads its files as their owner, which its main thread never does.

1. The old server stops every connection between two records and waits for
   what runs. If it does not end within 5 s, the handover is abandoned.
2. It sends what it holds, with the blake3 of the carried image. A successor
   that reads other bytes refuses them; else it takes them up with nothing read,
   accepted or ticked, and says it is ready.
3. The old server says the commit and exits at once, running no destructor.
   Only then does the successor serve. If the old server dies once the
   successor holds everything, the successor sees its process end and serves.

Any failure before the commit leaves the old server serving with everything,
and it says `handover ABORTED` with the reason. It refuses a successor started
with another command line or carrying another layout (`VERSION` in
`server/takeover.rs`), and while a volume is opening or closing. The successor
logs how long the old server had been stopped.

The pause is made of the successor taking the volumes up, so it makes their
exports side by side, one thread a CPU, and has its descriptor table grown
before it has a second thread (`descriptors::plan`): a shared table grows only
once every CPU has passed a quiet state, which cost 115 ms of the pause at
1,000 volumes. A successor also makes its event loop before it asks, and State
sends only the forgotten buckets it ever wrote.

Measured with 60 handovers in a row, a folder lent to a working mount and no
failed call (`lent` phase `handed`, `GLIDENFS_HANDED_VOLUMES`, a release
fixture build, c8i.4xlarge, 16 CPUs), p50 / p95 / max: 2 / 5 / 8 ms with 1
volume, 37 / 42 / 47 ms with 1,000, the others idle. On 2 CPUs with 1,000:
about 300 / 550 / 800 ms.

### A volume

`VOLUME_ROOT` is the root directory of an ext4 file system of its own, owned by
root, mode 0700, every parent root's and writable by no one else, no symbolic
link on the way. It holds, on its own mount, `v000`
(the files clients see) and `private` (the private id 4294967294, closed to
everyone else: the key, epoch, recovery records). Any other layout is refused with one message; nothing converts one.
The volume's owner makes a new one, as root:

```sh
mkfs.ext4 DEVICE && mount DEVICE ROOT
mkdir -p ROOT/v000 ROOT/private && chmod 700 ROOT ROOT/private && chmod 755 ROOT/v000
head -c 32 /dev/urandom >ROOT/private/.glidenfs-key
printf GNFSNEW1 >ROOT/private/.glidenfs-epoch
chmod 600 ROOT/private/.glidenfs-key ROOT/private/.glidenfs-epoch
chown -R 4294967294:4294967294 ROOT/private
```


One server at a time has a tree: it holds an exclusive `flock` on `v000` and unlocks it
when it stops, not only by closing its descriptor, since a process another thread is
starting holds a copy of each descriptor until it execs and would keep the lock.

#### A volume its clients filled

A server that restarts has records to write, so clients must not be able to
take everything. Both parts are kept from them:

- **Blocks.** ext4 keeps some blocks back (`mkfs.ext4`: 5 %). `glidenfs add`
  gives them to the volume's private id (`resuid`, with `resgid` 0), by a
  remount it repeats every time. No id a client can act as may use them. A
  volume that keeps back less than 512 KiB is refused, so do not make one with
  `-m 0`. The records a restart and a new client need take under 192 KiB; a
  clean stop saves about 200 bytes an open or lock, and when those do not fit
  the next start has a grace period instead.
- **Inodes.** ext4 keeps no inode back. The first start makes every private
  file (`.glidenfs-epoch`, `-clients` and `-state`, each with its `.tmp`), and
  none is removed after that: a save writes the
  `.tmp` over and exchanges the two names. A
  volume that had no free inode before those files were made does not start,
  and the error names the file.

### What happens when something fails

[`tenancy`](crates/kernels/src/tenancy.rs) (Verus, no bound on the history)
decides what becomes of each volume: opened, served, closed, opened again after
a panic, or given up. A [model](crates/kernels/tests/tenancy_model.rs) drives
it, and [tests over the real binary](crates/glidenfs/tests/wirefx/launcher.rs)
cover the rows.

| Failure | What happens |
| --- | --- |
| A request of a volume panics | That volume closes and opens again from disk; clients reclaim in a grace period. The others are untouched. |
| It keeps panicking | Given up after 5 reopenings in a row (an instance that served 30 s starts a new count): the listener closes and `DOWN A P` is said. `STOP`, then `ADD`, starts it again. |
| A volume cannot be opened at `ADD` | `REFUSED ADD A P invalid` (stderr says why); nothing is held. |
| A volume's file system hangs | Its requests wait for it. The control socket and the other volumes keep serving. A stop waits 60 s for the drain and the save, then answers `STOPPED A P unclean failed`, never `clean`. The thread stuck on the disk keeps the volume's locks and what it holds of the machine until the disk answers or the process ends, so that folder is not served twice: an `ADD` of it answers `stopping`. |
| The server dies | Every volume stops at once. The launcher starts a new server and adds each volume again; clients reclaim. |
| SIGTERM or SIGINT | Every volume stops, side by side; each says its `STOPPED` line within the same 60 s, then the process exits, with an error if any was not clean. It waits at most another 60 s for the event loop's threads. |
| The launcher goes away | Nothing stops. The next to connect is told what is served (`SERVING`, then `IDLE` or `BUSY`) and what was given up (`DOWN`); a repeated `ADD` answers `READY` and serves nothing twice. |

A reopening is a server restart to that volume's clients: they reclaim in the
grace period, and a request that ran but lost its reply can run again (see
[restart](#restart-on-ext4)).

**Programs can see that.** A REMOVE or RENAME that ran, lost its reply to the
crash and is sent again in the new session is a new request there, and answers
NFS4ERR_NOENT: `unlink` or `rename` fails with "no such file" although it
happened. RFC 8881 allows this for a server that does not persist its reply
cache, which this one says it does not (CREATE_SESSION clears
`CREATE_SESSION4_FLAG_PERSIST`): "true and complete EOS is not possible unless
the server persists the reply cache" (§2.10.6.1.3, §2.10.6.5). Under a
create, rename, unlink load on Linux 6.12 clients, 8 volumes (measured before
one server served every volume, and not run again):

| Restart | Calls that failed |
| --- | --- |
| Planned (SIGTERM, drain), 30 whole-server restarts | none |
| Linux nfsd, 30 planned restarts | none |
| One volume restarted by a kill, 100 kills | 20 `unlink`, 14 `rename` |
| Linux nfsd server crashed and rebooted, 8 times | 3 `unlink` |

Ending this needs a persistent reply cache: each non-idempotent reply made
durable atomically with its change, at the price of a journal write per such
request.

### The control socket

A Unix `SOCK_SEQPACKET` socket, mode 0600: only root connects. **One command
is one message, and one answer or event is one message.** A message is the words
below, separated by single spaces, with no newline; the descriptors of a command
travel in its own message (`SCM_RIGHTS`). The kernel keeps the borders, so the
server assembles nothing and holds no descriptor between messages.

Every client is told everything said and picks out the volumes it asked about.
A volume is named `ADDRESS PORT`, as two may share a port. A new client is first
told the state of every volume: `SERVING A P` and its `IDLE` or `BUSY`, or
`DOWN A P`. A volume still opening or stopping is told when it gets there.

The one control thread never waits for a client. What a client's socket has no
room for is kept for it; one that takes none of it for 1 s, or for which more
than 1 MiB waits, is dropped, and stderr says so. It loses nothing by
connecting again. Only at exit does the server wait, up to 1 s in all, for
clients to take the last `STOPPED` lines. At most 64 clients at once.

A message that is no command is answered `REFUSED MESSAGE REASON` to its sender
alone, its descriptors are closed, and the sender stays: `truncated` (longer
than any command), `descriptors` (a `STOP` with one, or more than the server
reads or has a free descriptor for), `invalid` (not a command). An `ADD` or
`LISTEN` with another count than it takes is refused by the name it has.

| Message | Meaning |
| --- | --- |
| `ADD A P ROOT GRANT [restored] [resume=TOKEN] [squash] [any-port] [identity=..]` (in) | Start one more volume, with its two descriptors (`glidenfs add` sends it). `GRANT` is the whole peer list: what is said at each `ADD` is the truth about who is allowed. No spaces in `ROOT`. |
| `REFUSED ADD A P REASON` (out) | Nothing started: `exists` (the name or the folder is another's), `stopping`, `full` (no descriptors left), `invalid` (stderr says why), `listen` (the address is taken). |
| `LISTEN A P` (in) | Optional: the launcher's own listening socket for the next `ADD` of `A P`, one descriptor in the same message. See [a restart nobody waits for](#a-restart-nobody-waits-for). |
| `REFUSED LISTEN A P` (out) | The descriptor is not a socket listening on exactly `A P`, or too many wait; stderr says which. |
| `STOP A P` (in) | End this volume alone. |
| `METRICS` (in) / `METRICS` (out) | With one memory file, which the server writes its [metrics](#metrics) into before it answers; `REFUSED METRICS` if it cannot. |
| `REFUSED MESSAGE REASON` (out) | To the sender alone: see above. |
| `IDLE A P` / `BUSY A P` (out) | After `READY`, on each change, within 2 s; never after a `STOP` was taken. `BUSY`: a client with a running lease has a session, or grace still waits for one to come back. A courtesy client, whose lease lapsed, does not make a volume busy. |
| `READY A P` (out) | It serves; once, not per reopening. |
| `SERVING A P` (out) | To a client that connects: the volume serves. Not `READY`, which answers the `ADD` that client may be about to send. |
| `DOWN A P` (out) | Given up. |
| `STOPPED A P clean [TOKEN]` (out) | `TOKEN`: the clients, opens and locks were saved too ([below](#a-restart-nobody-waits-for)). No connection is left, the server holds no descriptor of the folder (it may be unmounted), and the filesystem was synced after the last request. |
| `STOPPED A P unclean REASON` (out) | No data is promised, and after an overdue stop the folder may still be held: `failed` (its drain ended in an error or did not end in time), `crashed` (it was being reopened and none drained since), `down` (given up), `unknown` (not served here). |

A repeated `ADD` with the same words repeats `READY`, and `DOWN` for a volume
that was given up. A repeated `STOP` is ignored while the volume drains and
answered again afterwards. A server binds an added address at once or refuses;
it never waits on it.

`restored` says the folder is an older copy. The server removes the client
records, durably, before it serves, so nobody reclaims what the copy says they
held. A reopening after that keeps the records this instance's clients wrote.
If the server dies, the launcher says `restored` again until it has seen
`READY`.

| Killed | Left behind | The launcher |
| --- | --- | --- |
| The server | Client records stay on disk; no `STOPPED` is said | starts one again and adds every volume; `STOP` of one not added answers `unknown` |
| `glidenfs add`, before it sends | Nothing: its mounts die with it | runs it again |

A stop closes the listener the server holds, lets running requests finish or
fail, syncs what writeback still owes and then the filesystem (`syncfs`), and
only then lets go. To a client a stop is a server restart.

#### A restart nobody waits for

A Linux client whose connect is refused waits 3 s before the next try. A
socket that stays listening refuses nobody: connections made while no server
accepts wait in its backlog. The server is what an update replaces, so the
socket has to be the launcher's, as with systemd socket activation.

**What a launcher must do** (optional; without `LISTEN` the server binds and
closes its own, as described above). For each export create a TCP socket bound
to `A P`, `listen` on it, and keep it for as long as the export is meant to
exist, across servers. Before every `ADD` of it, send `LISTEN A P` with that
descriptor. To move to a new server: `STOP` each export, end the old server,
start the new one, then `LISTEN` and `ADD`
each. Close the socket only when the export is removed for good, or after
`DOWN`: until then clients wait on it instead of being refused. Give it a
backlog of at least every connection that may come back at once (clients x
`nconnect`); the kernel caps it at `net.core.somaxconn`, 4096 by default,
which covers 1,024 clients of up to 4 connections each. A backlog too small
refuses nobody either, but drops the SYN, and TCP sends it again only 1 s
later. Measured with 40 busy connections: a backlog of 1 cost 1.1 to 2.0 s a
restart (611 SYNs dropped), a backlog of 4,096 cost 0.22 to 0.30 s (none). One
volume admits 1,088 connections (`admission::PER_EXPORT`), whatever the backlog.

**What is kept.** A volume that drains cleanly writes
`private/.glidenfs-state`, and
`STOPPED A P clean` carries its hash as `TOKEN`. `ADD ... resume=TOKEN`
takes it up. The launcher holds
the token outside the volume, in memory or wherever it keeps the export's
settings; without one the restart is the ordinary one below, and costs what it
did before. Every start reads the file once and empties it before it serves. It
loads it only if the bytes hash to the token, this instance's epoch is the one
after the writer's (nothing served in between), and the identity settings and
RPC flavors are the same; a `restored` folder is never resumed. A peer taken
off the grant is not loaded, and its reclaim record goes
([whom a start keeps](#a-restart-nobody-waits-for)). An open whose file cannot be
opened again for any reason but being gone means a grace period for the whole
export. State's clock goes on from the stop: time the server was down is
against nobody's lease.

**Whom a start keeps.** A client record holds the hash of the co_ownerid, the
verifier, what the client may do and the hash of its principal; the file's
header holds the hash of the terms (identity settings and RPC flavors). The
file is tagged under a key of the volume alone, so a changed grant opens it.
A record stays only if the grant admits its principal (the attested address) and the terms are the same (`grace::carried`, Verus).
A record that stays may reclaim as before, so adding a peer costs the clients
already there nothing, and grace waits for them only. One that goes cannot
reclaim, and its locks are free at once. A peer added has no record. The same
list of members decides what a resume loads.

If any record goes, the rest is written (temp, rename, directory sync) before
the listener serves; a failed write stops the start. Otherwise a start writes
nothing. So a record on disk was admitted under the same terms by every start
since it was written (`grace::no_record_crosses_a_grant`, Verus): a peer taken
off and put back finds nothing to reclaim. A crash before the rename leaves the
old file, under which nothing was served or granted.

While grace waits for a record, EXCHANGE_ID by another principal naming the
same co_ownerid (a forked sandbox carries its parent's name) is answered as for
a live confirmed client (§18.35.4, NFS4ERR_CLID_INUSE). Once grace gives the
record up, the name is free.

The file is at most 66,640 bytes (1,024 records of 65), kept twice (the
file and its staged successor) in the ext4 reserve. A file of an older server
is refused by name; remove `private/.glidenfs-clients`.

**What State keeps.** `State::image` is the
clients, their sessions' CREATE_SESSION replay, stateids and lock ranges of an
export at rest: nothing running or waiting, no record write, no grace period,
nothing failed. An open whose file has no name left at the stop is saved
revoked (one `stat` of each open's pin, no I/O): nobody else can ever open that
file, so no record changes. REMOVE and RENAME give none to a file a client has
open: before its last name goes it gets a hidden one in the private folder of
kept files, which it loses at its last CLOSE, or else when a look once a second
(after a start, once grace is over) finds nobody has it open (`volume/entry.rs`,
`keep_open`). A client is told no link for the hidden name. So a file
deleted through the server and still open outlasts a planned stop; the revoked
kind is one whose name went behind the server's back, or that could not be
given one. `State::resume` loads it: a peer no longer admitted
is not loaded, a revoked open and its lock states stay revoked, a courtesy
client keeps its age, and no stateid `other` is given out again. Sessions and
slots are not kept: the client gets BADSESSION and sends CREATE_SESSION on the
client ID it has. Every other open must be made again. If one cannot be, for
whatever reason, nothing is resumed and the export starts as after a kill, with
a grace period in which clients reclaim what they held: ext4 answers ESTALE for
a file it could not read, so a failed open never says the file is gone, and a
lock taken from its holder on that word could be given to another while the
holder may still reclaim it. A file the host removed while no server ran is
such a case. `kernels::resume::admit` loads it only if it is what the last stop wrote,
no instance started since, and the export acts for callers as it did. The
model stops and resumes with the real `image`, `resume` and `admit`
(`model/restart.rs`, `mut_resume_*`).

#### Sleeping volumes

The server learns nothing about sleeping: to it a sleep is a `STOP` and a wake
is an `ADD`. A launcher can do both to any volume, then release its disk, and
keep one listening socket. The decisions are
[`sleep`](crates/kernels/src/sleep.rs); in production Beyond's instd will call
it. The one caller here is the [test launcher](verify/sleep/launcher/src/main.rs),
written to be read as the example of a real one.

| Who | Does |
| --- | --- |
| `sleep::step` | decides, one value per volume: what happened in, one action out |
| Launcher | keeps the socket and `poll`s it (never accepts or reads), tells the time, stores `sleep::kept` before it acts, attaches and releases the disk |
| Server | `STOP`, `ADD`, `IDLE`/`BUSY`, the state file and its token: all as above |

| Phase | Server | Disk | Leaves it |
| --- | --- | --- | --- |
| Awake | serves | mounted | `STOP` after the hold time with no client; an unasked clean `STOPPED`: Starting, with its token; an unclean one: started again |
| Stopping | `STOP` sent | mounted | a clean `STOPPED`: Resting, unless the server had given up; else started again |
| Resting | none | mounted | a call: Starting; else release |
| Releasing | none | being released | done: Asleep; failed: Waiting, still mounted |
| Asleep | none | none | a call: Attaching |
| Attaching | none | being attached | mounted: Starting |
| Starting | `ADD` sent | mounted | `READY`: Awake |
| Waiting | none | as the step needs | when due, the step again; a failed release also on a call |

A disk is released only after a stop the core itself asked for. A server that
ends by itself or is replaced says a `STOPPED` nobody asked for, and the core
answers a clean one with a start.

**What a launcher owes the core.**

- Store `kept` durably before each action; it holds no token once an `ADD` is
  sent.
- A `STOPPED` it did not ask for says its server is ending. Hold the `ADD` back
  until the next server reads, so the token is not spent on one that will not
  take it, and report no `Down` for the server that ended. Sent too early, the
  start costs a grace period and nothing else.
- After its own restart, hand `sleep::recover` that token and whether the disk
  is there. A disk that is attached and not mounted, or that still has data to
  upload, it mounts first and calls attached.
- An attach and a release must be safe to repeat, and a release that fails
  leaves the disk mounted.
- Have one `STOP` of an export outstanding at a time, and map `STOPPED ...
  unclean unknown` to `End::Down`.
- A call is level triggered: say `Called` for as long as a connection waits.

| Failure | What happens |
| --- | --- |
| Upload fails at release | The disk stays; tried again with a doubling delay up to 30 s; a call meanwhile starts the volume. |
| Attach fails, `ADD` refused | The same, never an empty volume: the server refuses a folder that is not one. |
| Ten failures in a row | An alert, once; tries go on. |
| Server replaced, or ends by itself | Each export says `STOPPED` unasked. A clean one is started on the next server with its token; nothing is released. |
| Export given up, or server gone | `STOP`, then a start without the token: a grace period, as for any crash. Nothing is released. |
| Launcher dies | Its server drains by itself. A stored token means a clean stop; without one the volume is started again. |
| Machine dies | A stored token: asleep until a call. None: attached and started at once. |

[`verify/sleep/exam.py`](verify/sleep/exam.py) runs that launcher on GlideFS
disks with real Linux clients in paused guests (`verify/sleep/remote.sh`, on a
throwaway machine; needs the GlideFS binary and a Firecracker kit beside it);
`verify/sleep/faults/` are the launcher's planted bugs. What it measured of a storm: 256 volumes woken at once
take 20 s (one by one 104 s), measured with a preparation program that no longer exists; their disks were all mounted
3.6 s in. The storm has not been timed since.

Verus proves the core's eight rules with no bound, and that with a caller
waiting and steps that succeed at last the volume is served. A
[model](crates/kernels/tests/sleep_model.rs) drives the same `step` against a
server, disk, state file and socket kept apart from what the launcher
believes, through crashes of all three; `mut_sleep_*` are its planted bugs.
The model does not cover the launcher's own code or the disk layer, which the
exam runs, nor the server's `STOP` and `resume`, which have their own tests.

## Real file owners

Each request acts as the user its AUTH_SYS body names, and the Linux kernel
decides what that user may do. One server process serves every volume, confined
to the volumes' mounts.

| Program | Runs as | Does |
|---|---|---|
| `glidenfs add` | root, once a volume, then exits | [checks](crates/glidenfs/src/add/checks.rs) the volume root and the id window, makes two [idmapped mounts](crates/glidenfs/src/add/mounts.rs), hands them over |
| Server | root with six capabilities and one permitted only | [confines itself](crates/glidenfs/src/server/confine.rs), then serves from the mounts |

- **Host ids.** Volume ids `0 .. COUNT` are host ids `BASE .. BASE + COUNT` in
  every volume's mounts, and the private id is the one after them. The server
  asks the kernel for host ids, so the kernel's permission checks are done on
  them; [`Window`](crates/kernels/src/identity.rs) (Verus) translates and fails
  closed on any id outside. The window must hold no user or group of the host
  and no subordinate id. All volumes of a server share it: what keeps one
  volume's ids from another's files is that each is its own file system,
  reached only through that volume's mounts.
- **Mounts.** `glidenfs add` makes them with util-linux 2.39 or later, in a mount
  namespace of its own, so nothing reaches the host's mount table. An
  object the host moves out of such a mount reads back as `/`: a wire handle to
  it is `STALE`.
- **Launchers** may `chown` a new
  volume's `v000` (it is `root:root 0755` otherwise).

### What hostile code in the server can do

The server binds the control socket first, while its path on the host can
still be reached, then drops all of this and only then listens:

- **The host's files.** A mount namespace of its own whose root is an empty
  read-only `tmpfs`, holding `/proc` of processes alone (`subset=pid`) and,
  read-only, `/sys/dev/block` and `/proc/fs/ext4` under `/host`. Volumes arrive
  as detached mounts.
- **Capabilities.** `SETUID`, `SETGID`, `CHOWN`, `FOWNER`, `DAC_OVERRIDE` and
  `DAC_READ_SEARCH` stay, `FSETID` permitted only; everything else is gone from
  every set and the bounding set. No `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`,
  `NET_ADMIN`, `SYS_RAWIO`, `SYS_CHROOT` or `MKNOD`. `no_new_privs`.
- **Calls.** A seccomp filter refuses mounts, namespaces, exec, ptrace and
  other processes' memory, modules, bpf, perf, userfaultfd, io_uring and
  keyrings (the table in `confine.rs`).

A [test](crates/glidenfs/src/server/confine/tests.rs) (run as root) makes each
attack from a confined thread and requires each refused: mount, unmount,
setns, exec, ptrace, host paths, a block device made or found in a volume, and
adding an address to the host's network.

What is left: code running inside the server could reach every volume open in
that process, their files and keys, and nothing else of the host. One
process per volume would not have left that. It is the price of volumes that
cost kilobytes rather than megabytes, and the code is Rust with no `unsafe`.

### Who a request is

[`identity`](crates/kernels/src/identity.rs) makes one set of credentials per
COMPOUND from the export's policy: the AUTH_SYS ids (AUTH_NONE is 65534),
after the forced identity or root squash. A uid or primary gid outside the
window refuses the request. A supplementary group outside it is dropped: no
file in the export can carry it, because startup refuses a volume with an owner
or group outside the window, `chgrp` to one is EINVAL and setgid directories
only copy existing groups. AUTH_SYS calls from source ports of 1024 and above are
refused unless the export says `--any-port`: the port vouches for the uid the
body claims, though root inside a client can still claim any user. A refused peer is accepted and every
call it makes, but a NULL probe without a credential, is answered MSG_DENIED,
AUTH_ERROR, AUTH_TOOWEAK, from a pool of its own (16 per listener, 4 per
address, 5 seconds each) that uses none of the export's connections: closing at
accept makes a Linux client connect again thousands of times a second. Linux
nfsd (`secure`) instead grants the session and answers NFS4ERR_PERM at the
first filehandle; that would give an unprivileged process client and session
state here.

### How a thread acts

[`identity`](crates/glidenfs/src/identity.rs) alone changes a
thread's identity, through [`switch`](crates/kernels/src/switch.rs): effective
uid 0, groups, gid, uid, with the real ids left 0. A thread keeps its last
identity and switches only on change; a new thread trusts nothing; a switch
that fails part way ends the process; the main thread never does disk work.

### What is asked when

| Work | Check |
|---|---|
| LOOKUP, ACCESS, READDIR (read on every page, search for attributes), every change | the kernel, as the caller |
| OPEN by name, or by handle | the kernel, as the caller, before State takes anything from another holder; a read refused is allowed where the caller may execute |
| Reclaim (CLAIM_PREVIOUS) | as OPEN, and the file's owner is allowed, in grace only |
| Exclusive create over an existing file | the caller's right first, then the verifier |
| READ, WRITE, size change under a stateid | after State accepted it: [`io_check`](crates/kernels/src/io_check.rs): the owner, an earlier yes for these credentials and unchanged uid, gid and mode, or ask |
| READ, WRITE without a stateid | a fresh open as the caller, with the owner's allowance |
| COMMIT | the owner, or write permission now |

The reclaim allowance is more than Linux nfsd gives: 6.12 refuses the reclaim
of an owner's 0444 file (measured), so such a file's open would not survive a
restart. It is safe because the owner could chmod the file anyway. An open by
handle that is no reclaim has no allowance: the Linux client leaves
`open(2)`'s check to the server.

An OPEN records the kernel's yes with the file as it looked before asking. A
chmod between the two asks again, unless it is undone before the next I/O;
State orders chmod against I/O, so only an OPEN can see that, and it grants no
more than a local process's open file would keep.

A file a user may execute and not read is read for that user all the same: the
server cannot tell reading from executing, and RFC 8881 §6.2.1.3.1 says
"Servers SHOULD allow a user the ability to read the data of the file when only
the ACE4_EXECUTE access mask bit is allowed". ACCESS still answers READ no and
EXECUTE yes, as the same section requires, so the client kernel enforces the
difference.

A filehandle keeps working after search permission on its directory is removed
(nfsd's `no_subtree_check` default): permission on the parents is asked by
LOOKUP, not when a handle is used.

chown follows the kernel: only root changes an owner; an owner gives a file
only to its own groups; anyone else is refused even a chown that keeps the
current values, as nfsd refuses it (RFC 8881 §18.30.4 allows either). SETATTR
applies size, owner, mode, then times.
`CAP_FSETID` is effective only around a uid-0 caller's chmod and chown: root
keeps a setgid on a file whose group it is not in, as with nfsd; anyone else's
chmod drops it (so a create leaves what the kernel made, default ACL narrowing
and all, where setting the mode again would only cost a setgid); and a write
clears set-ID bits, root's too. A plain client's write or truncation runs at the
server as the caller, so the file system there takes the bits; the client sends no chmod for them, which would be refused to a
writer who does not own the file.
It is also effective around the server's own chmod and chown of a change from a
holder's log: the server is in no group of the volume's, and the holder has
already decided, by its program's groups, who keeps the bit.
So is a write or truncation from that log: the holder has logged, as a change of
mode, the set-ID bits it takes, which its kernel asks only for a program
without `CAP_FSETID`. A change of owner or group takes them from anything
but a folder, FIFOs and sockets too, as Linux does. The client's kernel is told to keep no attributes of a
file with such a bit: after a WRITE it holds only size and times to be old, and
would answer `statx` for the mode alone with the old bits.

### How it is checked

[The gate](verify/owners/gate.sh) runs on a disposable root machine: the
refusals, attempts to escape from inside the confined process, a Linux mount,
and [the two-user sweep](verify/owners/sweep.py) with
[reclaim](verify/owners/reclaim.py). [`verify/faults.sh`](verify/faults.sh)
plants each fault and requires the sweep or the gate to fail. [`setgid-compare.sh`](verify/owners/setgid-compare.sh)
compares what root's `tar` and a package install leave against nfsd. The
[kernels' model](crates/kernels/tests/owners_model.rs) runs the switch and
approval kernels on two threads with root and two users. The
[state model](crates/state/src/model/scenarios/owners.rs) runs root and two
users through `State` with the owner-allowance and approval kernels: chmod and
chown between OPEN, I/O, COMMIT, replay, restart and reclaim. It assumes the
kernel's read and write check, and does not model execute counting as read,
directory permissions or COMMIT's exception for the open that made its file
read-only. The kernels are proven in Verus.

## Who can access a volume?

The trusted loopback fixture and ephemeral storage exist only in builds with
the `fixture` cargo feature. A release build has neither: it refuses a
listener without a grant and refuses storage without recovery mode. Tests, the
verify scripts and the fixture launchers build with `--features fixture`.

Each volume's `ADD` carries one grant, and only
[`admission`](crates/kernels/src/admission.rs) (Verus, no bound) turns evidence
into a principal. Default deny. The server is started `--attested`.

* `--attested` (sandbox guests): GRANT is 1
  to 64 comma-separated peer IPv4 addresses. The server receives the address
  the connection arrived on and the transport peer address. The host
  guarantees that ADDRESS is a per-tenant address reachable only from that
  tenant's network path, and that source addresses on that path cannot be
  spoofed (reverse-path filtering on the tap or bridge). The grant is exactly
  as strong as that guarantee. A peer not in the set, or a connection on any
  other path, is closed before a byte is read. Loopback is refused outside
  fixture builds. AUTH_SYS bodies are client-asserted: they select a
  [user](#real-file-owners) inside the export, never a principal. A vsock CID is the other
  planned evidence (not built).

The old fixed-peer form is the fixture build's trusted loopback fixture.

A client record remembers the principal that established it (the attested peer address). The
[`principal`](crates/kernels/src/principal.rs) kernel (Verus) decides
EXCHANGE_ID by RFC 8881 section 18.35.4 cases 1 to 9: another principal gets
CLID_INUSE while the record has live state (a session, an open or lock, an
in-flight call, an unexpired lease), replaces it at once when it has none,
and gets PERM for an update and NOT_SAME for a wrong verifier. CREATE_SESSION
by another principal is CLID_INUSE before the sequence slot is read, so a
client id disclosed in LOCK4denied neither confirms a record nor replays a
cached reply that names a session. A foreign principal can still replace an
unconfirmed record (case 4 names no principal). BIND_CONN_TO_SESSION,
SEQUENCE and DESTROY_* are not yet bound to the creating principal: a session
id is still a bearer secret there (strict binding waits for the Linux
credential check, decision D2).

The composition of the admission, principal and budget kernels is model-checked
by [`crates/kernels/tests/isolation_model.rs`](crates/kernels/tests/isolation_model.rs)
(Stateright; 2 exports, 2 granted principals each, an adversary connecting as
anyone to anything, lease expiry and a shared pool; 102,973 states,
exhaustive). It calls the production kernels and restates none of them. Its
mutants (`mut_principal_ignored`, `mut_replace_live`, `mut_admit_any_name`,
`mut_budget_ignores_floor`, `mut_budget_leaks_shared`) each go red. Not covered:
BIND_CONN_TO_SESSION, SEQUENCE and DESTROY_SESSION by a principal other than the
owner (decision D2).

[Real file owners](#real-file-owners)
give each request its own user within the one tenant its grant admits.

An export holds at most 1024 unconfirmed client records (RFC 8881 18.35.4:
they have no state and SHOULD be dropped when not confirmed within a lease). A
full table drops the oldest record of the principal holding the most
(`principal::pending_victim`, Verus), so one principal's EXCHANGE_ID flood
sheds its own records and never evicts another principal's.

One source address may hold at most 32 connections on any listener (`admission::may_connect`, Verus; 32 keeps Linux
`nconnect`, up to 16 per mount, legal), counted from accept; a 33rd is closed
unanswered and a closed connection frees its place. Attested peers are
admitted at accept and take no pre-authentication slot, but a grant names up
to 1,024 of them, one for each client an export records, so each is held to
the per-address cap.
Process-wide pools share one rule, `glidenfs_kernels::budget` (Verus), applied
by `pool::Pool` and nothing else: no volume has a share of its own, each has a
ceiling, the last units of a pool (its reserve) go only to a volume that holds
nothing, and a request beyond either is refused, never queued. Connections
(1,088 a volume) and writeback witness permits (128 a volume) use it, so a
volume can be refused more while others hold the pool, but not its first. Lock
ranges are bounded per volume only. The pool's bookkeeping is the kernel's too
(`budget::shared_after_acquire` and `shared_after_release`, Verus).
Each listener owns a single export rooted at `ROOT/v000`. Use a fresh,
exclusive directory per export. The launcher rejects overlapping canonical
paths. It cannot detect all bind mounts, preexisting hard links or other
aliases. Only a trusted launcher should supply these paths.

The [direct remount test](verify/restart.md#live-glidefs-remount)
allows two fixed addresses on a private guest network. This requires
the guest marker, a single export and restart mode. Both clients are trusted and share the same OS identity.

A connection inherits its listener's export before the first RPC. Sessions,
slot caches, file handles, opens and locks belong to that export. A client
cannot switch volumes with LOOKUP. Each export has its own server identity,
random by default and stable in the opt-in [restart mode](verify/restart.md).

This separates protocol state. In default mode anyone able to reach both listeners can mount
both volumes. The unconfined fixture maps every request to the server's OS identity.
AUTH_SYS, source addresses and port numbers alone are insufficient for
production access control. Production needs a trusted client-to-export grant,
revocation and containment. This is no boundary against code that takes over
the server, which [reaches every volume it serves](#what-hostile-code-in-the-server-can-do).

### What ACCESS reports

[ACCESS](crates/glidenfs/src/volume/access.rs) reports supported rights
separately from those available to the server's effective OS identity.
It asks the kernel about the pinned inode through the server's own
`/proc/self/fd` entry. This keeps permission checks on the same object
after a rename. A new request checks permissions again. A protocol retry
can receive its original cached response.

Read and execute checks are independent. Directory updates require
write and search. The append-only flag excludes modification and deletion.
The synthetic root grants read and lookup. Special device, socket and
FIFO handles grant no data access. ACCESS is advisory. Filesystem
operations still depend on OS checks and the rights of existing opens.

The effective identity is the request's user. The kernel's effective-access
check can also deny execute on a `noexec` mount. That case and append-only
inodes still need live comparisons before claiming parity.

### Where identity and disk work meet

At admission the [`identity`](crates/kernels/src/identity.rs) kernel makes one
`Credentials` per COMPOUND, carried in `nfs::Admitted` to the operations
([`credentials.rs`](crates/glidenfs/src/volume/credentials.rs)).

Every call that resolves a name or asks the file system for permission is in
[`volume/disk`](crates/glidenfs/src/volume/disk.rs), and
[`clippy.toml`](crates/glidenfs/clippy.toml) refuses it anywhere else. Each
function runs under a token from
[`identity`](crates/glidenfs/src/identity.rs), the only module that
names and changes a thread's identity:

| Token | Made from | Work |
|---|---|---|
| `AsCaller` | a request's `Credentials` | `caller`: lookups, opens, listings, ACCESS, every change the user asked for |
| `AsServer` | nothing | `server`: flushes, the writeback witness, containment walks, undo, staged names, the create verifier, leftover private names |
| `AsPrivate` | nothing | `durable`, `recovery`: the server's own files, the saved state among them |

`held` has the calls on held descriptors that ask no permission. In the
unconfined fixture server all three tokens are the process's own identity and
no thread switches.

### Whose files are these?

The [ownership attributes](crates/glidenfs/src/volume/attrs.rs) expose
the backing inode's numeric UID and GID, as seen in the export's namespace, as
canonical decimal strings. There is no name service. Ownership changes follow
[the kernel's rules](#what-is-asked-when). See the
[live tests and limitations](verify/protocol.md#file-ownership-and-sticky-directories).

### How do file timestamps change?

The server advertises [writable timestamps](verify/protocol.md#setting-timestamps).
Linux clients use that advertisement to decide which changes to send.
SETATTR applies a size change before explicit timestamps so truncation
cannot overwrite the requested mtime. A single `utimensat` on the pinned
descriptor targets the object itself, including a symlink. The kernel
supplies the current time or preserves an omitted field. The server
validates both inputs before mutation and syncs successful changes even
if a later filesystem operation fails.

### Security flavors

Kerberos (RPCSEC_GSS) is not supported, as with EFS: a call with that flavor is refused like any unknown flavor.

The launcher, its inherited
pipe, the kernel and server process are trusted. Traffic contents
are visible to anyone on the path. There is no client UID mapping,
grant replacement, production key management or proven tenant containment.
Rust's unsafe-code prohibition covers workspace code.

## Protocol state

All shared protocol state of an export is one value,
[`glidenfs_state::State`](crates/state/src/lib.rs): client records, sessions,
slots, leases, opens, byte-range locks, stateids, the recovery book, courtesy
standing and the reservations of running requests. It is `no_std`, so no file,
socket or thread exists inside it. [`core`](crates/glidenfs/src/core.rs) is
the only module that locks it, one lock per export:

1. `Core::admit` decides SEQUENCE: run, replay, or refuse.
2. `Core::run` decides one operation. A decision that needs disk work returns a
   plan; the server runs it with the lock released and feeds the result back, so
   each effect is finished exactly once. The recovery records are written by
   `Core` itself.
3. `Core::complete` records the reply in the slot, before it is sent.

A request holds nothing between two operations, and gets every reservation one
operation needs in one step or none. A request that cannot is *parked*: it is
data in State, and its thread waits for the turn another request's step leaves
it, at most 10 s before it answers DELAY. Only running requests hold anything,
so no cycle of waits can form. What State lets go of (descriptors, cached
replies, files whose last open ended) is released after the lock is dropped,
except that a removed file's handle is forgotten under it, so that no new open
comes in between. A panic while the state is half changed fences the volume,
which closes and opens again from disk. Every table has a count limit, a byte limit and a
per-principal share (`bounded.rs`). What a request takes (its slot record,
stateids, ranges and handles) is charged to the principal of the client it acts
for, whichever granted principal sent it.

## Requests and replay

One thread at a time holds a connection's reading side, reads each record and admits it:
SEQUENCE takes the slot there, so a retry that follows is answered DELAY or from the cache.
The operations after SEQUENCE run on that thread or on another of the loop's (below),
so one connection executes many COMPOUNDs at once. The path from socket to reply is mapped at
the top of [`rpc.rs`](crates/glidenfs/src/rpc.rs).

[`crates/wire`](crates/wire/src/lib.rs) holds what both ends put on the wire: the XDR
codec, the status codes with their errnos, and the messages of the
[ownership program](crates/wire/src/owner.rs), which the server serves with `--owners`.
Every volume of the server takes its own budget: 1,088 connections (one for
each of the 1,024 clients it records for a restart, and 64), 128 writeback
witnesses and 64 MiB of sessions; connections, witnesses and
[descriptors](#descriptors) come from pools all volumes share
([below](#who-can-access-a-volume)). New connections over a cap close without
an RPC reply, so a mount that meets it waits; it is counted as
`connections_refused`. Accept errors pause that listener for 100 ms.

**What bounds the sum over volumes.** The server makes no cgroup: whatever
cgroup the launcher starts it in bounds all volumes together. Under it the
server keeps three pools of its own, so that one volume cannot take what
another needs (`glidenfs/src/account.rs`; the decision is
`glidenfs_kernels::budget::lease`, Verus):

| Pool | Size | A volume's floor | What draws on it |
| --- | --- | --- | --- |
| State memory | `--memory MIB`, else a quarter of the machine's | 512 KiB, and 1 MiB for its record of removed names | clients, sessions and their replay bytes, stateids, ranges, handles; with `--owners`, each owner's log (24 KiB) and the indexes of lent folders (21 bytes an inode) |
| Descriptors | what the descriptor plan leaves for objects | 11 for itself and 1 for an owner's write, 16 handles and 8 more, 4 data | pins, opens' data descriptors, owners' files |
| Buffers | half of `--memory` | 2 MiB | request and reply buffers |

A volume takes its floors at `ADD`, or is refused (`REFUSED ADD A P full`).
Above them it draws on what is free, all or nothing, and gives it back. With
nothing left State makes nothing new and answers NFS4ERR_DELAY; CLOSE, LOCKU,
DESTROY_SESSION and expiry go on. Refusals are counted
(`process_memory_refused`, `process_descriptors_refused`,
`process_buffers_refused`). The pools bound what they count and no more: small
buffers are never refused, one operation can add up to 256 KiB past what was
drawn, a LOCKU that splits a range is not gated, and a State resumed at a
restart is taken as it is, as are owners' logs read from disk. With no room for
another log a GRANT is refused and the holder carries on with plain NFS; an
index with no room is given up, and its grant is taken back for any file. The
server turns transparent huge pages off for itself.

#### Unwritten pages

One page cache serves every volume, and a cgroup full of unwritten pages is
killed by Linux 6.12's multi-generational LRU without writing them out. So the
server counts, per volume and in all, the bytes written and not yet flushed
([`dirty.rs`](crates/glidenfs/src/dirty.rs); unstable WRITEs and owners'
writes, by file). COMMIT, a FILE_SYNC4 write and an owner's sync take a file's
bytes off the count.

A write that takes its volume past its share is answered only after the volume
has written out its own files (`sync_file_range` on each witness and owner's
file) and they have all arrived. It never waits for another volume's. The
decision is [`glidenfs_kernels::dirty`](crates/kernels/src/dirty.rs) (Verus):

| All volumes together hold | A volume's share |
| --- | --- |
| up to half of `--memory` | 256 MiB |
| more | 4 MiB |

A volume within 4 MiB never waits (so small writers get through), nor does a
COMMIT. A volume counted as having written more than 1,024 files writes out
too. A write-out that fails fences the volume as a failed flush does. A write
that is not synced also starts its 8 MiB window's write-out once it reaches the
window's end, so that a fast writer's disk stays busy before the limit.

The launcher gives the server's cgroup `memory.high` below `memory.max`
([README](README.md)): reclaim then slows the server before anything is killed.

### Who reads a connection

No connection has a thread. One [`rpc::Loop`](crates/glidenfs/src/rpc/event.rs) a process
holds one `epoll` set with every connection of every volume in it, each armed one-shot, the
threads that wait on that set, and one timer thread.

* A connection's reading side is one owned value: the role (session bindings, callback
  path), what has arrived and the record it is assembling
  ([`rpc/conn.rs`](crates/glidenfs/src/rpc/conn.rs)). Holding it is the only way to read,
  so records are authenticated and admitted in the order they arrived. A thread woken for a
  connection that another holds leaves a note and goes; the holder looks again.
* Nothing waits for a peer. A record that arrives a byte at a time stays with its
  connection ([`rpc/record.rs`](crates/glidenfs/src/rpc/record.rs)). A full socket, a
  callback to send and room in the connection's budget come through the same set
  (`EPOLLOUT`, or the loop's own queue). Deadlines are the timer thread's.
* A thread that takes an event makes another first if none is left waiting, so one is
  always waiting; it goes after a second without work, except the last. At most
  `MAX_THREADS` = 4,096, of which requests may hold all but `RESERVED_THREADS` = 64.
  Once requests hold half of those, a volume starts no request past 4 of its own
  ([`inflight::short`](crates/kernels/src/inflight.rs)), so volumes whose disks
  answer nothing leave threads to the others: it takes about 500 of them,
  not 64, to take every thread.
* A request that may block is run after the reading side is given back and the socket
  armed, so the next record is another thread's.
* A panic in a request, or anywhere in a connection's turn or in accepting
  one, fences its volume: its connections close and the other volumes go on.

### Which thread runs a request

SEQUENCE's admission leaves one value, `nfs::Admitted` (`nfs/request.rs`), and
running it is the only way the operations after SEQUENCE execute. Every operation
number of RFC 8881 is a variant of
[`OpCode`](crates/kernels/src/opcode.rs), which also says which are not served,
what storage each needs and, in the exhaustive match `OpCode::runs_on`, whether
it may run on the reading side; a COMPOUND takes the strictest of its operations.
`Execution::dispatch` (`nfs/request.rs`) runs what follows SEQUENCE and hands the
filehandle's operations (`FileOp`) to `Files::execute`. Those matches have no
catch-all, so a new operation does not compile until each handles it.

The thread that read a request runs it at once, before arming the socket again, if it
cannot block: what reads only what the server or kernel holds, and the operations
that change a connection's bindings (BIND_CONN_TO_SESSION, EXCHANGE_ID,
CREATE_SESSION, DESTROY_SESSION, DESTROY_CLIENTID). A name walk or a READ with
nothing behind it is tried that way too, without waiting: a walk opens with
`openat2(RESOLVE_CACHED)` (LOOKUP, LOOKUPP, SECINFO, and a PUTFH whose handle
State gave up), a READ reads with `preadv2(RWF_NOWAIT)`, and a READ State parks
behind another request's claim is withdrawn with `State::timeout` in
`Core::run`. In each case the COMPOUND, which only reads, is given back with its
slot still held and runs again from its first operation once the socket is armed,
where it may wait. The model plays the withdrawal (`Action::Withdraw`, scenario
`withdraw`; `mut_withdraw_keeps_place` and `mut_timeout_takes_running` are red).
Everything else runs after the socket is armed.

#### What a volume may hold

[`glidenfs_kernels::inflight`](crates/kernels/src/inflight.rs) (Verus) decides, and a
[model](crates/kernels/tests/inflight.rs) drives it:

* At most 64 requests of a volume run at once. Another is left with its connection,
  which is not read again until a slot returns. A connection that has carried an
  ownership call must go on being read, so its request is answered DELAY.
* Ownership calls (`--owners`) have 4 slots of their own, so a RELEASE is admitted
  however full the volume is.
* At most 32 of a volume's requests are parked in State waiting for another; the next
  is answered DELAY.
* A volume with at least 8 requests running, none of them started within a second, is
  stuck: more are answered DELAY, and it takes no thread another volume needs.

### How a reply is sent

The reply is one `rpc::ReplyFrame` (`rpc/frame.rs`): a pooled buffer, where
GARBAGE_ARGS goes. It is posted to the connection's
`ReplyStream` (`rpc/stream.rs`), the only thing that can write the socket: the
`TcpStream` is private to `rpc/stream/socket.rs`, which gives reading out as
`read_now` and writing as the stream's `Transport` alone.

A poster that finds nobody writing sends everything queued in one vectored
`MSG_DONTWAIT` write. No thread waits for a peer to take a reply: a full socket
stalls the stream and the loop arms the connection for room. The thread woken then
writes again, so a full socket costs no system calls until it drains. A send that
makes no progress for the socket's send timeout, a reply in a large buffer that
has not left `RECORD_DEADLINE` after it was queued, or any failed send,
ends the connection: part of a record may be on the stream, and a client would read
whatever followed as the rest of it. The stream is marked dead, the socket is
shut down in both directions and the queue is dropped. Admitted requests still
execute and record their replies in their slots for a retry.

### What one tenant can make the server hold

The constants are in [`limits.rs`](crates/glidenfs/src/limits.rs).

* **Transfer size.** `maxread` and `maxwrite` are 1 MiB (`MAX_TRANSFER`). A Linux 6.12 client sizes its WRITE by the attribute alone, so a
  larger one fails every large write; `limits.rs` proves at compile time that
  the payload and everything around it fit the grant.
  A fore channel is granted at most 1 MiB + 4 KiB (`MAX_REQUEST`) for requests
  and replies, and a back channel at most
  69,632 bytes (`SMALL_REQUEST`). A request above its grant is REQ_TOO_BIG, never cut. A
  grant costs no replay memory: a slot keeps a digest, not the request, so
  large channels take no sessions or slots from anyone.
* **What an owner makes it keep.** The folders above at most 2^18 files, one
  META walk per grant of at most 2^17 folders, and at most 128 silent owners.
  All go with their grants.
* **Record size.** A record above `MAX_REQUEST` plus 4,096 is refused from its
  record mark, before its body is read; before authentication the limit is
  `SMALL_REQUEST` plus 4,096.
* **Two buffer sizes.** Everything uses a small buffer (73,732 bytes). A large
  one (1,056,772 bytes) is taken only for a record that does not fit a small
  one, or for a READ reply that would not, and is given back with that request.
  At most 31 are lent at once (`EXPORT_LARGE_BYTES` = 32 MiB, inside the
  64 MiB below), so small requests keep at least half of it. Without one, a
  large WRITE's connection is not read until one returns (TCP pushes back), and
  a large READ comes back short, which RFC 8881 §18.22.3 allows (counted:
  `read_shortened_for_buffers`); it holds its slot, so it never waits. Its
  READs then share one small buffer's data, less a page for the results around
  them, so the operations after them still fit. The
  reply's room is also bounded by
  its buffer's capacity, so no reply grows a buffer. A page of an owner's META
  is filled to what its buffer holds, large if one is free; a page of FIND, at
  most 1,024 handles, fits a small one. A connection holds up to
  `CONNECTION_LARGE_BUFFERS` = 8, and takes more only while 8 stay free: one
  connection has at most 23, and a second still gets its 8. A peer that stops
  reading therefore keeps at most 23 until its send timeout, and one that reads
  a little at a time keeps them for at most `RECORD_DEADLINE` from each
  reply's queueing. Two such connections can hold all 31, delaying others'
  large transfers, never their small ones. An export is one tenant, so what
  they delay is their own tenant's.
* **A connection** has at most `CONNECTION_REPLIES` = 32 requests running or
  waiting to be sent. It is then not read, and TCP pushes back.
* **An export's buffers** are bounded by
  `64 MiB + connections x 2 x 73,732`, at most about 220 MiB with 1,088
  connections. Its connections stop being read at 64 MiB lent; one with nothing outstanding
  still gets a small request, so no connection is starved. Large buffers are
  never lent past the 64 MiB. Returned buffers the pool keeps add at most
  another 16 MiB. All volumes together draw on the buffer pool above 2 MiB
  each.
* **A waiting connection holds no buffer.** A connection takes its two only once a
  record is arriving, so silent connections cost the others nothing, however
  many an export holds.
* **A record has one deadline.** From its first byte all of it must arrive
  within `RECORD_DEADLINE` = 30 s, whatever its size and however its bytes
  trickle, or the connection ends and its buffers return. A wait for a large
  buffer is the server's own, so the time starts again after it. The largest
  record (1,056,768 bytes) therefore needs about 35 KiB/s (290 kbit/s) on its
  connection. Between records the 180 s idle timeout applies. A peer that keeps
  sending parts of records on new connections still occupies buffers, 30 s at a
  time; it delays its own export alone.
* **A stopped server drops nobody.** A process that was stopped and continued,
  frozen (`cgroup.freeze`) or traced gets `EINTR` from its waits, which look again;
  no read of a connection waits, and deadlines are instants. A volume's sleep is a
  controller message, not a signal.
* **Threads** are the loop's: one that waits, one for each request that is running,
  and one timer, none for a connection or an idle volume.
* **Memory.** See *What bounds the sum over volumes* above.
* **Descriptors.** See [Descriptors](#descriptors).
  A connection holds its socket and nothing else.

Not covered: kernel socket buffers, thread stacks and filesystem state.

The record reader caps bytes and
fragment count, reads into pooled buffers, borrows XDR fields and reads file data into
the reply buffer. The [timings](verify/results.md) cover framing and one
active session. They do not establish that this scheduler scales best.

State remembers the connections bound to each session, at most 16. A live
CREATE_SESSION result, an explicit forechannel bind or a successful SP4_NONE
SEQUENCE associates one. DESTROY_SESSION requires an association with its
target, including when SEQUENCE names another session. Closing the stream drops
all its associations. A client may reconnect during the lease. Implicit
association is a protocol feature under SP4_NONE and supplies no proof of
client identity.

SP4_MACH_CRED and SP4_SSV are not supported.

CREATE_SESSION charges each granted slot a fixed
`SLOT_BYTES` (3,680: the cached reply of at most 2,128 bytes, the first 1,024
bytes of the request, a 128-bit digest of the rest and the slot's record). It
does not grow with `ca_maxrequestsize`, and the request is not copied whole. A
volume has at most 64 MiB for this,
and a principal at most half the export's 1,024 sessions. A session is granted
what it asks up to 64 slots (`SLOTS`) while every other client the export
records could still be given 16, and 16 otherwise
(`budget::grant_slots`, Verus): 64 MiB holds 1,024 sessions of 16 slots, so no
client is refused a session for the slots another was given. A table with no
room first gives up dead clients (`room.rs`), then answers NOSPC
(`session_space_refused`). A restarted client's new session
may take the room of its old incarnation's.

Each slot decides whether to run, reject or replay a request. An accepted
sequence enters the running state before executing operations, so a retry that
arrives while it runs answers DELAY, and the reply is recorded before it is
written. A COMPOUND stops at the first error. Earlier effects can remain
visible. State and replies are in memory only.

A retry is recognised by the caller, the request's length, its first 1,024
bytes and a 128-bit digest of the rest, the tail. The first three are exact.
A collision can only make the server treat a differing request as the retry it
is not, and only among requests that already match in session, slot, sequence
ID, length, first 1,024 bytes and caller (principal and AUTH_SYS credential,
compared exactly), so the only victim is a client that reused a sequence ID
against itself. The digest therefore has to keep apart two tails chosen without
knowledge of its key, which a keyed universal hash does with a proven bound.

The digest is GMAC (AES-256, `digest.rs`): GHASH of the tail under a key drawn
when the export starts. For two different tails of at most L bytes it collides
with probability at most (ceil(L/16)+1)/2^128, under 2^-111 for any record the
server reads (AES under an unknown key taken as a random function). No tag is
ever sent, so one fixed nonce is safe. A client learns only whether a retry of
its own was accepted: q such guesses at the key succeed with probability at
most q/2^111. On a CPU without carry-less multiplication the digest is keyed
BLAKE3, which is faster there. The replay kernel states the bound as an
assumption.

A request is decoded before any operation runs (RFC 8881 §16.2.3, the
second pass), up to the first operation whose arguments do not decode. It is
decoded again from the same bytes by the thread that runs it, whether that is
the reader or a worker. After the header, `nfs/decode.rs` reads each
operation into an `Op` (`nfs/op.rs`): a typed enum whose variants borrow the
request buffer. The decoded operations live in a fixed array on the stack, one
slot per `MAX_OPS`, so decoding allocates nothing per operation. Decoding then
requires the input to be exhausted. An operation whose
arguments do not decode (the request ends inside them, or they do not match
the XDR), the first included, is never interpreted: its slot is `Op::Refused`
with NFS4ERR_BADXDR (§15.1.1.1, an operation status), decoding stops there,
the operations before it run, and BADXDR is the last result and the COMPOUND
status. Bytes left after the last operation mean its arguments do not match
its XDR (§15.1.1.1: "The arguments for this operation do not match those
specified in the XDR definition."), so the last operation answers BADXDR
unexecuted and the ones before it run (§16.2.3: "The server continues this
process until there are no more operations to be executed or until one of the
operations has a status value other than NFS4_OK."). The reply is cached in the
slot like any executed reply (§2.10.6.1.3) when SEQUENCE ran, so a retry
replays it. Only a malformed header (tag, minorversion, count) or an
unreadable opcode word, where no operation can be named, answers BADXDR with no
results, runs nothing and leaves the slot alone.
An operation refused whatever its arguments (unknown opcode, SEQUENCE or a
session operation out of place) is decoded as `Op::Refused` and ends decoding,
as does a reader whose own refusal is the operation's answer (attributes, an
open's createhow, a callback offer): that refusal is kept in the `Op` as a
`Result` and reported when the operation runs, at the point the RFC orders it.
COMPOUNDs longer than `MAX_OPS` decode only the first operation, since SEQUENCE
refuses them with TOO_MANY_OPS first.

Execution takes `&Op` and never reads the request: argument checks that depend
on state (a stateid, a name, a range) run in the operation, after the checks
the RFC orders before them. `Budget` carries the opcodes of the next two
operations for the reply reserve. Because there is one reader, a request that
decodes cannot fail to decode while executing, so no operation has a partial
effect from a malformed argument. The tests in `nfs/tests/decode.rs` cut every
operation at every byte to hold that.

The [replay kernel](crates/kernels/src/session_replay.rs) holds that decision as a
pure function of the slot's phase, the request's sequence ID and whether the
retry equals the recorded request and came from the recorded caller. Verus proves it follows RFC 8881 §2.10.6.1:
a request runs exactly when its ID is one more than the slot's (wrapping at
2^32), and a retry replays, is refused as uncached, delayed, false or
misordered. A [Stateright model](crates/kernels/tests/session_replay_model.rs)
drives the same functions. See [the proof notes](verify/replay.md). State calls
it from [`session/sequence.rs`](crates/state/src/session/sequence.rs).

A slot's reply entry records its caller (`glidenfs_state::Caller`): the admitted
principal (attested peer) and, for an AUTH_SYS call, the uid, gid
and group list the credential named (never the stamp or machine name). A retry
from another caller is NFS4ERR_SEQ_FALSE_RETRY, never the cached reply (RFC
8881 §2.10.6.1.3.1). The AUTH_SYS body is client-asserted, so it still never
selects a principal; it only distinguishes retries. The original caller's own
retry still replays.

Each client has one [90-second lease](crates/state/src/session/lease.rs)
across all its sessions. A running or parked request keeps it, and `complete`
renews it, replays and failed operations included. Failed SEQUENCE attempts do
not renew it; a callback reply does, while the lease is current. The listener
and the request path look at leases at most once a second (`Core::tick`), so
State's clock is in whole seconds and counts the lease one second longer than
the client is told. Expiry retires the whole client's sessions, open state and
locks. A disconnected client can return during the lease. A socket's 180-second
I/O timeout is separate.

### Courtesy clients

Sandbox guests are paused and resumed, so a lease can lapse while the guest is
frozen. [RFC 8881 §8.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.3)
lets the server renew an expired lease and [§8.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.3)
lets it keep an expired client's locks until a conflicting request arrives. A
confirmed client that holds opens or locks when its lease lapses becomes a
*courtesy client* instead of being discarded. It keeps its session, opens and
locks. A client with no state is discarded as before.

The transitions are `glidenfs_kernels::courtesy` (Verus), called by
[`glidenfs-state`](crates/state/src/session/lease.rs): the courtesy standing is a
field of the client record.

* **Resume.** Any SEQUENCE that succeeds (a replay too) returns the client to
  service with the state it held.
* **Conflict.** An OPEN share check (§9.7), a LOCK range, a REMOVE or RENAME over
  a denied file, and an anonymous I/O check against a deny mode never wait on a
  courtesy holder ([`holding/conflict.rs`](crates/state/src/holding/conflict.rs)):
  §8.4.3 says expired locks "do not prevent such a conflicting lock from being
  granted". LOCKT ignores a courtesy holder, as the LOCK it predicts would
  succeed, and takes nothing.
* **A conflict ends the whole client**, as Linux nfsd does: every open, lock and
  session and the client ID. Its record is deleted first and the request waits
  for that write; the client's own requests are told DELAY meanwhile, and after
  it BADSESSION, then STALE_CLIENTID at CREATE_SESSION, so it starts again with
  EXCHANGE_ID. It has no request running then: a client with one is not a
  courtesy client. The cost is all its other opens and locks, and the data of
  files it held open after their last name was removed.

  Taking less is not safe with the Linux client. When only the open behind the
  lock was revoked, the client kept its ID, opened the file again and resent
  under the new open stateid a WRITE it had made under the lost lock, and the
  program never learned of the loss. A client that lost its ID writes nothing
  until it has recovered, and a lock it lost is EIO.
* **One way out.** A conflict, the 24 hour hold and a full pool all discard the
  client through the same record deletion. A start with no room for something a
  saved client held does not load that client. A stateid is *revoked*, and kept
  for its client to find, only when its file had no name left at a stop (§8.5):
  operations on it fail with EXPIRED, SEQUENCE replies carry
  SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (§18.46.3), and FREE_STATEID of the
  open frees its lock states too, which clears the bit once none is left.
  ALL_STATE_REVOKED is never sent.
* **Bounds.** An export keeps at most 128 courtesy clients. When another lease
  lapses, the one whose lease lapsed first is discarded, and a hold lasts at most
  24 hours from the lapse. Discarding is expiry: the sessions go and the client
  sees BADSESSION. A table that is full gives up dead clients first
  ([`room.rs`](crates/state/src/room.rs)).
* **Restart.** Courtesy standing is in memory. A restart goes through grace and
  reclaim as for any client, and the recovery records of courtesy clients are
  kept while they hold state.

### Callback probes

CREATE_SESSION and BIND_CONN_TO_SESSION can establish a return path on
the client's existing TCP connection. The thread that holds the connection frames outgoing
CB_NULL and CB_COMPOUND calls and matches replies by direction and XID. One
probe may be pending per session and transport for the current callback
configuration. Old XIDs never confirm a replacement. BACKCHANNEL_CTL
revokes the session's confirmed paths and wakes its connections, including
idle backchannel-only connections, through the loop. A partial incoming record or a
blocked socket write can delay delivery. There is no independent probe deadline.

Callback state is not protocol state. `session::callback::Backchannels`
keeps one channel per session, outside State's lock: State says when a
session begins, changes its callback or ends, and `Core` opens, reconfigures
and closes the channel. Closing runs under State's lock, so no channel lock is
held over a call into `Core` ([lock order](#lock-order)). Whether a path
works is known only from the CB_NULL each connection sends. A channel is
never held by socket I/O, so it cannot pin replay memory. Destroying a session revokes all its paths, even if a
callback reply is in flight. A successful CB_SEQUENCE renews the client's
lease through `Core`. SEQUENCE samples path status on both new and replayed
requests. CB_PATH_DOWN reports no confirmed path for the client.
CB_PATH_DOWN_SESSION reports loss of the last backchannel connection or a
pending recall without a usable route. After a credential change a probe can
fit even when the queued recall exceeds the negotiated request size. That
session still reports loss.

### Callback security

RFC 8881 §2.10.8.2: the server uses an offered flavor and no other.
The server takes
the first AUTH_NONE or AUTH_SYS offer. If nothing offered is usable, CREATE_SESSION clears
`CONN_BACK_CHAN` and the session has no callback path.

### Stateid numbers

A stateid's `other` comes from one counter per export and is never reused. The
counter saturates at its last value instead of refusing: reaching it takes
2^64 OPENs and LOCKs in one server instance.

### Returning slots under pressure

A failed CREATE_SESSION uses up its sequence ID: sent again, it gets the cached
error (RFC 8881 §18.36.4), even with arguments that would now succeed (pynfs
CSESS29).

A CREATE_SESSION State refuses for room is counted
(`session_space_refused`), its cached result stays NOSPC, and the server asks
one eligible session on the same export to return the upper half of its
slots. Every slot reserves the same memory, so it asks the session with the
most slots to give up, the lowest session ID among equals. A successful retry
of the same CREATE_SESSION is impossible by design. A fresh sequence can use
the released room. State does not say what it lacked, so a refusal for lack of
table positions recalls slots too, though slots free no position. A grant is all the slots asked for, up to the ceiling, or
none: the server no longer shrinks a new session's grant under pressure,
because a full export answers NOSPC (per-principal share first).

[Callback slot zero](crates/glidenfs/src/session/callback/recall.rs) carries
one CB_SEQUENCE and an idempotent CB_RECALL_SLOT. On disconnect the
server can reissue the same request through another confirmed connection
on that session. A successful CB_SEQUENCE advances its serial even when
the recall itself failed. Rejected RPCs and CB_SEQUENCE errors do not.
A lost cached result on retransmission allows one immediate new call.
Further attempts wait for demand.

The fore channel reports the reduced target while retaining the original
grant. Both a successful callback and a new low solo SEQUENCE must
arrive, in either order. The server remembers a report received while
the callback connection is being replaced. When no upper slot is running,
the server lowers the enforced limit (the window each channel keeps, which
State is given with every SEQUENCE). Existing high-slot replies remain
replayable until a same-slot successor proves the client received the
reduced grant; then `State::recall_slots` drops the upper slots and gives
their memory back, and a request on one is BADSLOT. A high slot's own next
sequence can retire it earlier with BADSLOT. A reply never reports a limit
below the slot it just served, even if a recall lowered it in between.
Limits never grow in place. A silent client can keep its original
reservation while renewing its lease. There is no forced retirement timer or
fairness guarantee.

### Shutdown

The server registers SIGTERM and SIGINT with signal-hook. On either it stops
every volume side by side and exits once all have closed, with an error if any
did not drain cleanly. A volume whose disk does not answer is given up after
60 s, but a thread the kernel holds in uninterruptible sleep keeps the process,
so the unit that runs it still sets `TimeoutStopSec`. Failure to
write or flush READY stops startup and requests listener shutdown. Diagnostics
are best effort. A stderr write error must not unwind a worker holding a
filesystem lock. A blocked output stream can still delay progress.
A storage errno that no rule expects, answered NFS4ERR_IO, is reported as
`storage_errors`; a descriptor or memory shortage, answered NFS4ERR_DELAY, as
`resource_errors`. Both are counted per export, name the NFS operation number
and the errno, and are logged at the first, second, fourth, eighth... event.
A stop drops the volume's
listener, ends its connections and waits until none is left and no tick of its
leases runs. A request already started attempts to finish its reply, including
short writes; a blocked syscall can delay that, and no fixed upper bound or
delivery guarantee follows from the idle shutdown test. The volume then drains
its outstanding writeback descriptors, continuing past individual errors, and
syncs the filesystem, so what an earlier process left in the page cache is on
disk too. A failed sync
during service or shutdown makes the exit unsuccessful. This flushes files
to the mounted filesystem. Draining GlideFS to object storage remains the
storage owner's responsibility.

## What an idle volume costs

A volume is 11 descriptors and its `Export`; it has no thread and no process of
its own. The server turns transparent huge pages off for itself: with them,
1,000 idle volumes held 121,380 KiB of which 102,400 KiB were huge pages; with
them off, 1,000 volumes added one by one to one server on a c8i.4xlarge (16
CPUs, Linux 6.12) left it at 4 threads, 20,168 KiB resident and 11,014
descriptors, added in 109.1 s including a `glidenfs add` each, and SIGTERM
stopped them in 0.44 s ([`proof.py`](verify/one/proof.py)). The same script
before that change gave 134,008 KiB and 104.5 s on the same machine type.
Adding one takes about 0.1 s, most of
it the ext4 remount in `glidenfs add` and the server's fsyncs, so it follows
the disk and the number of CPUs. The ext4 mount, its loop device, the kernel's
objects and the storage under it are not in the figures.

## Filehandles

A handle is the object's ext4 handle, inode and generation (8 bytes), and a
keyed BLAKE3 check of them (8 bytes), under the export's key
([`object`](crates/glidenfs/src/volume/object.rs)). Rename, link, chmod and
restart change none of it, so there is nothing to record and no limit on the
number of files. The pseudo-root's handle is that of inode 0.

PUTFH of a handle State holds reads no disk. Otherwise the export checks the
MAC (STALE), notes State's stamp, opens the object by its ext4 handle
(`open_by_handle_at`, which `DAC_READ_SEARCH` allows), and computes the handle
again from the descriptor it got: a mismatch, or an object with no name left,
is STALE. That covers ext4's generation 0, which means any generation. The
kernel's ENOMEM, which it also says while the inode's number is being given to
a new file, is DELAY. State
admits the object only if no name went away
from its hash bucket since the stamp; otherwise the open is made again.

An object is refused with ACCESS, and counted as `object_outside_ids`, when its
owner is outside the export's ids; READDIR reports it for that entry and lists
the rest. An unmapped id shows as 65534, a real user's id too; the two are told
apart by whether the server, never the caller, may write the file. A directory is proved to lie in the export each time PUTFH resolves
it. A file is not: the volume is a file system of its own, so a file can leave
`v000` only by the host's own doing, and a client that already holds its handle
keeps reaching it.

### A handle of inode and generation alone

The mount client's `open_by_handle_at` after a remount has only the guest
kernel's handle: no filehandle, and no room for one. Its node id says the
object's inode and generation
([`served`](crates/client/src/tree/served.rs)), and PUTFH also takes those 8
bytes alone. The client then asks GETFH for the usual handle. Nothing is stored
for this, and no list of handles given out is kept.

Such a handle has no check, so anyone who can reach the export can make one.
What it may open is judged by what it names:

- **Another volume or export:** a volume is a file system of its own, and the
  object is opened on this volume's mount. An inode number names nothing
  outside it.
- **The server's own files** (`private`: the key, the records) are
  on the same file system, owned by the private id, outside every export's
  ids: refused as any object outside them is. `lost+found` holds only the
  volume's own orphans.
- **The volume root and ext4's own inodes** (below 11), and **generation 0**,
  which ext4 takes as any generation, are never opened
  ([`bare_openable`](crates/kernels/src/handle.rs), Verus).
- **A removed file whose number was reused** has another generation, and one
  with no name left is refused.
- **A folder moved out of `v000`** is refused by the same containment proof as
  for any folder handle. A file moved out by the host is not, as above.

Every refusal is STALE, so it does not say whether a number is in use, and is
counted as `bare_handle_stale`.

What this gives up: a file inside the export can be reached without search
permission on its folders, and without ever having been looked up, by guessing
its 32-bit generation (ext4 draws it at random). Linux nfsd's handles carry no
check either and give the same (`no_subtree_check`). The 16-byte handles keep
their check. The file's own mode is still asked at OPEN, READ and WRITE, and a
client that is root on AUTH_SYS could claim any user anyway
([who a request is](#who-a-request-is)).

## Descriptors

At start the server raises its soft `RLIMIT_NOFILE` to the hard limit and
divides it (`glidenfs_kernels::descriptors`, Verus). It refuses to start below
306 and names the number. The plan proves that
everything below, held at once, fits the limit.

| Consumer | Descriptors | At most |
| --- | --- | --- |
| Standard streams, the control socket and its clients, wake pipes, the event loop, files held briefly | 80 | 80 |
| Each volume: listener and the loop's copy, the two mounts, tree, private and record directories, and one kept for an owner's write | 12 | 12 a volume |
| Connections: the socket | 1 each | 16,384 |
| Writeback witnesses | 1 each | 1,024, 128 at once |
| Running requests (lookups, reopens, directory handles, staged files) | set aside | 12,672: six for each of 1,088 readers and 1,024 workers |
| Resident objects, one pinned descriptor each | | 131,073 |
| OPEN data descriptors (the data slots) | as many as resident objects | 131,073 |
| Owners' files, with `--owners` | from the volume's data descriptors: 64 an owner written and not yet synced (`touched::HELD`), 64 kept (`KEPT`) | 8,192 one client, 131,072 an export |

The last row draws on the data descriptors, and no descriptor is held that was
not charged for. Without one, a file found for an owner is not kept, and an
owner's write first writes out and closes the written files that nothing is
using, any owner's of the same volume. If that frees none, the change is
answered DELAY before anything is opened and is sent again. Opens cannot take
the one descriptor a volume keeps for this, so a retry gets through once the
write using it is done. A write-out that fails there stays with its file until
its owner's next sync has failed for it. Only an owner with a grant holds such
files, one client has at most 64 grants and so owners with one, and an export
1,024.

The limit is the process's, so all volumes share it. A volume that does not
fit is refused at `ADD` (`full`). Above the minimum, connections,
writeback and running requests grow with the limit until they reach their
maximum, and the rest is for volumes and their objects and open files.

A limit below about 150,000 sets aside less than every request could need at
once. A request that then finds no descriptor is answered DELAY, and another
request's end cures it.

**A full table.** OPEN past the export's records is answered NFS4ERR_DQUOT
(§15.2 lists it for OPEN; a Linux client reports `EDQUOT`, "Disk quota
exceeded"), and counted as `open_table_refused`. Only a CLOSE frees a record,
and the program that holds them may be the one asking, so DELAY, which a client
retries without end, is wrong. Open files never fill the resident table, so
CLOSE, PUTFH and LOOKUP keep working, and DELAY from that table means an entry
is busy: in use by a request, or holding unstable writes.

FIFO eviction skips active references, detached nodes, and entries with
outstanding unstable writes. After a fresh permission check, owners of
one inode with the same access mode share a data descriptor. Each retains
independent OPEN state, and in-flight I/O retains the slot after CLOSE or
expiry. The limit is the machine's, so memory is a bound too: each open file
costs kernel inode and file objects besides the server's own records, and
nothing here measures it against free memory.

## Locks

Protocol state has one lock. Everything the server decides about opens, locks,
stateids, sessions, leases, reservations, handles and change values is a field
of one [`State`](crates/state/src/lib.rs), behind one mutex in
[`core.rs`](crates/glidenfs/src/core.rs). State does no I/O, so that mutex is
never held across a system call that touches the disk or a socket. A panic
while it is held ends the volume: State may be half updated (see "A panic
ends one volume").

### Reservations are not locks

A decision that needs disk work returns a plan, which runs with State's mutex
released. What keeps a conflicting request out meanwhile is a reservation held
inside State ([`reserve.rs`](crates/state/src/reserve.rs)): a shared or
exclusive claim on a file or directory, an OPEN's share access and deny, or a
wait for a file's running flush or a client's record write. A request takes all
the claims of one operation in one step or none, keeps its place in each queue,
and holds nothing between operations, so reservations cannot deadlock. A
request that must wait parks until another step wakes it, and is told DELAY
after 10 seconds.

| Operation | Claims |
| --- | --- |
| OPEN by name | the directory, exclusive when it may create; the file, shared with its share bits |
| CREATE | the directory, exclusive |
| LINK | the directory exclusive, the object shared |
| REMOVE | the directory and the victim, exclusive |
| RENAME | both directories and the replaced file exclusive, the moved object shared |
| READ | the file, shared |
| WRITE | the file, shared; exclusive when stable or first of an unstable batch |
| SETATTR | the object, exclusive |
| COMMIT | the file, exclusive, only while it takes its batch |

OPEN by name, REMOVE and RENAME learn which file they affect only from the
disk. They look it up, reserve, and look again; a different answer releases
everything and starts over, a bounded number of times. A CREATE or LINK still
running in a directory makes a LOOKUP that found its name answer DELAY, and a
name removed since a directory was read makes what the read found be read
again.

### Lock order

This is the only list. A thread that holds a lock takes only locks further
down, and never the locks of two volumes. Code comments refer here instead of
restating it. Every lock is a `Ranked` or `RankedRw`
([`sync.rs`](crates/glidenfs/src/sync.rs)) at one of these ranks, and test and
fixture builds report a lock taken out of this order or for a second volume,
and unwind. A new lock is added here and to `Rank`.

| Rank | Lock | Held over |
|---|---|---|
| `Accept` | a listener's accept callback ([`rpc/event.rs`](crates/glidenfs/src/rpc/event.rs)) | taking a connection in |
| `OwnersGate` | `Ownership::gate` ([`owner/mod.rs`](crates/glidenfs/src/owner/mod.rs)) | a whole plain request while no owner has come |
| `OwnerLog` | one owner's log, a value of `Ownership::applying` | the owner's changes, run through the volume and State |
| `WriteOut` | a volume's write-out of its own pages ([`dirty.rs`](crates/glidenfs/src/dirty.rs)) | the files' `sync_file_range`, listing them from State and the ownership table |
| `OwnerApplying` | the map `Ownership::applying` | finding or dropping a log |
| `OwnerStore` | `Ownership::store` | writing the table and marks |
| `OwnerView` | the grants as plain requests see them ([`owner/looks.rs`](crates/glidenfs/src/owner/looks.rs)) | deciding a grant |
| `OwnerTable` | `Ownership::table` | one step of the ownership kernel |
| `OwnerNoted` | one shard of the noted requests | |
| `OwnerParents` | the known folders of files ([`owner/parents.rs`](crates/glidenfs/src/owner/parents.rs)) | |
| `OwnerReached` | where each owner reached a file | |
| `State` | `Core::state` ([`core.rs`](crates/glidenfs/src/core.rs)) | one call into State |
| `Backchannels` | `Backchannels::table` ([`table.rs`](crates/glidenfs/src/session/callback/table.rs)) | opening or closing a session's channel, under State's |
| `Routes` | `Backchannel::routes`, one per session | never over a call into `Core` |
| `Outbox` | a connection's outbox ([`stream.rs`](crates/glidenfs/src/rpc/stream.rs)) | dropping queued replies, which returns their buffers |
| `Leaf` | a volume's recovery records (held over their fsync), the mail of parked requests, the shared data descriptors, a descriptor's I/O approvals, the staging slots, a connection's place in the loop (`rpc/conn.rs`), a volume's gate and caps (`rpc/served.rs`), an owner's written file (held over its write-out, `owner/touched.rs`) | nothing of a volume is locked under it, at most a `Shared` one |
| `Shared` | the buffer pool, the pools' and admission counts, the loop's queue, timers and tables (`rpc/event.rs`) | nothing is locked under it, and it belongs to no volume |

A poisoned lock is reported and fails the request.

### A panic ends one volume

One process serves every volume, so shipped code of `glidenfs`, `state` and
`wire` denies unchecked arithmetic, `assert!` and the slice and `Vec` calls
that panic. What still panics ends one volume. Every request of a volume runs
inside `Export::fence` ([`fence.rs`](crates/glidenfs/src/fence.rs)). A panic
trips it: the volume answers nothing more, saves no state and writes nothing
from memory, and whoever serves it drops it and opens it again from disk, as
after a kill, so its clients reclaim in a grace period. It is reported each time
and counted (`volumes_fenced_by_panic`). State half changed by a panic is never
read again: its lock is poisoned, and `Core` refuses whatever is asked of it.
The other volumes are untouched.

### What ends the whole process

Each of these ends every volume at once; the launcher restarts the server and
clients reclaim. None is something a client or a launcher can send.

| Cause | Why it cannot go on |
| --- | --- |
| A thread cannot switch, check or restore its identity (`identity.rs`) | it would act as the wrong id |
| A panic in the beat, timer or a worker thread outside a request (`report::vital`) | every volume waits for that thread |
| A lock every volume needs was held through a panic (`Ranked::vital`) | the queue, timers or watched list behind it is half changed |
| A panic of the control (main) thread, or a panic while unwinding, a stack overflow, a failed allocation | the process's own behaviour |

A thread that opens or closes one volume catches its own panic and reports that
volume as failed to open, or closed uncleanly. A close whose thread cannot be
started waits and is tried again.

## Files and locks

CREATE supports directories, symlinks, FIFOs and unbound Unix socket
inodes. Block and character device creation is disabled, and the client
answers `mknod` of one `EPERM` without asking the server. For FIFOs and
sockets the server checks the new inode through its pinned `O_PATH`
descriptor. If umask removed requested permission bits, the server
corrects them via that descriptor's procfs entry, before the object is
published.

The server operates on a mounted filesystem. A separate owner provisions
GlideFS and mounts ext4 once for all clients of a volume. A filehandle
identifies an object independently of its resident descriptor. Both
modes require native file handles and check the root before reporting READY,
and neither reads the tree to start. READDIR without a requested filehandle and
SECINFO use transient descriptors for name inspection. Component lookup uses Linux openat2 beneath a
directory descriptor with mount traversal disabled. The server opens regular
files through its own live descriptors in /proc/self/fd. Changes to a directory
are serialized by their [reservations](#reservations-are-not-locks). Byte-range
locks coordinate clients of this server. External writers bypass them.

An export never crosses a mount point. LOOKUP, REMOVE and OPEN of a name that
is a mount point return ACCESS (XDEV is not in their RFC 8881 §15.2 lists),
and READDIR reports such an entry in `rdattr_error` when the client asked for
it and fails otherwise. LINK of a symlink returns NOTSUPP: `linkat` through the
pinned descriptor would follow the link and `AT_EMPTY_PATH` needs a capability
the server does not hold. A directory's wire filehandle is re-proved to lie under the export root each
time PUTFH resolves it (two procfs readlinks, about 2 µs); one the host has
moved out of the export is STALE. The kernel prints no path past `PATH_MAX`: a
deeper directory is instead climbed `..` by `..` to the export root (one
`openat2` a level). A directory left non-empty only by names an unfinished
create made under private names, which no client was told of, is emptied of
them when it is removed or renamed over ([what a start
removes](#no-private-name-outlives-its-run)).

VERIFY followed by SETATTR is two operations with no lock between them. RFC
8881 §18.30.4 only advises that a server avoid delays between the two, so the
server makes no isolation claim: a concurrent change can land between them.

A READDIR cookie is the file system's directory position after its entry
(`d_off`) plus 3, past the reserved cookies (RFC 8881 §18.23.3). The server
keeps nothing between pages: it opens the directory with the caller's read
permission, seeks and reads. ext4 orders a directory by a keyed 63-bit hash of
the name, so a cookie stays good across removes, creates and renames, a restart
and a second client, and a listing returns every name that is there throughout
exactly once. The cookie verifier names the cookie scheme, not a state of the
directory, so a change never makes NOT_SAME. A cookie no listing returned is
BAD_COOKIE when the file system refuses the seek, and otherwise continues from
that position, as in nfsd. Limits: the guarantee is the exported file system's
(tmpfs before Linux 6.6 numbers entries by index and can skip), it needs a
64-bit server, and two names with one 63-bit hash would share a cookie.
Each page is read under State's shared claim, so it shows one state of the
directory; two pages may show two.
If a page requests filehandles, a new child descriptor becomes a pinned
handle only after the encoded entry fits both page and channel limits.

REMOVE and RENAME read the victim's link count while they hold it exclusively.
Successful removal of the last name marks the handle detached. The last open
holds it live: when it ends, State forgets the handle. Client replacement and
expiry release opens and locks without querying storage again.

Under the exclusive-writer assumption, State gives each object a change value
(the `change` attribute), seeded from the instance's change seed, `epoch << 40`.
A successful change advances it by one in the step that records how the disk
work ended. A plan that says nothing changed leaves it; a write that moved some
bytes advances it and reports them as a short write. A reader of attributes
asks State for the value before it reads them and checks it after, so no two
states of an object are reported under one value
([`handles.rs`](crates/state/src/files/handles.rs)). READDIR uses the same value
for known children even when filehandles were not requested. Of an object whose
descriptor it gives up, State remembers only that some object in its hash bucket
had a value this high ([`forgotten.rs`](crates/state/src/files/forgotten.rs):
65,536 buckets, fixed memory whatever the number of files, a bucket nothing
reached never written). An object State does not hold reports the later of the
instance seed and its bucket's floor, and a cold READDIR rechecks it across the
stat.

The change attribute never repeats for different contents of an object, across
a restart, a crash or an eviction (RFC 8881 §5.8.1.4, §10.2). A value is
`epoch << 40 | sequence` ([kernel](crates/kernels/src/change.rs), proved in
Verus). The epoch is the write-verifier counter of the export, which
[`epoch::reserve`](crates/glidenfs/src/volume/epoch.rs) increments and fsyncs
before the export serves, so it is larger than every earlier instance's, even
one that died mid-write. Within an instance every object starts at the same
sequence, 39 random bits drawn at start, and gains one per mutation, so its
values strictly increase and stay inside the instance's epoch. Two values of
different epochs differ, and two of one epoch differ by sequence, so no value of
any earlier instance is issued again. A volume
[started from an older copy](#starting-from-an-older-copy) counts an epoch a
second time; there only the random start tells the values apart.
Eviction raises the object's bucket floor, so a cold object resumes at no less
than it had and reports no value twice for different contents (same epoch).
An object that was never changed can share a bucket with one that was: it then
reports a new value once, and a client reads it again. The cost is one fsync per start, none per write. After
a restart an unchanged object reports a new value, one cache revalidation.
Nothing reads a clock, so a clock stepping back cannot repeat a value. Limits:
2^24 - 1 starts per export (startup refuses beyond) and at least 2^39 mutations
of one object per instance (past the last value a mutation fails with
SERVERFAULT before it takes effect). `change_attr_type` is not advertised, so no ordering is promised.

### Exclusive creation

For exclusive creation, OPEN stages the new file with Linux O_TMPFILE and
records the verifier and applied attribute mask in the name of
an empty user extended attribute on that inode. A matching
[retry](verify/protocol.md#exclusive-creation)
reports the original mask without resetting the file's size or mode.
After file sync, linkat publishes the name and the server
syncs its parent directory. This requires an exclusive writable filesystem
supporting anonymous temporary files, hard links, user extended attributes
and directory fsync. The server assumes sole control of the backing tree
and does not expose the verifier attribute over NFS.

The name is `user.glidenfs.excl.v1.<verifier>.<mask>`, using 16 and 32
lowercase hex digits respectively. It is kept short so that ext4 holds it in
the inode itself: a create on a volume out of blocks still succeeds. Anyone able to list
attributes locally can see it. The verifier only identifies a creation.
Fresh OPENs still need the requested access to the file.
[Linux user xattr values](https://man7.org/linux/man-pages/man7/xattr.7.html)
require read permission. On the tested filesystems the server can
enumerate names even for a write-only file. Qualify this property on
each backend because [listxattr](https://man7.org/linux/man-pages/man2/listxattr.2.html)
can omit names. Conflicting or malformed records fail with IO.

A binary reads only its own name for the record, so a retry that spans a
change of the name answers EXIST. Verify
[filesystem and cache recovery](verify/linux/persistent.md) separately.

## Opens, locks and anonymous I/O

One State per export holds every open, byte-range lock and stateid, with the
sessions, leases and grace book, and decides one operation at a time under
[its lock](#locks).

Anonymous READ, WRITE and size SETATTR have no OPEN granting access. They are
checked against every deny mode, the all-ones READ stateid too, and reserve the
file with their access, so an OPEN that would deny them, or truncate, waits until
they finish. A conflicting deny mode returns LOCKED
([RFC 8881 §9.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-9.1)).

An open records the share bits each OPEN asked for, which is what OPEN_DOWNGRADE
may return to (§18.18.3). It keeps up to two descriptors, one that can read and
one that can write, and closes neither until the open goes. REMOVE and RENAME
over a file another client opened with deny WRITE or BOTH answer FILE_OPEN
(§18.25.4). Truncating counts as writing in the share check of §9.7, and needs
write access: an OPEN without it fails with INVAL and leaves the bytes.

## What is durable when

The server replies only after the barrier in this table has succeeded. It
relies on the mounted file system and the device to honour it
([storage contract](#restart-on-ext4)).

| Reply | Barrier before it |
| --- | --- |
| WRITE, UNSTABLE4 | none; the batch's witness was opened before its first byte |
| WRITE, FILE_SYNC4 (also answers DATA_SYNC4) | fsync of the file, and of the witness when a batch was pending |
| COMMIT | fsync of the whole file |
| OPEN that creates, CREATE | fsync of the parent directory, which commits the object and its name in one journal transaction (ext4 `data=ordered`; nothing is flushed while the object is still private). A plain create whose mode had to be set again after the name (a folder's default ACL narrowed it) syncs the file instead, which commits the mode and the name before it |
| Replay of an exclusive create | fsync of the parent directory |
| OPEN that truncates | fsync of the file |
| LINK, REMOVE | fsync of the directory |
| RENAME | fsync of each parent directory it changed |
| SETATTR | fsync of the object, through the open's descriptor or a new one; `syncfs` of the export when the object cannot be opened for one (an `O_PATH` descriptor has no fsync) |
| Write verifier and epoch at start | file fsync, rename, directory fsync |
| A client's first state, its confirmation and its removal | the recovery snapshot, written the same way |

Sessions, slots, stateids, opens and byte-range locks are memory. A restart
loses them, and clients [reclaim](#restart-on-ext4).

An OPEN that creates a plain file (UNCHECKED4 or GUARDED4 with a mode, a size
of zero or nothing) makes it in one `openat2(O_CREAT | O_EXCL)` call under its
name, as the caller, then syncs the directory: the name, the file and its mode
commit in one journal transaction, and there is no name before it. It costs one
ext4 create, no orphan list, link or mode change. State's exclusive claim on the
directory keeps other OPENs and name changes out, a LOOKUP of the name is told
DELAY until the open is recorded, and the directory reads as changing. What can
still fail (the descriptor budget, the identity check) takes the name back and
syncs, if it still shows that inode; a name that cannot be taken back fences the
export. A name found there, made by something outside the server, sends the OPEN
back to look, at most as often as any other restart. A default ACL on the folder
can narrow the mode at creation; the server then sets it, and a power cut between
the two leaves the narrower mode.

Any other new file (exclusive creation, or times, an owner, a group or a size
above zero asked) is built under no name (`O_TMPFILE`), then linked, then its
directory is synced ([exclusive creation](#exclusive-creation)). A CREATE of a
directory or symlink with a mode or nothing is one `mkdirat` or `symlinkat`
under its name, as the caller, like a plain file. A server killed before the
reply leaves the object, and the resend is NFS4ERR_EXIST, as after a restart of
nfsd, whose reply cache is gone too.

### No private name outlives its run

What one call cannot make whole is built under a private name
(`.glidenfs-new-<random>`) and renamed into place without replacing: a
directory or symlink whose owner or times are asked for, every special file (a
default ACL can narrow its mode, and it cannot be opened to be flushed), and the
directories, symlinks and special files an owner's log creates, which need
their mark and owner before they show.

Before such a name is made, the server records it
([`staging.rs`](crates/glidenfs/src/volume/disk/staging.rs)): one `fsetxattr`,
naming the folder's handle and the name, on a slot file it holds open in
`private/.glidenfs-staged`. The rename or removal frees the slot with no call,
so there are only as many slot files as names staged at once (at most 4,096).
No flush: ext4 commits metadata changes in the order they were made, so a
staged name that survives a kill or a power cut has its record; a record whose
name is gone names nothing, because no private name is drawn twice. A start
reads the slots after it has locked the tree and before it serves, and removes
what they name, so it never takes a running server's name. A name it cannot
remove keeps its record for the next start. A volume with no room for a slot
refuses that create (NFS4ERR_NOSPC) and still starts. Names left by a volume
served before this record existed stay: there is no scan.

## Writeback and COMMIT

[Linux tracks writeback errors per open file description](https://docs.kernel.org/filesystems/vfs.html#handling-errors-during-writeback).
A descriptor opened only at COMMIT can miss a failure that another description
has already reported. So before the first nonempty UNSTABLE write of a batch,
the server opens one independent descriptor on the pinned inode, the *witness*,
and State keeps it ([`io.rs`](crates/state/src/files/io.rs)). It cannot open a
file made with a mode that admits no writer; for the OPEN that made it, the
witness is a second descriptor of that open's own description, which likewise
predates the write. That first write
runs alone, so the witness is open before every write it speaks for. The witness
survives hard links, renames, CLOSE and lease expiry.

One flush of a file runs at a time. A COMMIT takes the batch (the witness and
the pending mark) while no write runs, gives its claim back, and flushes the
whole file through the witness with nothing held. Writes go on beside the flush
and start a new batch with a new witness, which the running flush cannot clear.
Both witnesses count against the same permits. Another COMMIT, and a stable
WRITE, wait for the running flush. A counter per file advances on every take, so
a COMMIT that observed a pending batch shares the successful flush that took it
while it waited. A COMMIT that arrived during a flush shares it only if the
file's change value is still the one the flush started at and no newer batch
exists. Every COMMIT first opens the file for writing, which checks the current
OS access before anything is taken, so a refusal leaves the batch intact. The one
exception is the client holding the write OPEN that made a file read-only,
which may COMMIT it. A COMMIT with nothing pending and nothing
to share flushes through a descriptor opened for writing, or for reading where
the mode admits no writer. A file created read-only cannot be reopened for
writing after a restart either, so UNSTABLE data not yet committed when the
server restarts is reported lost to the client (the reclaim is ACCESS). A replay returns the cached result. See
[permission changes](verify/protocol.md#commit-permissions)
([server side](crates/glidenfs/src/volume/writeback.rs)).

A stable WRITE flushes the file, then the pending batch through its witness.
Stable requests get FILE_SYNC. A positive short write reports its actual byte
count.

A process can retain 1,024 witnesses, at most 128 per export; a small
[descriptor limit](#descriptors) lowers both. If a permit or a separate
descriptor is unavailable, the writer flushes before reporting FILE_SYNC. A
client that never commits can hold permits until another flush or shutdown. This
can slow other writers. Writes to a detached file are always stable.

A failed flush fences the export for the rest of its lifetime, in the step that
ends it, and wakes every parked request. Fresh OPEN, READ, WRITE, COMMIT and
namespace changes fail with IO. State cleanup and exact cached replies remain
possible. The fence does not cancel operations already executing on other
files. Other exports keep their own state and verifier. The fence is volatile.
Stop the old writer and independently validate storage before restarting. A new
verifier signals a new instance and does not establish that cached data matches
durable data. At shutdown every witness left is flushed
([`flush.rs`](crates/glidenfs/src/volume/execute/flush.rs)).

## Restart on ext4

The [recovery index](crates/glidenfs/src/volume/disk/recovery.rs) reads an
explicitly provisioned 32-byte key outside the NFS namespace, which keys the
[filehandles](#filehandles) and, in a separate domain, gives the EXCHANGE_ID
owner its stable ID.
Client and session IDs are transient. With recovery enabled, each
attachment [reserves a write verifier](crates/glidenfs/src/volume/epoch.rs)
under the export lock before serving. Persist the next counter with the
same file sync, rename and directory sync used by client snapshots.
A failed barrier aborts startup. A crash can skip a value. An exhausted
counter stops new attachments. The verifier is the instance's first
[change value](#how-do-file-timestamps-change), counter and random start, under
a fixed export mask. WRITE and COMMIT read the same immutable
eight bytes without touching the counter file. This requires the
[provisioning and fencing contract](verify/restart.md#server-contract).
Ephemeral exports still draw a random verifier.

The epoch record also keeps a snapshot floor. Each client snapshot is
stamped with the epoch that wrote it, and startup refuses a snapshot older
than the floor or not older than the counter with a typed rollback error,
so restoring only one of the two files is detected.

### Starting from an older copy

Restoring the whole volume (a snapshot, a lost machine) takes the counter, the
key and the client records back together, and the server cannot detect it.

| What a client holds from the lost instances | After the restore |
| --- | --- |
| Write verifier of an UNSTABLE write | differs (2^-39 per pair), so COMMIT makes the client send the data again |
| Change value | differs (2^-39 per pair), so caches are read again |
| READDIR cookie and verifier | still good: the copy keeps the directory hash seed, and a name it lacks is not listed |
| Client ID, session, stateid | random per instance: refused as stale or bad |
| Filehandle | an object the copy does not hold is STALE |
| Right to reclaim | **not safe by itself**: an older record can name a client that has since lost its state, which [§8.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.3) says must be refused |

So whoever restores removes `.glidenfs-clients` before the next start: every
reclaim is then NFS4ERR_NO_GRACE and clients learn they lost their locks. A
client that connected only after the copy has no record and is refused either
way. Data that was reported stable and
is not in the copy is lost; no verifier brings it back.

**Storage contract.** A FILE_SYNC4 or DATA_SYNC4 reply, and COMMIT, rely on
`fsync` and the mount's flush meaning what they say. The server refuses
tmpfs, ramfs and `nobarrier` mounts, but a block device that acknowledges
FLUSH without persisting is not detectable from the server. The operator
guarantees that the device honors FLUSH and FUA.

The [grace logic](crates/state/src/recovery.rs) follows
[RFC 8881 §8.4.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.4),
and [`records.rs`](crates/glidenfs/src/volume/records.rs) keeps what it asks in a
[snapshot](crates/glidenfs/src/volume/snapshot.rs). Global RECLAIM_COMPLETE
records the client owner digest and verifier as a participant. A client's first
new state makes its record eligible, on disk, before the OPEN may truncate or
publish anything. A crash between the write and the grant, or a failed OPEN, can
leave an eligible client with no corresponding OPEN. A new client that opens a
file costs two snapshot updates. A participant alone cannot reclaim. The map
holds 1,024 client incarnations, including prior clients still in grace.

A confirmed client holds one of those places from CREATE_SESSION on, so no
later write of its record can find the map full: RFC 8881 §15.2 gives
RECLAIM_COMPLETE, which writes it, no such error. A new client with no place
(`grace::place`, Verus) first takes a lapsed client's, as for any full table.
If some places are records grace still waits for, it answers DELAY, which ends
with grace. Otherwise every place is a live client's and CREATE_SESSION answers
NOSPC (`client_places_refused`), so the mount fails instead of hanging. A clean
unmount frees its place at once. The volume's key and root bind the snapshot
to its export; [whom a start keeps](#a-restart-nobody-waits-for) says what a changed
grant does to it.
Changes use file sync, atomic rename and directory sync. A failed write fences
the export: nothing reports success until a restart. Confirmation of a
replacement, expiry and client destruction withdraw old eligibility before state
release.

After restart, only eligible client incarnations may reclaim. The server
trusts their description of previous opens and byte ranges and rechecks
current permissions and conflicts. Ordinary opens, lock requests, I/O under no
held state and conflicting namespace changes get GRACE until every prior
participant has sent its global RECLAIM_COMPLETE or one lease has passed since
the server began serving.

READ, WRITE and a size change under an open or lock stateid reclaimed in this
instance run during grace (`glidenfs_kernels::grace::io`, Verus), as on Linux
nfsd, so a client that never returns stops no I/O of those that have reclaimed.
RFC 8881 §8.4.2.1 allows it where no reclaim could conflict: no new state is
given while anyone is waited for, so every open held then was reclaimed, beside
every other reclaim. A reclaim that would deny the I/O already conflicts with
the open (RECLAIM_CONFLICT), byte-range locks do not block I/O here, and a
client whose state was taken lost its reclaim on disk first. A client that
misreports its opens could already claim the same access and share modes; it
now uses them before grace ends instead of after. Special stateids, stateids of
earlier instances and SETATTR of the mode or owner (which decide who may
reclaim) still wait. Successful OPEN and LOCK reclaims leave at least one second for further
requests, capped at one more lease. New clients cannot extend grace by joining.
At the deadline the server deletes the record of each client that did not
finish, one write at a time, before granting what it held. Another crash during
grace can still recover the previous set if competing access has not resumed.
The snapshot records clients, not specific grants, so it cannot establish which
grants a client may reclaim. This limits the fixture to trusted clients.

## How is request cost measured?

`cargo bench -p glidenfs --bench compound` (release; run it on E2B with
a disposable machine, never in the push check) starts a real in-process server and drives
one loopback connection. Each case is 32 samples of 2,000 requests; it prints
the p50 and p95 of the per-sample mean. Cases: an RPC NULL (the floor: loopback
and RPC framing, no COMPOUND), SEQUENCE+PUTROOTFH+GETATTR, a 5-op OPEN, a
64 KiB WRITE, and EXCHANGE_ID with a new owner each call (the client-table
scan and, past 1,024 unconfirmed clients, the oldest-first eviction). Subtract
the NULL row to read the COMPOUND cost. Compare one case before and after a
request-path change, on the same machine. Reference run (E2B, 4 vCPU):

| Case | p50 ns | p95 ns |
| --- | --- | --- |
| NULL (floor) | 40,992 | 47,384 |
| SEQUENCE+PUTROOTFH+GETATTR | 45,339 | 52,277 |
| 5-op OPEN | 56,845 | 62,770 |
| WRITE 64 KiB | 142,393 | 159,241 |
| EXCHANGE_ID new owner | 74,565 | 81,852 |

## Limits of this implementation

- NFSv4.1 only: no NFSv3, 4.0 or 4.2. No pNFS, an optional feature (RFC 8881
  §12): its operations answer NOTSUPP. No NFSv4 ACLs, whose attribute is
  RECOMMENDED, not REQUIRED (RFC 8881 §5.7).
- LINK runs as the caller, so the server host's `fs.protected_hardlinks`
  applies: a hard link to another user's file that the caller could not make
  there is refused. Linux nfsd does not apply it (xfstests `generic/597`).
- An export can hold 65,536 lock states (one per lock owner and file) and
  65,536 locked ranges in all, 4,096 per lock state. States are found by file
  and owner, and ranges by file, length class and first byte, so a LOCK does
  not pass the locks elsewhere in the file. A LOCK that would pass a lock state's bound, or
  that the export has no room for, answers SERVERFAULT (§15.1.1.6) and changes
  nothing: waiting frees neither. Splitting a range on partial LOCKU can require
  another entry; past either range limit the server preserves the old state and
  returns LOCK_RANGE. The operator sees `lock_table_refused` or
  `range_table_refused`. Check client behavior under saturation before relying on
  partial unlocks. An OPEN past the export's opens answers DQUOT
  (§15.1.4.2), which a Linux client reports as `EDQUOT`.
- Delegation, complete callback error handling, restart recovery and complete operation
  and error coverage remain unfinished.
- One export holds at most 131,072 open files, and fewer as
  [Descriptors](#descriptors) says. The number of files and names has no limit
  of the server's own. OPEN conflict checks scan the export's opens, so their cost grows
  with the files held open. See the [churn test](verify/restart.md#descriptor-churn).
- Namespace changes can hold directory locks over I/O. State's lock is never
  held over I/O. There is no cross-export lock. Slow-storage and overload
  behavior need multi-client measurements.
- One volume's sessions reserve at most 64 MiB: 1,024 sessions of 16 slots, or
  283 of 64 (236,544 bytes each). What all volumes reserve together comes from
  the state memory pool. The charge covers cached replies, request identities and
  slot records, not allocator overhead, stacks or filesystem state.
- The [delayed writeback test](verify/linux/README.md#delayed-writeback)
  uses disposable ext4 images. Successful calls and matching readback do not establish end-to-end crash
  durability on the underlying block store. Exclusive creation across
  restart and all lock/recovery interleavings remain unverified.

## Ownership

With `--owners` a holder may be given a folder, answer for it without asking,
and send its changes later. The server's side is
[`owner/`](crates/glidenfs/src/owner/mod.rs). It is part of the server's one
module cycle: it applies changes through `volume`, which asks it before a
plain request runs ([layering test](verify/duvet/test_layering.py)).
[`ownership`](crates/kernels/src/ownership/mod.rs) has one pure step for the
server's side and, for the holder's, one function for programs' calls and one
for messages. Verus proves with no bound that no two grants overlap, a number
is never given twice, an owner with a change running keeps its grants, a
change counts as applied only once it has run and as saved only once it is
durable. The [model](crates/kernels/tests/ownership_model/main.rs) runs these
functions; what it leaves out is listed in the module's header.

The model also looks for takes back that wait for one another. A restarted
server has its holders' opens and locks still to be reclaimed; a reclaim is
asked like any request, at the folders the indexes tell, as a stranger's until
the HELLO, and a new process may take over before it is made. An ADOPT of a
file the server cannot place is asked the same way, and unanswered while another
grant may hold it. What the link sends before all is reclaimed is the kernel's
(`holder::link_sends`), and so is whether a process reclaims before its link
runs (`holder::connect_reclaims`). That an access to an unplaced file waits only
for a grant whose index may hold it is proven
(`parents::waits_for_what_may_hold_it`).

Where files cannot be placed, the model also asks that every give-back ends
without an overdue owner being ended. The server's rule for which may go past
another is the kernel's (`parents::passes`), and the client's turn is
`holder::adopt_turn`. A reclaim's LOOKUP is a step of its own, and what it
places is `parents::touched`.

A client process's link dies with it, so its successor learns what was lent from the
answer to its HELLO. What that answer means is the kernel's
(`holder::welcome`): a server short of what was saved there is a loss;
otherwise the position is taken, then each listed grant the holder does not
have (its reply was lost) is given back, then each it has and the server does
not list is gone. The model's crash drops the link and what was on it, and its
successor is greeted through the same function.

**What the holder keeps for itself.** The server keeps no name of a holder's
log, so what it needs after a lost reply, a successor or a restart comes from
the log ([`history.rs`](crates/client/src/link/history.rs),
[`recover.rs`](crates/client/src/link/recover.rs)).

* An entry names an object made in the log by its handle once the create's
  reply has been read or the create is durable, by the id it was made under
  only up to `window::WINDOW` (256) log positions past the create, and past
  that it waits for the reply (`window::naming`). The sender stops there, so
  nothing after it goes either. ADOPT names what a log made by handle only, and
  a page that would not is sent once the replies are read.
* A handle is trusted from the server instance that gave it. HELLO says the
  instance; after another, the handles of creates not yet durable count as not
  read (`window::forgets_handle`), as do all of them in a new process, and the
  ring is not let go past the first.
* A create that an entry names by id stays in the ring until that entry is
  durable: FIND needs the places the ring gives, and a new boot's memory holds
  no handle. A process shows in its tree only what its own boot logged.
* After HELLO and before any APPLY the holder asks FIND for each of those,
  folders first: the places its log gave the object, newest first, and the
  handle it had. A page is at most 1,024 items and 512 KiB. What is found in a
  folder found late is asked in another pass. A create the server never ran is
  not found, and gets its handle from its reply.
  A create FIND did not find that the server has taken is not sent again and
  is no longer waited for: a skip after a restart carries no handle. A new
  boot has no node of what the old one made and keeps what is said of it beside
  the tree, for the entries that still name it by id. That is memory alone, so
  a second new process asks again.
* A server that read the log from its disk also says where its mark stands.
  The holder runs `redo::repeat` and `redo::step` over its own name entries and
  sends each APPLY with what they say (`Redo`): run, skip, look first and
  expect this, or run unless a later entry removed the object.
  A change that would be looked at, naming by id an object made at or before
  the mark, removed since and not found, is sent as skip: it ran before the
  object went, and the server holds no such id.

The holder holds the ring's name entries, at most the 20,000 of its cap, while
it asks, and then what a rename or remove expects, what each create made and
the ids gone, until the connection ends.

```
holder     base <= applied <= written <= end
server                durable <= applied <= started
change     Change -> Apply -> Finished -> Position
saved      Sync -> Flush -> (write-out and mark, no lock held) -> SyncDone -> Synced
```

The server lends the highest folder of the asked chain that nobody else uses,
waits for or contended in the last 30 s. It looks at each open and request in
progress once, whatever the depth of the chain (`server::used_to`). A refusal names its reason, counted
as `owner_grant_refused{reason}`. One client (the attested peer, all its owner
ids together) holds at most 64 of the export's 1,024 grants
(`server::CLIENT_GRANTS`, Verus), so that no sandbox takes them all from the
others; past that it is refused as `client_share` and carries on with plain NFS.
A client under its share is never refused for it: once others give back or end
their grants it is lent again. The room kept for one client's grants is at most
half of what is free (`room::offer`, which alone decides room), so on a short
volume the others are still offered theirs; this too is `client_share`. A grant says how many opens it may hold at
once, a place coming back at each close, and how many locks, blocks and inodes
it is good for; a call that needs more goes through the server. A holder does
not ask for a folder that overlaps one it holds, nor for one under which a call
of its own is at the server. One ask is out at a time, none while a grant is on
its way back, and one waiting that a grant has since covered is dropped. It counts what it gave back by cause
(`giveback_total{cause}`). After a grant given back for a call of its own it
asks for nothing for 5 s, so a program that keeps making such calls works as
plain NFS instead of being lent and taken back without end. A holder sends its whole written log without waiting; the server says
to run only the next position. One flush is out for an owner at a time.

**When an owner's grants end.** When it releases one; when the sandbox is gone;
when it is over and what ran is durable; when a change or a flush of it failed;
once State's lease has run out, only if somebody else is in the way; or when it
lives but has kept what somebody waits for too long. After
a server restart an owner that has not said HELLO by the end of grace is
lapsed, not ended. A grant made to a lapsed owner makes it live again. The row
of an owner's log outlives its grants, so a late message still meets the boot
and position it belongs to; it goes when the owner is over. A server that has
no row says so, and the holder gives up what it had.
**A restart that lends no more** (the export now squashes ids or forces one)
keeps the saved grants and asks each back (`server::reload`): a holder answers
alone until it hears so, and nobody else is served under its grant until it is
back or its lease is over. Nothing new is lent. What the holder changed under
the grant is applied with the ids it named.

Nothing is lent while State still waits for a reclaim, whether or not the
ownership table knows of the restart: a server with no table of its own would
otherwise lend over an open or lock not yet given back.

**A saved table is always read back.** The table holds at most 1,024 grants,
2^20 folders in their chains together and 4,096 logs (a grant past either of
the last two is refused and the folder stays plain NFS; Verus), and
`store::LARGEST`, the most that is read, is computed from the three. A
connection is one owner's: HELLO under a new id drops the earlier one, which is
then among the silent. A call is asked about its connection when it arrives,
and one that names objects by id, looks at them or gives a grant back (APPLY,
ADOPT, FIND, RELEASE) again once it has its owner's log: a call of a replaced connection never gets the log
after a call of the new one, which starts with HELLO, so none runs late and
finds its id past the window. Sleeps are not saved, and at most 8 of one sandbox are
remembered: an owner with no log yet is remembered too, since its GRANT may be
on the way.

**Nothing is lent on under a running change.** No grant is taken out of the
table while a change of its owner runs, whichever grant the change is under
(Verus): RELEASE is told to wait. RELEASE also takes the log, so the check and
the give-back are one step, and FIND reads what is lent only once it has it.

**A server whose table is destroyed** keeps every synced file. What a holder
answered alone and had not synced is lost: no holder can know of it before the
server answers again, and the program hears it at its next fsync. HELLO goes
before any change, so nothing of it lands on what others did since. A holder
refuses a grant number up to the last it saw, so a table that is not there
starts its numbers from the clock, past any a lost one gave.

**An owner that does not give back.** Once somebody is told to wait for a
recalled grant, its owner has one lease to make progress: a change of its log
that ran, a page of ADOPT that handed over something new, or an answered FIND.
Progress starts the lease again, for at most five leases in all. RENEW,
SEQUENCE, a change sent again and a repeated page are not progress. No clock is
paused: the server has no line a holder waits in, so every wait it has is for a
reply to its own call.

An overdue owner lives and may still answer alone, so it is not ended at once:
the answers that move its own clock, GRANT and RENEW, are refused (no other
reply does), its changes and adoptions are answered that the grant is gone, and
one lease later, when whatever it was last told has run out, it is ended as a
lapsed owner in the way is. There is no way back: progress after it is overdue
does not count. Nor does it give anything back early: names it lent may still
be in use, and it has forgotten what it was told is gone, so RELEASE is told to
wait. What was applied stays. So whoever keeps asking goes on within
two leases of an owner that gets nowhere, and within six of any, after a
restart too. The owner's own plain request is one that waits (a rename above
what it holds, or a write that needs the room kept for it): a holder that never
answers that recall is ended the same way, and the request then goes on.

The time is kept only while somebody keeps asking (a gap of a lease starts it
again), not during grace, and not on disk, so a restart starts it again. A
sleeping sandbox is not exempt: one that is frozen lapses first. A slow holder
that needs more than five leases (450 s: 200 MB at under 0.45 MB/s) is cut while
somebody waits. Each owner found overdue is logged with its folder and counted
as `owners_overdue`.

A holder that hears of a failure is lost. It answers alone for two thirds of a
lease from the time it sent the request that renewed it. A guest that boots
again keeps its id and part of its log; the new boot's grants are recalled, and
a grant with unsent changes under it is not given back until they are sent.
A second mount in the same boot holds no more than a new boot does, and takes
the next boot number too: the server makes what it applied durable before it
takes a higher number, so what it says it has is on disk.

A RENEW's answer is taken in order: what is gone, then what is wanted back, and
the lease runs longer only if nothing was gone. A call refused because the
server does not know who sent it (STALE_CLIENTID; STALE is for a grant that is
gone), and a mount with a new NFS session, each end the link's connection, and
HELLO is said again on the next.

**Changes that are not entries.** A rename or link that reaches outside a grant
is a crossing: the holder first gives back its own grants over both ends, holds
local calls on those names, and sends it after its log. A grant is given back once its opens and locks are adopted, nothing
under it is unsaved, no running crossing is under it, and 500 ms have passed
since a name or attribute it answers for was last lent to the guest kernel (or
since the grant was taken). Nothing is lent under a grant going back, so an
idle holder gives back at once. The time is not kept: a successor takes it that
everything was lent as it started. A give-back is owed only then, so the sender is never
given one the kernel refuses; the crossing that ends, the lock that is let go
and a call that itself took a grant back each wake it.

The server sends neither RECALL nor PROCEED to a connection whose socket is
full: each would hold a buffer, and recalls go again every second. What was not
sent goes with a later step, at the latest the next second's.

A put-off call waits 10 ms, twice as long after each answer, up to 1 s, or
until the server's PROCEED, which makes every put-off call of the mount at
once, one whose answer the PROCEED overtook included. So a mount that wants a
lent folder waits one round trip, and up to 500 ms more if its holder has just
lent a name in it.

**A crossing is named by the program's request number.** A request asked again
finds its record, goes to the server with the same number and gets the answer
the server saved; it is not decided anew. The record ends when the request is
answered, however, or is put off with nothing of it running. A new process ends
the records of requests the FUSE memory no longer holds and keeps the others
(`Event::Unanswered`); a new guest boot drops them all. One still waiting for
changes the server does not hold when they are lost never goes: EIO.

**A new boot's programs wait for the last boot's log.** No call about a name or
node is answered, here or by the server, until the server holds durably all that
the disk kept: a file made before the boot would be missing and then appear. The
holder keeps where that log ends (`Holder::carried`) and `holder::call` says
wait (Verus), as for a server not yet heard from; the wait asks for the sync. It
is over by the server's word, a signal or a loss. The link sends from the log and
asks no program's call, so it does not wait on itself.

**The holder's record is made whole.** A new mount takes up the ring before it
keeps the record, which is one write: a death before it leaves no record, and the
next worker takes the ring up again.

**What a mount says of a lent folder.** A name that is not among a folder's
names is absent only while all of them are known. A file the guest kernel's
FORGET drops keeps its node and name while its folder is lent and listed: they go
when more than 8,192 forgotten nodes are kept, or when the node table
(2^20 nodes) is full, and the folder is then not listed. A call that looks for a name lost so is made again, after
the folder is listed again. A listing is READDIR with each entry's filehandle and
attributes, with LOOKUP only for an entry that comes without them; one caller
lists a folder at a time, other folders beside it. A folder removed or renamed
over while a program holds it has no link: its getattr is answered from the tree,
for it has no name to be lent by and the server no longer has it. The guest kernel is trusted with a name or an attribute only if, at the
reply, the grant over the node is still held, the node was taken under it, and
the holder has recorded the lend under every grant over a name of the node
(none of them going back).

**A name learnt under an earlier grant claims nothing.** While a folder was
not lent, others may have moved a file this mount has open out of it, and a
program goes on using the open without looking the name up. So before a node
is answered for under a grant it was not taken under, every folder from the
lent one down to it is listed again (`Mount::vouch`); a node the listings do
not name goes to the server. That also goes for one whose folder is only in its
record: a worker killed takes its names with it and leaves the records, so a
successor's listing has no name to drop (`parents::vouched`). Claimed by the
old name, its change would be refused (`Reach::Refuse`) and end the log, and
every open under the folder would answer EIO.

**Nothing holds a lent folder while it waits for the server to be ready.** A
request the server puts off ends its crossing and is made again as a new one,
decided again: what it waits for may be a folder lent to the holder itself,
asked for before the crossing and given after it. A request of which a call has
already run cannot be made again (LINK's LOOKUP, the CLOSE of a file made by
name): its crossing is kept but names nothing (`Event::Ran`), so the folder can
go back while it waits where it is, and a successor process still sends it
to the server. A request the server may
still be running keeps its crossing until its answer is known. However long it
takes, a put-off call is not given up, as by a hard mount; a signal ends one
that did not run.

**The guest's disk is full** (blocks, inodes or quota). Each change is one
entry of the holder's log, and one place writes it: when there is no room the
entry is not made, every grant is given back, and the call waits until the
server has the log and then goes to it. No program is told: ENOSPC is the
volume's to say. No grant is asked for while the log cannot take the longest
entry, so the mount works as plain NFS until there is room. What the log holds
stays and is sent. The owner id and boot number are written over themselves; a
process that finds no block for them starts anyway, and the mount is plain NFS:
it says no HELLO and borrows nothing until both are on disk (tried every second,
said and counted as `boot_unrecorded_total`). A number the server heard is thus
never taken again by a later mount. What an earlier boot logged waits too.
The two names of a log, its owner and boot files, are synced with their folder
when a process takes the log up (never per call): under another owner or an older
boot number the server would refuse what the log still has to send. An emptied
owner file is read back from the log.

**An id set aside is remembered until the server has its grants back.** It is
written beside the new id in the owner file, in one write. A successor of the
process says HELLO under it first, learns its grants from the answer and releases
them: the NFS client that carries the id lives on, so nothing else ends them
until whoever waits has sat out a lease.

A lock on an owned file is the holder's alone: nobody else can hold one that
conflicts, because their open recalls the grant first. Adoption hands the
opens and locks to the server before the grant goes.

**A file opened at the server and locked while it is lent.** Its lock is the
holder's too ([`lock_through`](crates/kernels/src/ownership/mod.rs)). The holder
lists it under the open the server has; the open stays where it is, and the lock
goes to the server with its grant. The guest kernel drops the file's pages once
a grant, before the first such lock. While the server holds a lock of the file
for this mount (taken before the grant), a lock that only lets go goes to the
server and the grant stays; any other gives the grant back. So does a lock call
through an open the server does not have, if the server holds a lock of the
same program's: no program's locks of one file are both the holder's and the
server's. A call about such an open that the
server is to answer has the grant given back first, and so does a rename, unlink
or link of its file. A restarted server is given the open back without the
holder's locks. A copy of the machine takes the open as lost, as it does any
open with a lock the server does not have.

So that a grant does not meet a lock already at the server, a program's first
lock of a file opened at the server waits while its folder is asked for,
holding nothing, and no longer than 1 s after the asking. A grant that is
answered later, or asked while the program holds a lock, is given back at the
program's next lock that takes one, and the folder may be asked for again.

A call through an open of the server's that reaches outside the grant (a change
of a file the holder cannot vouch for) gives the grant back; no folder above
that file is then asked for while the open lives.
When a folder that may be asked for is due is
[`asks`](crates/kernels/src/ownership/asks.rs): once in five seconds unless a
grant has been given back since, and none for five seconds after one given back
for the holder's own call. The client and the model's fair runs both call it.
The client queues a due folder until it can be sent, and puts it to the same
pause again then: one queued before such a give-back is dropped.

**Which folder a grant is of.** GRANT is asked with a folder's handle, and the
answer names the lent folder, that one or one above it, by the fileids from the
export root. The file system gives a fileid to a new object once the old one is
gone, while a client may still know the old one, so a fileid names nothing
alone: the client takes its own chain of the handle it asked with and requires
every fileid down to the lent folder to agree. A grant of no folder it knows is
given back at once, as one recalled that is not held.

A removed folder is lent to nobody
([`parents::folder`](crates/kernels/src/ownership/parents.rs)). While the server
has one open, its handle still resolves and `..` still leads to where it was. A
grant over it would cover nothing: no listing finds it, so it cannot be given
back by name, and whoever still asks for the folder by its handle would wait for
that grant until the owner ends.

**The small kernels.** [`redo`](crates/kernels/src/ownership/redo.rs): where a
batch of name entries ends, and where a holder's repeat stands after a restart
and what it does with each;
the mark, which only moves forward, but for the one cut after a restart (below);
what is left of keeping an open file whose
last name goes; what to do with an id that has no place.
[`valid`](crates/kernels/src/ownership/valid.rs): how much of the server's copy
of a file with unsent changes still counts, computed from the log.
[`parents`](crates/kernels/src/ownership/parents.rs): a file's folder is
remembered only while it has one name; otherwise every grant that may hold it
is taken back. It also says where a request still running counts as being after
a change of names.
Where an owner may change a file is a second memory, per owner and grant: the
folders its log made, moved or linked it in, or its own LOOKUP found it in. A
file with two names is written there and nowhere else. The newest two are kept.

When the server knows no folder for a file it runs nothing and answers
`Unplaced`; the holder looks the file up
([`host.rs`](crates/client/src/mount/own/host.rs)): by the names it knows and
those later entries take, then by reading every folder it knows the file to be
in. It does not ask for a listing of its own, which goes with a grant and with
any node dropped from it. A file in none of them is asked for by its handle: one
that still has a name is looked for in every folder, those lent to the holder
first. After a restart of the machine only the log is left, which names the file
by its handle and says no folder, and the holder knows no lent folder: it is
found by that walk alone. No answer from the server, an answer of `Unplaced`
again after it was found, or a walk that did not find it (it may have been moved
past the walk) waits and looks again. Only a file with no name left is given up:
something removed it past the log, or the log's own earlier changes did and
nothing keeps it. Its
change is sent as a change of nothing, so the rest of the log runs, and only
that file is lost: its open files answer `EIO` at the next write, `fsync` or
`close`, as after a lapsed lease. A write or `setattr` of a file that is gone is
answered `Unplaced` by the server, not refused.

**A loss takes only what it touched**, as Linux's NFS client reports a failed
write on its own file. Of the opens made before it, those fail whose file, or
folder, had a change the server does not hold, and those holding a lock the
server does not have (answered here, or not yet adopted). Every other goes on;
one answered here is given to the server at its next use, as after any grant
that went. A `fsync` waiting when the loss came fails only for such a file or
folder. Where it cannot be known, everything open is taken: the server is short
of what it had made durable, or a change in the log cannot be read. Also lost:
a file made here whose handle was never heard, and every earlier open when the
process died between the loss and sparing them.

**A lost change of a closed file is told later, once** (Linux's rule for a
failed write back). Each file with a change the server does not hold when it is
lost, whichever way, is marked in its node record. The next `fsync` of the
file, through any open, or the next `close` of one that may write, answers `EIO`
once, also one opened after the loss; a `close` or `fsync` that fails on an open
the loss took counts as that. A reader's `close` does not take it. A folder
whose names a lost change made, moved or removed is marked too, and its `fsync`
answers `EIO` once; so is the folder of a file the server never named, which
there may be nothing to open again. After a loss, an `fsync` asked from then on
fails only by these marks.
The record of a marked file or folder is kept though the
guest kernel forgets it, until the error is told, so a later lookup of the same
object hears it. Marks nobody asks for stay, and a full table of records fails
a call with `ENFILE`.

The wiring must provide: the volume sync a `Flush` asks for; every request of a
non-holder through the server; a mark per owner, written after each batch of
name entries, on a file system that keeps metadata operations in order; the
folders above every file handle; the free room of the volume at each GRANT; a
HELLO that closes its owner's older connections, and replies of a closed
connection dropped; and an owner identity drawn at random.

**What a sync writes.** The server holds the files an owner wrote since the
last sync ([`touched`](crates/glidenfs/src/owner/touched.rs)). A flush starts
the write-out of all of them (`sync_file_range`), waits for all, then replaces
the owner's mark and syncs it: nothing else on the volume is written out, so a
plain client's unwritten data does not delay an owner. This rests on ext4 with
`data=ordered`: the mark's commit carries every earlier name, mode and size,
and its cache flush the data written before it. A store in another journal mode
is refused at start, and folders are lent only on ext4. A file is forgotten
once the mark covering its last write is on disk; past 64 held files, those are
written out early and the next mark covers them. A failed write-out or mark
ends the owner.

The mark holds how far changes have run and, apart from it, how far they are
saved. Only the flush moves the second, with the write of the mark on disk
before the owner is answered; the mark written before a batch of names moves the
first alone, since the data before it may not be written out. A sync therefore
writes no ownership table, and after a restart a log is saved as far as the
larger of the table and the mark say, except after a failed flush, where the
table's word stands.

The mark also lists the room of each of the owner's grants ("The room of a
grant") as a restarted server is to keep it: what is left of it, and what every
change past `saved` took of it, since the holder sends each of those again and
each is then taken from it. The kernel keeps two figures for each grant that a
change took from (`Server::taken`): what was taken up to the position of the
last flush asked for, and past it. A change leaves its grant's room and joins
the second in the same step that counts it as run (`room::charged`); asking for
a flush moves the second into the first (`room::cut_flush`); and a finished
flush forgets the first (`room::saved`). A holder that never asks for a SYNC
therefore grows nothing: there is a row a grant at most. A log saved short of
the last flush asked for is given both figures, which may keep more than is
needed and never less. The flush writes the list with `saved`
(`room::listing`) and, where SYNC then tops a grant up, once more in place of a
table write; the other writes of the mark keep the list as it is. The table
says the same of each grant, against how far the table says its log is saved.
The mark has one fixed length, set when its file is made, so no later write
needs a block: 936 bytes, which fits one block of 1 KiB, as a volume under
512 MiB is made with.

| what | on disk when | a restart takes |
|---|---|---|
| grants, logs, grant numbers | the step that changes them, in the table | the table |
| how far a log ran (`position`) | before each batch of name entries, in the mark | the mark |
| how far it is saved (`saved`) | before SYNC is answered, in the mark | the larger of mark and table |
| room of a grant at `saved` | before SYNC is answered, in the mark | the mark; the table for a grant the mark does not list |

So a restarted server keeps what the mark listed (`room::rooms_reloaded`,
Verus), which is never less than what it kept before plus what it will take
again (Verus: a change that runs never lowers what a restart is given until it
is saved, and a save loses nothing of it). A holder that wrote alone while the
server was down, or before it heard of the restart, is therefore covered, on a
full volume too, and after a power cut, where what is sent again takes disk
again. Until those changes have run, the server keeps more than is needed by
what they took, where their blocks were already written out; plain writers of a
full volume wait that long. The holder keeps the room it was told through the
restart. A server says it restarted to every HELLO of an owner whose log it
read from its disk (`Reply::Greeted`, Verus).

A SYNC whose write of the room into the mark fails is reported, answered with
the error, and what it took from the table (other owners' flushes among it) is
still run.
The table and the marks have one version number; a volume with another is
refused at start.

**After a crash.** A guest that crashed may have lost the end of its log, which
is never flushed, so the mark of a restarted server can speak of changes nobody
has, at positions new work will take. HELLO says where the holder's log ends,
and before anything is repeated the stored mark is taken back to that, never
past what is saved, and synced (`redo::cut`). A new boot is greeted only once
all the server applied is durable, so the holder takes that position as it is
and waits for no handle of a create at or before it (`holder::waits`). Nor does
it wait for one the server answers as taken without giving
(`holder::never_named`): the object has gone, and no later answer would have it.
A HELLO or GRANT that answers short of what the holder already had as durable
means the server's disk or table went back, and is a loss
(`holder::rolled_back`). Of the logs set aside after losses only the latest is
kept.

**Who may be lent a folder.** Under a grant no permission is asked, so the
server lends only where plain NFS already takes the client's ids as claimed:
an export with neither root squash nor a forced identity
([`identity::lends`](crates/kernels/src/identity.rs)). On any other, GRANT
refuses and the client stays a plain one. An export restarted under such a
policy ends every grant it had saved before it serves: the holders lose what
they had not sent.

**What lending costs the others.** While any owner is connected, a plain
request is placed: its object's chain of folders is kept
([`parents.rs`](crates/glidenfs/src/owner/parents.rs)) and all of it is dropped
when anything is renamed, linked or removed. A request that is still running is
another matter: a chain it read before the change may now be wrong
([`parents::running_at`](crates/kernels/src/ownership/parents.rs), Verus). Only
a change that may move a folder makes every such chain count as anywhere, so
that nothing is lent: a RENAME of a folder, by a plain request or a holder's
log. Any other change of a name unplaces only the chains that end in that file,
and not those of the RENAME or REMOVE that changes it: what it has its hands on
stays in the folders it claims. Whether a RENAME moved a folder is told again
once it has run, while State reserves both names, since another request may have
changed what a name shows after it was looked at. Only a folder has
anything below it, so removing or renaming another object takes no lent folder
with it: it is claimed as touched, not moved. A name may show something else
between being read and being claimed, so a remove or rename that finds one was
taken meanwhile reads its names again, and while it runs nothing below the
folder whose name it takes is lent. A folder put under a name by what takes
none away (a mkdir, an owner's log) may have been lent before the claim was
made, so the names are looked at again once claimed, and the request is placed
again if one shows another folder
([`parents::claim_stands`](crates/kernels/src/ownership/parents.rs)). A folder
moved since a request's chains were read may have carried what it reaches under
a folder lent since, so such a request is placed again, whatever it does
([`parents::read_again`](crates/kernels/src/ownership/parents.rs)). A request
that moves nothing then asks a copy of the grants ([`looks.rs`](crates/glidenfs/src/owner/looks.rs))
whether anything is in the way (`server::clear`, proven to be what a step would
answer) and takes no lock that another such request holds but to note itself as
running. GRANT holds the copy to itself while it decides, so it has either seen
a request or the request sees the grant. One of the client that asks does not bar the
grant (`server::bars`): it would run under the grant just as well, and a client
working in a folder would otherwise refuse itself every time. Which owner a client
is comes from its HELLO and outlives the connection that said it
(`Table::owner_of`): a holder's plain request that reaches the server between a
closed ownership connection and the next HELLO is still its own, and takes
nothing back. Were it a stranger's, the holder would take its own folder from
itself and be refused it for `COOL_MS` after every reconnect. That request may
not have run when the grant arrives. The holder has it as a request at the
server (`crossings`), so it does not ask while one is under the folder, what
depends on it waits, the grant is not given back before it is done, and until
then a listing is the server's and no attribute read is kept
(`holder::changing`). Only a conflict, or an object whose
chain is not kept, goes to the table or to a thread that may wait.

**What comes into a lent folder comes under its grant, so a RENAME or LINK into
one waits for it, the holder's own too.** GRANT is given only over what no
other client has open, locked or delegated, and a plain request could break
that afterwards: another may have the file open or locked at the server. So the
folder an object comes into is asked as such (`Access { arrives }`), and every
grant over it is in the way, the asker's own included (`server::in_the_way`);
such a request never goes by the copy. A holder gives back its grants over both
ends before it sends one, so its own is found there only when it was given
meanwhile, or when its RELEASE has not arrived yet (it goes on another
connection). The request is then told to wait, the grant is recalled and the
folder is not lent for `OWN_COOL_MS`, as long as the holder asks for nothing
after such a call anyway. A file a holder makes is nobody else's yet,
and a change in its log does not leave the grant.

**A file with no known folder** has several names (hard links: a pnpm store,
`cp -al`, `git clone --local`) or a folder no longer remembered (more than
262,144 files, `parents::FILES`). A plain request on one, a GETATTR included,
takes back the grants whose folder may hold it
([`parents::places`](crates/kernels/src/ownership/parents.rs), Verus:
`no_owner_left`), told by an index of the inodes under each lent folder
([`index.rs`](crates/glidenfs/src/owner/index.rs)). A grant without a complete
index is taken back as if the file were in it.

* **When.** No walk until the volume is first asked about such a file; that
  request is as without indexes. After it, a grant's folder is walked once, the
  first 16,384 names before GRANT is answered and as many each second after.
  Until a walk ends the grant is taken back, so a large folder under steady
  traffic on such files may never be indexed.
* **Cost.** A walk reads each folder's names (`getdents`); only a folder is
  looked up and opened, no other file.
* **Memory.** At most 229,376 inodes a grant (2,359,312 bytes) and 1,835,008
  over all grants of an export (8 full indexes, 18,874,496 bytes of full
  tables), of which one sandbox has at most half
  ([`parents::index_room`](crates/kernels/src/ownership/parents.rs), Verus),
  whatever the number of grants. Past any of them the grant has no index for as
  long as it is lent, is taken back as if the file were in it, and
  `index_refused` counts it. Small folders cost little, so a sandbox holding
  many does not use up the others' share; two sandboxes can use up all of it.
* **Upkeep.** The holder's log adds what it makes, links, moves and keeps, and
  removes a last name taken. A plain request of the holder's that gives a name
  in a folder under a grant (in any folder, if the folder cannot be placed), or
  a folder its log moves during the walk, gives that index up for good.
* **Changes beside a walk.** A rename or link is counted from before it reaches
  the disk until it is in the index, and a walk does not end while one is
  (`index::walk`): a complete index never lacks a name the disk has.
* **Order.** An index rules a grant out only once its walk has ended, so the
  holder's first reach of a file cannot overlap a plain request admitted
  without recall: a file the index lacks is not under the folder.
* **Checked.** What an index answers is [`parents::answer`](crates/kernels/src/ownership/parents.rs)
  (Verus), and the model takes every answer it can give with the folder's files
  listed. That a walk does not end beside a change is modelled
  ([`index_model.rs`](crates/kernels/tests/index_model.rs)). That a complete
  index does list them is otherwise tested, not proven:
  walk steps with the log applied between a step's read and its end.
* **What stays.** While such a request runs, no new folder is lent. Each asks
  the table, not the copy of the grants, while another owner holds one.

**What an APPLY looks up.** An object found to lie under the folder lent is kept
for its owner ([`kept.rs`](crates/glidenfs/src/owner/kept.rs)), at most 64,
until a name in the folder moves or goes or the grant ends.

**The server's side of giving back** ([`owner`](crates/glidenfs/src/owner/mod.rs)).

* ADOPT makes each open and lock in the owner's name, as OPEN and LOCK would.
  For a file under the grant the holder's yes stands: no permission is asked
  again. Outside the grant, and for a
  file the server cannot place, the user's own permission is asked, and no
  other owner may hold a grant it may lie under, as the indexes tell. Without
  them every other grant was in the way, and two holders that gave back a hard
  link each waited for one another until both were ended and their locks lost.
  A folder too large to index (`index_refused`) is still in the way, so of
  give-backs that wait here at once the one lent first goes past the others
  ([`passes`](crates/kernels/src/ownership/parents.rs), Verus: one of any that
  wait can go). Nothing changes under them meanwhile: a holder answers nothing
  under a grant it is giving back. A holder with several to give back asks for
  each in turn. A page asked again changes nothing. A wait that does not go
  through ADOPT cannot go past: a reclaim of a file whose folder is not known
  waits for another's grant like any plain request, and after a server restart
  no file's folder is known. So before a file is reclaimed the client looks it
  up by a name, which makes the server remember its folder; without that, two
  holders whose folders are too large to index would wait for each other until
  their grants ended. A file with more names than one, one with no name left and
  one the mount knows no name of are not placed this way, and can still wait so.
  While the server waits for reclaims, a page is taken at once
  ([`grace::Request::Held`](crates/kernels/src/grace.rs), Verus): nothing is
  lent in that time, so the grant stood before the restart and has kept every
  other client out. It is not new state, and a file the server cannot place is
  opened with the user's permission without waiting for other grants
  (`adopts`). Were either to wait, a reclaim that waits for this grant and this
  page would wait for each other until grace ran out.
  The holder then looks each file it handed over up by name, on a thread
  nothing waits for: a listing does not tell the server which folder a file is
  in, and beside an open file it cannot place it lends nobody anything.
* RENEW keeps the owner known and names the grants wanted back and the gone.
  It takes one step of the table for the whole list, and none where no number
  in it is live.
* The server keeps `id -> object` for a create only while what it has applied
  is within `WINDOW` = 256 log positions past it, and drops it by position as
  entries run ([`window`](crates/kernels/src/ownership/window.rs), Verus). The
  holder names the object by its handle once it has read the create's reply
  (from the server instance that answers now) or the create is durable, by its
  id only at a position within the window, and otherwise waits for the reply.
  So a call that can still run never finds its id gone, and no message says
  what may be forgotten. The wait is for one reply of its own. ADOPT names what
  was made by handle; the files kept deleted stay by id.
* The most the ids of all logs can take is `MAX_LOGS` (4,096) x `WINDOW` x
  96 bytes (asserted in
  [`applied.rs`](crates/glidenfs/src/owner/applied.rs)). No budget is shared between logs, and no CREATE is refused for
  another's.

  | `WINDOW` | most memory for ids |
  |---|---|
  | 256 | 96 MiB |
  | 1,024 | 384 MiB |
  | 4,096 | 1,536 MiB |

**Recovery after a server restart keeps nothing on the server.** Every owner
recovers at once; none waits for another.

* HELLO answers the server's instance (random, not stored; a new one means
  handles of creates not yet durable are forgotten) and, for a log read from
  disk, the position of its saved mark, cut at the first HELLO as
  `redo::cut` says.
* The holder asks for the handles it lacks with FIND: at most 1,024 objects a
  page, each with the places it may be found under the lent folders. It is
  looked up only inside folders lent to the caller, and a handle the holder had
  is taken only for a file or folder the log marked as its own. A file a
  looked-at name shows is remembered there; nothing else is kept after the
  reply.
* The holder works out its repeat from that mark and its own log
  (`redo::repeat`, then `redo::step` for each entry it sends) and each APPLY
  says what to do with it: run it, skip it, look first, or run it if its object
  is still there. A skipped change's room is counted as if it ran. The hints are
  the client's, and act only inside its own lent folder: coverage, permission and
  room are checked as for any APPLY, so a false one loses or repeats only that
  holder's own changes. A change
  found done still counts in the batch since the mark (`redo::batches`), or a
  second restart would make a later one again.
* The ownership model's restart runs that step at the holder and then the
  server's apply, with a successor process and a second restart part way
  through.
* A call from a client that has said no HELLO on the connection is refused
  STALE_CLIENTID.
* META lists a lent folder in pages, a folder before what is in it.
* RELEASE answers the lent folder's change attribute. A folder no longer where
  it was lent has none told and is logged; the grant is given back all the same.
  RELEASE of a grant already gone is answered as done, and never STALE.
* A file removed while open keeps a hidden name. ADOPT makes it an ordinary
  open; the name goes once its owner holds no grant and nobody has the file
  open (looked at once a second after a grant ends, and after a restart;
  the decision is `ownership::forgets`, and what is open is asked only with
  the owner's log held and no grant seen, so an ADOPT cannot slip between).
* An owner whose client has lapsed is ended after a day of silence, and the
  longest silent past 128 of them
  ([`expiry`](crates/kernels/src/ownership/expiry.rs), Verus).
* The room kept for a grant ([`room`](crates/kernels/src/ownership/room.rs),
  Verus) is taken off the free space and inodes that other clients read.

**The room of a grant.** What a holder answers alone must still find disk when
it arrives, or its log could never run. So a grant is given room, in blocks and
inodes of the file system: a share (the cap of data, and the cap of entries at
what the dearest takes: 434 MiB and 20,000 inodes), or half of what is free and
not kept for another grant where that is less, or none where the half is below
4 MiB. Every grant has its own,
a second one of the same owner too. No plain request may take it, the holder's
own included: only a change of the log does, and then that much less is kept.
Holder and server count a change with one function (`room::takes`): the blocks
a write touches and its extent tree, a new name's growth of its folder, a new
folder's block. A GRANT and every plain request leave two blocks and two
inodes over (`room::OWN`) for what the server makes beside a grant: the folder
of hidden names and an owner's mark file.

**A change past the room is not run.** A holder is not trusted to keep to what
it was told: one that does not would fill disk kept for other grants. APPLY
tells the kernel what the change takes, and one that takes more than its grant
has left is answered NOSPC, ends the owner like any change that cannot run, and
is counted (`owner_apply_over_room`; `Reply::NoRoom`, `room::fits_room`). A
holder that keeps to its room is never refused: what it may still spend and
what its changes not yet run take are together no more than the server has
left (`room::a_covered_change_fits`, Verus; the model runs the same check and
fails if a holder is refused).

**Room comes back with each SYNC.** What a change took is gone from the grant's
room once it ran, on both sides. Before SYNC is answered, the server sets aside
room again for each grant with less than half a share left
(`room::topped`, Verus: up to the share, within the same halves as a GRANT,
nothing for a grant wanted back), writes the owner's mark, and only then says
what it keeps for every grant of the owner and how far the log had run when it counted.
The holder takes that, less what it logged past that point
(`Event::Roomed`, Verus), and never invents room. A change the grant has no
room for while changes are unsent waits for them; only when the server has all
and there is still no room, as on a short volume, does the grant go back and
the change go to the server like any plain request. Overwriting a block takes
room like writing it first: neither side tracks which blocks are allocated,
and the next SYNC returns it. A grant that went back under a program that
holds locks through an open the server then has is not borrowed again while
that open lives.

**A short volume.** A plain request that the volume holds, but not beside what
is kept, waits (NFS4ERR_DELAY) while every grant is asked back, all at once;
it gets NOSPC only when the volume has no room for it whatever is given back
(`room::plain`, Verus). The holder's own plain requests are no different: it
has given back every grant over what it asks for before it asks, so none of
its grants waits for the request, and it can give back the rest. The server
asks by the access of a folder that is not known (`Event::Access`), so that the
same rules end a holder that does not answer: the wait is the longest of one
hand-over among the holders, not their sum. A holder that answers takes a
round trip and the sending of its unsent log; one that has lapsed ends at
once; one that renews and does nothing is ended within two leases (the holder
that asks is not ended for its own request: only its own calls wait on it); one that
keeps moving, within six ("When an owner's grants end"). Nothing is lent again
at once: the whole volume counts as contended for 30 s after the last such
request asked, and no grant is made while it is remembered as waiting, up to a
lease after. After that a grant takes at most half of what is free, so only a
writer that needs more than the other half asks for it back again, and each
time it goes on. A holder loses nothing by being asked: its log runs from the
room kept for it before the grant ends. Each retry of a waiting request takes
one step of the table for each grant, up to 1,025, each of which walks the
grants and logs, under the table's lock.

What the function
says of ext4 is assumed, not proven. Only a writer on the server's own disk,
past glidenfs, can then leave a logged change no room: it is tried again, and
if somebody waits for the folder the owner becomes overdue, which the server's
line gives as the reason.

In a Firecracker guest the holder's generation is `vm_generation_counter` in
the VMClock page (`/dev/vmclock0`, mapped read-only). On the 6.1.167 guest
kernel it rose in both of two restores of one snapshot taken between a check
and its answer, so the check is the last step before every local answer. A
pause without a snapshot leaves it unchanged, and every monotonic clock counts
the paused time, so the lease covers that case; across a snapshot no clock
counts the time stopped. Sibling copies read the same counter, and a copy runs
before its address is changed, so a changed counter stops every local answer
and every send until the platform says which this is. The one that slept keeps
what it has and renews before it answers alone; a copy takes a new id.

The word is not taken over what the server shows. A HELLO answered with more
applied than the log holds, while it still lists a grant the holder has, means
another machine has used the id since: the original ran on past the snapshot.
The link does then what `woke(true)` does
([`outrun`](crates/kernels/src/ownership/holder/keep.rs), Verus). Nothing is
logged between the word and that answer, for nothing is answered alone until a
renewal. Taken for the one that slept it would number its changes over the
original's, which the server answers as already run, and fsync would say yes. A
holder that rebooted holds no grant, and one whose grants are all gone hears
that and takes up the server's position with its next grant: neither is asked.

Two machines that run at once never reach the server from one address, and a
copy has its own before it is told what it is. The server knows an id by the
address it is used from, and nothing else keeps two of one id apart: two told
they are the one that slept, at one address, close each other's connection and
number over each other. The host or platform that gives out addresses owes
this, as it owes that they are not spoofed.

What a copy has under the original's id it never says again. Before the word
reaches the holder, the identity record of the log's folder
([`disown`](crates/client/src/ring/disk.rs)) names the id as given up for
itself, dropping one given up earlier: no HELLO is said with either, and no new
id notes them as owed their grants. A client restarted before the copy has an id
of its own reads the mark and takes itself for a copy again before it dials.
Otherwise it would give the original's folders back, closing the original's
connection as it did. A copy that replaces a dead original does not return the
dead one's grants early; they end with its lease.

The counter is loaded again inside the holder's lock before each local answer,
and compared before each record is written to the server. The platform speaks
through [`Platform`](crates/client/src/platform.rs), which the process holding
the mount takes before it supervises: `prepare_sleep(patience)` and
`woke(copy)` write a word into a page of the memory file, on which a thread
sleeps (a futex), one for up to 127 mounts. A word a dead process had not finished is its
successor's, and a sleep stands, in every process and link, until `woke`.
"The one that slept" is said about one restore. A machine copied before it took
the word finds it still in the page, so `woke` writes the counter's value beside
the word, and `woke(false)` of any other value is no word: it returns an error,
and the rules above apply, the 5 seconds with them
([`word_stands`](crates/kernels/src/ownership/holder/life.rs), Verus). "A copy"
counts whenever it is read. The process holding the mount and its workers share
the page across an upgrade. A worker older than the value does not look at it. A
holder older than it writes none, which the worker can tell from an earlier
one's, and the worker takes that word as it did before: until both are new, a
copy can still inherit it. A
mount says it may sleep only when the server counts nothing as lent to it and no
GRANT of its own is out: one answered beside the SLEEP is given back first. The
server lends a sleeper nothing until WOKE, or a HELLO from a later boot number
than the one it slept in: a sandbox booted or mounted again says no WOKE. A
changed counter with no word for 5 s is a copy, also while the mount waits for
its next owner id and has no link. The guest kernel is told to
forget every node when the link first sees the counter moved, and again when
the holder is told, so what it cached before the stop goes. The one who mounts says which machine this is
(`mount::Snapshots`): `Told(/dev/vmclock0)`, or `Never` for one that is never
snapshotted. A mount that is `Told` and cannot read the page says so in one
line and borrows no folder.

A copy also starts with the original's NFS session and client name, so while the
word is out every new NFS call waits (at most 10 s), and a copy takes a random
client name, kept in the ring's folder, and a new session before its next call.
A call out when the snapshot was taken is never sent on the original's session
again, so it cannot be answered from that session's reply cache: one that may be
made twice is made anew on the copy's session, and any other fails to its caller
and is counted (`abandoned_total`).

The NFS client's counts ([`Counts`](crates/client/src/nfs/mod.rs)) are read in
its log: the line that tells of one carries its total, `<name>_total=N`.

### What a holder answers that the server could refuse

A change a holder has answered and the server then refuses ends its log, so
every refusal must be stopped before the holder answers. What depends only on
the change and fixed facts of the volume is one function,
[`Change::refused`](crates/wire/src/owner/refused.rs), asked by the holder
before it logs (`mount/own/change.rs`, the one place) and by the server before
it runs (`volume/entry.rs`). It matches every kind of change by name: a new
kind does not compile until it has a row here.

| The server would refuse | Who stops it |
|---|---|
| a user or group id outside the volume's (chown, create) | `Change::refused`; the grant says how many ids there are |
| a new name that is `.`, `..`, has `/` or NUL, is empty or too long, or starts with the server's private prefix | `Change::refused`, the check plain NFS names go through |
| a symlink target too long; a size past the largest file; a size change of what is no file; too many links | the holder (`mount/own/names.rs`, `data.rs`) |
| EEXIST, ENOENT, ENOTDIR, EISDIR, ENOTEMPTY | the holder, from its copy of the folder |
| permission, supplementary groups, who may chown, a chmod of a symlink, a rename into its own subtree | the guest kernel (`default_permissions`); the server applies as itself |
| ids rewritten by root squash or `identity=` | such an export lends nothing (`identity::lends`) |
| no space or quota | the room a grant reserves; a quota shared with other writers can still beat it |

**Deleted files still open** have a hidden name the server keeps, at most
40,000 for one owner (`KEPT_MOST`). A GRANT says how many are free, counted
after the position it gives, and the holder takes off those its log keeps past
that position (`ownership::holder`). Each change that would keep one uses one;
with none left it goes to the server, its grants given back first, as with a
full grant. The server still refuses one past its count.

## Metrics

`glidenfs metrics` and `glidenfs-client metrics` ask over the control socket the
program already has. The text is longer than a message, so the command sends a
memory file with `METRICS` and prints it once answered. The process refuses a
file that is not one, so writing it never waits.

[`metrics.rs`](crates/wire/src/metrics.rs) is the shared part: `metrics!`
declares each metric once, with its name and help, and gives both the struct
counted in and its printing. A label is an enum, so a name, a path or an address
cannot become one. Each program's set is in its own `metrics.rs`.

* A volume's counts are in its `Account` and a mount's in its NFS client, so
  they go when it goes. There is no registry.
* Recording is a relaxed add where a request is answered. Nothing reads it but
  the printing, and no kernel or State knows of it.
* What something else holds (grants, unsent changes, table sizes, calls in
  flight) is read from it when asked, with `try_lock`. What is held is left out
  and named by `unread`.

The names and how to read them are in
[DEPLOYMENT.md](DEPLOYMENT.md#metrics).

## The client's mount

**One process serves every mount of a sandbox, and may die at any instant, so
nothing it alone knows matters.** A change in a lent folder happens when its
entry is whole in the log on disk, and everything else a successor needs is in
a memory file that the service manager keeps. Whatever is only in the process's
memory is rebuilt from those two and from the server.

### One process

There is no parent, supervisor or worker. Of each mount the service manager
keeps three descriptors ([`service.rs`](crates/client/src/service.rs),
`FDSTORE=1`): the device, the memory file (which also holds the mount's own
description) and the mount's root folder. A process started with them
([`mounts.rs`](crates/client/src/mounts.rs)) serves every mount on, whether the
last one was killed or is being replaced by a newer binary. A layout another
version made is refused, loudly. Under systemd: `Restart=on-failure`,
`NotifyAccess=main` and `FileDescriptorStoreMax=` of three for each mount. Any
init that offers the same two words will do. The client says
`READY=1` once it hears commands (`Type=notify`).

**How often the kernel was told of a node** must never be too low in a
successor, or it drops a node the kernel still names. The count is raised before
the reply is written and lowered by FORGET, so a process that dies in between
leaves it too high. It changes at every LOOKUP, so it is not in the node's
record but one 8-byte word beside the node table
([`Counts`](crates/client/src/kept/mod.rs)), which the process maps: raising it
is a store in memory the service manager keeps, with no system call. A node
takes 400 bytes of the memory file, its record and its count.

The count came with version 6 of the records' layout, and nothing of another
version is read. A process does not serve a mount another version laid out,
whether by a take-over or a restart: it logs why, and the mount is to be
unmounted and mounted anew. Stop the old process first (below), which sends
what its logs hold.

**Control socket** ([`control.rs`](crates/client/src/control.rs)):
`glidenfs-client serve SOCKET` is told its mounts over it, one
`SOCK_SEQPACKET` message a command and one an answer, as the server's is
([`unix.rs`](crates/wire/src/unix.rs)). `add`, `remove` and `unmount` (every mount) are idempotent, each
on a thread of its own, so one that waits for its server holds up no other.
`metrics` is answered the same way and waits for none of them
([Metrics](#metrics)).
`prepare-sleep` and `woke` say the platform's word to every mount at once, one
word at a time for the process, and answer with the mounts that did not say
yes. Exit codes: DEPLOYMENT.md, "Snapshot or fork a client machine".

**Upgrade.** Under systemd a restart of the service is the upgrade: the new
binary starts with what is stored. With no store,
`serve SOCKET --take-over` asks the running client for every mount: it sends
each one's three descriptors, the new one says it holds them, the old one says
it serves no more and ends, and the new one serves once the socket to it has
ended. Who serves is decided by the server's own handover kernel
([`handover.rs`](crates/kernels/src/handover.rs)); any failure before the
commit leaves the old one serving. No mount or add is under way meanwhile.

A process killed while its threads wait in `NOTIFY_INVAL_INODE` for pages only
it can answer stays a zombie with its mount until a successor serves it, or the
connection is aborted (`umount -f`, or `abort` in fusectl).

The root folder is for `syncfs` (below). A process killed while it waits for an
answer of its own cannot die, and with the device kept no successor would be
started to answer, so it is opened once, as the mount is made, before anything
is stored: on a clone of the mount that is in no mount table, so no `umount` is
busy, by a thread whose table of descriptors does not hold the device
([`folder.rs`](crates/client/src/fuse/folder.rs)). A mount that leaves the mount
table has its folder closed, the store's copy first, which ends its file system;
what it holds is then sent and given back.

### A stop

**SIGTERM or SIGINT sends what the logs hold before the process ends.** Every
mount at once does what an unmount does up to the goodbye
([`mounts.rs`](crates/client/src/mounts.rs), `Mount::give_all_back`): its log is
sent and synced, the opens and locks answered here are given to the server, and
every grant goes back. Then the process exits 0, the mounts still mounted and
the session still there, for the next process. Without this a client stopped for
longer than the lease (90 s) kept its folders from everyone else for that long,
and then lost what it had not sent. Nothing `fsync` had acknowledged was ever
among that: an `fsync` answers only once the server has the change.

Calls go on being answered while the log is sent, from the server once their
folder has gone back; what arrives after the exit waits in the kernel for the
next process. An `O_APPEND` write is the one call that a successor cannot make
again: once the log is sent no more of them are sent, each waiting for the next
process, and those out are answered before the exit (up to 10 s).

The stop gives up on a server that takes nothing more for 10 s, and after 60 s
whatever the server does (`stopped_unfinished`): what is left is in the log and
the memory file, as at any death. A second signal ends the process at once.

[`deploy/glidenfs-client.service`](deploy/glidenfs-client.service) keeps the
descriptors over a stop (`FileDescriptorStorePreserve=`, systemd 254, for a
unit that is enabled: one nothing refers to is dropped from memory with its
store, as under an older systemd, and the mounts end, their logs sent). At a
shutdown its `ExecStop=` unmounts the process's own mounts first
(`glidenfs-client unmount`), so each says its goodbye while the network is
still there. [`verify/service/client.sh`](verify/service/client.sh) runs the
unit under a real systemd: restarts under a writing program, a stop, and a
shutdown's stop (with `systemctl` made to say so; no machine is shut down).

| Failure | What happens |
|---|---|
| The process is stopped (SIGTERM) | its logs are sent and grants given back first; the next process takes every mount up |
| The process is stopped with the server gone | it ends after 10 s without progress; the logs stay for the next process |
| The process dies, with a store | the next takes every mount up: a program sees a pause, no error |
| The process dies, with no store | every mount ends (`ENOTCONN`); the next mounts again, and sends what the logs hold. What `fsync` acknowledged is at the server or in the log: not lost |
| One mount fails or panics | that mount is aborted, its stored descriptors dropped, and said (`mount_ended_total`); the others go on |
| The server is gone as a mount is added | the add fails and nothing is left mounted |
| The server is gone as a mount is taken up again | what is asked of it gets EIO, tried again every 10 s; the others go on |
| Death while the three are being stored | that mount is let go and said |

### One set of threads

Every mount is served by one event set and one pool of threads
([`pool.rs`](crates/client/src/pool.rs), decisions in
[`client_pool.rs`](crates/kernels/src/client_pool.rs)). A thread waits for any
of: a device with a request, a queued job, a time. A request that blocks keeps
its thread, so whoever takes the last waiting one makes another first; more
than two waiting threads end after 10 s with nothing to do. An idle process
has a handful of threads however many mounts it has.

**One mount cannot starve the others.** A device is read by one thread at a
time and at most 32 of its requests run at once, so a mount whose server is
gone holds that many threads and no more. Everything else a mount does is a
job: its renewals and retries are times on the pool, and its forgetting (4 at
once), listing drops (4), notices (1) and lease (1) each run in a lane of that
size. A job that panics ends its mount alone.

Of its own the pool cannot wait on the platform's words, which are futexes:
one thread waits for those of up to 127 mounts (`futex_waitv`).

Each mount holds about 13 descriptors, so the process raises its soft limit to
the hard one. The server takes 32 connections from one source address
([`admission.rs`](crates/kernels/src/admission.rs)) and a mount uses two, so
one sandbox has at most 16 mounts of one server.

| Part | What it holds | Where |
|---|---|---|
| [`mount/`](crates/client/src/mount/mod.rs) | each request of the guest kernel: put to the holder's kernel, then answered by the server or here ([`own/`](crates/client/src/mount/own/mod.rs)) | memory |
| [`kept/`](crates/client/src/kept/mod.rs) | what outlives a process: the holder, the node records, the NFS session, opens and locks | memory file |
| [`ring/`](crates/client/src/ring/mod.rs) | the log of changes not yet durable at the server | the guest's disk |
| [`tree/`](crates/client/src/tree/mod.rs) | the objects the guest kernel knows: ids, names, attributes with the log laid over them | records kept, names in memory |
| [`holder/`](crates/client/src/holder/mod.rs) | the ownership kernels over `kept/` and `ring/` | |
| [`link/`](crates/client/src/link/mod.rs) | the line to the server that sends the log | memory |

A request takes one of two ways. **A file that is not lent** goes to the server:
data is written stable, and the kernel may trust no name or attribute. **In a
lent folder** the answer comes from the tree and a change is an entry of the
log, sent later by the link.

**While any volume is mounted an idle CPU of the guest polls 200 us before it
halts** ([`haltpoll.rs`](crates/client/src/haltpoll.rs)); the last unmount puts
back what was there, and after a mount that died the next one does. A guest
without the setting mounts as before.

**Inode numbers are the server's**, so one file has one number in every
sandbox and `stat` of a file changed elsewhere converges. The holder of a
lent folder makes an object before the server has it, so it shows a number of
its own (2^52 and up, never an ext4 one) until the server's answer is laid over
it. While a program holds the file open its number does not move: programs
take a number for the file it names (SQLite shares its locks by it). A folder
takes the server's number at once, since a grant is found by folder numbers
(`tree::Tree::refresh`).
A file made in a lent folder therefore changes number once after it is closed:
`tail -F` of one sees it replaced, and prints it again from the start.

A call that has to wait (for the server, for the log to be durable, for a lock)
is parked: it holds no reader, slot or thread, and is made again, and decided
again, when what it waits for may have come. One whose request the server still
runs is not over, and waits on its thread and slot (Client NFS, below).

### A killed program

A program killed while its call is with us is answered EINTR at once and is
gone, whatever the server is doing. The call itself goes on to its end: NFS
has no way to stop one.

* **Who notices** ([`fuse/request.rs`](crates/client/src/fuse/request.rs)). The
  kernel says once that a program was signalled, and nothing when a kill
  follows. So a timer of the pool looks at signalled calls in /proc. With every
  reader busy no message is read at all, so calls over a second old are then
  looked at unasked.
* **Which calls.** Every one a program waits in, opens and locks included. Not
  what the kernel sends on its own (a page written back, RELEASE, FORGET).
* **Answered once.** The right to answer is a value (`Due`) that answering
  takes, so no later path can answer again.
* **Success is never told, nor an error nobody knows.** EINTR says only that
  the call was cut off.
* **What it then gets is given back**
  ([`mount/killed.rs`](crates/client/src/mount/killed.rs)): an open is closed,
  a node's count returned, a lock let go and what its owner held of those bytes
  before taken again. The kernel is told to drop what the call changed.
* **A later change does not pass it.** A change at the server holds back calls
  about its file until it is done
  ([`holder/call.rs`](crates/kernels/src/ownership/holder/call.rs), lent or
  not), and a killed call is done only when the server is. So what is written
  after the kill is not undone by what the dead program wrote.
* **A successor** finds the answer noted in the memory file and does not take
  the call up, but for OPEN, CREATE and a lock: those are made again to learn
  what was got, and give it back. Not held: after a death of the client, a
  later change may pass a killed program's write that the server still runs.

### Every wait has a name

`On` names what a call not yet answered waits on; what blocks takes the name
([`wait.rs`](crates/client/src/wait.rs)), so the metrics say it of a running
call and a parked one alike. A wait of 30 s is logged (`waits_long:`), and
again when it ends. What the names mean is in
[DEPLOYMENT.md](DEPLOYMENT.md#a-program-hangs). A call answered EIO though
nobody knows whether it happened is counted (`unknown_outcome_total`) and
logged with its file.

**What the guest kernel may keep** is in
[`cache.rs`](crates/client/src/cache.rs); `tests/cache` holds it against a real
kernel. Pages outlive an open, and Linux drops them when the size or mtime it is
told moved. Two faults of Linux's FUSE make an `O_APPEND` write different:

* **Zeros at the server.** Told of a longer file, the kernel moves its length,
  drops its lock and only then zeroes the pages past the old one
  (`fuse_change_attributes`, `truncate_pagecache`), which runs late while a
  page there is being read. A write that starts in between, at or past the new
  length, copies into a cached page and is zeroed there before the WRITE is
  read, so the server gets zeros no program wrote. So a write-only open and an
  `O_APPEND` one get `FOPEN_DIRECT_IO`: their writes are read from the
  program's memory. That also keeps an appending write from discarding the
  attributes other calls of this sandbox are answered meanwhile
  (`FUSE_I_SIZE_UNSTABLE`), which left a reader short of what another sandbox
  had appended and closed.
* **A direct write leaves the pages it passed, before Linux 6.6.** A reader is
  shown old bytes or zeros, so its answer waits until the client has had them
  dropped (`NOTIFY_INVAL_INODE`). Nor are dirty mapped pages written back
  before it: dropped afterwards, they would be written over it. So when the file
  has another open, which a mapping may be of, the same drop is made before the
  write is sent.

The price: what such a descriptor reads comes from the client, not the page
cache, and before 6.6 an appended one cannot be mapped shared (`ENODEV`). A
read-write open without `O_APPEND` keeps the cache, or it could not be mapped.
Its writes past the end of a file another sandbox grows are still exposed to the
first fault, also once `fcntl` or `RWF_APPEND` has made them appends; only Linux
can close that. Linux also tells a file system nothing of `RWF_APPEND`, so such a
write lands where this sandbox believes the end to be.

Keeping the kernel from truncating, by moving its length with `NOTIFY_STORE`
before an attribute reply, does not work: the client cannot know the kernel's
length, since the kernel drops replies older than its own writes, and a store
that does not lengthen the file writes over what a program has there.

**Telling the kernel to forget** can write dirty pages back, which sends WRITE
to this same mount, so the thread that answers never does it. A mount drops
kept listings at most four at a time, and at most four a file's pages around a lock held at the server, with
the lock call parked meanwhile: after the lock is had and before the program
hears of it, and before the server hears an unlock or a read lock
([`pages.rs`](crates/client/src/mount/pages.rs)). From then on only a kill ends
the call's wait, so no lock is left behind that the program does not know of.

**A lock is let go, and a lent folder given back, only once the writes are
answered.** Telling the kernel to forget does not wait for a page it is already
writing back: FUSE ends a page's writeback when it has copied it for the
request. `fsync` waits for the requests but takes the file's inode lock, which
the very call that needs the give-back may hold. So the wait takes no lock
([`syncer.rs`](crates/client/src/syncer.rs)): `syncfs` of the mount starts the
writeback of every dirty page, then `WritebackTmp` in `/proc/meminfo`, which
counts the pages of every unanswered FUSE write, is waited for to be 0.

**This wait is the machine's, not the mount's, on Linux before 6.16.** A write
of any FUSE mount that is never answered (a dead mount left behind, a volume of
the same process whose server is gone) holds every unlock and give-back of
every mount. There is no exact count of one mount's writes to read there:
FUSE ends a page's writeback early, and a write queued behind a truncate or an
`fsync` of its file is in no count but that one (`fuse_flush_writepages`), not
even in `/sys/fs/fuse/connections/N/waiting`. The kernel keeps the exact wait
(its sync buckets, asked by `syncfs`) only for virtiofs. A guest kernel that
sets `fc->sync_fs` for `fuse` would give it: `syncfs` then waits for this
mount's writes and sends `FUSE_SYNCFS`, after which `WritebackTmp` need not be
read.

How long another mount's write holds a wait, when its volume is one this
process serves and that volume's server is gone: about the client's patience
(120 s) and a `stall` on each side of it. The first write back to run out of
patience is given up with EIO, and from then until the server answers anything
every write back of that volume fails at once (`Client::write_back`), those
queued behind it and those a program goes on making: its program hears it at
`fsync` or `close`. The lease's renewal asks every second meanwhile. A call a
program waits in, an `O_DIRECT` write among them, keeps its own patience. A
`mounts` run with 60 s of patience and a mapping written without pause saw a
healthy unlock go after 72 s. A server that answers but is not done has no
bound, as by a hard mount: one that tells every WRITE to ask again, and one
still running a WRITE (its disk does not answer), whose write back stays on its
slot until it is done. Patience counts only a server that says nothing.

To get out of a wait held by a dead mount, abort it
(`/sys/fs/fuse/connections/N/abort`) or `umount -f` it.

| Linux | What is waited for |
|---|---|
| before 6.16 | `WritebackTmp`: exact, but every mount's |
| 6.16 to 6.18.20, 6.19.0 to 6.19.10 | `syncfs` itself, this mount's: a page is under writeback until answered, and `WritebackTmp` is always 0 |
| 6.18.21, 6.19.11, 7.0 and later | nothing: `syncfs` skips FUSE. No volume is mounted (`fuse/mount.rs`) |

The
`syncfs` is made on the folder kept since the mount was made: it asks nothing
of the mount.

For a file that is not lent it is waited for before every lock call but one for
a write lock: an unlock, and a read lock, also a first one with nothing held, as
the Linux NFS client writes out before it takes or lets go a lock. For a lent
file, only before a write lock is let go or made weaker. A grant that is going back, whoever asked (the
server, a call of this mount that goes past it, a grant with no room left, a
full disk), is marked recalled by the holder's kernel at once, and stays held
until the kernel is told it is drained: the link asks for that (`Due::Drain`),
and the mount waits as above if a file under it is open for writing. A file
closed but still mapped is still open. A grant with no file open under it waits
for nothing and is not asked: every page was written before its last close or
unmapping. Meanwhile every other call under it waits,
and what the guest kernel still holds is answered and logged under it, so it is
sent before the RETURN: a page written back, and a change of length of a file
something has open, for which the kernel holds that file's write backs. A
`close` (FLUSH) is answered too: what is waited for needs it.

That wait is given up, and the write follows its grant to the server, only when
it cannot be answered here: the grant or the disk has no room for it, or a change
of length of an open file reaches past the grant. It is counted and logged
(`given_back_behind_total`).

| Failure | What happens |
|---|---|
| A write failed | it is answered: the program's `fsync` or `close` says it. `syncfs` answers with it too, whosever file it was; that fails no lock call and holds back no grant |
| The writeback cannot be started (`syncfs` has no folder to work on) | the unlock fails with EIO, the lock still held; a grant is not given back, tried again each second, counted (`recall_waits_total`) and logged |
| Writes stay out | the wait goes on, said and counted every 10 s; the grant is not given back. Before Linux 6.16, another FUSE mount that answers no write holds it up too |
| A write back cannot be answered here | the grant goes back without the wait and the page reaches the server after it: counted and logged |
| The process dies meanwhile | its successor is asked to drain again |

**Who holds which lock.** Taken in this order, never the other way.

1. The link's `talk`: what is out on the connection.
2. The owner's one lock ([`owner.rs`](crates/client/src/owner.rs)): holder, log,
   tree and parked calls. Nothing under it touches the network.
3. Inside that, the lock of the kept NFS records, and the mount's `opens`.

The mount's `programs` (who holds and who waits for a lock) is taken after the
owner's lock and before the kept records'. The mount's other maps (`notes`,
`listings`, `asked`) are leaves. `filling` is
held while one lent folder's names are read from the server, so that two calls
do not read them twice; it is the one lock held over the network.

**Access times** move as on the Linux NFS client (6.12). Neither kernel client
moves an atime itself (`S_NOATIME`: `fs/nfs/inode.c`, `nfs_fhget`;
`fs/fuse/inode.c`, `fuse_iget`). The server's volume does, by its `relatime`
(after mtime or ctime passes it, or when it is more than 24 h old;
`fs/inode.c`, `relatime_need_update`), when a READ reaches it. A read answered
from the guest's pages sends nothing and moves none. After a READ both kernels
mark the atime stale (`nfs4_read_done`, `fuse_invalidate_atime`), so the next
`stat` asks. No call is added to a read.

In a lent folder such a READ reaches the server too. If the server then held
every change of the file, the tree shows the atime moved up to the last of them
(mtime, ctime): the server's is that or later, so it does not go backwards when
the grant goes. This is a note in the client's memory: nothing is logged or
sent, because setting an atime would move the ctime. So a lent mount shows no
move for a file with a change still on its way, nor for the day-old rule, until
the grant goes. A read of bytes only the holder has reaches no server and moves
none. Listing a lent folder does not move its atime there.

The mount takes no `noatime` option. As on the Linux NFS client, a `noatime`
remount cannot stop the server from moving atime; it only stops the NFS client
asking for it again (`nfs_getattr`), and FUSE has no such step, so a `stat`
here still shows the server's.

**Record locks** answer as the Linux NFS client does, whose own kernel keeps
them for the programs of one machine; here the mount does
([`waits.rs`](crates/client/src/mount/waits.rs)).

- An owner's locks of a file are one set under every open: a lock or unlock
  through one open cuts the same bytes from what the others record. An unlock
  cuts the others first and its own open last, so a successor that makes a
  request again finds the cut unfinished. A lock is recorded under its own open
  first: if another open's record then cannot be cut, or in a lent folder has
  to wait for a grant going back, the program has the lock and that is logged
  and counted (`uncut_total`), by one rule for both (`Client::lock_had`). The
  extra record stays until an unlock cuts it.
- F_GETLK asks the mount's own holders first, then the server. It names the
  lowest lock in the way, touching runs of one kind joined, with the process
  that took it. Another sandbox's lock has pid 0, as on Linux, and so does one
  taken before a restart of the client's process. For a file that is not lent,
  neither it nor a waiting F_SETLKW takes the owner's lock.
- F_SETLKW fails with EDEADLK where the wait would close a circle of this
  mount's owners. A circle through another sandbox is not seen, as on Linux.
  `flock` waits are not looked into. A circle of OFD locks alone is refused
  too, where Linux waits: the kernel's request does not say which it is.
- A `close` does not fail because another thread of the process, closing its
  own open at once, already took the lock's stateid with it.
- `flock` and record locks of one file are one kind here and conflict, also
  within one process, as over Linux NFS (flock(2), "NFS details"); on ext4 they
  are independent.
- A `flock` the open mode does not allow (`LOCK_EX` on a read-only open,
  `LOCK_SH` on a write-only one) fails with EBADF, as the Linux NFS client's
  does: the server's lock needs that access (RFC 8881 §18.10). ext4 takes
  either on any open. The same in a lent folder.

**What this mount does not do**, though the Linux NFS client does:

- **A handle of a file made in a lent folder does not outlive its mount.**
  `open_by_handle_at` finds any file the guest kernel has forgotten
  (`FUSE_EXPORT_SUPPORT`: a LOOKUP of `.` by node id, answered as GETATTR is,
  lent folder or not), and after a lent folder went back. A FUSE handle is a
  64-bit node id and a 32-bit generation. For an object the server named, the
  id is its inode and generation ([filehandles](#filehandles)), so the handle
  also opens after an unmount and mount, and in another mount of the export
  (xfstests generic/477). An object made in a lent folder is named by the
  client before the server has it, and the guest kernel keeps that id for as
  long as it knows the node: its handle answers `ESTALE` after a remount, where
  the Linux client opens the file (a limit that stands, also for generic/477
  when its files are made in a lent folder). Removing it needs inodes the
  server makes in advance for a holder, which it does not do. The generation of
  such a handle is 32 bits of the mount's name: a handle of another mount,
  export or earlier mount that names a node id used here opens that node's
  file with a chance of about 1 in 2^32. Ids made in a lent folder repeat after
  1,024 losses in one mount, and a handle from that far back can open another
  file. Inodes from 2^31 up (a volume of 32 TiB) get counted ids, with the same
  limit. At most 8,192 forgotten nodes are kept
  ([`KEPT_MOST`](crates/client/src/tree/mod.rs)); past that all unused ones are
  dropped, and only those with an id of the server's object are asked for
  again. A kept node with a ten-byte name holds 1,190 bytes of the guest's heap
  with 8,192 kept (756 with 7,168, before the hash tables double) and a
  392-byte record and an 8-byte count of the memory file: 13 MB at the limit. Counted by
  allocating the tree's own field types (Rust, x86-64), not in a running mount.
- **A lent file's ctime is not the one others see.** The holder stamps a change
  with its own clock; the server gives its file the change's mtime, but no
  process can set a ctime, so the file's ctime there is when the change ran.
  The holder shows that too once the folder is given back: the ctime then moves
  once, without a new change. Size and mtime are the closer's. A file made in
  a lent folder and still open also keeps its own inode number here (above). A
  folder made there changes number when the server's answer is laid over it,
  also while a program is inside it.
- **Locks are not listed in `/proc/locks`.** The client takes `flock` and
  `fcntl` locks itself, so that they hold against other sandboxes, and the
  guest's kernel keeps no record of its own. `/proc/locks` lists only locks
  the kernel holds (`fs/locks.c`, `locks_insert_global_locks`), and FUSE
  either sends a lock to its server or holds it locally, never both
  (`fs/fuse/file.c`, `fuse_file_lock` and `fuse_file_flock`, Linux 6.12).
  Listing them needs a guest kernel change.
- **`close` does not wait for the lock it ends.** An OFD or `flock` lock
  ends with its file description, and only the RELEASE the kernel then sends
  says so; FUSE sends it in the background. So the client does not believe a
  lock is in the way while a RELEASE of that file sent before the question is
  unanswered (`Mount::closing`): F_GETLK and a lock that does not wait are
  asked again. It looks for such a RELEASE before it looks for the lock: one
  answered in between would otherwise leave an old answer believed. The kernel
  hands requests out in order and a mount's device is read by one thread at a
  time, which notes a RELEASE before the device is armed again, so it is noted
  before any question sent after it is read. One case remains. The kernel holds a RELEASE back, unnumbered, while
  `max_background` (64) background requests are out. It says a lock is held
  that is about to end, never the reverse. Another sandbox
  can see it too, until the CLOSE reaches the server.
- **No swap file.** `swapon` of a file on the mount fails with `EINVAL`
  ("swapfile has holes"): FUSE has no `swap_activate`, and its `bmap` answers 0
  for a mount with no block device (`mm/page_io.c`,
  `generic_swapfile_activate`; `fs/fuse/file.c`, `fuse_bmap`, Linux 6.12).

**Holes of a lent file** take no blocks in `du`. The client counts a write's
blocks until the server says (`tree/effect.rs`): exact for a file with no hole
and for what is written past the end. In a file with holes it can be too high:
a block written twice counts twice, and a cut does not take off the blocks cut,
never past the length. It then falls when the server's figure is shown. Exact
would need a map of each file's blocks, which the client does not keep.
`fallocate` and hole punching are not offered. `SEEK_HOLE` and `SEEK_DATA` see one run of
data, lent or not, as with the Linux client on NFSv4.1.

## Client FUSE transport

`crates/client` mounts `/dev/fuse` and serves it in one process that may be
killed at any instant without a program seeing an error. The service manager
keeps the device and a memory file; each request is read straight into a slot
of that file, where a successor finds it. [The
mount](#the-clients-mount) is the file system on it. `fuse::Call` and `fuse::reply` are the requests and
answers as values; `tests/calls.rs` sends each request through a real mount. `src/fuse/mod.rs` states the three conditions the kernel
needs (pre-faulted, locked, not moved by compaction) and what a file system
must keep elsewhere; `tests/restart.rs` kills the process 2,000 times under
compaction (needs root).

A write that waits keeps its own buffer, so waiting writes use one 1 MiB buffer
for each blocked thread and never more than the program itself holds in that
write; there are at most 32,768 such buffers (`WAITING`, `fuse/slots.rs`). A
mount for which none can be locked is read again after 100 ms.

A buffer is locked only while there is work: before the kernel reads into it,
and until it has gone a second unused. A mount with nothing to do has nothing
locked. A request outlives the process either way, its pages being the memory
file's; the lock is for the kernel's copy, which fails the program's call if it
meets a missing page while SIGKILL is pending.

## Client NFS

`crates/client/src/nfs` talks NFSv4.1 to our server only: no backchannel, no
callbacks, no thread that waits for a lock. The XDR codec is the server's
(`crates/wire`).

* **What a reply means** is decided by `client_call::next` and `may_repeat`
  (`kernels::client_call`), which do no I/O; `crates/kernels/tests/client_call.rs`
  runs them against the server's `session_replay::decide` with connections
  lost, late copies, and the server and the client dying. A failed
  connection sends the same bytes again under the same slot and sequence, so the server's reply cache makes the request run once. The
  server is asked to keep the reply of all but a READ or other question: a
  WRITE run twice would undo what another client wrote or cut off in between.
  A process that dies with a request the server never got leaves its slot a
  sequence ahead: the next one steps back until the server takes it.
* **A request the server may still run keeps its slot.** DELAY on an operation
  says it did not run, and the call is parked and made anew. DELAY on SEQUENCE
  says the server is still running what was sent under that slot and sequence,
  or is too busy to take it. Either way it is no reply yet: `Client::finish`
  sends the same bytes on the same slot, with pauses up to 5 s, until there is
  one, and no outcome of it says "still running", so no caller can let such a
  request go. Let go, its slot would go back to the free list while the server
  still held it, the next call of any program would take it and be refused
  there until the disk answered (one stuck WRITE stalled the whole mount), and
  the request, made anew on another slot, could succeed, be written over, and
  then be undone by the first copy. The waiting thread gives up its place among
  the four that take up parked calls (`pool::waits_in_place`). Only a server
  that says nothing for the client's patience is given up on, and then whether
  it ran or will run is unknown. A program waiting so can still be killed: it
  is answered, and the thread and slot stay ([A killed
  program](#a-killed-program)).
* **What must outlive a connection** (session, slot sequences, opens and locks)
  lives behind the caller's `Store`, and an open is changed only in one step
  (`change_open`). The client keeps no written data: every WRITE is stable.
* **A request that must not run twice** is made through `Client::request`,
  named by the program's own request. Its bytes are written down before it is
  sent, and its slot is not reused until the caller drops the `Request`. A
  successor process is told which requests are unanswered, holds their slots,
  and sends the same bytes: the server answers from its cache. An open is
  written down before OPEN is sent; a successor closes one that has no reply
  and that nobody waits for.
* **The client's name** at the server (co_ownerid) is the same for the life of
  the mount. It is the log's owner id as the first process found it, kept in the
  memory that survives a process: after a loss the log gets a new id, and a
  client under a new name would be given none of its opens back after a server
  restart. Its verifier is the mount's too: the next mount of the same log ends
  whatever an earlier one left at the server. With one verifier for a whole
  boot, one mount that died without its goodbye kept its session for good, and
  every later unmount was refused NFS4ERR_CLIENTID_BUSY.
* **An exclusive create** is told apart from its own retry by a verifier made of
  that name, the mount's verifier and the program's request
  (`Request::exclusive`). The request alone will not do: kernels number them
  alike, and two machines would both be told they made the file.
* **The lease** is renewed from the pool, a SEQUENCE thrice in a lease,
  while the mount holds an open or a lock (`Client::keep_lease`): no call of a
  program carries it on an idle mount, and a courtesy client loses all of them
  to the first conflicting request. A mount that holds neither lets its lease
  lapse, so that its volume can sleep, and makes a new session at its next call.
* **An unmount** says goodbye only once the holder's link has an answer to
  HELLO: only that says what an earlier boot was lent, which is given back
  first. A server that answers nothing is given up as ever, to the lease.
* **A lent folder's times** are the ones the volume keeps: each grant says the
  oldest and newest second its file system holds, and a time set outside them
  is the nearer of the two there, as it will be once given back.
* **A server restart** gets a new session, and the opens and locks are
  reclaimed in grace. A lock owner that holds nothing is forgotten, as the new
  server has no stateid of it. A server that goes away while the session is made
  or the opens reclaimed is begun again with, and that a reclaim is unfinished
  is written down before the server is told of the client, since a successor
  would otherwise never say RECLAIM_COMPLETE and every OPEN would be refused.
  That all are given is written down before RECLAIM_COMPLETE is sent
  (`Reclaim`): the server takes none after it, so a successor that gave them
  again would lose every lock.
* **The holder's link has the new session first.** HELLO names the mount's
  session, and the server knows by it that the client's own requests are the
  owner's. So the session is published as soon as CREATE_SESSION answers, before
  anything is reclaimed, and a session is never made on the link's thread. A
  reclaim of a file in a folder lent to this mount is told to wait until that
  HELLO: with the link waiting for the reclaim, neither ended, the loan did, and
  confirmed writes were lost. Until all is reclaimed the link says HELLO and
  RENEW only; the log goes after. A file the server asks the link to look up is
  looked up on another thread too, as a lookup may find the session gone. A process that takes up a session half
  reclaimed leaves the rest to the link or the first call, for the same reason.
  A program's request goes on a `Whole` session and the reclaim on a `Half`
  one; a bare `Session`, as it is kept, carries no request. The link is told
  the id of either (`Made`). What the link asks of the mount is
  answered through a `Side`
  ([`side.rs`](crates/client/src/mount/own/side.rs)), which holds no `Mount` and
  no client that sends a call, so such a call does not compile; a call goes to
  a thread of the pool (`Side::apart`). The types do not hold that no lock the
  link takes is held over a call: a copy takes the session's lock once it has
  stopped whoever makes a session.
* **A change whose trailing GETATTR is put off** (DELAY, GRACE) was made. It is
  finished and the attributes asked for again by a new request: the same one
  sent again under a new sequence made a hard link twice and answered EEXIST.
  The types keep the two apart for a program's call (`Request::once`): it goes
  around again only with leave to send (`Unrun`), which a change that ran does
  not carry, and it answers `Ran`, which says whether the attributes are there.
* **A deleted file that is still open** is under a hidden name at the server,
  for the opens. LINK gives it no other name: ENOENT where it was deleted,
  ESTALE from another machine.
* **Deleted, named, or names unknown** is one type (`tree::Naming`), made by
  the tree: a count of links alone does not tell them apart. A file open under
  a name the mount no longer knows (another machine renamed it) is told to the
  kernel as one link more than the names given (`Named::of`), so it is never
  taken for a deleted file only its opens keep.
* **What a program may see of a death.** A call that changes something and must
  not run twice, out when the server died or sent before the client could know
  that it had, may answer EIO and have been done or not. So may an append whose
  client process died. A file with no name left does not survive a server's
  crash: calls on it answer EIO or ESTALE. Any call out at three deaths of the
  client answers EIO, as it may be what kills it. Else lookups, reads, plain writes, fsyncs
  and listings are made again and never fail for it. A plain write that was out
  as the server died is made again on the new one, after what others did
  meanwhile. The simulator's mount stories hold the client to this
  (`sim/story/src/mount/check.rs`), with folders lent in three
  stories of four, and with deaths of the client, the server and a machine.
* **A reclaim the server refuses** (NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT: a
  conflict ended the client, or this machine is a copy under a new name,
  counted in `Counts::copies`) costs the locks and not the other opens
  ([`reopen`](crates/kernels/src/reopen.rs), Verus). An open with a locked range
  is marked lost and counted: another may have been given the range. An open
  with none is opened again by its filehandle (CLAIM_FH, a new open, which
  claims nothing) before its next use, and before this mount removes or renames
  over any name, not while the session is made, since the
  server may first ask back a folder lent to this mount
  (`Counts::reopened`). A file that is gone or may no longer be opened is
  lost then. This is what Linux does after an expired lease. An open the
  holder's own loss took (above) stays lost either way, locked or not.
* **Revoked state** is announced by SEQUENCE's status flags: the client tests
  its stateids, marks the lost opens and frees what was revoked.
* **One connection** carries every slot's calls, matched by xid (the owner
  link has its own, so a client holds two; while one is replaced the server may
  briefly count the old one too). There is no thread for it: of those waiting
  for a reply one reads, leaves the others theirs and passes the reading on. A
  sender whose socket is full reads meanwhile if nobody else does.
* **When that connection fails**, every call out on it is unanswered, once, and
  the next send opens one new connection. It fails when the reader gets no byte
  for the route's `stall`, when a send makes no progress for as long, or when a
  call has waited the client's patience: a slow call alone does not fail it
  while others are answered, as nothing is sent again on the connection it is
  on. The time for trying again runs from the failure, not from the send.
* **Large reads and writes** are split over slots, so several parts are at the
  server at once. Nothing is read ahead: the guest's kernel does that.
* **An `O_APPEND` write** of a file the server has is APPEND, our own
  operation (`OpCode::Append`, a number NFS does not use): WRITE without an
  offset, so a WRITE at any offset is still only a WRITE. The server runs it as
  `pwritev2(RWF_APPEND)`:
  the kernel finds the end under the inode's lock, so no sandbox's append lands
  over another's. NFS has no word for it, and a client that asked the length
  first and wrote there lost appends to whoever wrote between. It is not
  repeatable: a lost session with no reply, or a process that died with one on
  the way, fails it with `Indeterminate` rather than add the bytes twice. In a
  lent folder the holder is the only writer and picks the offset itself. One
  append over the server's `maxwrite` goes in parts. A WRITE or APPEND whose
  start the server took and whose rest it then refused, or would not take in
  time (a full disk, a quota, a file size limit), is a short write of what was
  taken, never a failure: Linux sends one `write(2)` as several requests and
  tells the program of those that succeeded, so a failure here would have it
  send stored bytes again, twice over at the end of a file. An end that leaves
  unknown whether a part ran (`Indeterminate`, a garbled reply) stays a failure. A page writeback is
  the exception at the mount: Linux does not read its count, so the client sends
  the rest itself and answers all of it or the refusal.

## What would qualify a release?

Use the same identified release executable and storage configuration throughout.
The trusted loopback fixture cannot qualify. Keep raw results and count every
timeout, skip and client error. Any missing required environment leaves that
claim open.

* **Protocol.** Resolve every mandatory and advertised behavior in the
  [protocol review](verify/protocol.md). Check all applicable [pynfs cases](verify/suite.md),
  Linux clients and independent storage witnesses. Explain every difference
  from Linux with the standard. Exercise the real state transitions under
  concurrency, retry, churn, resource exhaustion, expiry and restart.
* **Isolation.** Assume mutually untrusted clients on the same machine and
  network. Authenticate each principal, authorize each export, enforce actual
  permissions, and demonstrate revocation on live connections. Bound work,
  memory and descriptors per tenant and globally. Verify containment when
  one volume stalls, fails or saturates its quota. Resolve material security
  findings on the release path and verify each fix on that build.
* **Persistence.** Verify acknowledged file contents and namespace changes
  after abrupt loss of the server, the storage process and the host. Include
  stable writes, COMMIT, writeback errors, lease recovery, shutdown and upgrade.
  Fence the old writer before recovery. Preserve the original GlideFS cache and
  write-ahead log until a successful drain. [A fresh cache can return old data
  after a crash](verify/linux/persistent.md).
* **Performance.** Compare with tuned Linux nfsd using the same client hosts,
  CPU and memory budgets, network, authentication, persistent GlideFS path and
  durability. Test one session, 64 sessions across 4 volumes, and 256 across
  256. Include cold and warm reads, small-file metadata, stable writes, mixed
  concurrent agents, shared-file contention and a saturated neighbor. Measure
  maximum sustained goodput separately from latency at equal offered rates.
  Capture scheduled arrival to completion, p50/p95/p99, CPU, peak memory,
  descriptors, per-tenant progress, errors and recovery time.

For each workload, preselect equal offered rates from an independent baseline
sweep. Randomize paired run order. Use independent run pairs as sampling units
and report paired 95% confidence intervals. Require the throughput ratio
(GlideNFS/Linux) lower bound to reach 1 and the equal-load p99 ratio upper
bound to stay at or below 1. Require no unexpected errors, lost acknowledged
operations, resource growth beyond budget or tenant starvation. A wide
interval spanning the threshold is inconclusive. Local guest timings are
diagnostic only.
