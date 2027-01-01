# Soak

The real server on ext4 and six mounts of the real client, each its own
process, with 16 programs working over them for hours while faults come on a
seeded schedule. Needs Linux, root (`sudo -n`), FUSE, git, make and python3.
No AWS.

```sh
verify/soak/run.sh --for 10m                 # a short look
verify/soak/run.sh --for 24h --seed 1        # a long run; start it under tmux
verify/soak/run.sh status STATE_DIR          # how it is going, any time
verify/soak/run.sh --resume STATE_DIR        # go on after a reboot or a new machine
verify/soak/run.sh --for 8h --seed N         # make seed N's choices again
```

`run.sh` builds release binaries and starts the soak. The first lines it prints
name the run folder and the state folder. Stop it with `sudo kill -TERM PID`
of the `soak` process (not Ctrl-C, which also kills what it is testing): it
makes its last checkpoint and ends. A seed fixes the fault schedule and each
program's choices, not how they interleave, so a replay is likely, not sure, to
meet a fault again.

Options: `--load small|full` (small by default), `--lend on|off`,
`--faults all|none|client-kill,server-kill,upgrade,cut,slow,idle,full,remount`,
`--every 4m`, `--checkpoint 10m`, `--calm 15m`, `--deadline 4m`,
`--estale retry|stop`.

It does not start while a FUSE write stays out on the machine (a dead mount):
before Linux 6.16 every lock would wait for it.

Run it on an empty machine: without a cgroup of its own it counts the whole
machine's CPU and slows the load for it.

## Machine

`--load small` is for one regular t3a.medium (2 cores, 4 GB) running all the
time; `run.sh` caps it at 3 GB of memory (`--load full`: 8 GB). Give it 20 GB
of disk. Measured for 17 minutes held to 2 cores and 4 GB, with faults every
75 s and checkpoints every 5 minutes:

- CPU 0.27 cores on average (13% of 2), under the 20% that machine gives free
  of charge.
- Written to disk about 6 GB an hour: the load is paced to stay near that,
  about 150 GB a day.
- Disk in use 1.1 GB. The state folder under 1 MB.
- Memory up to 3.3 GB in its cgroup, mostly the volume's page cache, which the
  kernel takes back. The server held under 50 MB.

Not measured: hours at the default spacing (faults every 4 minutes, a 15 minute
calm each cycle), and a run under the 3 GB cap itself. At the defaults every
kind of fault comes round about every 50 minutes.

## The state folder

A few MB; copy it off while the soak runs. `state` (seed, place in the fault
schedule, totals of every part), `status.json` (replaced each minute),
`harness.log`, `samples.log` (memory, descriptors, threads), `summary.txt`,
`failure.txt`. `--resume` starts a fresh tree and adds to the totals; the
summary says how many hours ran and how often it started over. Growth is judged
within one part only.

`run.sh status DIR` exits 0 when running or finished with nothing wrong, 1 when
it failed, 2 when there is no news for three minutes: a dead soak does not look
healthy. It works on a copy of the folder.

## What it checks

- Every byte says who wrote it and which version. Each program keeps its own
  model of its folder and compares it through its mount, another mount and the
  server's disk.
- What was closed or fsynced is there, from another mount too.
- A queue, shared append logs, SQLite with several writers, git and make.
- A SQLite writer killed in the middle of a large transaction: the others roll
  its journal back. The summary counts the kills that left a hot journal, and
  the client and server kills that met one.
- `flock` and record locks exclude: a counter under each lock, held on the
  local disk as well.
- At each checkpoint everything pauses and every mount shows the server's tree.
- No error a program may not see (`ARCHITECTURE.md`, "What a program may see of
  a death"), no call over the deadline, no server or client that ends itself.
- No steady growth of anonymous memory (`RssAnon`), descriptors, threads or
  disk. See "Growth".

It stops at the first fault and keeps the run folder: the volume image, logs,
`stacks.txt` (kernel stacks of server, clients and programs) and
`failure.txt`. A finished run must have met every kind of operation and fault.

## Lending

With `--lend on` mounts 0, 1, 4 and 5 borrow folders. Mounts 0 to 3 run the
programs that share and lock; their calls give grants back all the time, so
little is done in lent folders there, and one minute in three their programs
rest. Mounts 4 and 5 each have one program alone: a `git` and `make` tree, and
a `files` program that stays in one folder at a time. Another mount reads their
work now and then, and every checkpoint compares it. Mounts 1, 3 and 5 are killed and mounted
again.

A lending run that ran its time fails as never happened under 10 grants or 300
changes answered from a lent folder for each hour, or with none of them on
mount 4 or 5. Under 15 minutes it fails only with no grant or no change at all:
what one mount is lent in so short a run is chance. At `--load small`, seed 103,
16 minutes: 28 grants, 1213 such changes.

The summary and `status` count grants taken and given back (for a call of the
mount's own, for another mount, for room, or lost at the server), changes
answered from a lent folder, and the faults during which a mount had logged a
change and the server had not yet answered a later one (seen ten times a
second, so a moment shorter than that is missed). A `cut` or `slow` fault
rarely meets one. A kill of a lending run is made to: the programs pause while
a new folder of the mount gets lent, the mount's connection is cut or stalled,
one more directory is made there (answered with nothing passing, so from the
log), the programs go on and the kill comes. The directory must then be seen by
another mount. `client-kill` takes mount 1 or 5 for this (mount 3 borrows
nothing, so a lending run does not kill it), `server-kill` mount 1, 4 or 5. The
server does not always lend, so some kills still meet nothing unsent: 7 of 12
met one in an 8 minute run. A run in which less than half of either kind
met one has NEVER HAPPENED.

## Growth

Judged only at checkpoints, with everything closed, per process, after two
samples of warm-up and at least nine more: every sample of the last third above
every one of the first by more than a slack, and the middle half way. The slack
is 8 MiB for the server, 16 MiB for a client, 12 descriptors or threads. The
server keeps a descriptor per name, so its descriptors are judged beyond the
most names the tree has had.

A process is judged over one life only. Mounts 0, 2 and 4 live the whole run.
In cycles 1 to 4 of every 8 the server is neither killed nor upgraded, so it
lives about three hours, in turn after a kill and after an upgrade.

Smallest steady leak a 24 h `small` run catches, computed from the slack and
the number of checkpoints, not run for 24 h: about 2 KiB/s in the server and
1 KiB/s in a client that lives the whole run. A slower one passes. Planted
leaks of 64 KiB/s in the server and 128 KiB/s in a client failed the run at its
eleventh checkpoint.

Not judged: growth across lives (a little leaked by each process before it is
killed). The sizes of the server's tables are not sampled: its counters only
count up. The kernel's unreclaimable slab and FUSE inodes are written to
`samples.log` and not judged: they are the whole machine's.

## Known faults it works around

- `ESTALE`: Linux says it for a folder another mount moved while this mount
  renames between folders. A look from another mount is made again and counted.
  `--estale stop` turns that off. `repro.py ... estale` shows it.

`repro.py ... full` appends to a volume with a few blocks free and compares the
file's growth with the count the program was told.

Each check has been seen to fail on a planted fault: a flipped byte written by
the server, a write it dropped and acknowledged, a lock answered and not taken,
a write it never answered, a descriptor leaked in the server and one in the
client, memory leaked in each.

## What it cannot find

- Loss of power or of the machine (`verify/powercut`), damaged disks.
- A server on another machine: the network faults are a relay on loopback.
- A newer program over an older mount or server: an upgrade is to the same one.
- Lending on a machine with VMClock: the released client on AWS borrows nothing
  there; this one is told to borrow.
- Growth slower than above, or only across lives.
