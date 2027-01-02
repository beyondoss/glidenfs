# The simulator

Runs the real server and clients that speak NFS to it as one process, under [simos](https://github.com/beyondoss/glidefs/tree/simos-nfs/sim/os):
threads, time and the network are decided by a seed. A *story* is a plan of what clients do and what goes wrong. The world runs it and writes
down what each client asked and was answered, and the checks judge that history alone.

It needs Linux and root, and makes its volumes on the machine's own disk.

    sim/go.sh sweep 1 1000                  # stories of seeds 1 to 1000; what broke, and which situations were reached
    sim/go.sh same 1 100                    # each story twice: do they agree?
    sim/go.sh seeds 100 $PWD/sim/stories/*  # each written story under 100 schedules
    sim/exam/blind.sh 0 1                   # every planted bug of crates/state/faults against random stories
    sim/go.sh mount sweep 1 1000            # the real client on two machines, six programs, against one local disk
    sim/exam/client.sh 0 1                  # every planted bug of crates/client/faults against those

* `story/`: plans, histories, the generator (`generate.rs` says how stories are drawn), the checks, and what a run must reach (`reach.rs`).
* `world/`: one story: the server, the clients, the faults. `link/`: a client's network. `run/`: the command.
* A fault of a mount story falls at a time (`What::Fault`) or, two draws in three, when a machine is next in a state (`What::When`): a change
  between two points of its way (`probe::watch`), entries unsent or not durable, a create unanswered, a lock or a lent name only the holder
  knows of, a grant asked back, a change the server ran or a return it is about to answer. The states are asked of the holders and the facts of
  `replay.rs`. The thread that meets the state waits, with nothing locked, until the world has begun the fault (`world/src/aim.rs`). A break or
  a sleep may have a second, aimed fault inside it. The history says at each fault what every holder had (`Event::Fault`), each loss
  (`Event::Lost`), and which way each call's change went (`By`).
* A mount sweep of 200 stories or more fails if a situation was never reached: those of `story/src/mount/reach.rs`, which include every pair
  of a state and a fault. `excused` there lists the exceptions, each with its reason and the test that has it then.
* `world/src/kernel.rs` stands for the guest kernel under the real client (`client-node/`). It caches nothing, so a client that forgets to tell
  the kernel of a change is not found out here.
* Mount stories hold every lending step the server and the holders take to the lending model (`world/src/replay.rs`, with the model's own
  `ownership_model/rules.rs`): state changes only by the kernels' steps, nothing is heard that was not said, restarts keep what was saved.
  A step the model cannot take breaks the story (`lending/...`); a sweep counts what it judged and what it could not map.
* Three mount stories in four lend folders. That takes a server with `--owners` and clients under the identity they claim
  (`GLIDENFS_FIXTURE_AS_CLAIMED`), and the server's lease is the holder's own, 90 seconds: a shorter one loses what no real mount would.
* Mount programs do what real programs do: data, names, links, locks of all three kinds and who holds them, signals, ids, modes and times, a
  caller the volume has no id for, names no folder holds, symlinks, special files, `statfs`, open by handle, writes far past the end, and bursts.
  The errors expected come from POSIX and ARCHITECTURE.md, never from what the client answers, and hold lent and not lent. At the end, after
  each machine's `fsync`, the files on the server's volume must be those of the model disk (`server-disk`).
* Two answers are not judged: a `chown` to an id the volume lacks, which the fixture server takes on plain NFS, and file times, which simos
  reports as one constant.
* `ONLY=regex sim/exam/client.sh 0 1` plays only the planted bugs whose names match.
* The client exam says of each bug one of: **never-ran** (no story reached the lines the patch changes), **same** (they ran; what programs
  asked and were answered, and the files on disk at the end, are as without the bug), **changed** (that differs and no check complained),
  **found**, **does-not-build**. It first plays the clean client in a build that counts the lines that run (`llvm-tools`), then twice more: a
  story that differs from itself is left out. `sim/exam/out/<bug>/` keeps a studied bug's sweep, class and the trace of one story beside the
  same story without it. Of the held out half it tells totals only: run it in slices of many bugs, or a total names one.
  `STUDY=1` or `HELD=1` picks a half, `FAULTS=sim/exam/selftest` patches whose classes are known: `a` found, `b` never-ran,
  `c` same, and from `d` on found, each a put-back bug: `d` to `i` for one kind of answer the mount checks judge, and `j` one that only a
  fault aimed at a change on its way finds.
* What those classes do not say: lines, not expressions, are counted, so a changed closure or guard's body may not have run where its line
  did. **changed** includes other legal answers from another schedule: a bug that only makes calls slow or adds one shows there.
* `stories/`: stories of bugs that were fixed, each written from its fix. Those of mounts are in `stories/mount/` (`sim/go.sh mount script FILE...`).
  Two there are open faults of the client, and still break: `reboot-kill-unsent.json` (a client killed while it takes up the log of the boot before
  never starts again) and `reboot-reads-unsent.json` (after a reboot a program is answered by the server before the log has reached it).

Not simulated: the disk is a real file system, so a rare failure does not play again from its seed (failed stories are kept in
`sim/failures/`), and there is no loss of power. Tables are never full.
