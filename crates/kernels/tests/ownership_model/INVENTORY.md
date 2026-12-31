# What lends, and what stands for it in the model

Both ways: every place production changes or decides lending state, and every
model transition with the production code that takes it. "same" means the model
calls the kernel function production calls. "other" means it is modelled by
other means. "no" means it is not modelled. Paths are under `crates/`.

## Server: events of `ownership::server::step`

| Event | Production | Model | How |
|---|---|---|---|
| Hello | glidenfs/src/owner/calls.rs `hello` | `deliver` Hello, `hello` | same |
| Grant | calls.rs `grant` | `grant` | same; the lists of what is in use are built by the model |
| Access | owner/plain.rs, refusal.rs, room.rs | plain requests, moves, reclaims, ADOPT | same; `Reach` is built by the model |
| Change | owner/apply.rs | `change` | same |
| Finished | apply.rs, refusal.rs | `Finish` | same |
| Postponed | apply.rs | `Postpone` | same |
| Sync | calls.rs, owner/mod.rs `write_out` | `deliver` Sync | same; `write_out` before a planned restart is `RestartKept` |
| SyncDone, SyncFailed | owner/durable.rs, refusal.rs | `Flushed` | same |
| Topped | calls.rs `sync` | `set_aside` | same |
| Adopt | owner/adopt.rs `adopt` | `adopt` | same |
| HandedOver | adopt.rs `handed_over` | `adopt` | same |
| Release | calls.rs `release`, table.rs, a grant that cannot be told | `deliver` Release, `DeliverUntold` | same |
| Renew | adopt.rs `renew`, listing.rs | `renew` | same |
| Lapsed | plain.rs, refusal.rs | `Lapse` | same |
| OwnerEnded | ends.rs sweep, refusal.rs, store.rs `load` | `lapse`, `Die`, `restart` with `stops_lending` | same; `load`'s loop is restated |
| WillSleep, Woke | calls.rs `sleep`, `woke` | `Announce`, `resume` | same |
| Restarted | store.rs `load` | `restart` | same; a server with no table is `Server::after` in both |
| Found | owner/find.rs | `Found` handling | same |
| GraceOver | owner/mod.rs `end_grace` | `Reclaim` | same: `grace_over`; when State's own wait ends is chosen by the model |
| Tick | calls.rs `grant` | `Tick` | same |
| Gone | nothing: the shell never says it | nothing | a waiter ages out |

## Server: decisions outside `step`

| What | Production | Model | How |
|---|---|---|---|
| What becomes of an open in an ADOPT page | owner/adopt.rs `adopt_open` | `adopt` | same: `adopts` |
| Which grants a file of no known folder lies under | owner/plain.rs, `parents::places` | `reach`, `adopt` | same |
| Where a file or folder lies | volume/gate.rs `read_chain`, `folder_chain` | `chain_of`, `grant` | same: `parents::touched`, `folder` |
| New state while anyone reclaims | volume/open.rs `grace_refusal`, `grace::admit` | `new_state`, `reclaim_admission` | same |
| Grant while State waits for reclaims | calls.rs `grant` | `grant` | same: `Grant { grace }` |
| Delete a kept file | ends.rs | `Sweep` | same: `forgets` |
| Keep one more deleted file | owner/apply.rs, calls.rs `keeps_left` | `change` | same: `may_keep`, `keeps_left` |
| Index walk | owner/index.rs | `Walk`, `Spoil` | same: `index::walk`, `wants_step` |
| What a complete index lists | owner/index.rs, volume/entry.rs | `listed` | no: the model lists every name under the folder, and the code can miss one, below |
| Whether a holder may claim a change by the names it has | client/src/tree `is_fresh`, mount/own `vouched`, `vouch` | `made`, `MoveAway` | same: `may_claim`; the listing of each folder down to the file is one step |
| Whether an owner's change may run where the file is now | volume/entry.rs `placed` | `change` | same: `reach`; its `Look` answer and the holder's lookup after it are not modelled, only that nothing is refused |
| A log for a new owner is paid for | calls.rs `grant` `owner_logs` | nothing | no: a resource limit, the answer is no grant |

## Client

| Event or decision | Production | Model | How |
|---|---|---|---|
| holder::call | client/src/holder/mod.rs | programs' calls | same |
| Granted | client/src/link/talk.rs | `receive` | same |
| Renewed, Stale | talk.rs `renewal` | `receive` | same |
| Synced, Roomed, Position | talk.rs `synced_events` | `receive` | same |
| Greeted | client/src/owner.rs, `welcome` | `receive` | same |
| Unknown, Failed, Recalled, Adopted | talk.rs | `receive` | same |
| Drained, GiveBack | talk.rs, mount/pages.rs | `pump` | same |
| Written, Wanted | holder/mod.rs, mount/files.rs | `Write`, `Fsync` | same |
| Closed, Opens, Crossed, Ran, Unanswered | mount/ | `Close`, `Open`, moves | same |
| Woke, GuestRestarted, WorkerRestarted, Cleared | link, holder/mod.rs | `Wake`, `Reboot`, `Crash`, `Clear` | same |
| Yield | holder/mod.rs `without_room`, mount/own/mod.rs | `DiskFull` | same |
| What the link sends before all is reclaimed | link/talk.rs `turn`, `link_sends` | `sends`, `held_back`, `asks_for_folders` | same |
| A link that gave its owner up asks without that gate | talk.rs `turn`, `Purpose::GivenUp` | `held_back` lets an old owner's messages by | other: there is no decision but the purpose |
| Which ADOPT is sent | `adopt_turn` | `sends` | same |
| A refused reclaim | client/src/nfs/establish.rs `reclaim` | `lost_reclaim`, `reopen` | same: `refused_at` |
| Lookup by one known name before a reclaim | establish.rs `show_reclaimed` | `give_again` | other: no decision, one lookup if a name is known, and its failure only leaves the file not placed |
| Order of reclaims, and going on after a broken one | establish.rs `establish_once` | the list `half` | other: a loop over the saved opens; a broken one is begun again from the first, as a restart makes `half` whole again |
| Whether a new session reclaims at all | establish.rs `establish_once` | a server restart owes all | no: which session record the client holds, nothing of who holds what |

## The steps real runs take

The simulator's mount stories hold them to this model (`sim/world/src/replay.rs`).
`rules.rs` here has what the model asks of its own steps too; the rest of what
the replay asks is true of the model by how its world is built.

## Model transitions with no production line of their own

`Copy`, `Die`, `Crash`, `Reboot`, `Forget`, `Drift`, `NoWord`, `ADay`, `Vanish`,
`Swap`, `Look`, `Deliver`, `Dup`, `Drop`: what the world does (platform,
network, programs), not the code.

## A name a complete index can miss

The model's index lists every name under its folder. The code adds a renamed
or linked inode after the change is on disk (`volume/entry.rs` `moved`,
`link_name`), and a walk runs beside it (`owner/index.rs` `walk_step`):

1. The walk has read folder B. A change moves file `f` from A, not yet read,
   to B.
2. The walk reads A, finds nothing more, and `walk_end` makes the index whole.
3. Before `index_add` runs, a request for `f` by a handle alone (a file open
   elsewhere, a reclaim) is asked of the index, which rules the grant out.

The grant is not taken back and two answer for `f` until the add. Found by
reading; not reproduced. The set of names is the server's own code, not a
kernel function, so no model here reaches it.
