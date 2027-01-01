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
| Access with `arrives` | plain.rs `Table::ask`, volume/gate.rs `placed` (`into`) | `execute`: a holder's own rename across its edge, asked in the parts `ask` takes, beside its GRANT in flight | same; a link of a file is the same ask (no folder moves), and no plain client's or other client's arrival is its own case, being in the way as `touched` |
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
| OwnerEnded | ends.rs sweep, refusal.rs, store.rs `load` | `lapse`, `Die` | same |
| WillSleep, Woke | calls.rs `sleep`, `woke` | `Announce`, `resume` | same |
| Restarted | store.rs `load`, `server::reload` | `restart` | same: `reload`, which asks every grant back when the export lends no more; a server with no table is `Server::after` in both |
| Found | owner/find.rs | `Found` handling | same |
| GraceOver | owner/mod.rs `end_grace` | `Reclaim` | same: `grace_over`; when State's own wait ends is chosen by the model |
| Tick | calls.rs `grant` | `Tick` | same |
| Gone | nothing: the shell never says it | nothing | a waiter ages out |

## Server: decisions outside `step`

| What | Production | Model | How |
|---|---|---|---|
| What becomes of an open in an ADOPT page | owner/adopt.rs `adopt_open` | `adopt` | same: `adopts` |
| Whether a page waits for grace | volume/adopt.rs, state `open_by_handle`, `lock` (`held`) | `held_admission` | same: `grace::admit` with `Held` |
| Which grants a file of no known folder lies under | owner/plain.rs, `parents::places` | `reach`, `adopt` | same |
| Where a file or folder lies | volume/gate.rs `read_chain`, `folder_chain` | `chain_of`, `grant` | same: `parents::touched`, `folder` |
| New state while anyone reclaims | volume/open.rs `grace_refusal`, `grace::admit` | `new_state`, `reclaim_admission` | same |
| Grant while State waits for reclaims | calls.rs `grant` | `grant` | same: `Grant { grace }` |
| Delete a kept file | ends.rs | `Sweep` | same: `forgets` |
| Keep one more deleted file | owner/apply.rs, calls.rs `keeps_left` | `change` | same: `may_keep`, `keeps_left` |
| Index walk | owner/index.rs | `Walk`, `Spoil` | same: `index::walk`, `wants_step` |
| What a complete index lists | owner/index.rs, volume/entry.rs `link_name`, `move_name` | `listed`; `index_model.rs` for a change beside a walk | every name under the folder: a walk does not end beside a change (`index::walk`) |
| Whether a holder may claim a change by the names it has | client/src/tree `is_fresh`, mount/own `vouched`, `vouch` | `made`, `MoveAway` | same: `may_claim`; each folder down to the file is one step (`walked`) |
| Which folder of a node's record still counts once it is listed | client/src/tree `vouch` | `walked`, `Crash` | same: `parents::vouched`; the tree itself is other, see The walk down to an open file |
| Whether an owner's change may run where the file is now | volume/entry.rs `placed` | `change` | same: `reach`; its `Look` answer and the holder's lookup after it are not modelled, only that nothing is refused |
| Whether a plain request is read again before it is asked | owner/plain.rs `ask_table`, looks.rs `admit` | `plain`, `Carry` | same: `parents::read_again`; when a request stamps its own folder move (gate.rs, once admitted) is not modelled, the mount stories hold it; no real run holds a request in the gap |
| Where a lock call through an open the server has is answered | client/src/mount/own/locks.rs `through_server` | `lock`, `unlock` with `served_open` | same: `lock_through`, whose `usable` the model always says yes to: a lost open is not modelled |
| Whether such a program's first lock waits for its folder | locks.rs `await_lending`, ownership/asks.rs `lately` | the model asks and locks in any order | no: waiting only has less happen |
| A log for a new owner is paid for | calls.rs `grant` `owner_logs` | nothing | no: a resource limit, the answer is no grant |

## Client

| Event or decision | Production | Model | How |
|---|---|---|---|
| holder::call | client/src/holder/mod.rs | programs' calls | same |
| Granted | client/src/link/talk.rs | `receive` | same |
| Renewed, Stale | talk.rs `renewal` | `receive` | same |
| Synced, Roomed, Position | talk.rs `synced_events` | `receive` | same |
| Greeted, and a server ahead of the log | client/src/link/talk.rs `welcomed`, `welcome`, `outrun` | `receive`, `welcome` | same: a holder told `woke(copy)` by what HELLO showed does what the link does but take a new client name |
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

## What is lent stays in no other's use

GRANT promises that nothing another client has open, locked or delegated lies
under the folder. `lent_apart` asks it of every grant after every step. A
reclaim still owed and a deleted file, which lies nowhere, are not uses. The
replay does not ask it: a real server says what is in use only at a GRANT, and
no story with the bug put back had the holder ask for another after it. The model's files stay where they are,
but for one a holder's own rename or link brings in while another uses it
(`World::landed`).

## Model transitions with no production line of their own

`Copy`, `Snapshot`, `Restore`, `Die`, `Crash`, `Reboot`, `Forget`, `Drift`, `NoWord`, `ADay`, `Vanish`,
`Swap`, `Look`, `Deliver`, `Dup`, `Drop`: what the world does (platform,
network, programs), not the code.

## Teeth

Each fault that names a scenario of these models, applied alone, and that
scenario run. 51 of 51 are caught (52 runs), 0 green. Time is the run without
the build. The other ownership faults (124) name kernel, client or mount tests
only and have not been tried against the model.

`mut_ownership_wait_spends_room` was first green (1182 s): the model reached
the waiting write and had no property for what it took. It has one now (`made`:
a call told to wait leaves the room of its grants as it was).

| Fault | Scenario | Red by | Seconds |
|---|---|---|---|
| `mut_ownership_adopt_asks_in_grace` | `two_reclaim_with_indexes_late_or_given_up_in_time` | every waiter is served | 1 |
| `mut_ownership_adopt_ungranted` | `kept_files_forgotten` | nothing forbidden happened | 1 |
| `mut_ownership_adopt_waits_in_grace` | `two_reclaim_with_indexes_late_or_given_up_in_time` | every waiter is served | 1 |
| `mut_ownership_applied_on_start` | `slow_server` | a running change is its owner's | 2 |
| `mut_ownership_awaited_leaves` | `answered_again` | nothing forbidden happened | 0 |
| `mut_ownership_border_local` | `borders` | nothing forbidden happened | 1 |
| `mut_ownership_crossing_unheld` | `borders` | nothing forbidden happened | 1 |
| `mut_ownership_earlier_name_claims` | `a_file_moved_while_its_folder_is_not_lent` | nothing forbidden happened | 4 |
| `mut_ownership_ends_running` | `slow_server` | a running change is its owner's | 2 |
| `mut_ownership_forgets_open` | `kept_files_forgotten` | a file open and deleted keeps its name | 1 |
| `mut_ownership_generation_ignored` | `copies` | one owner, and it has seen everything | 0 |
| `mut_ownership_give_back_early` | `lent_names` | nothing forbidden happened | 1 |
| `mut_ownership_grace_grants` | `server_restart` | nothing forbidden happened | 0 |
| `mut_ownership_grant_cooled` | `company` | nothing forbidden happened | 0 |
| `mut_ownership_grant_keeps_lapsed` | `locks` | one owner, and it has seen everything | 14 |
| `mut_ownership_index_ends_beside_a_change` | `a_complete_index_misses_no_name` | a complete index lists the file | 0 |
| `mut_ownership_keeps_unspent` | `kept_files` | nothing forbidden happened | 1 |
| `mut_ownership_lapsed_taken` | `cut_nobody_minds` | nothing is lost without a cause | 1 |
| `mut_ownership_lease_unchecked` | `pauses` | nothing forbidden happened | 1 |
| `mut_ownership_lends_in_state_grace` | `a_server_without_its_table` | nothing forbidden happened | 0 |
| `mut_ownership_lend_unrecorded` | `lent_names` | nothing forbidden happened | 1 |
| `mut_ownership_listing_forgets_unsaved` | `restart_with_room` | nothing forbidden happened | 1 |
| `mut_ownership_lock_silent` | `locks` | a lock is never silently gone | 3 |
| `mut_ownership_lets_go_here_beside_the_server` | `opened_at_the_server` | nothing forbidden happened | 0 |
| `mut_ownership_loss_silent` | `lossy` | every waiter is served | 2 |
| `mut_ownership_own_arrival_passes` | `own_rename_into_a_folder_asked_for` | what is lent is in no other's use | 1 |
| `mut_ownership_moving_above_lent` | `running_move` | one owner, and it has seen everything | 0 |
| `mut_ownership_numbers_restart` | `server_restart` | nothing forbidden happened | 1 |
| `mut_ownership_outlives_lease` | `drift` | nothing forbidden happened | 1 |
| `mut_ownership_plain_passes` | `sharing` | one owner, and it has seen everything | 0 |
| `mut_ownership_postponed_takes_position` | `postponed` | saved is durable and in order | 0 |
| `mut_ownership_ran_forgotten` | `a_crash_with_a_request_at_the_server` | nothing forbidden happened | 0 |
| `mut_ownership_recall_unknown_kept` | `pauses` | an announced pause completes | 0 |
| `mut_ownership_record_alone_claims` | `a_file_moved_and_the_worker_restarted` | nothing forbidden happened | 1 |
| `mut_ownership_release_undrained` | `mapped_writes` | nothing forbidden happened | 0 |
| `mut_ownership_reload_ends_grants` | `a_restart_that_lends_no_more` | nothing forbidden happened | 1 |
| `mut_ownership_reload_keeps_table_room` | `restart_with_room` | nothing forbidden happened | 2 |
| `mut_ownership_set_aside_awaited` | `answered_again` | nothing forbidden happened | 1 |
| `mut_ownership_sleep_outlives_boot` | `slept_then_booted` | never reaches "a mount booted over its sleep is lent a folder under its id" (no property breaks) | 6 |
| `mut_ownership_sleep_outlives_boot` | `slept_then_mounted_again` | never reaches "a mount booted over its sleep is lent a folder under its id" (no property breaks) | 4 |
| `mut_ownership_stale_move_answered` | `a_folder_carried_under_a_lent_one` | nothing forbidden happened | 1 |
| `mut_ownership_moved_folder_trusted` | `a_folder_carried_under_a_lent_one` | nothing forbidden happened | 1 |
| `mut_ownership_synced_before_room` | `short_room` | nothing forbidden happened | 0 |
| `mut_ownership_taken_name_lent` | `a_name_that_changes_under_a_move` | nothing forbidden happened | 0 |
| `mut_ownership_unplaced_admitted` | `unplaced` | nothing forbidden happened | 0 |
| `mut_ownership_unplaced_busy_lent` | `unplaced` | nothing forbidden happened | 0 |
| `mut_ownership_wait_spends_room` | `limits` | nothing forbidden happened | 4 |
| `mut_ownership_worker_loses_answered` | `holder_crash` | saved is durable and in order | 1 |
| `owner_removed_folder_placed` | `a_removed_folder_is_not_lent` | nothing forbidden happened | 0 |
| `owner_taken_name_not_looked_again` | `a_folder_made_and_lent_under_a_move` | nothing forbidden happened | 0 |
| `own_remount_keeps_number` | `remount_and_server` | saved is durable and in order | 2 |
| `own_renewed_before_gone` | `renewal_of_a_grant_gone` | nothing forbidden happened | 0 |
| `own_welcome_compares_nothing` | `crash_and_a_lost_message` | never reaches "a HELLO's answer names a grant whose reply was lost" (no property breaks) | 23 |

Two are caught only because a witness is never reached, no property breaking:
`mut_ownership_sleep_outlives_boot` (the folder is never lent to the booted
mount) and `own_welcome_compares_nothing` (no HELLO's answer names a grant
whose reply was lost).

## The walk down to an open file

A holder's tree is, for each name, whether the worker has it and whether a
record still gives it (`world::LINKS`). A walk lists one folder a step
(`walked`, as `Mount::vouch`), and a worker may die, or another client move,
between any two. Each plant is red in each:

| Scenario | What it adds | Red with |
|---|---|---|
| `a_folder_moved_and_the_worker_restarted` | a folder over the open file renamed by another client; two records, two listings | `mut_ownership_record_alone_claims`, `mut_ownership_earlier_name_claims` |
| `a_file_with_two_names_and_the_worker_restarted` | a record with two folders, one the file has left | `mut_ownership_record_alone_claims` |

A new mount has a new memory file, so no name and no record (`mount_again`);
it has what it lists and what it looks up to open. Both are bounded to one
change after the grant, for the run time: a change before the new mount and
another after it are not explored beside a move.

| Scenario | What it adds | Red with |
|---|---|---|
| `a_file_moved_and_mounted_again` | the same boot, mounted again | `mut_ownership_earlier_name_claims` |
| `a_folder_moved_and_booted_again` | booted again, the disk keeping all or what was durable; a folder moves | `mut_ownership_earlier_name_claims` |

No plant is caught by these two alone: the one above is red without a new mount
too.

## Not covered

- The client's tree is modelled, not run: the model calls only `vouched` and
  `may_claim`. A holder's own rename (`Tree::renamed`), a rename that stays
  under the lent folder, and a third folder for one record are not modelled.
- A rename or link by the holder is asked with the file and where it goes, not
  the folder it leaves.
- The guest kernel knows the moved file from the start, opened or not.
- `mut_ownership_sleep_outlives_boot` and `own_welcome_compares_nothing` are
  caught by a witness alone: no broken promise yet.
- `own_refused_slot_counted` is not caught: the lent phase `answerable` passes
  with it. A slot that counted a refused request is answered MISORDERED and
  stepped back (`nfs::decide`), so the fault now costs a round trip and hangs
  nothing.
- A file the holder opened at the server is modelled by its locks alone
  (`opened_at_the_server`): not its open at a server restart or a copy.
- The 124 faults above.
