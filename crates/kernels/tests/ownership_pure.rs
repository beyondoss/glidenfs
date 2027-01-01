//! The small kernels, case by case.
use glidenfs_kernels::ownership::holder::{self, Clock, Due, Event, Holder, Room, gone, step};
use glidenfs_kernels::ownership::parents::{Since, index_room, running_at, touched};
use glidenfs_kernels::ownership::redo::{Found, Keep, Mark, found, keep, marked, reloaded};
use glidenfs_kernels::ownership::room::{Disk, Promise, SHARE, Takes, topped};
use glidenfs_kernels::ownership::server::{self, Reason, Reply, Server};
use glidenfs_kernels::ownership::valid::{Data, From, is_source, plan};
use glidenfs_kernels::ownership::window::{
    Naming, WINDOW, forgets_handle, keeps, may_name_by_id, naming,
};
use glidenfs_kernels::ownership::{
    Boot, CAP_BYTES, CAP_ENTRIES, CrossId, GrantId, LEASE, LEND, Millis, Node, NodeId, OwnerId,
    Position, Principal,
};

/// Each byte of `lo .. hi` as the plan has it.
fn bytes(log: &[Data], size_then: u64, lo: u64, hi: u64) -> Vec<Option<From>> {
    let runs = plan(&log.to_vec(), size_then, lo, hi);
    (lo..hi)
        .map(|x| {
            let run = runs.iter().find(|r| r.lo <= x && x < r.hi);
            run.map(|r| r.from)
        })
        .collect()
}

#[test]
fn a_truncate_cuts_the_writes_before_it() {
    // Write 100 bytes, truncate to 10, grow to 100: byte 50 is a zero.
    let log = [
        Data::Write { at: 0, len: 100 },
        Data::Truncate { size: 10 },
        Data::Truncate { size: 100 },
    ];
    assert_eq!(bytes(&log, 0, 50, 51), [Some(From::Zero)]);
    assert_eq!(
        bytes(&log, 200, 9, 11),
        [Some(From::Ring { entry: 0 }), Some(From::Zero)]
    );
}

#[test]
fn an_entry_the_server_holds_durably_is_not_read_from_the_log() {
    let durable = Some(Position(7));
    assert!(!is_source(Position(6), durable));
    assert!(!is_source(Position(7), durable));
    assert!(is_source(Position(8), durable));
    // A file the server has no name for yet is the log's alone.
    assert!(is_source(Position(6), None));
}

#[test]
fn a_read_takes_the_newest_write_then_the_server_then_zeros() {
    let log = [Data::Write { at: 2, len: 2 }, Data::Write { at: 3, len: 2 }];
    let (old, new) = (From::Ring { entry: 0 }, From::Ring { entry: 1 });
    let want = [From::Server, From::Server, old, new, new, From::Zero];
    assert_eq!(bytes(&log, 2, 0, 6), want.map(Some));
}

#[test]
fn the_mark_never_goes_back_and_always_changes() {
    let old = Mark {
        position: Position(10),
        saved: Position(6),
        count: 3,
    };
    for (position, synced, want) in [
        (4, false, (10, 6)),
        (4, true, (10, 6)),
        (10, false, (10, 6)),
        (8, true, (10, 8)),
        (12, false, (12, 6)),
        (12, true, (12, 12)),
    ] {
        let new = marked(old, Position(position), synced);
        assert_eq!(
            (new.position.0, new.saved.0, new.count),
            (want.0, want.1, 4),
            "{position} {synced}"
        );
    }
    for (table, unsaved, want) in [(2, false, 6), (8, false, 8), (2, true, 2)] {
        assert_eq!(reloaded(Position(table), old, unsaved).0, want);
    }
}

#[test]
fn a_kept_file_is_safe_before_its_name_goes() {
    for (linked, taken, link, take) in [
        (false, false, true, true),
        (true, false, false, true),
        (false, true, false, false),
        (true, true, false, false),
    ] {
        assert_eq!(keep(linked, taken), Keep { link, take });
    }
}

#[test]
fn an_id_with_no_place_is_skipped_only_if_removed() {
    assert_eq!(found(true, false), Found::Use);
    assert_eq!(found(true, true), Found::Use);
    assert_eq!(found(false, true), Found::Skip);
    assert_eq!(found(false, false), Found::Fail);
}

#[test]
fn one_principal_has_at_most_half_of_the_index_room() {
    assert_eq!(index_room(0, 0, 16), 8);
    assert_eq!(index_room(8, 8, 16), 0);
    assert_eq!(index_room(8, 0, 16), 8);
    assert_eq!(index_room(14, 0, 16), 2);
    assert_eq!(index_room(16, 0, 16), 0);
}

/// A chain read at 3, at 9: what was changed after it was read, and by whom.
#[test]
fn a_folder_move_unplaces_every_running_chain_and_a_file_rename_only_its_own_file() {
    let chain = vec![NodeId(1), NodeId(2)];
    for (folders, object, own, placed) in [
        (3, 3, false, true),
        // A file elsewhere was renamed: no chain is wrong.
        (3, 0, false, true),
        // Another request renamed this one.
        (3, 4, false, false),
        // This request did: what it holds is within what it claims.
        (3, 4, true, true),
        // A folder moved, whoever moved it and whatever the chain ends in.
        (4, 0, false, false),
        (4, 4, true, false),
    ] {
        let since = Since { folders, object };
        let found = running_at(chain.clone(), 3, 9, since, own);
        assert_eq!(!found.is_empty(), placed, "{since:?} own {own}");
    }
    let unsaid = running_at(
        chain,
        u64::MAX,
        9,
        Since {
            folders: 0,
            object: 0,
        },
        true,
    );
    assert!(unsaid.is_empty(), "a chain not yet said to be read");
}

#[test]
fn only_a_file_with_one_name_is_remembered() {
    let chain = vec![NodeId(1), NodeId(2)];
    assert_eq!(touched(1, Some(chain.clone())), chain);
    for (links, known) in [(2, Some(chain.clone())), (0, Some(chain)), (1, None)] {
        assert!(touched(links, known).is_empty(), "{links}");
    }
}

/// The server says how many more deleted files it can keep: a holder keeps no
/// more than that by itself, however many grants it has, and the next one goes
/// to the server. A count heard again takes off what the log has kept since.
#[test]
fn no_more_is_kept_alone_than_the_server_has_room_for() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let granted = |number, upto, keeps| holder::Event::Granted {
        number: GrantId(number),
        node: chain(&[number]),
        upto: Position(upto),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps,
        room: Room {
            opens: 8,
            locks: 8,
            blocks: 100,
            inodes: 8,
        },
    };
    let remove = |h, folder| {
        let kind = holder::Kind::Change {
            bytes: 0,
            takes: Takes::Name,
            keeps: true,
        };
        let call = holder::Call {
            id: CrossId(0),
            names: vec![chain(&[folder, 9])],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind,
        };
        holder::call(h, call, clock)
    };
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let (holder, _) = step(holder, granted(1, 0, 2), clock);
    let (holder, first) = remove(holder, 1);
    let (holder, second) = remove(holder, 1);
    assert_eq!(
        (first, second),
        (holder::Answer::Local, holder::Answer::Local)
    );
    // The server had applied neither when it counted 5.
    let (holder, _) = step(holder, granted(2, 0, 5), clock);
    assert_eq!(holder.keeps, 3);
    // It had applied the first: only the second is still to be taken off.
    let (holder, _) = step(holder, granted(3, 1, 5), clock);
    assert_eq!(holder.keeps, 4);
    // Counted before the log let go of what it now holds no longer.
    let (holder, _) = step(holder, Event::Written { upto: Position(2) }, clock);
    let (holder, _) = step(holder, Event::Synced { upto: Position(2) }, clock);
    let (holder, _) = step(holder, granted(4, 1, 50), clock);
    assert_eq!(holder.keeps, 4);
    let (holder, _) = step(holder, granted(5, 2, 0), clock);
    let (holder, third) = remove(holder, 1);
    // Its grant goes back first, as when it has no room left.
    assert_eq!(third, holder::Answer::Wait);
    assert_eq!(holder::log_end(&holder), Position(2));
}

#[test]
fn a_file_open_at_a_loss_stays_gone() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let mut h = Holder::new(LEASE, LEND, CAP_ENTRIES, CAP_BYTES, Boot(1));
    let since = h.losses;
    for event in [Event::Failed, Event::Failed, Event::Cleared] {
        h = step(h, event, clock).0;
        assert!(gone(since, h.losses), "gone for good");
    }
    assert!(!h.lost, "a cleared holder starts again");
    assert_eq!(h.losses, since + 1, "one loss, however often it is said");
    assert!(!gone(h.losses, h.losses), "a file opened since is served");
}

/// Holders remember the numbers of a table that was lost.
#[test]
fn a_table_started_after_a_lost_one_gives_later_numbers() {
    let (_, reply) = ask(
        Server::after(LEASE, GrantId(100)),
        &[1],
        Vec::new(),
        Vec::new(),
    );
    assert!(
        matches!(reply, Reply::Granted { number, .. } if number.0 > 100),
        "{reply:?}"
    );
}

fn chain(nodes: &[u64]) -> Node {
    nodes.iter().map(|&n| NodeId(n)).collect()
}

/// Owner 1 asks for the folder `nodes` ends in.
fn ask(s: Server, nodes: &[u64], busy: Vec<Node>, moving: Vec<Node>) -> (Server, Reply) {
    let event = server::Event::Grant {
        grace: false,
        owner: OwnerId(1),
        principal: Principal(1),
        boot: Boot(1),
        chain: chain(nodes),
        busy,
        held: Vec::new(),
        moving,
        taking: Vec::new(),
        revoked: false,
        stale: false,
        // Room for a second grant beside what the first keeps.
        free: Disk {
            blocks: 4 * SHARE.blocks,
            inodes: 4 * SHARE.inodes,
        },
    };
    let (s, out) = server::step(s, event, Millis(0));
    (s, out.reply)
}

#[test]
fn a_file_of_unknown_folder_meets_every_other_grant() {
    let (s, _) = ask(Server::new(LEASE), &[1, 2], Vec::new(), Vec::new());
    for (who, admitted) in [(1, true), (9, false)] {
        let event = server::Event::Access {
            who: OwnerId(who),
            touched: vec![Node::new()],
            moves: false,
            arrives: false,
            stale: false,
        };
        let (_, out) = server::step(s.clone(), event, Millis(0));
        assert_eq!(out.reply == Reply::Admit, admitted, "{who}");
    }
}

/// Also with another grant left to its owner: the folder given back would be
/// lent on with the change still writing in it.
#[test]
#[allow(clippy::panic)]
fn a_grant_is_not_given_back_while_a_change_under_it_runs() {
    let (s, _) = ask(Server::new(LEASE), &[1, 2], Vec::new(), Vec::new());
    let (s, reply) = ask(s, &[3], Vec::new(), Vec::new());
    let Reply::Granted { number, .. } = reply else {
        panic!("{reply:?}");
    };
    let change = server::Event::Change {
        owner: OwnerId(1),
        boot: Boot(1),
        number,
        seq: Position(1),
        took: Disk::default(),
    };
    let (s, out) = server::step(s, change, Millis(0));
    assert_eq!(out.reply, Reply::Apply { seq: Position(1) });
    let release = || server::Event::Release {
        owner: OwnerId(1),
        number,
    };
    let (s, out) = server::step(s, release(), Millis(0));
    assert_eq!(out.reply, Reply::Wait);
    assert_eq!(s.grants.len(), 2);
    let finished = server::Event::Finished {
        owner: OwnerId(1),
        seq: Position(1),
        errno: None,
        took: None,
    };
    let (s, _) = server::step(s, finished, Millis(0));
    let (s, out) = server::step(s, release(), Millis(0));
    assert_eq!(out.reply, Reply::Released { number });
    assert_eq!(s.grants.len(), 1);
}

#[test]
fn nothing_is_lent_while_a_file_of_unknown_folder_is_in_use() {
    let (_, reply) = ask(Server::new(LEASE), &[1, 2], vec![Node::new()], Vec::new());
    assert_eq!(reply, Reply::Refused(Reason::BusyUnplaced));
}

#[test]
fn a_folder_is_not_lent_under_a_running_move() {
    // What is moving is above the folder asked for, the folder, or in it.
    for moving in [&[1][..], &[1, 2, 3], &[1, 2, 3, 4]] {
        let (_, reply) = ask(
            Server::new(LEASE),
            &[1, 2, 3],
            Vec::new(),
            vec![chain(moving)],
        );
        assert_eq!(reply, Reply::Refused(Reason::Moving), "{moving:?}");
    }
    let (_, reply) = ask(Server::new(LEASE), &[1, 2], Vec::new(), vec![chain(&[5])]);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

/// A give-back that cannot be made yet is not owed, or the link asks for it
/// again and again with nothing between.
#[test]
fn a_give_back_held_back_by_a_request_is_not_due() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let at = |now| Clock {
        now: Millis(now),
        generation: 0,
    };
    let sent = holder::Call {
        id: CrossId(1),
        names: vec![chain(&[1, 2])],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: holder::Kind::Outside,
    };
    let (holder, answer) = holder::call(holder, sent, at(0));
    let id = match answer {
        holder::Answer::After { id, .. } => Some(id),
        _ => None,
    };
    assert!(id.is_some(), "{answer:?}");
    let Some(id) = id else { return };
    let number = GrantId(1);
    let event = holder::Event::Granted {
        number,
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 0,
            locks: 0,
            blocks: 0,
            inodes: 0,
        },
    };
    let (holder, _) = holder::step(holder, event, at(0));
    let (holder, _) = holder::step(holder, Event::Recalled { number }, at(0));
    let (holder, _) = holder::step(holder, Event::Drained { number }, at(0));
    let (holder, _) = holder::step(holder, Event::Adopted { number }, at(0));
    let over = at(LEND.0 + 1);
    let back = Due::GiveBack { number };
    assert!(!holder::due(&holder, over).contains(&back));
    let (holder, _) = holder::step(holder, Event::Crossed { id }, over);
    assert!(holder::due(&holder, over).contains(&back));
    let (_, tell) = holder::step(holder, Event::GiveBack { number }, over);
    assert_eq!(tell, holder::Tell::Release { number });
}

#[test]
fn due_lists_the_same_until_the_time_it_says() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let at = |now| Clock {
        now: Millis(now),
        generation: 0,
    };
    assert_eq!(holder::next_due(&holder, at(0)), None);
    let event = holder::Event::Granted {
        number: GrantId(1),
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 0,
            locks: 0,
            blocks: 0,
            inodes: 0,
        },
    };
    let (holder, _) = holder::step(holder, event, at(0));
    // Two thirds of the lease are trusted; the last third of them renews.
    let renew = LEASE.0 / 3;
    assert_eq!(holder::next_due(&holder, at(0)), Some(Millis(renew)));
    assert_eq!(holder::due(&holder, at(renew - 1)), []);
    assert_eq!(holder::due(&holder, at(renew)), [Due::Renew]);
    assert_eq!(holder::next_due(&holder, at(renew)), None);
}

/// Only a file with one name is in one folder: only it is refused for being in
/// another, and one with two is looked up, then runs where the owner reached
/// it.
#[test]
fn a_file_with_two_names_is_reached_where_the_owner_found_it() {
    use glidenfs_kernels::ownership::parents::{Reach, reach};
    assert_eq!(reach(1, Some(true), false), Reach::Run);
    assert_eq!(reach(1, Some(false), true), Reach::Refuse);
    assert_eq!(reach(2, Some(false), false), Reach::Look);
    assert_eq!(reach(2, Some(false), true), Reach::Run);
    assert_eq!(reach(2, Some(true), false), Reach::Look);
    assert_eq!(reach(1, None, false), Reach::Look);
}

/// A server that crashes can undo a create its holder has the handle of, and
/// one that has run on has dropped its id: a create is named by handle once its
/// reply is read or it is durable, by id inside the window, else not yet.
#[test]
fn a_new_object_is_named_by_id_until_its_create_is_durable() {
    let create = Position(3);
    let named = |durable, read, at| naming(Some(create), Position(durable), read, Position(at));
    assert_eq!(
        naming(None, Position(0), false, Position(1)),
        Naming::Handle
    );
    assert_eq!(named(3, false, 4), Naming::Handle);
    assert_eq!(named(2, true, 4), Naming::Handle);
    assert_eq!(named(2, false, 4), Naming::Id);
    assert_eq!(named(2, false, 3 + WINDOW), Naming::Id);
    assert_eq!(named(2, false, 4 + WINDOW), Naming::Wait);
}

/// The server keeps a create's id for as long as an entry may name it, and no
/// longer.
#[test]
fn an_id_is_kept_for_its_window() {
    let create = Position(3);
    assert!(may_name_by_id(create, Position(3 + WINDOW)));
    assert!(!may_name_by_id(create, Position(4 + WINDOW)));
    assert!(keeps(create, Position(0)));
    assert!(keeps(create, Position(2 + WINDOW)));
    assert!(!keeps(create, Position(3 + WINDOW)));
}

/// A handle read from another server instance names nothing where the create
/// may not have survived.
#[test]
fn a_new_instance_takes_back_what_was_not_durable() {
    assert!(forgets_handle(Position(3), Position(2), true));
    assert!(!forgets_handle(Position(3), Position(3), true));
    assert!(!forgets_handle(Position(3), Position(2), false));
}

/// What the server says it has is taken only up to the first create with no
/// handle, or the answer that gives it is never asked for again.
#[test]
fn a_holder_takes_no_create_as_applied_without_its_handle() {
    let heard = |said, durable, unmade: Option<u64>| {
        holder::heard(Position(said), Position(durable), unmade.map(Position)).0
    };
    assert_eq!(heard(9, 2, Some(5)), 4);
    assert_eq!(heard(5, 4, Some(5)), 4);
    assert_eq!(heard(4, 2, Some(5)), 4);
    assert_eq!(heard(9, 2, None), 9);
    // Durable already: nothing sends it again, so it holds nothing back.
    assert_eq!(heard(9, 5, Some(5)), 9);
}

/// A create is waited for only past what is durable; no handle comes for one
/// the server says it took and names none for; and a server that answers short
/// of what it had saved has lost it.
#[test]
fn what_is_past_waiting_for_and_what_is_rolled_back() {
    assert!(holder::waits(Position(5), Position(4)) && !holder::waits(Position(5), Position(5)));
    let never = |taken, named| holder::never_named(Position(5), Position(taken), named);
    assert!(never(5, false) && never(9, false) && !never(4, false) && !never(9, true));
    let back = |said, known| holder::rolled_back(Position(said), Position(known));
    assert!(back(3, 4) && !back(4, 4) && !back(5, 4));
}

/// A client that keeps working in a folder asks for it while its own request is
/// there.
#[test]
fn only_another_clients_request_bars_a_grant() {
    let look = |client, nodes: &[u64]| server::Look {
        client,
        node: chain(nodes),
    };
    let looks = vec![look(1, &[1, 2]), look(2, &[1, 3]), look(1, &[1])];
    assert_eq!(server::bars(looks, 1), [chain(&[1, 3])]);
}

/// A request sent to the server before the grant was given may not have run:
/// until it has, the folder is not read as ours, what depends on it waits, and
/// the grant is not given back.
/// Not shown here or by any run: that the mount asks [`holder::changing`] where
/// it lists a folder and keeps attributes (`mount/own/fill.rs`).
#[test]
fn a_request_still_at_the_server_is_waited_for_under_a_new_grant() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let change = |id, names, kind| holder::Call {
        id: CrossId(id),
        names,
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind,
    };
    // P: a create of `1/2`, at the server.
    let (holder, sent) = holder::call(
        holder,
        change(1, vec![chain(&[1, 2])], holder::Kind::Outside),
        clock,
    );
    assert!(matches!(sent, holder::Answer::After { .. }), "{sent:?}");
    let number = GrantId(1);
    let event = holder::Event::Granted {
        number,
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 8,
            locks: 8,
            blocks: 8,
            inodes: 8,
        },
    };
    let (holder, _) = holder::step(holder, event, clock);
    assert!(holder::changing(&holder, &chain(&[1])));
    assert!(!holder::changing(&holder, &chain(&[3])));
    let dependent = change(2, vec![chain(&[1, 2, 3])], holder::Kind::Outside);
    let (holder, answer) = holder::call(holder, dependent, clock);
    assert_eq!(answer, holder::Answer::Wait);
    let (holder, _) = holder::step(holder, holder::Event::Recalled { number }, clock);
    let (_, tell) = holder::step(holder, holder::Event::GiveBack { number }, clock);
    assert_eq!(tell, holder::Tell::Done);
}

/// A holder of nothing, asked for a grant back: the server may be waiting for
/// it, so it is told at once.
#[test]
fn a_grant_the_holder_does_not_have_is_given_back_at_once() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let number = GrantId(7);
    let (_, tell) = holder::step(holder, holder::Event::Recalled { number }, clock);
    assert_eq!(tell, holder::Tell::Release { number });
}

/// A request that crosses a grant waits until the grant is given back: sent with
/// the grant still held, the server would have to take it from under it.
#[test]
fn a_crossing_is_not_sent_while_its_own_grant_is_held() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let event = holder::Event::Granted {
        number: GrantId(1),
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 0,
            locks: 0,
            blocks: 0,
            inodes: 0,
        },
    };
    let (holder, _) = holder::step(holder, event, clock);
    let rename = holder::Call {
        id: CrossId(1),
        names: vec![chain(&[1, 2]), chain(&[3, 4])],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: holder::Kind::Outside,
    };
    let (_, answer) = holder::call(holder, rename, clock);
    assert_eq!(answer, holder::Answer::Wait);
}

fn at_server(holder: Holder, id: u64, names: &[u64]) -> (Holder, holder::Answer) {
    let call = holder::Call {
        id: CrossId(id),
        names: vec![chain(names)],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: holder::Kind::Outside,
    };
    holder::call(
        holder,
        call,
        Clock {
            now: Millis(0),
            generation: 0,
        },
    )
}

/// A call of a request ran and the next one waits: its record holds nothing
/// back, and asked again, by this worker or a successor, after the folder was
/// lent, the request still goes to the server and is not made here again.
#[test]
fn a_request_that_ran_goes_to_the_server_though_lent_since() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let (holder, sent) = at_server(holder, 1, &[1, 2]);
    let (holder, _) = step(holder, Event::Ran { id: CrossId(1) }, clock);
    let grant = Event::Granted {
        number: GrantId(1),
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        room: Room {
            opens: 0,
            locks: 0,
            blocks: 0,
            inodes: 0,
        },
        keeps: 0,
    };
    let (holder, _) = step(holder, grant, clock);
    let ask = |holder: &Holder, id| {
        let call = holder::Call {
            id: CrossId(id),
            names: vec![chain(&[1, 2])],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind: holder::Kind::Read,
        };
        holder::call(holder.clone(), call, clock).1
    };
    assert_eq!(ask(&holder, 1), sent);
    assert_eq!(ask(&holder, 2), holder::Answer::Local);
}

/// What a new worker finds: a request with no answer keeps its record and gets
/// the same answer whatever it names now; the record of any other is ended.
#[test]
fn a_new_worker_keeps_the_record_of_a_request_with_no_answer() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let (holder, _) = at_server(holder, 1, &[1, 2]);
    let (holder, sent) = at_server(holder, 2, &[1, 3]);
    let held = vec![CrossId(2), CrossId(9)];
    let (holder, _) = step(holder, Event::Unanswered { held }, clock);
    assert_eq!(
        holder.crossings.iter().map(|c| c.id.0).collect::<Vec<_>>(),
        [2]
    );
    let (again, answer) = at_server(holder.clone(), 2, &[1, 4]);
    assert_eq!(answer, sent);
    assert_eq!(again, holder);
}

/// A loss: a request that waited for a change the server does not hold never
/// goes, also in the next log; one that waited for nothing still does.
#[test]
fn a_loss_ends_a_request_that_waited_for_the_log() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let (holder, covered) = at_server(holder, 1, &[5]);
    let grant = Event::Granted {
        number: GrantId(1),
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        room: Room {
            opens: 8,
            locks: 8,
            blocks: 8,
            inodes: 8,
        },
        keeps: 0,
    };
    let (holder, _) = step(holder, grant, clock);
    let change = holder::Call {
        id: CrossId(2),
        names: vec![chain(&[1, 2])],
        links: 1,
        opened: None,
        write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
        kind: holder::Kind::Change {
            bytes: 0,
            takes: glidenfs_kernels::ownership::room::Takes::File,
            keeps: false,
        },
    };
    let (holder, answer) = holder::call(holder, change, clock);
    assert_eq!(answer, holder::Answer::Local);
    // A create, a write and an open the grant has no room for: each waits at
    // the border for the change logged above.
    let file = glidenfs_kernels::ownership::room::Takes::File;
    let write = glidenfs_kernels::ownership::room::Takes::Write { offset: 0, len: 1 };
    let kinds = [
        holder::Kind::Change {
            bytes: 0,
            takes: file,
            keeps: false,
        },
        holder::Kind::Change {
            bytes: 1,
            takes: write,
            keeps: false,
        },
        holder::Kind::Open,
    ];
    let mut holder = holder;
    let mut waited = Vec::new();
    for (id, kind) in (3..).zip(kinds) {
        let call = holder::Call {
            id: CrossId(id),
            names: vec![chain(&[6, id])],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind,
        };
        let (next, answer) = holder::call(holder, call, clock);
        holder = next;
        waited.push((id, answer, Position(1), holder::Saved::Lost));
    }
    let (holder, _) = step(holder, Event::Failed, clock);
    let (holder, _) = step(holder, Event::Cleared, clock);
    waited.push((1, covered, Position(0), holder::Saved::Yes));
    for (id, was, before, now) in waited {
        assert!(
            matches!(was, holder::Answer::After { upto, .. } if upto == before),
            "{id}: {was:?}"
        );
        let (_, answer) = at_server(holder.clone(), id, &[7]);
        assert!(
            matches!(answer, holder::Answer::After { upto, .. } if holder::saved(&holder, upto) == now),
            "{id}: {answer:?}"
        );
    }
}

// Kept: the shell asks `clear` in place of a step, and no wire test reaches a
// waiter left by one who is let through.
#[test]
fn clear_is_false_where_a_step_would_settle_something() {
    use glidenfs_kernels::ownership::{
        GrantId, Millis, NodeId, OwnerId, Principal,
        server::{Grant, Waiter, clear},
    };
    let node = |ids: &[u64]| ids.iter().copied().map(NodeId).collect::<Vec<_>>();
    let grants = vec![Grant {
        number: GrantId(1),
        owner: OwnerId(1),
        principal: Principal(1),
        node: node(&[1, 2]),
    }];
    let waiters = vec![Waiter {
        who: OwnerId(3),
        node: node(&[1]),
        moves: false,
        until: Millis(9),
    }];
    let ask = |who, ids: &[u64]| clear(&grants, &waiters, OwnerId(who), &vec![node(ids)]);
    assert!(ask(2, &[1, 4]));
    assert!(ask(1, &[1, 2, 5]), "its own grant");
    assert!(!ask(2, &[1, 2, 5]), "under another's grant");
    assert!(!ask(2, &[]), "not known where");
    assert!(!ask(3, &[1, 4]), "remembered as waiting");
}

const NOW: u64 = 1_000;
/// More than half a lease.
const STEP: u64 = LEASE.0 * 3 / 5;

/// Owner 1 holds the folder 1/2, and owner 2 has been told to wait for it.
fn waited_for() -> Server {
    let (s, _) = ask(Server::new(LEASE), &[1, 2], Vec::new(), Vec::new());
    let (s, reply) = access(s, NOW);
    assert_eq!(reply, Reply::Wait);
    s
}

fn access(s: Server, at: u64) -> (Server, Reply) {
    let event = server::Event::Access {
        who: OwnerId(2),
        touched: vec![chain(&[1, 2])],
        moves: false,
        arrives: false,
        stale: false,
    };
    let (s, out) = server::step(s, event, Millis(at));
    (s, out.reply)
}

/// Change `seq` of owner 1 runs.
fn runs(s: Server, seq: u64, at: u64) -> Server {
    let number = s.grants.first().map(|g| g.number).unwrap_or_default();
    let change = server::Event::Change {
        owner: OwnerId(1),
        boot: Boot(1),
        number,
        seq: Position(seq),
        took: Disk::default(),
    };
    let (s, _) = server::step(s, change, Millis(at));
    let finished = server::Event::Finished {
        owner: OwnerId(1),
        seq: Position(seq),
        errno: None,
        took: None,
    };
    server::step(s, finished, Millis(at)).0
}

fn renews(s: Server, at: u64) -> (Server, Reply) {
    let renew = server::Event::Renew {
        owner: OwnerId(1),
        number: s.grants.first().map(|g| g.number).unwrap_or_default(),
    };
    let (s, out) = server::step(s, renew, Millis(at));
    (s, out.reply)
}

/// The ask at `at` finds the owner overdue: it is renewed no more, and whoever
/// waits goes on a lease later and not before.
fn cut(s: Server, at: u64) {
    let (s, reply) = access(s, at);
    assert_eq!(reply, Reply::Wait);
    let (s, reply) = renews(s, at);
    assert!(matches!(reply, Reply::Stale { .. }), "{reply:?}");
    let release = server::Event::Release {
        owner: OwnerId(1),
        number: s.grants.first().map(|g| g.number).unwrap_or_default(),
    };
    let (s, out) = server::step(s, release, Millis(at));
    assert_eq!(out.reply, Reply::Wait, "it gives nothing back early");
    let (s, reply) = access(s, at + LEASE.0 - 1);
    assert_eq!(reply, Reply::Wait, "its lease is not over");
    assert!(served(s, at + LEASE.0));
}

/// Ask once the owner is over, writing out what it is ended with.
fn served(s: Server, at: u64) -> bool {
    let (s, reply) = access(s, at);
    match reply {
        Reply::Flush { owner, upto } => {
            let done = server::Event::SyncDone { owner, upto };
            let (s, _) = server::step(s, done, Millis(at));
            access(s, at).1 == Reply::Admit
        }
        reply => reply == Reply::Admit,
    }
}

#[test]
fn an_owner_that_gets_nowhere_is_over_two_leases_later() {
    let s = waited_for();
    let (s, reply) = access(s, NOW + STEP);
    assert_eq!(reply, Reply::Wait);
    // Saying it lives, and sending a change again, are not progress.
    let (s, reply) = renews(s, NOW + STEP);
    assert!(matches!(reply, Reply::Renewed { .. }), "{reply:?}");
    let again = server::Event::Change {
        owner: OwnerId(1),
        boot: Boot(1),
        number: s.grants.first().map(|g| g.number).unwrap_or_default(),
        seq: s.logs.first().map(|l| l.applied).unwrap_or_default(),
        took: Disk::default(),
    };
    let (s, _) = server::step(s, again, Millis(NOW + STEP));
    cut(s, NOW + LEASE.0);
}

#[test]
fn an_owner_that_moves_on_is_kept_for_five_leases() {
    let mut s = waited_for();
    let mut at = NOW;
    let mut seq = s.logs.first().map(|l| l.applied.0).unwrap_or_default();
    while at + STEP < NOW + server::OVERDUE_LEASES * LEASE.0 {
        at += STEP;
        seq += 1;
        s = runs(s, seq, at);
        let (next, reply) = access(s, at);
        assert_eq!(reply, Reply::Wait, "{at}");
        s = next;
    }
    at = NOW + server::OVERDUE_LEASES * LEASE.0;
    s = runs(s, seq + 1, at);
    cut(s, at);
}

/// Owner 1's own plain request that moves what is above its folder.
fn own(s: Server, at: u64) -> (Server, Reply) {
    let event = server::Event::Access {
        who: OwnerId(1),
        touched: vec![chain(&[1])],
        moves: true,
        arrives: false,
        stale: false,
    };
    let (s, out) = server::step(s, event, Millis(at));
    (s, out.reply)
}

/// A holder that renews and never answers the recall its own request made does
/// not wait for itself for ever.
#[test]
fn an_owner_in_its_own_way_is_over_too() {
    let (s, _) = ask(Server::new(LEASE), &[1, 2], Vec::new(), Vec::new());
    let (s, reply) = own(s, NOW);
    assert_eq!(reply, Reply::Wait);
    let (s, reply) = renews(s, NOW + STEP);
    assert!(matches!(reply, Reply::Renewed { .. }), "{reply:?}");
    let (s, reply) = own(s, NOW + STEP);
    assert_eq!(reply, Reply::Wait);
    let (s, reply) = own(s, NOW + LEASE.0);
    assert_eq!(reply, Reply::Wait);
    let (s, reply) = renews(s, NOW + LEASE.0);
    assert!(matches!(reply, Reply::Stale { .. }), "{reply:?}");
    let (s, reply) = own(s, NOW + 2 * LEASE.0 - 1);
    assert_eq!(reply, Reply::Wait, "its lease is not over");
    let (s, reply) = own(s, NOW + 2 * LEASE.0);
    let (_, reply) = match reply {
        Reply::Flush { owner, upto } => {
            let done = server::Event::SyncDone { owner, upto };
            let (s, _) = server::step(s, done, Millis(NOW + 2 * LEASE.0));
            own(s, NOW + 2 * LEASE.0)
        }
        reply => (s, reply),
    };
    assert_eq!(reply, Reply::Admit);
}

#[test]
fn nobody_waiting_for_a_lease_starts_the_time_again() {
    let s = waited_for();
    let (_, reply) = access(s, NOW + 2 * LEASE.0);
    assert_eq!(reply, Reply::Wait);
}

fn chain_of(ids: &[u64]) -> Node {
    ids.iter().copied().map(NodeId).collect()
}

/// The ids [`is_covered`](glidenfs_kernels::ownership::is_covered) compares.
fn compares(a: &[NodeId], b: &[NodeId]) -> u64 {
    if a.len() > b.len() {
        return 0;
    }
    let same = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    (same + usize::from(same < a.len())) as u64
}

/// 1,000 opens and a chain of 10, the free folder the last: 999 elsewhere and
/// one, seen last, in the folder above. A look for each depth, as `lend` made
/// until it took one pass, costs 9,001 looks and 18,037 ids compared; one pass
/// costs 1,000 looks and 2,008.
#[test]
fn a_grant_looks_at_each_open_once() {
    let chain = chain_of(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let mut held: Vec<Node> = (0..999)
        .map(|i| chain_of(&[1, 99, 3, 4, 5, 6, 7, 8, 9, 10, 1000 + i]))
        .collect();
    held.push(chain_of(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 77]));

    let (mut looks, mut ids) = (0u64, 0u64);
    for depth in 1..=chain.len() {
        let prefix = server::prefix(&chain, depth);
        for open in &held {
            looks += 1;
            ids += compares(&prefix, open);
            if open.starts_with(&prefix) {
                break;
            }
        }
    }
    assert_eq!((looks, ids), (9_001, 18_037));

    assert_eq!(server::used_to(&held, &chain), (Some(9), 2_008));
    let free = server::lend(
        &Server::default(),
        &Vec::new(),
        &held,
        &Vec::new(),
        OwnerId(1),
        &chain,
        Millis(0),
    );
    assert_eq!(free, Some(10));
}

/// A grant going back answers a write the guest kernel still holds, and waits
/// for [`Event::Drained`] before it goes.
#[test]
fn a_recalled_grant_takes_write_backs_and_waits_for_them() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let at = |now| Clock {
        now: Millis(now),
        generation: 0,
    };
    let number = GrantId(1);
    let event = holder::Event::Granted {
        number,
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 8,
            locks: 8,
            blocks: 8,
            inodes: 8,
        },
    };
    let (holder, _) = step(holder, event, at(0));
    // Nothing is open: nothing is waited for.
    let (closed, _) = step(holder.clone(), Event::Recalled { number }, at(0));
    assert_eq!(
        holder::due(&closed, at(LEND.0 + 1)),
        [Due::Adopt { number }]
    );
    let open = holder::Call {
        id: CrossId(9),
        names: vec![chain(&[1, 2])],
        links: 1,
        opened: None,
        write_back: holder::WriteBack::Apart,
        kind: holder::Kind::Open,
    };
    let (holder, answer) = holder::call(holder, open, at(0));
    assert_eq!(answer, holder::Answer::Local);
    let (holder, _) = step(holder, Event::Recalled { number }, at(0));
    let over = at(LEND.0 + 1);
    let change = |id, write_back| holder::Call {
        id: CrossId(id),
        names: vec![chain(&[1, 2])],
        links: 1,
        opened: None,
        write_back,
        kind: holder::Kind::Change {
            bytes: 1,
            takes: Takes::Write { offset: 0, len: 1 },
            keeps: false,
        },
    };
    let apart = change(1, holder::WriteBack::Apart);
    let (holder, answer) = holder::call(holder, apart, at(1));
    assert_eq!(answer, holder::Answer::Wait);
    assert_eq!(holder::due(&holder, over), [Due::Drain { number }]);
    let (holder, tell) = step(holder, Event::Adopted { number }, over);
    assert_eq!(tell, holder::Tell::Done);
    let (holder, tell) = step(holder, Event::GiveBack { number }, over);
    assert_eq!(tell, holder::Tell::Done, "undrained");
    let back = change(2, holder::WriteBack::Back);
    let (holder, answer) = holder::call(holder, back, at(1));
    assert_eq!(answer, holder::Answer::Local);
    let (holder, _) = step(holder, Event::Written { upto: Position(1) }, over);
    let (holder, _) = step(holder, Event::Drained { number }, over);
    let (holder, tell) = step(holder, Event::GiveBack { number }, over);
    assert_eq!(tell, holder::Tell::Done, "the write is unsent");
    let (holder, _) = step(holder, Event::Position { upto: Position(1) }, over);
    let (holder, _) = step(holder, Event::Synced { upto: Position(1) }, over);
    let (holder, _) = step(holder, Event::Adopted { number }, over);
    let (_, tell) = step(holder, Event::GiveBack { number }, over);
    assert_eq!(tell, holder::Tell::Release { number });
}

#[test]
fn a_welcome_says_what_was_lost_and_what_is_gone() {
    let holder = Holder::new(LEASE, LEND, 8, 8, Boot(1));
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let granted = holder::Event::Granted {
        number: GrantId(7),
        node: chain(&[1, 2]),
        upto: Position(3),
        sent: Millis(0),
        generation: 0,
        room: Room {
            opens: 1,
            locks: 1,
            blocks: 1,
            inodes: 1,
        },
        ids: 1,
        times: holder::Times {
            oldest: 0,
            newest: 0,
        },
        keeps: 0,
    };
    let (h, _) = step(holder, granted, clock);
    let told = |listed: &[u64], upto| {
        let listed = listed.iter().map(|&n| GrantId(n)).collect();
        format!("{:?}", holder::welcome(&h, &listed, Position(upto)))
    };
    let said = |events: &[Event]| format!("{events:?}");
    let position = |upto| Event::Position {
        upto: Position(upto),
    };
    assert_eq!(told(&[7], 3), said(&[position(3)]));
    let (lost, gone) = (GrantId(9), GrantId(7));
    assert_eq!(
        told(&[9], 4),
        said(&[
            position(4),
            Event::Recalled { number: lost },
            Event::Stale { number: gone },
        ])
    );
    // A server short of what it had made durable.
    assert_eq!(told(&[7], 2), said(&[Event::Failed]));
}

#[test]
fn a_sync_answer_tells_room_before_durability() {
    let left = Disk {
        blocks: 3,
        inodes: 4,
    };
    let told = holder::synced_events(&vec![(GrantId(7), left)], Position(2), Position(1));
    let said = [
        Event::Roomed {
            number: GrantId(7),
            upto: Position(2),
            left,
        },
        Event::Synced { upto: Position(1) },
    ];
    assert_eq!(format!("{told:?}"), format!("{said:?}"));
}

#[test]
fn an_unknown_file_is_asked_only_where_an_index_may_hold_it() {
    use glidenfs_kernels::ownership::{
        GrantId, OwnerId, Principal,
        parents::{Indexed, answer, places},
        server::Grant,
    };
    let grant = |n: u64| Grant {
        number: GrantId(n),
        owner: OwnerId(u128::from(n)),
        principal: Principal::default(),
        node: vec![NodeId(1), NodeId(n)],
    };
    let grants = vec![grant(2), grant(3), grant(4)];
    let index = |complete, holds| Indexed { complete, holds };
    // A walk not ended rules nothing out and lists nothing.
    assert_eq!(answer(false, true), index(false, false));
    assert_eq!(answer(false, false), index(false, false));
    assert_eq!(answer(true, true), index(true, true));
    assert_eq!(answer(true, false), index(true, false));
    let some = vec![index(true, false), index(true, true), index(false, false)];
    assert_eq!(
        places(Vec::new(), &grants, &some),
        grants
            .iter()
            .skip(1)
            .map(|g| g.node.clone())
            .collect::<Vec<_>>()
    );
    let none = vec![index(false, false); 3];
    assert_eq!(places(Vec::new(), &grants, &none), [Vec::new()]);
    let known = vec![NodeId(1), NodeId(9)];
    assert_eq!(places(known.clone(), &grants, &some), [known]);
}

/// A holder lent `/1` with room for `blocks`, and a new file it makes there.
fn lent_with(blocks: u64, clock: Clock) -> (Holder, impl Fn(u64) -> holder::Call) {
    let grant = Event::Granted {
        number: GrantId(1),
        node: chain(&[1]),
        upto: Position(0),
        sent: Millis(0),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        room: Room {
            opens: 8,
            locks: 8,
            blocks,
            inodes: 100,
        },
        keeps: 0,
    };
    let (holder, _) = step(Holder::new(LEASE, LEND, 8, 8, Boot(1)), grant, clock);
    let make = |id| holder::Call {
        id: CrossId(id),
        names: vec![chain(&[1, id])],
        links: 1,
        opened: None,
        write_back: holder::WriteBack::Apart,
        kind: holder::Kind::Change {
            bytes: 0,
            takes: Takes::File,
            keeps: false,
        },
    };
    (holder, make)
}

#[test]
fn room_spent_is_set_aside_again_and_the_folder_is_kept() {
    let clock = Clock {
        now: Millis(1),
        generation: 0,
    };
    // Room for two files.
    let (mut holder, make) = lent_with(4, clock);
    for id in [2, 3] {
        let (next, answer) = holder::call(holder, make(id), clock);
        assert_eq!(answer, holder::Answer::Local);
        holder = next;
    }
    // The third waits for the server to have the two, and nothing is given back.
    let (holder, answer) = holder::call(holder, make(4), clock);
    assert_eq!(answer, holder::Answer::Wait);
    assert_eq!(holder.given.other_room, 0);
    assert!(holder.grants.iter().all(|g| g.recalled.is_none()));
    let (holder, _) = step(holder, Event::Written { upto: Position(2) }, clock);
    let sync = holder::due(&holder, clock);
    assert!(
        sync.iter()
            .any(|due| matches!(due, Due::Sync { upto, .. } if *upto == Position(2))),
        "{sync:?}"
    );
    // The server counted after one change: the other's two blocks are still
    // the log's.
    let roomed = Event::Roomed {
        number: GrantId(1),
        upto: Position(1),
        left: Disk {
            blocks: 10,
            inodes: 100,
        },
    };
    let (holder, _) = step(holder, roomed, clock);
    assert_eq!(holder.grants.first().map(|g| g.room.blocks), Some(8));
    let (holder, answer) = holder::call(holder, make(4), clock);
    assert_eq!(answer, holder::Answer::Local);
    // An answer older than what is durable says nothing.
    let (holder, _) = step(holder, Event::Synced { upto: Position(2) }, clock);
    let stale = Event::Roomed {
        number: GrantId(1),
        upto: Position(1),
        left: Disk::default(),
    };
    let room = holder.grants.first().map(|g| g.room);
    let (holder, _) = step(holder, stale, clock);
    assert_eq!(holder.grants.first().map(|g| g.room), room);
}

#[test]
fn a_grant_the_server_adds_nothing_to_is_given_back() {
    let clock = Clock {
        now: Millis(1),
        generation: 0,
    };
    let (holder, make) = lent_with(2, clock);
    let (holder, answer) = holder::call(holder, make(2), clock);
    assert_eq!(answer, holder::Answer::Local);
    let (holder, _) = step(holder, Event::Written { upto: Position(1) }, clock);
    let (holder, _) = step(holder, Event::Synced { upto: Position(1) }, clock);
    // All is at the server and there is still no room: waiting brings none.
    let (holder, answer) = holder::call(holder, make(3), clock);
    assert_eq!(answer, holder::Answer::Wait);
    assert_eq!(holder.given.other_room, 1);
}

#[test]
fn a_top_up_is_bounded_by_what_is_free_and_skips_a_grant_wanted_back() {
    let grants = vec![server::Grant {
        number: GrantId(1),
        owner: OwnerId(1),
        principal: Principal(1),
        node: chain(&[1]),
    }];
    let rooms = vec![Promise {
        number: GrantId(1),
        left: Disk {
            blocks: 10,
            inodes: 10,
        },
    }];
    let free = Disk {
        blocks: 1000,
        inodes: 1000,
    };
    let left = |recalled: &Vec<GrantId>, free| {
        let rooms = topped(&grants, &rooms, recalled, GrantId(1), free);
        rooms.first().map(|r| r.left.blocks)
    };
    // Up to half of what is free for this client: 10 kept and 490 more.
    assert_eq!(left(&Vec::new(), free), Some(500));
    let plenty = Disk {
        blocks: u64::MAX,
        inodes: u64::MAX,
    };
    assert_eq!(left(&Vec::new(), plenty), Some(SHARE.blocks));
    assert_eq!(left(&vec![GrantId(1)], free), Some(10));
}

/// A clock in the generation a new holder knows.
fn time(now: u64) -> Clock {
    Clock {
        now: Millis(now),
        generation: 0,
    }
}

/// `holder` granted the folder `nodes` ends in, as `number`, at `now`.
fn taking(holder: holder::Holder, number: u64, nodes: &[u64], now: u64) -> holder::Holder {
    let event = Event::Granted {
        number: GrantId(number),
        node: chain(nodes),
        upto: Position(0),
        sent: Millis(now),
        generation: 0,
        ids: u32::MAX,
        times: holder::Times {
            oldest: i64::MIN,
            newest: i64::MAX,
        },
        keeps: 0,
        room: Room {
            opens: 8,
            locks: 8,
            blocks: 8,
            inodes: 8,
        },
    };
    step(holder, event, time(now)).0
}

/// Recalled at `now` with nothing left to send, and the server has its opens.
fn taken_back_at(holder: holder::Holder, number: u64, now: u64) -> holder::Holder {
    let number = GrantId(number);
    let (holder, _) = step(holder, Event::Recalled { number }, time(now));
    step(holder, Event::Adopted { number }, time(now)).0
}

/// Lend the object with the one name `nodes`.
fn lending(holder: holder::Holder, nodes: &[u64], now: u64) -> (holder::Holder, bool) {
    holder::lend(holder, &vec![chain(nodes)], None, time(now))
}

#[test]
fn an_idle_holder_gives_a_grant_back_as_it_is_recalled() {
    let holder = taking(Holder::new(LEASE, LEND, 8, 8, Boot(1)), 1, &[1], 0);
    let (holder, lent) = lending(holder, &[1, 2], 100);
    assert!(lent);
    let at = 100 + 2 * LEND.0;
    let holder = taken_back_at(holder, 1, at);
    let number = GrantId(1);
    assert_eq!(holder::due(&holder, time(at)), [Due::GiveBack { number }]);
    let (_, tell) = step(holder, Event::GiveBack { number }, time(at));
    assert_eq!(tell, holder::Tell::Release { number });
}

#[test]
fn a_name_lent_before_the_recall_holds_the_grant() {
    let holder = taking(Holder::new(LEASE, LEND, 8, 8, Boot(1)), 1, &[1], 0);
    let lent_at = 2 * LEND.0;
    let (holder, lent) = lending(holder, &[1, 2], lent_at);
    assert!(lent);
    let holder = taken_back_at(holder, 1, lent_at + 100);
    let number = GrantId(1);
    let back = lent_at + LEND.0;
    assert_eq!(holder::due(&holder, time(back - 1)), []);
    assert_eq!(
        holder::next_due(&holder, time(lent_at + 100)),
        Some(Millis(back))
    );
    let (holder, tell) = step(holder, Event::GiveBack { number }, time(back - 1));
    assert_eq!(tell, holder::Tell::Done);
    let (_, tell) = step(holder, Event::GiveBack { number }, time(back));
    assert_eq!(tell, holder::Tell::Release { number });
}

/// Something may have been lent of what the grant covers before it was taken.
#[test]
fn a_new_grant_waits_out_what_was_lent_before_it() {
    let taken = 2 * LEND.0;
    let holder = taking(Holder::new(LEASE, LEND, 8, 8, Boot(1)), 1, &[1], taken);
    let holder = taken_back_at(holder, 1, taken);
    let number = GrantId(1);
    let (_, tell) = step(holder, Event::GiveBack { number }, time(taken + LEND.0 - 1));
    assert_eq!(tell, holder::Tell::Done);
}

#[test]
fn nothing_is_lent_under_a_grant_going_back_or_under_none() {
    let holder = taking(Holder::new(LEASE, LEND, 8, 8, Boot(1)), 1, &[1], 0);
    let holder = taking(holder, 2, &[3], 0);
    let (holder, lent) = lending(holder, &[9], 1);
    assert!(!lent, "not held");
    // A file with a name in each folder holds both back.
    let now = 2 * LEND.0;
    let names = vec![chain(&[1, 5]), chain(&[3, 5])];
    let (holder, lent) = holder::lend(holder, &names, None, time(now));
    assert!(lent);
    assert!(holder.grants.iter().all(|g| g.lent_at == Millis(now)));
    let holder = taken_back_at(holder, 2, now);
    let (after, lent) = holder::lend(holder.clone(), &names, None, time(now + 1));
    assert!(!lent);
    assert_eq!(after, holder);
    // Nor a file left with no name, opened under it.
    let (_, lent) = holder::lend(holder.clone(), &Vec::new(), Some(GrantId(2)), time(now + 1));
    assert!(!lent);
    let (_, lent) = holder::lend(holder, &Vec::new(), Some(GrantId(1)), time(now + 1));
    assert!(lent);
}

/// What the dead worker lent last is not kept.
#[test]
fn a_successor_waits_as_if_it_had_just_lent() {
    let holder = taking(Holder::new(LEASE, LEND, 8, 8, Boot(1)), 1, &[1], 0);
    let now = 2 * LEND.0;
    let (holder, _) = step(holder, Event::WorkerRestarted, time(now));
    let holder = taken_back_at(holder, 1, now);
    let number = GrantId(1);
    let (holder, tell) = step(holder, Event::GiveBack { number }, time(now + LEND.0 - 1));
    assert_eq!(tell, holder::Tell::Done);
    let (_, tell) = step(holder, Event::GiveBack { number }, time(now + LEND.0));
    assert_eq!(tell, holder::Tell::Release { number });
}
