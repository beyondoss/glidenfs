//! The small kernels, case by case.
use glidenfs_kernels::ownership::holder::{self, Clock, Due, Event, Holder, Room, gone, step};
use glidenfs_kernels::ownership::parents::touched;
use glidenfs_kernels::ownership::redo::{Found, Keep, Mark, found, keep, marked};
use glidenfs_kernels::ownership::server::{self, Reply, Server};
use glidenfs_kernels::ownership::valid::{Data, From, is_source, plan};
use glidenfs_kernels::ownership::{
    Boot, CAP_BYTES, CAP_ENTRIES, GrantId, LEASE, LEND, Millis, Node, NodeId, OwnerId, Position,
    Principal,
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
        count: 3,
    };
    for (position, want) in [(4, 10), (10, 10), (12, 12)] {
        let new = marked(old, Position(position));
        assert_eq!((new.position.0, new.count), (want, 4), "{position}");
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
fn only_a_file_with_one_name_is_remembered() {
    let chain = vec![NodeId(1), NodeId(2)];
    assert_eq!(touched(1, Some(chain.clone())), chain);
    for (links, known) in [(2, Some(chain.clone())), (0, Some(chain)), (1, None)] {
        assert!(touched(links, known).is_empty(), "{links}");
    }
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

fn chain(nodes: &[u64]) -> Node {
    nodes.iter().map(|&n| NodeId(n)).collect()
}

/// Owner 1 asks for the folder `nodes` ends in.
fn ask(s: Server, nodes: &[u64], busy: Vec<Node>, moving: Vec<Node>) -> (Server, Reply) {
    let event = server::Event::Grant {
        owner: OwnerId(1),
        principal: Principal(1),
        boot: Boot(1),
        chain: chain(nodes),
        busy,
        moving,
        revoked: false,
        room: 1,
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
        };
        let (_, out) = server::step(s.clone(), event, Millis(0));
        assert_eq!(out.reply == Reply::Admit, admitted, "{who}");
    }
}

#[test]
fn nothing_is_lent_while_a_file_of_unknown_folder_is_in_use() {
    let (_, reply) = ask(Server::new(LEASE), &[1, 2], vec![Node::new()], Vec::new());
    assert_eq!(reply, Reply::Refused);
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
        assert_eq!(reply, Reply::Refused, "{moving:?}");
    }
    let (_, reply) = ask(Server::new(LEASE), &[1, 2], Vec::new(), vec![chain(&[5])]);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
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

/// A server that crashes can undo a create its holder has the handle of.
#[test]
fn a_new_object_is_named_by_id_until_its_create_is_durable() {
    assert!(!holder::named_by_handle(Some(Position(3)), Position(2)));
    assert!(holder::named_by_handle(Some(Position(3)), Position(3)));
    assert!(holder::named_by_handle(None, Position(0)));
}

/// A change is logged under one grant and the server applies it with that grant
/// alone: a rename or link from one lent folder into another is the server's.
#[test]
fn a_change_across_two_grants_is_not_logged() {
    let clock = Clock {
        now: Millis(0),
        generation: 0,
    };
    let room = Room {
        opens: 8,
        locks: 8,
        blocks: 8,
        inodes: 8,
    };
    let mut h = Holder::new(LEASE, LEND, 8, 4096, Boot(1));
    for (number, node) in [(1, [1, 2]), (2, [1, 3])] {
        let event = Event::Granted {
            number: GrantId(number),
            node: chain(&node),
            upto: Position(0),
            sent: Millis(0),
            generation: 0,
            room,
        };
        h = step(h, event, clock).0;
    }
    let change = |names: Vec<Node>| holder::Call {
        kind: holder::Kind::Change {
            bytes: 0,
            inodes: 0,
        },
        names,
        links: 1,
        opened: None,
    };
    let within = change(vec![chain(&[1, 2, 4]), chain(&[1, 2, 5])]);
    assert_eq!(holder::call(h.clone(), within, clock).1, holder::Answer::Local);
    let across = change(vec![chain(&[1, 2, 4]), chain(&[1, 3, 4])]);
    let (after, answer) = holder::call(h, across, clock);
    // Both grants go back first, and nothing is logged.
    assert_eq!(answer, holder::Answer::Wait);
    assert!(after.entries.is_empty());
}
