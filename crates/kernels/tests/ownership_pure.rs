//! The small kernels, case by case.
use glidenfs_kernels::ownership::holder::{Clock, Event, Holder, gone, step};
use glidenfs_kernels::ownership::parents::touched;
use glidenfs_kernels::ownership::redo::{Found, Keep, Mark, found, keep, marked};
use glidenfs_kernels::ownership::valid::{Data, From, plan};
use glidenfs_kernels::ownership::{
    Boot, CAP_BYTES, CAP_ENTRIES, LEASE, LEND, Millis, NodeId, Position,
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
