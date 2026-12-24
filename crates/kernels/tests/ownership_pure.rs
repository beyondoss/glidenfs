//! The small kernels, case by case.
use glidenfs_kernels::ownership::parents::touched;
use glidenfs_kernels::ownership::redo::{Found, Keep, Mark, found, keep, marked};
use glidenfs_kernels::ownership::valid::{From, computed, source};
use glidenfs_kernels::ownership::{NodeId, Position};

#[test]
fn valid_is_the_smallest_the_log_has_seen() {
    for (size, truncates, valid) in [
        (10, vec![], 10),
        (10, vec![20], 10),
        (10, vec![4, 8], 4),
        (0, vec![5], 0),
    ] {
        assert_eq!(computed(size, &truncates), valid, "{size} {truncates:?}");
    }
    assert_eq!(source(3, true, 0), From::Ring);
    assert_eq!(source(3, false, 4), From::Server);
    assert_eq!(source(4, false, 4), From::Zero);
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
