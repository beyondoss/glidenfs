//! Replay after a server restart, over every crash point of a short log: the
//! folder survives up to the mark and at most the next name change.
#![allow(clippy::indexing_slicing, reason = "a fixed log and its indices")]
use glidenfs_kernels::ownership::redo::{Class, Redo, Replay, step};

/// Name changes that would differ if one were made twice or left out, with
/// writes between them.
const LOG: [Class; 6] = [
    Class::Names,
    Class::Data,
    Class::Names,
    Class::Names,
    Class::Data,
    Class::Names,
];

#[test]
fn every_name_change_is_made_exactly_once() {
    let names: Vec<usize> = (0..LOG.len()).filter(|&i| LOG[i] == Class::Names).collect();
    // `marked` name changes have their mark; `ahead` one more was made
    // without it.
    for marked in 0..=names.len() {
        for ahead in [false, true] {
            if ahead && marked == names.len() {
                continue;
            }
            let survived = marked + usize::from(ahead);
            let mut made = [0; LOG.len()];
            for &i in &names[..survived] {
                made[i] = 1;
            }
            let mark = names[..marked].last().map_or(0, |&i| i as u64 + 1);
            let mut replay = Replay::From { mark };
            for (i, &class) in LOG.iter().enumerate() {
                let (next, redo) = step(replay, class, i as u64 + 1);
                replay = next;
                if class == Class::Names {
                    let done = made[i] == 1;
                    if redo == Redo::Run || redo == Redo::Check && !done {
                        made[i] += 1;
                    }
                } else {
                    assert!(matches!(redo, Redo::Run | Redo::RunIfThere));
                }
            }
            for &i in &names {
                assert_eq!(made[i], 1, "entry {i}, {marked} marked, ahead {ahead}");
            }
        }
    }
}
