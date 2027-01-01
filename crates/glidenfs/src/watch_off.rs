//! [`Fact`](super) without the fixture: nobody can watch, and no call does
//! anything.
use glidenfs_kernels::ownership::{
    Node,
    server::{Event, Reply, Server},
};

#[allow(dead_code, reason = "what the calls say, never read here")]
pub(crate) enum Fact<'a> {
    Step {
        table: &'a Server,
        event: &'a Event,
    },
    Stepped {
        table: &'a Server,
        reply: &'a Reply,
    },
    Saved {
        table: &'a Server,
    },
    Loaded {
        table: &'a Server,
    },
    Running {
        id: u64,
        node: &'a Node,
        moves: bool,
    },
    Over {
        ids: &'a [u64],
    },
    Granted {
        owner: u128,
        used: &'a [Node],
        reclaiming: bool,
    },
    Ran {
        owner: u128,
        seq: u64,
        makes: bool,
    },
    Indexed {
        owner: u128,
        node: &'a Node,
        listed: &'a [u64],
        found: &'a [u64],
    },
    Walking,
    Taken {
        record: &'a [u8],
    },
    Released {
        owner: u128,
        number: u64,
    },
}

pub(crate) const fn walk_slice(whole: usize) -> usize {
    whole
}

pub(crate) const fn watched() -> bool {
    false
}

pub(crate) fn tell(_fact: &Fact<'_>) {}
