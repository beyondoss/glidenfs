//! Say why: one line when a change is refused or an owner is ended, with the
//! owner, the folder, where in its log, and for a change its kind and errno.
use super::{Ownership, Table};
use crate::{
    report::{Counter, report},
    status::{DELAY, GRACE},
    sync::lock,
    xdr::Status,
};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_kernels::ownership::{
    GrantId, Node, NodeId, OwnerId,
    server::{Event, Reason, Server},
};
use glidenfs_wire::owner as wire;

/// A grant as it stood before a step: what an end of it is reported with.
pub(super) struct Held {
    number: GrantId,
    owner: OwnerId,
    folder: NodeId,
    boot: u64,
    applied: u64,
}

pub(super) fn held(server: &Server) -> Vec<Held> {
    let of = |grant: &glidenfs_kernels::ownership::server::Grant| {
        let log = server.logs.iter().find(|log| log.owner == grant.owner);
        Held {
            number: grant.number,
            owner: grant.owner,
            folder: folder_of(&grant.node),
            boot: log.map_or(0, |log| log.boot.0),
            applied: log.map_or(0, |log| log.applied.0),
        }
    };
    server.grants.iter().map(of).collect()
}

fn folder_of(node: &Node) -> NodeId {
    node.last().copied().unwrap_or_default()
}

/// The event that ended a grant.
pub(super) fn cause(event: &Event) -> &'static str {
    match event {
        Event::OwnerEnded { .. } => "its sandbox is gone or was silent too long",
        Event::Lapsed { .. } => "it lapsed with somebody waiting",
        Event::Access { .. } => "it went quiet and somebody is in the way",
        Event::Finished { .. } => "a change of its log failed",
        Event::SyncFailed { .. } => "its sync failed",
        Event::SyncDone { .. } => "its ending log became durable",
        Event::Hello { .. } => "it said hello after its log failed",
        _ => "another step",
    }
}

/// One line for each owner that lost a grant of `before` without giving it
/// back. An owner can be made to end as often as a sandbox likes: counted.
pub(super) fn report_ends(ended: &Counter, before: &[Held], server: &Server, cause: &str) {
    let gone = |held: &&Held| !server.grants.iter().any(|g| g.number == held.number);
    let mut said = Vec::new();
    for held in before.iter().filter(gone) {
        if said.contains(&held.owner) {
            continue;
        }
        said.push(held.owner);
        ended.bump(
            "owner_grants_ended",
            &format_args!(
                "owner {:032x} ended, {cause}: folder {}, position {}:{}",
                held.owner.0, held.folder.0, held.boot, held.applied
            ),
        );
    }
}

fn kind(change: &wire::Change<'_>) -> &'static str {
    match change {
        wire::Change::Write { .. } => "write",
        wire::Change::Setattr { .. } => "setattr",
        wire::Change::Rename { .. } => "rename",
        wire::Change::Link { .. } => "link",
        wire::Change::Remove { .. } => "remove",
        wire::Change::Create { .. } => "create",
        wire::Change::Drop { .. } => "drop",
        wire::Change::Skipped {} => "skipped",
    }
}

/// The operation a change is, for an operator: what a program is not told now
/// and finds later.
pub(super) fn op(change: &wire::Change<'_>) -> OpCode {
    match change {
        wire::Change::Write { .. } => OpCode::Write,
        wire::Change::Setattr { .. } => OpCode::Setattr,
        wire::Change::Rename { .. } => OpCode::Rename,
        wire::Change::Link { .. } => OpCode::Link,
        wire::Change::Remove { .. } | wire::Change::Drop { .. } => OpCode::Remove,
        wire::Change::Create { .. } => OpCode::Create,
        wire::Change::Skipped {} => OpCode::Illegal,
    }
}

/// A change that ran and could not. Once a log: nothing after it runs.
pub(super) fn report_failed(
    owner: OwnerId,
    folder: Option<&Node>,
    seq: u64,
    change: &wire::Change<'_>,
    status: Status,
) {
    let folder = folder.map_or(NodeId::default(), folder_of);
    report(format_args!(
        "owner {:032x} change failed: {} at position {seq}, errno {}, folder {}",
        owner.0,
        kind(change),
        status.0,
        folder.0
    ));
}

/// Each reason a GRANT is refused for, named once: its word, and the words in
/// the order of [`Reason`], which counts are kept in. One not named here does
/// not compile.
macro_rules! reasons {
    ($($reason:ident => $word:literal,)*) => {
        /// How many reasons there are: each has a count of its own.
        pub(super) const REASONS: usize = [$($word),*].len();

        /// The words, by `reason as usize`.
        #[allow(clippy::indexing_slicing, reason = "the compiler evaluates it")]
        pub(crate) const REFUSALS: [&str; REASONS] = {
            let mut words = [""; REASONS];
            $(words[Reason::$reason as usize] = $word;)*
            words
        };

        fn word(reason: Reason) -> &'static str {
            match reason {
                $(Reason::$reason => $word,)*
            }
        }
    };
}

reasons! {
    Log => "log",
    Moved => "moved_since_chain_read",
    Grace => "grace",
    Share => "client_share",
    MaxGrants => "max_grants",
    Revoked => "revoked",
    Sleeping => "sleeping",
    NoRoom => "no_room",
    OverlapOwn => "overlap_own",
    OverlapOther => "overlap_other",
    BusyUnplaced => "busy_unplaced",
    BusyRunning => "busy_running",
    BusyHeld => "busy_held",
    Moving => "moving",
    Waiter => "waiter",
    Cooled => "cooled",
}

impl Table {
    /// A sandbox can ask as often as it likes: counted.
    pub(super) fn count_refused_grant(&self, owner: OwnerId, reason: Reason) {
        if let Some(count) = self.grant_refused.get(reason as usize) {
            count.bump(
                "owner_grant_refused",
                &format_args!("{}, owner {:032x}", word(reason), owner.0),
            );
        }
    }
}

impl Ownership {
    /// An APPLY answered with an error that sending it again does not mend. A
    /// sandbox can cause one a request: counted.
    pub(super) fn report_refused(
        &self,
        owner: Option<OwnerId>,
        args: &wire::ApplyArgs<'_>,
        status: Status,
    ) {
        if matches!(status, DELAY | GRACE) {
            return;
        }
        // A poisoned table has been reported by whoever poisoned it.
        let Ok(table) = lock(&self.table) else {
            return;
        };
        let mut grants = table.server.grants.iter();
        let grant = grants.find(|g| g.number.0 == args.grant.0 && Some(g.owner) == owner);
        let folder = grant.map_or(NodeId::default(), |g| folder_of(&g.node));
        table.refused.bump(
            "owner_apply_refused",
            &format_args!(
                "owner {:032x}: {} at position {}:{}, errno {}, folder {}",
                owner.map_or(0, |o| o.0),
                kind(&args.change),
                args.at.boot.0,
                args.at.seq.0,
                status.0,
                folder.0
            ),
        );
    }
}
