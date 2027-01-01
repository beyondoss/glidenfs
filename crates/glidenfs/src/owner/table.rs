//! The table's own steps, and what it says of its owners.
use super::*;
use crate::watch::Fact;

impl Table {
    /// The owners that hold a grant, each with its client. Not `peers`: an
    /// owner whose connection closed keeps its grants, and is over once its
    /// client's lease is.
    pub(super) fn holders(&self) -> Vec<(OwnerId, ClientId, Millis)> {
        self.clients
            .iter()
            .filter(|(owner, _)| self.server.grants.iter().any(|g| g.owner == **owner))
            .map(|(owner, client)| {
                let heard = self.heard.get(owner).copied().unwrap_or(Millis(0));
                (*owner, *client, heard)
            })
            .collect()
    }
}

/// The part of the table that is durable, to tell whether a step changed it.
/// Grant numbers only rise, so a count and the last number see every change of
/// the grants. How far a log is durable is not here: the owner's mark holds it,
/// on disk before the step that says so, and a sync writes no table.
#[derive(PartialEq, Eq)]
struct Durable {
    last: u64,
    floor: u64,
    grants: usize,
    logs: Vec<(u128, u64, u64, bool, bool)>,
}

fn durable(server: &Server) -> Durable {
    Durable {
        last: server.last.0,
        floor: server.floor.0,
        grants: server.grants.len(),
        logs: server
            .logs
            .iter()
            .map(|log| {
                (
                    log.owner.0,
                    log.principal.0,
                    log.boot.0,
                    log.failed.is_some(),
                    log.unsaved,
                )
            })
            .collect(),
    }
}

impl Table {
    /// The grants `owner` holds.
    pub(super) fn held(&self, owner: OwnerId) -> Vec<glidenfs_wire::owner::GrantId> {
        self.server
            .grants
            .iter()
            .filter(|grant| grant.owner == owner)
            .map(|grant| glidenfs_wire::owner::GrantId(grant.number.0))
            .collect()
    }

    pub(super) fn step(&mut self, event: Event, now: Millis) -> Out {
        let before = durable(&self.server);
        let asked_for = matches!(event, Event::Release { .. });
        let (held, cause) = (refusal::held(&self.server), refusal::cause(&event));
        let logs: Vec<OwnerId> = self.server.logs.iter().map(|log| log.owner).collect();
        let fenced: Vec<OwnerId> = self.fenced().collect();
        crate::watch::tell(&Fact::Step {
            table: &self.server,
            event: &event,
        });
        let (server, out) = server::step(std::mem::take(&mut self.server), event, now);
        self.server = server;
        crate::watch::tell(&Fact::Stepped {
            table: &self.server,
            reply: &out.reply,
        });
        self.report_overdue(&fenced, now);
        let left = &self.server.logs;
        self.gone.extend(
            logs.into_iter()
                .filter(|owner| !left.iter().any(|log| log.owner == *owner)),
        );
        if self.server.grants.len() < before.grants {
            self.unswept = true;
        }
        if !asked_for && self.server.grants.len() < before.grants {
            refusal::report_ends(&self.ended, &held, &self.server, cause);
        }
        if before != durable(&self.server) {
            self.generation = self.generation.saturating_add(1);
        }
        if let Reply::Flush { owner, upto } = out.reply {
            self.flushes.push((owner, upto));
        }
        out
    }
}

impl Table {
    /// A call to `owner` was dropped: it is sent again by a later step, at the
    /// latest the next second's.
    pub(super) fn not_sent(&mut self, owner: OwnerId, call: push::Call) {
        match call {
            push::Call::Proceed => {
                self.owed.insert(owner);
            }
            push::Call::Recall(grant) => {
                self.recalled.remove(&grant);
            }
        }
    }

    /// The owners that are overdue.
    fn fenced(&self) -> impl Iterator<Item = OwnerId> {
        let logs = self.server.logs.iter();
        logs.filter(|log| log.fenced.is_some()).map(|log| log.owner)
    }

    /// Say which owners a step found overdue: those that were not `before`.
    fn report_overdue(&self, before: &[OwnerId], now: Millis) {
        for owner in self.fenced().filter(|owner| !before.contains(owner)) {
            let grant = self
                .server
                .grants
                .iter()
                .find(|g| g.owner == owner && self.server.recalled.contains(&g.number));
            let folder = grant
                .and_then(|g| g.node.last().copied())
                .unwrap_or_default();
            self.overdue.bump(
                "owners_overdue",
                &"an owner kept a folder somebody waited for",
            );
            let why = match self.stuck.get(&owner) {
                Some((at, errno)) => format!(
                    "the server could not run its change {}, errno {errno}: that one and all after it are lost",
                    at.0
                ),
                None => "what it has not sent is lost".to_owned(),
            };
            report(format_args!(
                "owner {:032x} overdue: folder {} not given back in time; it is not renewed and is ended; {why}",
                owner.0, folder.0
            ));
            if let Some(grant) = grant {
                self.report_standing(grant, now);
            }
        }
    }

    /// What an overdue owner had not done, and who waited: with only the line
    /// above, a holder that was stuck cannot be told from one that was slow.
    fn report_standing(&self, grant: &server::Grant, now: Millis) {
        let server = &self.server;
        let ago = |then: Millis| now.0.saturating_sub(then.0);
        let stall = server.stalls.iter().find(|s| s.number == grant.number);
        let log = server.logs.iter().find(|log| log.owner == grant.owner);
        let waiting: Vec<String> = server
            .waiters
            .iter()
            .filter(|w| w.who != grant.owner && overlaps(&w.node, &grant.node))
            .map(|w| {
                format!(
                    "{:032x} at {:?}{}",
                    w.who.0,
                    w.node.last().map(|n| n.0),
                    if w.moves { " moving" } else { "" }
                )
            })
            .collect();
        report(format_args!(
            "overdue owner {:032x}, grant {}: waited for {:?} ms, no progress for {:?} ms; log started/applied/durable/asked {:?}; waited for by [{}]",
            grant.owner.0,
            grant.number.0,
            stall.map(|s| ago(s.since)),
            stall.map(|s| ago(s.moved)),
            log.map(|l| (l.started.0, l.applied.0, l.durable.0, l.asked.0)),
            waiting.join(", ")
        ));
    }

    /// The owner that `client` is, connected or not: a closed connection does
    /// not make the holder's own requests a stranger's. The connected one
    /// first, should a client have said HELLO as two.
    pub(super) fn owner_of(&self, client: ClientId) -> Option<OwnerId> {
        let mut peers = self.peers.iter();
        let connected = peers.find(|(_, peer)| peer.client == client);
        connected.map(|(owner, _)| *owner).or_else(|| {
            let mut clients = self.clients.iter();
            clients
                .find(|(_, of)| **of == client)
                .map(|(owner, _)| *owner)
        })
    }
}
