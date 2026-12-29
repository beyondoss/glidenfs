//! Stateright checks the composition of the isolation kernels (verify/
//! isolation-design.md 3.4): two exports, two granted principals on each, a
//! client record per export, and an adversary that connects as anyone to
//! anything, runs EXCHANGE_ID, CREATE_SESSION and DESTROY_CLIENTID as any
//! admitted principal, and learns every client id (a record is addressed by
//! its export alone, so naming it costs nothing). Leases expire and the
//! controller revokes an export at any time. Each export also draws permits
//! from one process pool.
//!
//! Every decision is the production kernel: `admission::admit` and
//! `same_principal` (who may connect, who is the record's owner),
//! `principal::{exchange, create_session, destroy_client}` (what a principal
//! may do to a record) and `budget::acquire` (the pool). The
//! model only applies the verdict to its state. What is independent of the
//! kernels is the properties, which are read off the state and the grants.
//!
//! Properties. Safety: every live connection is on an export whose grant
//! names its principal (M1); no live connection on a revoked export (M5); a
//! record with live state never changes under a principal other than its
//! owner (M3); the pool never exceeds a ceiling or loses a unit, only an export
//! holding nothing draws on the reserve, and one holding nothing is always
//! granted while a unit is left (M4). Liveness, under the fairness axiom
//! that a lease eventually expires: an owner the kernel refuses with
//! CLID_INUSE is refused only while the record has live state, and a record
//! with live state always has expiry enabled, so the owner is not locked out
//! for good. Each `sometimes` property shows its refusal is reached.
//!
//! Not covered: BIND_CONN_TO_SESSION, SEQUENCE and DESTROY_SESSION by a
//! principal other than the owner (a session id is still a bearer secret,
//! decision D2 waits on a Linux recording), more than one record per export,
//! restart.
use glidenfs_kernels::{
    admission::{Decision, Evidence, Flavor, Grant, Principal, admit, same_principal},
    budget,
    principal::{Exchange, Held, create_session, destroy_client, exchange},
};
use stateright::{Checker, Model, Property};

/// Peers 0 and 1 are granted export 0, peers 2 and 3 export 1.
const NAMES: [u32; 4] = [0x0a00_0001, 0x0a00_0002, 0x0a00_0003, 0x0a00_0004];
const EXPORTS: usize = 2;
/// Pool of 4 units, the last one reserved, ceiling 3 per export.
const TOTAL: usize = 4;
const RESERVE: usize = 1;
const CEILING: usize = 3;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Confirmed {
    owner: usize,
    verifier: bool,
    session: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Pending {
    owner: usize,
    verifier: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct Export {
    revoked: bool,
    confirmed: Option<Confirmed>,
    pending: Option<Pending>,
    used: usize,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    exports: [Export; EXPORTS],
    /// Bit `4 * export + principal`: an admitted connection.
    conns: u8,
    /// The pool's units nobody holds.
    free: usize,
    /// A record with live state changed under a principal not its owner.
    violated: bool,
    /// A foreign principal replaced a record that had no state (case 3).
    replaced: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Act {
    Connect(usize, usize),
    Exchange(usize, usize, bool),
    Create(usize, usize),
    Destroy(usize, usize),
    DestroySession(usize, usize),
    Expire(usize),
    Revoke(usize),
    Take(usize),
    Give(usize),
}

fn bit(export: usize, who: usize) -> u8 {
    1 << (4 * export + who)
}

fn who(index: usize) -> Principal {
    Principal::Peer(NAMES.get(index).copied().unwrap_or_default())
}

/// The path the host assigned to `export` alone.
fn path(export: usize) -> u32 {
    if export == 0 {
        0x0a01_0001
    } else {
        0x0a01_0002
    }
}

fn grant(export: usize) -> Grant {
    Grant::Attested {
        path: path(export),
        peers: NAMES.iter().skip(2 * export).take(2).copied().collect(),
    }
}

fn same(owner: usize, caller: usize) -> bool {
    same_principal(&who(owner), &who(caller))
}

struct Isolation;

impl Isolation {
    fn held(record: &Export, caller: usize, verifier: bool) -> Option<Held> {
        record.confirmed.map(|c| {
            let same_principal = same(c.owner, caller);
            Held {
                same_principal,
                same_verifier: c.verifier == verifier,
                // The production code asks whether a foreign principal's
                // collision would destroy state: a live session does.
                live: !same_principal && c.session,
            }
        })
    }
}

impl Model for Isolation {
    type State = World;
    type Action = Act;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            exports: [Export::default(); EXPORTS],
            conns: 0,
            free: TOTAL,
            violated: false,
            replaced: false,
        }]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Act>) {
        for e in 0..EXPORTS {
            let Some(export) = world.exports.get(e) else {
                continue;
            };
            if !export.revoked {
                actions.push(Act::Revoke(e));
            }
            if export.confirmed.is_some() || export.pending.is_some() {
                actions.push(Act::Expire(e));
            }
            actions.push(Act::Take(e));
            if export.used > 0 {
                actions.push(Act::Give(e));
            }
            for p in 0..NAMES.len() {
                if !export.revoked && world.conns & bit(e, p) == 0 {
                    actions.push(Act::Connect(e, p));
                }
                if world.conns & bit(e, p) != 0 {
                    actions.push(Act::Exchange(e, p, false));
                    actions.push(Act::Exchange(e, p, true));
                    actions.push(Act::Create(e, p));
                    actions.push(Act::Destroy(e, p));
                    actions.push(Act::DestroySession(e, p));
                }
            }
        }
    }

    fn next_state(&self, world: &World, action: Act) -> Option<World> {
        let mut next = world.clone();
        match action {
            Act::Connect(e, p) => {
                let admitted = admit(
                    &grant(e),
                    Evidence::Path {
                        local: path(e),
                        peer: *NAMES.get(p)?,
                    },
                    Flavor::Sys,
                );
                if matches!(admitted, Decision::Admit(_)) {
                    next.conns |= bit(e, p);
                }
            }
            Act::Exchange(e, p, verifier) => {
                let record = next.exchanges_mut(e)?;
                let held = Self::held(record, p, verifier);
                match exchange(held, false) {
                    Exchange::New | Exchange::Restart => {
                        record.pending = Some(Pending { owner: p, verifier });
                    }
                    Exchange::Replace => {
                        next.replaced = true;
                        let record = next.exchanges_mut(e)?;
                        record.confirmed = None;
                        record.pending = Some(Pending { owner: p, verifier });
                    }
                    // Reuse returns the existing id; InUse and the rest refuse.
                    _ => {}
                }
            }
            Act::Create(e, p) => {
                let record = next.exchanges_mut(e)?;
                let pending = record.pending?;
                if create_session(same(pending.owner, p)) {
                    record.confirmed = Some(Confirmed {
                        owner: pending.owner,
                        verifier: pending.verifier,
                        session: true,
                    });
                    record.pending = None;
                }
            }
            Act::Destroy(e, p) => {
                let record = next.exchanges_mut(e)?;
                let confirmed = record.confirmed?;
                // A client with a session is busy; the principal is checked first.
                if destroy_client(same(confirmed.owner, p)) && !confirmed.session {
                    record.confirmed = None;
                }
            }
            Act::DestroySession(e, p) => {
                let record = next.exchanges_mut(e)?;
                let confirmed = record.confirmed.as_mut()?;
                // Only the owner (the foreign bearer-id case is not modelled).
                if same(confirmed.owner, p) {
                    confirmed.session = false;
                }
            }
            Act::Expire(e) => {
                let record = next.exchanges_mut(e)?;
                record.confirmed = None;
                record.pending = None;
            }
            Act::Revoke(e) => {
                next.exchanges_mut(e)?.revoked = true;
                next.conns &= !(0xf << (4 * e));
            }
            Act::Take(e) => {
                let used = next.exchanges_mut(e)?.used;
                if budget::acquire(used, CEILING, next.free, RESERVE) {
                    next.free -= 1;
                    next.exchanges_mut(e)?.used += 1;
                    next.violated |= used > 0 && next.free < RESERVE;
                }
            }
            Act::Give(e) => {
                let used = next.exchanges_mut(e)?.used;
                next.free += 1;
                next.exchanges_mut(e)?.used = used.checked_sub(1)?;
            }
        }
        // M3: read off the transition, not off a kernel.
        if let Act::Exchange(e, p, _) | Act::Create(e, p) | Act::Destroy(e, p) = action {
            let before = world.exports.get(e)?.confirmed;
            let after = next.exports.get(e)?.confirmed;
            if before.is_some_and(|c| c.session && !same(c.owner, p)) && before != after {
                next.violated = true;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "a live connection's principal is in its export's grant",
                |_: &Isolation, w: &World| {
                    (0..EXPORTS).all(|e| {
                        (0..NAMES.len())
                            .filter(|&p| w.conns & bit(e, p) != 0)
                            .all(|p| p / 2 == e)
                    })
                },
            ),
            Property::always(
                "no live connection on a revoked export",
                |_: &Isolation, w: &World| {
                    w.exports
                        .iter()
                        .enumerate()
                        .all(|(e, x)| !x.revoked || w.conns & (0xf << (4 * e)) == 0)
                },
            ),
            Property::always(
                "no record changes under another principal, no reserve is taken twice",
                |_: &Isolation, w: &World| !w.violated,
            ),
            Property::always(
                "the pool keeps every unit and every ceiling",
                |_: &Isolation, w: &World| {
                    let held: usize = w.exports.iter().map(|x| x.used).sum();
                    w.free + held == TOTAL && w.exports.iter().all(|x| x.used <= CEILING)
                },
            ),
            Property::always(
                "a tenant holding nothing is granted while a unit is left",
                |_: &Isolation, w: &World| {
                    w.free == 0
                        || w.exports.iter().all(|x| {
                            x.used > 0 || budget::acquire(x.used, CEILING, w.free, RESERVE)
                        })
                },
            ),
            Property::always(
                "an owner refused for a live record can wait for its expiry",
                |m: &Isolation, w: &World| {
                    (0..EXPORTS).all(|e| {
                        let Some(x) = w.exports.get(e) else {
                            return true;
                        };
                        let blocked = [false, true].into_iter().any(|v| {
                            (0..NAMES.len()).any(|p| {
                                matches!(exchange(Isolation::held(x, p, v), false), Exchange::InUse)
                            })
                        });
                        let mut next = Vec::new();
                        m.actions(w, &mut next);
                        !blocked || next.contains(&Act::Expire(e))
                    })
                },
            ),
            Property::sometimes(
                "a foreign principal is refused a live record",
                |_: &Isolation, w: &World| {
                    w.exports.iter().any(|x| {
                        (0..NAMES.len()).any(|p| {
                            matches!(
                                exchange(Isolation::held(x, p, false), false),
                                Exchange::InUse
                            )
                        })
                    })
                },
            ),
            Property::sometimes(
                "a record is confirmed with a session",
                |_: &Isolation, w: &World| {
                    w.exports
                        .iter()
                        .any(|x| x.confirmed.is_some_and(|c| c.session))
                },
            ),
            Property::sometimes(
                "a foreign principal replaces a record with no state",
                |_: &Isolation, w: &World| w.replaced,
            ),
            Property::sometimes(
                "a tenant is refused the reserve",
                |_: &Isolation, w: &World| {
                    w.free > 0
                        && w.exports
                            .iter()
                            .any(|x| !budget::acquire(x.used, CEILING, w.free, RESERVE))
                },
            ),
        ]
    }
}

impl World {
    fn exchanges_mut(&mut self, export: usize) -> Option<&mut Export> {
        self.exports.get_mut(export)
    }
}

#[test]
fn isolation_holds() {
    let checker = Isolation.checker().spawn_bfs().join();
    assert!(checker.is_done());
    println!("states: {} unique", checker.unique_state_count());
    checker.assert_properties();
}
