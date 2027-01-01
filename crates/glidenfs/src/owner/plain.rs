//! Plain requests: what each has its hands on while it runs, and whether a
//! grant is in its way.
use super::*;
use crate::{sync::Held, watch::Fact};

/// What one running request has its hands on.
pub(super) struct Claim {
    pub(super) node: Node,
    /// It moves or removes what is there: no grant at, above or below.
    pub(super) moves: bool,
    /// It takes a name away: chains read before it ends are stale.
    pub(super) renames: bool,
    /// What had been forgotten when `node` was about to be read.
    pub(super) read_at: u64,
    /// A name is being taken in the folder `node`: nothing below it is lent.
    pub(super) takes: bool,
}
impl Table {
    /// Ask the kernel about each part of `reach` in turn, until one is
    /// refused. `stale`: a name was taken away since it was read; `giving`: the
    /// grant it gives back, if that is what it does. Whether it
    /// is admitted, whether it must be read again, and whom to tell to ask
    /// again.
    pub(super) fn ask(
        &mut self,
        who: OwnerId,
        reach: &Reach,
        (stale, giving): (bool, Option<GrantId>),
        now: Millis,
    ) -> (bool, bool, Vec<OwnerId>) {
        // Only with every unknown file told apart may a grant be ruled out.
        let unknown = reach.unknown();
        let narrow = unknown > 0 && reach.lost.len() >= unknown;
        let (mut admitted, mut again, mut proceed) = (true, false, Vec::new());
        let parts = [
            (&reach.touched, false, false),
            (&reach.into, false, true),
            (&reach.unnamed, false, false),
            (&reach.moved, true, false),
        ];
        for (nodes, folders, arrives) in parts {
            if nodes.is_empty() || !admitted {
                continue;
            }
            // Which file lies where says nothing of a folder one comes into.
            let asked = if narrow && !stale && !arrives {
                self.asked_at(who, nodes, &reach.lost, giving)
            } else {
                nodes.clone()
            };
            if asked.is_empty() {
                continue;
            }
            let event = Event::Access {
                who,
                touched: asked,
                moves: server::moves_below(folders),
                arrives,
                stale,
            };
            let out = self.step(event, now);
            admitted = matches!(out.reply, Reply::Admit);
            again |= matches!(out.reply, Reply::Again);
            proceed.extend(out.proceed);
        }
        (admitted, again, proceed)
    }

    /// Remembers what an admitted request reaches, until `pass` is dropped:
    /// what it changes, what it takes a name of, the folders it moves, and
    /// where it takes a name.
    fn remember(&mut self, pass: &mut Running<'_>, reach: &Reach) {
        let touched = reach.touched.iter().map(|n| (n, false, false, false));
        let unnamed = reach.unnamed.iter().map(|n| (n, false, true, false));
        let moved = reach.moved.iter().map(|n| (n, true, true, false));
        let taking = reach.taking.iter().map(|n| (n, false, false, true));
        let claims = touched.chain(unnamed).chain(moved).chain(taking);
        for (node, folder, renames, takes) in claims {
            let id = self.next_running;
            self.next_running = self.next_running.saturating_add(1);
            let claim = Claim {
                node: node.clone(),
                moves: server::moves_below(folder),
                renames,
                read_at: pass.read_at,
                takes,
            };
            crate::watch::tell(&Fact::Running {
                id,
                node: &claim.node,
                moves: claim.moves,
            });
            self.running.insert(id, claim);
            pass.ids.push(id);
        }
    }
}

/// What a plain request is about to reach.
pub(crate) struct Reach {
    /// Names and objects it reads or changes.
    pub(crate) touched: Vec<Node>,
    /// The folder RENAME or LINK brings an object into, which `touched` has
    /// too: every grant over it is in the way, the asker's own included.
    pub(crate) into: Vec<Node>,
    /// Folders it moves or removes, and all below them.
    pub(crate) moved: Vec<Node>,
    /// Anything else it moves or removes, of which only the name goes.
    pub(crate) unnamed: Vec<Node>,
    /// The folders in which it takes a name.
    pub(crate) taking: Vec<Node>,
    /// [`Ownership::moves_ended`] from before any of it was read.
    pub(crate) seen: u64,
    /// The inodes of what has an empty chain among the above.
    pub(crate) lost: Vec<u64>,
}

impl Reach {
    /// How many of what is reached have no known chain.
    fn unknown(&self) -> usize {
        let all = self.touched.iter().chain(&self.unnamed).chain(&self.moved);
        all.filter(|node| node.is_empty()).count()
    }
}

/// What the table answered a plain request.
struct Asked {
    /// What [`Ownership::access`] answers. None: a holder is in the way.
    told: Option<bool>,
    effects: Effects,
    /// The holders, to look for a lapsed one among, where that is wanted.
    holders: Vec<(OwnerId, ClientId, Millis)>,
}

/// What a plain request holds while it runs.
pub(crate) enum Pass<'a> {
    /// No owner yet: the request is waited for at the first HELLO.
    Unwatched(#[allow(dead_code, reason = "held until dropped")] Held<RwLockReadGuard<'a, ()>>),
    Watched(Running<'a>),
}

/// The entry of a request in the running table.
pub(crate) struct Running<'a> {
    pub(super) owners: &'a Ownership,
    pub(super) ids: Vec<u64>,
    /// Those noted on the copy of the grants, not in the table.
    pub(super) noted: Vec<u64>,
    /// The parents' stamp before this request's chains were read. Until it is
    /// said, any: what such a request touches counts as anywhere.
    pub(crate) read_at: u64,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.owners.looks.drop_noted(&self.noted);
        if !self.ids.is_empty()
            && let Ok(mut table) = lock(&self.owners.table)
        {
            crate::watch::tell(&Fact::Over { ids: &self.ids });
            for id in &self.ids {
                if table.running.remove(id).is_some_and(|claim| claim.renames) {
                    table.moved = table.moved.saturating_add(1);
                }
            }
        }
    }
}

impl Ownership {
    /// Before a plain request looks at what it touches.
    pub(crate) fn enter(&self) -> Result<Pass<'_>> {
        let guard = self.gate.read().map_err(|e| {
            crate::sync::poisoned(&e);
            SERVERFAULT
        })?;
        if self.watched() {
            return Ok(Pass::Watched(Running {
                owners: self,
                ids: Vec::new(),
                noted: Vec::new(),
                read_at: u64::MAX,
            }));
        }
        Ok(Pass::Unwatched(guard))
    }

    /// Say from now on what every plain request touches, and wait for the ones
    /// that did not.
    pub(super) fn watch(&self) -> Result<()> {
        if !self.watched.swap(true, Ordering::AcqRel) {
            drop(self.gate.write().map_err(|e| {
                crate::sync::poisoned(&e);
                SERVERFAULT
            })?);
        }
        Ok(())
    }

    /// The owner that `client` is, or the name a plain client waits under: an
    /// owner's id never has a zero upper half (`rpc` refuses one).
    pub(super) fn who(table: &Table, client: ClientId) -> OwnerId {
        table
            .owner_of(client)
            .unwrap_or(OwnerId(u128::from(client.0)))
    }

    /// A plain request of `client` is about to reach `reach`. It runs only if
    /// no grant is in the way, and is remembered in `pass` until it is
    /// dropped. NFS4ERR_DELAY otherwise. `false`: a name was taken away or a
    /// folder moved since it was read, and it must be read again
    /// (`parents::read_again`).
    pub(crate) fn access(
        &self,
        core: &Core,
        pass: &mut Running<'_>,
        client: ClientId,
        reach: Reach,
    ) -> Result<bool> {
        let unknown = reach.unknown();
        if unknown > 0 {
            self.index_wanted.store(true, Ordering::Relaxed);
        }
        // The copy passes a holder's own grants: it answers for no arrival.
        if reach.taking.is_empty()
            && reach.into.is_empty()
            && self.looks.admit(pass, client, &reach.touched)?
        {
            return Ok(true);
        }
        self.end_grace(core)?;
        // A lapsed owner in the way ends, and only then is the access asked
        // again.
        for lapsed_looked_for in [false, true] {
            let asked = self.ask_table(pass, client, &reach, !lapsed_looked_for)?;
            self.apply(core, asked.effects)?;
            if let Some(told) = asked.told {
                return Ok(told);
            }
            let lapsed = self.over_among(core, asked.holders);
            if lapsed.is_empty() {
                break;
            }
            self.lapse(core, lapsed)?;
        }
        Err(DELAY)
    }

    /// Ask the table about `reach` once, under its lock, and remember in
    /// `pass` what it admits. `for_lapsed`: a refusal names the holders.
    fn ask_table(
        &self,
        pass: &mut Running<'_>,
        client: ClientId,
        reach: &Reach,
        for_lapsed: bool,
    ) -> Result<Asked> {
        let now = self.now();
        let mut table = lock(&self.table)?;
        let who = Self::who(&table, client);
        let stale = read_again(
            !reach.taking.is_empty(),
            table.moved != reach.seen,
            self.parents.folders_moved(),
            pass.read_at,
        );
        let (admitted, again, proceed) = table.ask(who, reach, (stale, None), now);
        if admitted {
            table.remember(pass, reach);
        }
        let holders = if admitted || !for_lapsed {
            Vec::new()
        } else {
            table.holders()
        };
        Ok(Asked {
            told: admitted.then_some(true).or(again.then_some(false)),
            effects: Self::effects(&mut table, &proceed, !admitted && !again),
            holders,
        })
    }

    /// Those of `holders` whose time is up, to be ended.
    pub(super) fn over_among(
        &self,
        core: &Core,
        holders: Vec<(OwnerId, ClientId, Millis)>,
    ) -> Vec<OwnerId> {
        let now = self.now();
        holders
            .into_iter()
            .filter(|(_, client, heard)| {
                core.client_lapsed(*client) && holder_over(core.client_gone(*client), *heard, now)
            })
            .map(|(owner, _, _)| owner)
            .collect()
    }

    /// How many requests that moved or removed something have ended.
    pub(crate) fn moves_ended(&self) -> Result<u64> {
        Ok(lock(&self.table)?.moved)
    }

    /// [`Self::access`] for a request that moves nothing, answered only if the
    /// copy of the grants admits it: never waits for the disk or a step.
    pub(crate) fn admit_on_copy(
        &self,
        pass: &mut Running<'_>,
        client: ClientId,
        touched: &Vec<Node>,
    ) -> Result<bool> {
        self.looks.admit(pass, client, touched)
    }

    pub(super) fn lapse(&self, core: &Core, owners: Vec<OwnerId>) -> Result<()> {
        let now = self.now();
        let effects = {
            let mut table = lock(&self.table)?;
            let mut proceed = Vec::new();
            for owner in owners {
                proceed.extend(table.step(Event::Lapsed { owner }, now).proceed);
            }
            Self::effects(&mut table, &proceed, false)
        };
        self.apply(core, effects)?;
        Ok(())
    }
}
