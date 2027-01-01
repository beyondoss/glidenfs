//! The lending steps the server and the two machines really take, held to the
//! lending model: the rules its own steps keep (`ownership_model/rules.rs`, the
//! same file the model runs), and what its world makes true by construction.
//! The model's table and holders change only by the kernels' steps; a message
//! arrives only if it was sent; a restart keeps what was saved.
//!
//! What it finds is said on stderr when the story is over, so that watching
//! changes no schedule: `replay: RULE: what` for a step the model cannot take,
//! `replay-steps KIND N` for what was judged and what could not be.

#[path = "../../../crates/kernels/tests/ownership_model/rules.rs"]
mod rules;

use glidenfs::watch::Fact;
use glidenfs_client::probe::{Lent, Sent};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId,
    holder::{Due, Event as Heard, Holder, Tell},
    server::{Event, Reply, Server},
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// What of a table a restart keeps (the server kernel's caller contract).
#[derive(Clone, PartialEq)]
struct Durable {
    floor: u64,
    grants: Vec<(u64, OwnerId, Node)>,
    /// Owner, principal, boot, failed, unsaved.
    logs: Vec<(OwnerId, u64, u64, bool, bool)>,
}

fn durable(table: &Server) -> Durable {
    Durable {
        floor: table.floor.0,
        grants: table.grants.iter().map(|g| (g.number.0, g.owner, g.node.clone())).collect(),
        logs: table.logs.iter().map(|l| (l.owner, l.principal.0, l.boot.0, l.failed.is_some(), l.unsaved)).collect(),
    }
}

/// The lists of the last GRANT asked of the table, and what ran then.
struct Asked {
    busy: Vec<Node>,
    held: Vec<Node>,
    moving: Vec<Node>,
    grace: bool,
    running: Vec<(Node, bool)>,
}

#[derive(Default)]
struct Host {
    /// The table as the last step left it.
    table: Option<Server>,
    /// What may be on disk: from the last table written to the one now.
    on_disk: Vec<Durable>,
    /// The event under way.
    event: Option<(String, u128)>,
    running: BTreeMap<u64, (Node, bool)>,
    asked: BTreeMap<u128, Asked>,
    /// The change each owner was told to run, and whether it was carried out.
    applying: BTreeMap<u128, (u64, bool)>,
    /// The owners whose change under way makes a file.
    making: BTreeSet<u128>,
    /// The furthest each owner had run, and had by the last restart.
    ran: BTreeMap<u128, u64>,
    ran_before: BTreeMap<u128, u64>,
    /// The grants whose return was answered, and whether the last of those
    /// was the last thing saved.
    returned: BTreeSet<(u128, u64)>,
    returned_last: bool,
    /// The furthest each owner was asked to be flushed, has had run, and has had saved.
    flushing: BTreeMap<u128, u64>,
    applied: BTreeMap<u128, u64>,
    saved: BTreeMap<u128, u64>,
    /// What the server has answered: grants made (and on disk), ADOPT pages taken, renewals.
    granted: BTreeSet<(u128, u64)>,
    unsaved_grants: BTreeSet<(u128, u64)>,
    adopted: BTreeSet<(u128, u64)>,
    renewed: BTreeSet<(u128, u64)>,
}

#[derive(Default)]
struct Machine {
    /// The holder as the last two steps left it: a worker may die between a step and keeping it.
    holder: Option<Holder>,
    before: Option<Holder>,
    owner: Option<u128>,
    greeted: bool,
    /// Whether the session had reclaimed when this turn of the link began, and what it said since.
    turn: Option<(bool, bool)>,
    said: Vec<Sent>,
    /// The grants the kernel has said to give back.
    release: BTreeSet<u64>,
    /// The opens and locks of the last ADOPT of each grant.
    adoption: BTreeMap<u64, usize>,
    /// It has said it sleeps, and has not been told it woke.
    asleep: bool,
}

#[derive(Default)]
struct Check {
    host: Host,
    machines: [Machine; 2],
    steps: BTreeMap<String, u64>,
    /// The situations a sweep counts that only both ends tell.
    reached: BTreeSet<&'static str>,
    /// The first of each rule broken.
    broken: BTreeMap<&'static str, String>,
}

/// How many returns of a lent folder the server has answered.
static RELEASES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn releases() -> u64 {
    RELEASES.load(Ordering::Relaxed)
}

/// The mount of machine `m` said it has slept: the server has heard, and has none of its grants (ARCHITECTURE.md, "The server lends a sleeper
/// nothing until WOKE").
pub(crate) fn slept(m: usize) {
    if let Some(check) = check().as_mut() {
        check.slept(m);
    }
}

/// The machine is about to be told it woke, or boots again.
pub(crate) fn woke(m: usize) {
    if let Some(check) = check().as_mut() {
        check.machines[m].asleep = false;
    }
}

static CHECK: Mutex<Option<Check>> = Mutex::new(None);

fn check() -> MutexGuard<'static, Option<Check>> {
    let mut check = CHECK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    check.get_or_insert_with(Check::default);
    check
}

/// What a story's replay found, for stderr.
pub(crate) fn told() {
    let check = check();
    let Some(check) = check.as_ref() else { return };
    for (rule, what) in &check.broken {
        eprintln!("replay: {rule}: {what}");
    }
    for reached in &check.reached {
        eprintln!("replay-reach {reached}");
    }
    for (kind, n) in &check.steps {
        eprintln!("replay-steps {kind} {n}");
    }
}

/// The first word of how a value prints: the name of its case.
fn case(value: &impl std::fmt::Debug) -> String {
    let mut text = format!("{value:?}");
    let end = text.find(|c: char| !c.is_alphanumeric()).unwrap_or(text.len());
    text.truncate(end);
    text
}

impl Check {
    fn count(&mut self, kind: String) {
        *self.steps.entry(kind).or_default() += 1;
    }

    fn broke(&mut self, rule: &'static str, what: impl FnOnce() -> String) {
        self.broken.entry(rule).or_insert_with(what);
    }

    fn slept(&mut self, m: usize) {
        self.count("machine slept".into());
        let machine = &mut self.machines[m];
        machine.asleep = true;
        let (Some(owner), Some(table)) = (machine.owner, self.host.table.as_ref()) else { return };
        let held: Vec<u64> = table.grants.iter().filter(|g| g.owner.0 == owner).map(|g| g.number.0).collect();
        if !held.is_empty() {
            self.broke("slept-holding-a-grant", || format!("machine {m} owner {owner:x}: {held:?}"));
        }
    }

    fn server(&mut self, fact: &Fact<'_>) {
        match *fact {
            Fact::Step { table, event } => self.step(table, event),
            Fact::Stepped { table, reply } => self.stepped(table, reply),
            Fact::Saved { table } => {
                self.host.returned_last = false;
                let now = durable(table);
                let on_disk = &mut self.host.on_disk;
                if let Some(at) = on_disk.iter().rposition(|d| *d == now) {
                    on_disk.drain(..at);
                }
                let host = &mut self.host;
                for grant in &table.grants {
                    let key = (grant.owner.0, grant.number.0);
                    if host.unsaved_grants.remove(&key) {
                        host.granted.insert(key);
                    }
                }
            }
            Fact::Loaded { table } => self.loaded(table),
            Fact::Walking => drop(self.reached.insert("a lent folder indexed in more than one step")),
            Fact::Released { owner, number } => {
                RELEASES.fetch_add(1, Ordering::Relaxed);
                self.host.returned.insert((owner, number));
                self.host.returned_last = true;
            }
            Fact::Running { id, node, moves } => {
                self.count("server running".into());
                self.host.running.insert(id, (node.clone(), moves));
            }
            Fact::Over { ids } => ids.iter().for_each(|id| drop(self.host.running.remove(id))),
            Fact::Granted { owner, used, reclaiming } => {
                let Some(asked) = self.host.asked.remove(&owner) else {
                    self.count("not mapped: a GRANT the table was not asked".into());
                    return;
                };
                self.count("server grant lists".into());
                // `used` is others' than the asker's: none of it may lie under
                // a grant the asker holds already.
                let mut own = self.host.table.iter().flat_map(|t| t.grants.iter().filter(|g| g.owner.0 == owner));
                if let Some(grant) = own.find(|g| rules::used_under(&g.node, used)) {
                    let lent = grant.node.clone();
                    self.broke("lent-in-another's-use", || format!("owner {owner:x} grant {lent:?}; used {used:?}"));
                }
                let said =
                    rules::grant_lists(&asked.busy, &asked.held, &asked.moving, asked.grace, &asked.running, used, reclaiming);
                if let Some(why) = said {
                    self.broke("grant-lists", || {
                        format!(
                            "{why}: busy {:?} held {:?} moving {:?} grace {}; running {:?} used {used:?} reclaiming {reclaiming}",
                            asked.busy, asked.held, asked.moving, asked.grace, asked.running
                        )
                    });
                }
            }
            Fact::Ran { owner, seq, makes } => {
                self.count("server change carried out".into());
                if self.host.ran_before.get(&owner).is_some_and(|ran| seq <= *ran) {
                    self.reached.insert("a change run again by a restarted server");
                }
                let ran = self.host.ran.entry(owner).or_default();
                *ran = (*ran).max(seq);
                if makes {
                    self.host.making.insert(owner);
                }
                match self.host.applying.get_mut(&owner) {
                    Some((told, ran)) if *told == seq && !*ran => *ran = true,
                    other => {
                        let other = other.copied();
                        self.broke("change-carried-out-unasked", || format!("owner {owner:x} position {seq}, told {other:?}"));
                    }
                }
            }
            Fact::Indexed { owner, node, listed, found } => {
                // A file being made is listed after it is on disk: nobody has
                // its handle yet.
                if self.host.making.contains(&owner) {
                    self.count("not mapped: an index looked at while a file is made under it".into());
                    return;
                }
                self.count("server index whole".into());
                let listed: BTreeSet<u64> = listed.iter().copied().collect();
                let missed: Vec<u64> = found.iter().copied().filter(|i| !listed.contains(i)).collect();
                if !missed.is_empty() {
                    self.broke("index-misses-a-file", || format!("folder {node:?}: {missed:?} are under it and not listed"));
                }
            }
        }
    }

    fn step(&mut self, table: &Server, event: &Event) {
        let kind = case(event);
        self.count(format!("server {kind}"));
        if let Some(last) = &self.host.table
            && last != table
        {
            let (was, is) = differ(last, table);
            self.broke("table-changed-outside-a-step", || format!("before {kind}: was {was}; is {is}"));
        }
        let owner = match *event {
            Event::Hello { owner, .. }
            | Event::Grant { owner, .. }
            | Event::Change { owner, .. }
            | Event::Finished { owner, .. }
            | Event::Postponed { owner, .. }
            | Event::Sync { owner, .. }
            | Event::SyncDone { owner, .. }
            | Event::Adopt { owner, .. }
            | Event::Renew { owner, .. } => owner.0,
            _ => 0,
        };
        match *event {
            Event::Grant { ref busy, ref held, ref moving, grace, .. } => {
                let asked = Asked {
                    busy: busy.clone(),
                    held: held.clone(),
                    moving: moving.clone(),
                    grace,
                    running: self.host.running.values().cloned().collect(),
                };
                if asked.running.iter().any(|(_, moves)| *moves) {
                    self.reached.insert("a folder moved while a grant was decided");
                }
                self.host.asked.insert(owner, asked);
            }
            Event::Finished { seq, .. } | Event::Postponed { seq, .. } => {
                self.host.making.remove(&owner);
                let told = self.host.applying.remove(&owner);
                if told.is_none_or(|(told, _)| told != seq.0) {
                    self.broke("change-finished-unasked", || format!("owner {owner:x} position {}, told {told:?}", seq.0));
                }
            }
            Event::SyncDone { upto, .. } => {
                let asked = self.host.flushing.get(&owner).copied();
                if asked.is_none_or(|asked| upto.0 > asked) {
                    self.broke("flushed-unasked", || format!("owner {owner:x} up to {}, asked {asked:?}", upto.0));
                }
            }
            _ => {}
        }
        self.host.event = Some((kind, owner));
    }

    fn stepped(&mut self, table: &Server, reply: &Reply) {
        if let (Reply::Granted { number, .. }, Some((_, owner))) = (reply, &self.host.event) {
            let owner = *owner;
            if self.machines.iter().any(|m| m.asleep && m.owner == Some(owner)) {
                self.broke("lent-to-a-sleeper", || format!("owner {owner:x} grant {}", number.0));
            }
        }
        let again = matches!(*reply, Reply::Position { .. } | Reply::Failed { .. });
        if again && self.host.event.as_ref().is_some_and(|(kind, _)| kind == "Change") {
            self.reached.insert("a change sent again to a server that had run it");
        }
        let host = &mut self.host;
        if let Some((kind, owner)) = host.event.take() {
            match *reply {
                Reply::Granted { number, .. } => drop(host.unsaved_grants.insert((owner, number.0))),
                Reply::Adopted { number } => drop(host.adopted.insert((owner, number.0))),
                Reply::Renewed { number } => drop(host.renewed.insert((owner, number.0))),
                Reply::Apply { seq } => drop(host.applying.insert(owner, (seq.0, false))),
                Reply::Flush { owner, upto } => {
                    let flushing = host.flushing.entry(owner.0).or_default();
                    *flushing = (*flushing).max(upto.0);
                }
                _ => {}
            }
            // A restart is said by the next start, as what it loads.
            if kind == "Restarted" {
                host.applying.clear();
            }
        }
        for log in &table.logs {
            let applied = host.applied.entry(log.owner.0).or_default();
            *applied = (*applied).max(log.applied.0);
            let saved = host.saved.entry(log.owner.0).or_default();
            *saved = (*saved).max(log.durable.0);
        }
        let now = durable(table);
        if host.on_disk.last() != Some(&now) {
            host.on_disk.push(now);
        }
        host.table = Some(table.clone());
    }

    /// A server started with `table`: what its restart keeps of what may have
    /// been on disk.
    fn loaded(&mut self, table: &Server) {
        self.count("server start".into());
        let now = durable(table);
        let host = &mut self.host;
        let lost = !host.on_disk.is_empty() && !host.on_disk.contains(&now);
        let past = !rules::saved_ran(table, |owner| host.applied.get(&owner.0).copied().unwrap_or(0));
        let had = host.table.as_ref().map(|t| format!("{t:?}"));
        host.on_disk = vec![now];
        host.table = Some(table.clone());
        host.running.clear();
        host.asked.clear();
        host.applying.clear();
        host.making.clear();
        host.flushing.clear();
        host.event = None;
        if lost {
            self.broke("restart-keeps-another-table", || format!("had {had:?}, loaded {table:?}"));
        }
        let returned = &self.host.returned;
        let back = rules::brought_back(table, |owner, number| returned.contains(&(owner.0, number.0)));
        if let Some((owner, number)) = back {
            self.broke("restart-brings-back-a-return", || format!("owner {:x} grant {}", owner.0, number.0));
        }
        if std::mem::take(&mut self.host.returned_last) {
            self.reached.insert("a server restarted with a return the last thing it saved");
        }
        self.host.ran_before = self.host.ran.clone();
        if past {
            self.broke("restart-saved-what-never-ran", || format!("{table:?}"));
        }
    }

    fn client(&mut self, m: usize, fact: &Lent<'_>) {
        match *fact {
            Lent::Opened { holder, resumed } => self.opened(m, holder, resumed),
            Lent::Event { holder, event } => {
                self.count(format!("holder {}", case(event)));
                self.same_holder(m, holder);
                self.heard(m, holder, event);
            }
            Lent::Call { holder } => {
                self.count("holder call".into());
                self.same_holder(m, holder);
            }
            Lent::Lend { holder } => {
                self.count("holder lend".into());
                self.same_holder(m, holder);
            }
            Lent::Stepped { holder, tell } => {
                let machine = &mut self.machines[m];
                if let Some(Tell::Release { number }) = tell {
                    machine.release.insert(number.0);
                }
                machine.before = machine.holder.replace(holder.clone());
            }
            Lent::Connected => {
                let machine = &mut self.machines[m];
                (machine.greeted, machine.turn) = (false, None);
                machine.said.clear();
            }
            Lent::Turn { owner, reclaimed, given_up } => self.turn(m, owner, reclaimed, given_up),
            Lent::Greeted => self.machines[m].greeted = true,
            Lent::Adoption { number, opens, locks } => {
                self.machines[m].adoption.insert(number.0, opens + locks);
            }
            Lent::Sent(sent) => self.sent(m, sent),
        }
    }

    fn same_holder(&mut self, m: usize, holder: &Holder) {
        if let Some(last) = &self.machines[m].holder
            && last != holder
        {
            let (was, is) = differ(last, holder);
            self.broke("holder-changed-outside-a-step", || format!("machine {m}: was {was}; is {is}"));
        }
    }

    /// A process took the holder up. One that was kept is as a step left it;
    /// a new mount's holds no grant and no lock.
    fn opened(&mut self, m: usize, holder: &Holder, resumed: bool) {
        self.count(if resumed { "holder kept, taken up" } else { "holder new" }.into());
        let machine = &self.machines[m];
        let numbers = |h: &Holder| h.grants.iter().map(|g| g.number.0).collect::<Vec<_>>();
        let as_left = |last: &Holder| {
            numbers(last) == numbers(holder) && last.boot == holder.boot && last.locks == holder.locks && last.lost == holder.lost
        };
        let wrong = if resumed {
            machine.holder.is_some() && !machine.holder.iter().chain(&machine.before).any(as_left)
        } else {
            !holder.grants.is_empty() || !holder.locks.is_empty()
        };
        if wrong {
            let (had, has) = (format!("{:?}", machine.holder), format!("{holder:?}"));
            self.broke("restart-keeps-another-holder", || format!("machine {m}, resumed {resumed}: had {had}, has {has}"));
        }
        let machine = &mut self.machines[m];
        machine.holder = Some(holder.clone());
        machine.before = None;
        machine.greeted = false;
        machine.turn = None;
        machine.said.clear();
        machine.release.clear();
        machine.adoption.clear();
    }

    /// An event that is the server's word: the server has said it.
    fn heard(&mut self, m: usize, holder: &Holder, event: &Heard) {
        let server_word = matches!(
            event,
            Heard::Granted { .. }
                | Heard::Adopted { .. }
                | Heard::Position { .. }
                | Heard::Synced { .. }
                | Heard::Renewed { .. }
                | Heard::Stale { .. }
        );
        if !server_word {
            return;
        }
        let Some(owner) = self.machines[m].owner else {
            self.count(format!("not mapped: {} before any connection", case(event)));
            return;
        };
        let host = &self.host;
        let wrong = match *event {
            Heard::Granted { number, .. } => !host.granted.contains(&(owner, number.0)),
            // With nothing to hand over no page is sent, and none is owed.
            Heard::Adopted { number } => {
                let paged = self.machines[m].adoption.get(&number.0).copied();
                let opens: u64 = holder.grants.iter().filter(|g| g.number == number).map(|g| g.opens).sum();
                let locks = holder.locks.iter().filter(|l| l.number == number).count();
                !rules::nothing_to_adopt(opens as usize + paged.unwrap_or(1), locks) && !host.adopted.contains(&(owner, number.0))
            }
            Heard::Position { upto } => !rules::told_is_so(upto.0, host.applied.get(&owner).copied().unwrap_or(0)),
            Heard::Synced { upto } => !rules::told_is_so(upto.0, host.saved.get(&owner).copied().unwrap_or(0)),
            Heard::Renewed { .. } => !host.renewed.iter().any(|(of, _)| *of == owner),
            Heard::Stale { number } => host.table.as_ref().is_some_and(|t| !rules::stale_is_so(t, OwnerId(owner), number)),
            _ => false,
        };
        if wrong {
            let what = format!("{event:?}");
            self.broke("heard-what-was-not-said", || format!("machine {m} owner {owner:x}: {what}"));
        }
    }

    fn sent(&mut self, m: usize, sent: Sent) {
        self.count(format!("link says {}", case(&sent)));
        let machine = &mut self.machines[m];
        let given_up = machine.turn.is_some_and(|(_, given_up)| given_up);
        let before_hello = !machine.greeted && !matches!(sent, Sent::Hello);
        let untold = matches!(sent, Sent::Release { number } if !given_up && !machine.release.contains(&number.0));
        machine.said.push(sent);
        if before_hello && !given_up {
            self.broke("said-before-hello", || format!("machine {m}: {sent:?}"));
        }
        if untold {
            self.broke("release-the-holder-did-not-say", || format!("machine {m}: {sent:?}"));
        }
    }

    /// The link says what is owed, and said it: judged by the reclaims as they
    /// were before and are after, so that one that ends meanwhile is not held
    /// against it.
    fn turn(&mut self, m: usize, owner: u128, reclaimed: bool, given_up: bool) {
        let machine = &mut self.machines[m];
        machine.owner = Some(owner);
        let said = std::mem::take(&mut machine.said);
        let Some((before, _)) = machine.turn.replace((reclaimed, given_up)) else { return };
        let reclaimed = before || reclaimed;
        for sent in said {
            let due = match sent {
                // Who this is and that it lives; FIND is HELLO's second half.
                Sent::Hello | Sent::Find => continue,
                Sent::Renew => Some(Due::Renew),
                _ => None,
            };
            if !rules::may_send(reclaimed, given_up, due) {
                self.broke("sent-before-the-reclaims", || format!("machine {m}: {sent:?}"));
            }
        }
    }
}

/// Two values as they print, from a little before where they part.
fn differ(a: &impl std::fmt::Debug, b: &impl std::fmt::Debug) -> (String, String) {
    let (a, b) = (format!("{a:?}"), format!("{b:?}"));
    let same = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    let from = |s: &str| s.chars().skip(same.saturating_sub(80)).take(300).collect();
    (from(&a), from(&b))
}

/// What the server's library tells.
pub(crate) fn server(fact: &Fact<'_>) {
    if let Some(check) = check().as_mut() {
        check.server(fact);
    }
}

/// What the client's library of each machine tells.
fn machine<const M: usize>(fact: &Lent<'_>) {
    if let Some(check) = check().as_mut() {
        check.client(M, fact);
    }
}

pub(crate) const MACHINES: [glidenfs_client::probe::Lending; 2] = [machine::<0>, machine::<1>];
