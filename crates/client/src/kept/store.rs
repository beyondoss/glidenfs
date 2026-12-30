//! The NFS client's [`Store`], in records: the session, each slot, each open
//! and each locked range.
use super::{Kept, Record, Records, Slot, Table};
use crate::{
    log,
    nfs::{
        Access, ClientId, Cred, Kept as KeptRequest, KeptRef, Limits, LockOwner, LockState, Locks,
        OpenId, OpenState, Opened, Range, Reclaim, Session, SessionId, Stateid, Store, Unique,
        Unkept,
    },
    sync::lock,
};
use glidenfs_kernels::ownership::{GrantId, NodeId};
use glidenfs_wire::{
    codec::Xdr,
    xdr::{Coded, Input, Malformed, Output},
};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

/// The longest request that must not run twice: a symbolic link's text and two
/// names, with their COMPOUND round them.
const REQUEST: usize = 6144;
/// The most supplementary groups a call carries (RFC 5531 §14).
const GROUPS: usize = 16;
/// uid, gid, a count and the groups.
const CRED: usize = 12 + 4 * GROUPS;
/// The longest filehandle (RFC 8881 §2.2.5), with its count.
const HANDLE: usize = 4 + 128;

fn put_cred(cred: &Cred, out: &mut Output) -> Coded<()> {
    out.words(&[cred.uid, cred.gid]);
    let groups = cred.groups.len().min(GROUPS);
    out.word(u32::try_from(groups).map_err(|_| Malformed)?);
    out.words(cred.groups.get(..groups).unwrap_or_default());
    Ok(())
}

fn get_cred(x: &mut Input<'_>) -> Coded<Cred> {
    let (uid, gid, count) = (x.word()?, x.word()?, x.word()?);
    if count as usize > GROUPS {
        return Err(Malformed);
    }
    let groups = (0..count).map(|_| x.word()).collect::<Coded<_>>()?;
    Ok(Cred { uid, gid, groups })
}

/// One NFS slot: its number is the record's.
pub(super) struct SlotRecord {
    /// The session `sequence` counts in: under another, none was used yet. So
    /// a new session takes one write, not one for every slot.
    session: SessionId,
    sequence: u32,
    /// The request on it, if it must not run twice.
    kept: Option<KeptRequest>,
}

impl<'a> Xdr<'a> for SlotRecord {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        self.session.0.encode(out)?;
        out.word(self.sequence);
        out.word(u32::from(self.kept.is_some()));
        if let Some(kept) = &self.kept {
            out.quad(kept.unique.0);
            put_cred(&kept.cred, out)?;
            out.opaque(&kept.request)?;
        }
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let session = SessionId(x.fixed()?);
        let sequence = x.word()?;
        let kept = x
            .boolean()?
            .then(|| {
                Ok(KeptRequest {
                    unique: Unique(x.quad()?),
                    cred: get_cred(x)?,
                    request: x.opaque(REQUEST)?.to_vec(),
                })
            })
            .transpose()?;
        Ok(Self {
            session,
            sequence,
            kept,
        })
    }
}

impl Record for SlotRecord {
    const CAPACITY: usize = 16 + 4 + 4 + 8 + CRED + 4 + REQUEST;
}

/// The session in use.
pub(super) struct SessionRecord(Session);

impl<'a> Xdr<'a> for SessionRecord {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        let Session {
            client,
            id,
            slots,
            reclaim,
            limits,
        } = self.0;
        out.quad(client.0);
        id.0.encode(out)?;
        let reclaim = match reclaim {
            Reclaim::Done => 0,
            Reclaim::Opens => 1,
            Reclaim::Complete => 2,
        };
        out.words(&[slots, reclaim, u32::from(limits.is_some())]);
        if let Some(limits) = limits {
            out.quad(u64::try_from(limits.lease.as_millis()).map_err(|_| Malformed)?);
            out.words(&[limits.read, limits.write]);
        }
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let client = ClientId(x.quad()?);
        let id = SessionId(x.fixed()?);
        let slots = x.word()?;
        let reclaim = match x.word()? {
            0 => Reclaim::Done,
            1 => Reclaim::Opens,
            2 => Reclaim::Complete,
            _ => return Err(Malformed),
        };
        let limits = x
            .boolean()?
            .then(|| {
                Ok(Limits {
                    lease: Duration::from_millis(x.quad()?),
                    read: x.word()?,
                    write: x.word()?,
                })
            })
            .transpose()?;
        Ok(Self(Session {
            client,
            id,
            slots,
            reclaim,
            limits,
        }))
    }
}

impl Record for SessionRecord {
    const CAPACITY: usize = 8 + 16 + 12 + 16;
}

/// One open file, without its locks.
pub(super) struct OpenRecord {
    id: OpenId,
    unique: Unique,
    handle: Vec<u8>,
    cred: Cred,
    access: Access,
    state: OpenState,
    since: u64,
}

impl OpenRecord {
    fn of(open: &Opened) -> Self {
        Self {
            id: open.id,
            unique: open.unique,
            handle: open.handle.clone(),
            cred: open.cred.clone(),
            access: open.access,
            state: open.state,
            since: open.since,
        }
    }

    fn opened(&self, locks: Vec<Locks>) -> Opened {
        Opened {
            id: self.id,
            unique: self.unique,
            handle: self.handle.clone(),
            cred: self.cred.clone(),
            access: self.access,
            state: self.state,
            locks,
            since: self.since,
        }
    }
}

impl<'a> Xdr<'a> for OpenRecord {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        out.quad(self.id.0);
        out.quad(self.unique.0);
        out.opaque(&self.handle)?;
        put_cred(&self.cred, out)?;
        out.word(self.access as u32);
        match self.state {
            OpenState::Pending => out.word(0),
            OpenState::Open(stateid) => {
                out.word(1);
                stateid.0.encode(out)?;
            }
            OpenState::Lost => out.word(2),
            OpenState::Reopen => out.word(4),
            OpenState::Local { node, grant } => {
                out.word(3);
                out.quad(node.0);
                out.quad(grant.0);
            }
        }
        out.quad(self.since);
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        Ok(Self {
            id: OpenId(x.quad()?),
            unique: Unique(x.quad()?),
            handle: x.opaque(HANDLE - 4)?.to_vec(),
            cred: get_cred(x)?,
            access: match x.word()? {
                1 => Access::Read,
                2 => Access::Write,
                3 => Access::Both,
                _ => return Err(Malformed),
            },
            state: match x.word()? {
                0 => OpenState::Pending,
                1 => OpenState::Open(Stateid(x.fixed()?)),
                2 => OpenState::Lost,
                4 => OpenState::Reopen,
                3 => OpenState::Local {
                    node: NodeId(x.quad()?),
                    grant: GrantId(x.quad()?),
                },
                _ => return Err(Malformed),
            },
            since: x.quad()?,
        })
    }
}

impl Record for OpenRecord {
    const CAPACITY: usize = 8 + 8 + HANDLE + CRED + 4 + 4 + 16 + 8;
}

/// What one owner of locks holds of one open: one record a range, and one with
/// no range for an owner that holds none.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Held {
    open: OpenId,
    owner: LockOwner,
    state: LockState,
    /// First byte, last byte, write.
    range: Option<(u64, u64, bool)>,
}

/// A [`Held`], with the order it was written in: the newest state of an
/// owner is its state.
pub(super) struct LockRecord {
    held: Held,
    serial: u64,
}

impl<'a> Xdr<'a> for LockRecord {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        let held = self.held;
        out.quad(held.open.0);
        out.quad(held.owner.0);
        match held.state {
            LockState::Server(stateid) => {
                out.word(0);
                stateid.0.encode(out)?;
            }
            LockState::Holder(name) => {
                out.word(1);
                out.quad(name);
            }
        }
        out.word(u32::from(held.range.is_some()));
        if let Some((lo, hi, write)) = held.range {
            out.quad(lo);
            out.quad(hi);
            out.word(u32::from(write));
        }
        out.quad(self.serial);
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let open = OpenId(x.quad()?);
        let owner = LockOwner(x.quad()?);
        let state = match x.word()? {
            0 => LockState::Server(Stateid(x.fixed()?)),
            1 => LockState::Holder(x.quad()?),
            _ => return Err(Malformed),
        };
        let range = x
            .boolean()?
            .then(|| Ok((x.quad()?, x.quad()?, x.boolean()?)))
            .transpose()?;
        Ok(Self {
            held: Held {
                open,
                owner,
                state,
                range,
            },
            serial: x.quad()?,
        })
    }
}

impl Record for LockRecord {
    const CAPACITY: usize = 8 + 8 + 4 + 16 + 4 + 8 + 8 + 4 + 8;
}

/// What `open`'s locks are, one [`Held`] a record.
fn pieces(open: &Opened) -> impl Iterator<Item = Held> {
    open.locks.iter().flat_map(move |locks| {
        let held = move |range| Held {
            open: open.id,
            owner: locks.owner,
            state: locks.state,
            range,
        };
        let empty = locks.held.is_empty().then(|| held(None));
        let ranges = locks
            .held
            .iter()
            .map(move |r| held(Some((r.lo, r.hi, r.write))));
        empty.into_iter().chain(ranges)
    })
}

struct State {
    session: (Records<SessionRecord>, Option<Session>),
    slots: Records<SlotRecord>,
    /// By slot: what [`State::slots`] holds.
    on: HashMap<u32, SlotRecord>,
    opens: Records<OpenRecord>,
    by_id: BTreeMap<OpenId, (Slot, OpenRecord)>,
    locks: Records<LockRecord>,
    /// The records of each open's locks.
    held: HashMap<OpenId, Vec<(Slot, Held, u64)>>,
    serial: u64,
}

/// The NFS client's kept state. What cannot be written is told to the call it
/// was for, which is then not made.
pub struct NfsStore(Mutex<State>);

/// A removal that fails leaves a record a successor finds and ends again.
fn removed(written: io::Result<()>) {
    if let Err(e) = written {
        log(format_args!("a record could not be freed: {e}"));
    }
}

impl State {
    fn locks_of(&self, id: OpenId) -> Vec<Locks> {
        let Some(records) = self.held.get(&id) else {
            return Vec::new();
        };
        let mut owners: BTreeMap<LockOwner, (u64, Locks)> = BTreeMap::new();
        for (_, held, serial) in records {
            let (newest, locks) = owners.entry(held.owner).or_insert_with(|| {
                let locks = Locks {
                    owner: held.owner,
                    state: held.state,
                    held: Vec::new(),
                };
                (*serial, locks)
            });
            if *serial > *newest {
                (*newest, locks.state) = (*serial, held.state);
            }
            if let Some((lo, hi, write)) = held.range {
                let range = Range { lo, hi, write };
                // A death between writing and freeing leaves a range twice.
                if !locks.held.contains(&range) {
                    locks.held.push(range);
                }
            }
        }
        owners.into_values().map(|(_, locks)| locks).collect()
    }

    fn opened(&self, id: OpenId) -> Option<Opened> {
        let (_, record) = self.by_id.get(&id)?;
        Some(record.opened(self.locks_of(id)))
    }

    /// Make the lock records say what `open` holds. Every new piece is written
    /// before an old one is freed, so that no death loses a range. When a
    /// piece has no record, what was held stays as it was.
    fn keep_locks(&mut self, open: &Opened) -> Result<(), Unkept> {
        let mut old = self.held.remove(&open.id).unwrap_or_default();
        let mut new = Vec::new();
        let mut made = Vec::new();
        for piece in pieces(open) {
            if let Some(at) = old.iter().position(|(_, held, _)| *held == piece) {
                new.push(old.swap_remove(at));
                continue;
            }
            self.serial += 1;
            let record = LockRecord {
                held: piece,
                serial: self.serial,
            };
            match self.locks.insert(&record) {
                Ok(Some(slot)) => made.push((slot, piece, self.serial)),
                failed => {
                    for (slot, ..) in made {
                        removed(self.locks.remove(slot));
                    }
                    old.append(&mut new);
                    self.held.insert(open.id, old);
                    return Err(failed.map_or_else(Unkept::Write, |_| Unkept::Locks));
                }
            }
        }
        new.append(&mut made);
        for (slot, ..) in old {
            removed(self.locks.remove(slot));
        }
        if !new.is_empty() {
            self.held.insert(open.id, new);
        }
        Ok(())
    }
}

impl NfsStore {
    /// Take up what `file` keeps.
    pub fn open(file: &Kept) -> io::Result<Self> {
        let medium = || Arc::clone(&file.medium);
        let (session, live) = Records::<SessionRecord>::open(medium(), file.place(Table::Session))?;
        let session = (session, live.into_iter().next().map(|(_, r)| r.0));
        let (slots, live) = Records::open(medium(), file.place(Table::Slots))?;
        let on = live.into_iter().map(|(slot, r)| (slot.0, r)).collect();
        let (opens, live) = Records::<OpenRecord>::open(medium(), file.place(Table::Opens))?;
        let by_id = live
            .into_iter()
            .map(|(slot, r)| (r.id, (slot, r)))
            .collect();
        let (locks, live) = Records::<LockRecord>::open(medium(), file.place(Table::Locks))?;
        let serial = live.iter().map(|(_, r)| r.serial).max().unwrap_or(0);
        let mut held: HashMap<OpenId, Vec<_>> = HashMap::new();
        for (slot, record) in live {
            let records = held.entry(record.held.open).or_default();
            records.push((slot, record.held, record.serial));
        }
        let mut state = State {
            session,
            slots,
            on,
            opens,
            by_id,
            locks,
            held,
            serial,
        };
        state.drop_stray_locks()?;
        Ok(Self(Mutex::new(state)))
    }
}

impl State {
    /// A death between forgetting an open and its locks leaves records of
    /// locks with no open, which the server dropped with the CLOSE.
    fn drop_stray_locks(&mut self) -> io::Result<()> {
        let stray: Vec<_> = self
            .held
            .keys()
            .filter(|id| !self.by_id.contains_key(id))
            .copied()
            .collect();
        for id in stray {
            for (slot, ..) in self.held.remove(&id).unwrap_or_default() {
                self.locks.remove(slot)?;
            }
        }
        Ok(())
    }
}

impl Store for NfsStore {
    fn session(&self) -> Option<Session> {
        lock(&self.0).session.1
    }

    fn set_session(&self, session: Session) -> Result<(), Unkept> {
        let state = &mut *lock(&self.0);
        let record = SessionRecord(session);
        state
            .session
            .0
            .put(Slot(0), &record)
            .map_err(Unkept::Write)?;
        state.session.1 = Some(session);
        Ok(())
    }

    fn sequence(&self, slot: u32) -> u32 {
        let state = lock(&self.0);
        let current = state.session.1.map(|session| session.id);
        let record = state.on.get(&slot);
        record
            .filter(|r| Some(r.session) == current)
            .map_or(0, |r| r.sequence)
    }

    fn set_slot(
        &self,
        slot: u32,
        sequence: u32,
        request: Option<KeptRef<'_>>,
    ) -> Result<(), Unkept> {
        let state = &mut *lock(&self.0);
        let record = SlotRecord {
            session: state.session.1.map(|s| s.id).unwrap_or_default(),
            sequence,
            kept: request.map(KeptRef::to_kept),
        };
        state
            .slots
            .put(Slot(slot), &record)
            .map_err(Unkept::Write)?;
        state.on.insert(slot, record);
        Ok(())
    }

    fn kept(&self) -> Vec<(u32, KeptRequest)> {
        let state = lock(&self.0);
        let mut all: Vec<_> = state
            .on
            .iter()
            .filter_map(|(slot, record)| record.kept.clone().map(|kept| (*slot, kept)))
            .collect();
        all.sort_by_key(|(slot, _)| *slot);
        all
    }

    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened> {
        let state = lock(&self.0);
        let opens = state.by_id.iter();
        let wanted = opens.filter(|(_, (_, record))| wanted(record.state, &record.handle));
        wanted.filter_map(|(id, _)| state.opened(*id)).collect()
    }

    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool {
        let opened = lock(&self.0).opened(id);
        opened.map(|open| look(&open)).is_some()
    }

    fn add_open(&self, open: Opened) -> Result<bool, Unkept> {
        let state = &mut *lock(&self.0);
        if state.by_id.contains_key(&open.id) {
            return Ok(false);
        }
        let record = OpenRecord::of(&open);
        let slot = state
            .opens
            .insert(&record)
            .map_err(Unkept::Write)?
            .ok_or(Unkept::Opens)?;
        if let Err(e) = state.keep_locks(&open) {
            removed(state.opens.remove(slot));
            return Err(e);
        }
        state.by_id.insert(open.id, (slot, record));
        Ok(true)
    }

    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept> {
        let state = &mut *lock(&self.0);
        let Some(mut open) = state.opened(id) else {
            return Ok(false);
        };
        change(&mut open);
        state.keep_locks(&open)?;
        let record = OpenRecord::of(&open);
        if let Some((slot, held)) = state.by_id.get_mut(&id) {
            state.opens.write(*slot, &record).map_err(Unkept::Write)?;
            *held = record;
        }
        Ok(true)
    }

    fn drop_open(&self, id: OpenId) {
        let state = &mut *lock(&self.0);
        if let Some((slot, _)) = state.by_id.remove(&id) {
            removed(state.opens.remove(slot));
        }
        for (slot, ..) in state.held.remove(&id).unwrap_or_default() {
            removed(state.locks.remove(slot));
        }
    }
}
