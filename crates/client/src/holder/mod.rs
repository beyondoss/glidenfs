//! The shell round [`holder::call`] and [`holder::step`]: what a holder has is
//! kept in the memory file and the ring, and every decision is the kernel's.
//!
//! The order that makes a worker's death harmless: what `call` decided (room
//! spent, a lock taken, a request crossing) is kept first, then the change's
//! entry is written to the ring, which is the one commit of the change. A
//! successor reads both and tells the kernel [`Event::WorkerRestarted`].
//!
//! An entry the guest's disk has no room for is not made, and its change is not
//! answered here: every folder is given back, so that the call waits until the
//! server has the log and then goes to it.
use crate::{
    kept::{Held, Kept, Records, Slot},
    probe::{self, Lent, Point},
    ring::{self, Entry, Leaving, Located, Plan, Ring, Stamp},
};
use glidenfs_kernels::ownership::{
    GrantId, Node, NodeId, OwnerId, Position,
    holder::{self, Answer, Call, Clock, Due, Event, Given, Holder, Kind, Saved, Tell, WriteBack},
};
use glidenfs_wire::{attr::Time, owner::Change};
use std::io;

/// How many names a line about lost changes says.
const NAMES_SAID: usize = 8;

/// A change for the ring, as the caller would log it if it is answered here.
/// Its position is the log's to give.
#[derive(Clone, Copy, Debug)]
pub struct Draft<'a> {
    /// What the entry says of itself; `position` and `grant` are filled in.
    pub stamp: Stamp,
    /// When the program made it.
    pub time: Time,
    /// What it was.
    pub change: Change<'a>,
}

/// One owner's holdings and log, kept.
pub struct Owned {
    holder: Holder,
    ring: Ring,
    records: Records<Held>,
    slot: Slot,
    /// What the record holds, and room to encode the next.
    recorded: Vec<u8>,
    encoding: Vec<u8>,
    /// Changes the disk had no room for.
    no_room: u64,
    /// Tries to keep the log's names that failed.
    unrecorded: u64,
    /// Grants let go with a write back the log could not take.
    behind: u64,
}

/// A holder with nothing in it, to stand in while the kernel has the real one.
fn placeholder() -> Holder {
    Holder::new(
        Default::default(),
        Default::default(),
        0,
        0,
        Default::default(),
    )
}

/// The holder a mount begins with. No holder is kept, so the memory file is
/// new: what the ring holds was written by a mount whose programs, grants and
/// locks are gone. All of it is sent again; the server says where it had got
/// to.
fn after_guest(ring: &Ring, mut holder: Holder, clock: Clock) -> io::Result<Holder> {
    let oldest = ring.stamps().next().map(|s| s.position);
    let (Some(first), Some(kept)) = (oldest, ring.last()) else {
        probe::lent(&Lent::Opened {
            holder: &holder,
            resumed: false,
        });
        return Ok(holder);
    };
    let base = Position(first.0.saturating_sub(1));
    (holder.base, holder.applied, holder.written) = (base, base, base);
    rebuild(ring, &mut holder)?;
    probe::lent(&Lent::Opened {
        holder: &holder,
        resumed: false,
    });
    crate::log(format_args!(
        "sending again what the last mount logged, positions {} to {}",
        first.0, kept.0
    ));
    let event = Event::GuestRestarted {
        kept,
        boot: holder.boot,
    };
    probe::lent(&Lent::Event {
        holder: &holder,
        event: &event,
    });
    let (holder, tell) = holder::step(holder, event, clock);
    probe::lent(&Lent::Stepped {
        holder: &holder,
        tell: Some(tell),
    });
    Ok(holder)
}

/// The kernel's log from the ring's: what lies past `base`.
fn rebuild(ring: &Ring, holder: &mut Holder) -> io::Result<()> {
    let base = holder.base;
    let mut end = base;
    for (stamp, bytes, keeps, takes) in ring.sizes().filter(|(s, ..)| s.position > base) {
        if stamp.position.0 != end.0 + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the ring does not continue the log",
            ));
        }
        end = stamp.position;
        holder.bytes += bytes;
        holder.entries.push_back(holder::Entry {
            number: stamp.grant,
            bytes,
            linked: stamp.linked,
            keeps,
            takes,
        });
    }
    // What is in the ring is written. What the record says of the rest was
    // kept before the entry it was about.
    holder.written = end;
    holder.applied = holder.applied.min(end);
    Ok(())
}

/// One line for each grant begun to be given back, with how many there have
/// been for that cause.
fn say_given(before: Given, after: Given) {
    for (cause, was, is) in [
        ("opens_room", before.opens_room, after.opens_room),
        ("other_room", before.other_room, after.other_room),
        ("own_outside_call", before.own_call, after.own_call),
        ("server_recall", before.server, after.server),
    ] {
        if is > was {
            crate::log(format_args!("lent: giveback_total{{cause={cause}}} {is}"));
        }
    }
}

impl Owned {
    /// Take up what `kept` and `ring` hold of this boot, or begin with `fresh`
    /// if nothing was kept. After a worker's death the log ends with the last
    /// whole entry. The record is made once it says all a successor needs: a
    /// death before that leaves none, and the next worker begins as this one
    /// did.
    pub fn open(kept: &Kept, ring: Ring, fresh: Holder, clock: Clock) -> io::Result<Self> {
        let (mut records, live) = kept.holder()?;
        let (slot, holder, resumed) = match live.into_iter().next() {
            Some((slot, Held(mut holder))) => {
                rebuild(&ring, &mut holder)?;
                (slot, holder, true)
            }
            None => {
                let record = Held(after_guest(&ring, fresh, clock)?);
                let slot = records
                    .insert(&record)?
                    .ok_or_else(|| io::Error::other("no record for the holder"))?;
                (slot, record.0, false)
            }
        };
        let mut owned = Self {
            holder,
            ring,
            records,
            slot,
            recorded: Vec::new(),
            encoding: Vec::new(),
            no_room: 0,
            unrecorded: 0,
            behind: 0,
        };
        if resumed {
            probe::lent(&Lent::Opened {
                holder: &owned.holder,
                resumed,
            });
            owned.event(Event::WorkerRestarted, clock)?;
        }
        Ok(owned)
    }

    fn keep(&mut self) -> io::Result<()> {
        let record = Held(std::mem::replace(&mut self.holder, placeholder()));
        let written =
            self.records
                .rewrite(self.slot, &record, &mut self.recorded, &mut self.encoding);
        self.holder = record.0;
        written
    }

    /// The holder as the kernel has it.
    pub fn holder(&self) -> &Holder {
        &self.holder
    }

    /// [`Ring::disown`].
    pub fn disown(&mut self) -> io::Result<()> {
        self.ring.disown()
    }

    /// The log on disk.
    pub fn ring(&self) -> &Ring {
        &self.ring
    }

    /// The log's part of a read of `node` ([`Ring::read`]). `served`: the
    /// server can be asked about it, so what it holds durably is its to give.
    pub fn read(
        &self,
        node: NodeId,
        served: bool,
        offset: u64,
        into: &mut [u8],
    ) -> io::Result<Plan> {
        let durable = served.then_some(self.holder.base);
        self.ring.read(node, offset, into, durable)
    }

    /// Answer one call. A change answered [`Answer::Local`] is in the ring
    /// when this returns: `draft` is what it writes, and only a change has one.
    pub fn call(
        &mut self,
        asked: Call,
        draft: Option<Draft<'_>>,
        clock: Clock,
    ) -> io::Result<Answer> {
        if matches!(asked.kind, Kind::Change { .. }) != draft.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a change, and only a change, has an entry",
            ));
        }
        let write_back = asked.write_back;
        let drained = |h: &Holder| h.grants.iter().filter(|g| g.drained).count();
        let (given, waited) = (self.holder.given, drained(&self.holder));
        probe::lent(&Lent::Call {
            holder: &self.holder,
        });
        let holder = std::mem::replace(&mut self.holder, placeholder());
        let (holder, answer) = holder::call(holder, asked, clock);
        self.holder = holder;
        probe::lent(&Lent::Stepped {
            holder: &self.holder,
            tell: None,
        });
        say_given(given, self.holder.given);
        if drained(&self.holder) > waited {
            self.say_behind();
        }
        self.keep()?;
        match (answer, draft) {
            (Answer::Local, Some(draft)) => self.log(draft, write_back, clock),
            _ => Ok(answer),
        }
    }

    /// Write the entry the kernel has just added.
    fn log(&mut self, draft: Draft<'_>, write_back: WriteBack, clock: Clock) -> io::Result<Answer> {
        let position = holder::log_end(&self.holder);
        let number = self.holder.entries.back().map(|e| e.number);
        let stamp = Stamp {
            position,
            boot: self.holder.boot,
            grant: number.unwrap_or_default(),
            ..draft.stamp
        };
        if let Err(e) = self.ring.append(stamp, draft.time, &draft.change) {
            // The change did not happen: the kernel drops what is not written.
            self.event(Event::WorkerRestarted, clock)?;
            if !ring::no_room(&e) || self.holder.grants.is_empty() {
                return Err(e);
            }
            self.without_room(&e, write_back, clock)?;
            return Ok(Answer::Wait);
        }
        probe::at(Point::Logged, stamp.unique);
        self.event(Event::Written { upto: position }, clock)?;
        probe::at(Point::Written, stamp.unique);
        Ok(Answer::Local)
    }

    /// The one way out of a disk with no room: every grant goes back, and what
    /// waits for one is woken when it has. What is logged is sent first.
    fn without_room(
        &mut self,
        why: &io::Error,
        write_back: WriteBack,
        clock: Clock,
    ) -> io::Result<()> {
        self.no_room += 1;
        crate::log(format_args!(
            "lent: log_no_room_total={}: {why}; giving every folder back, the server answers until there is room",
            self.no_room
        ));
        let held: Vec<_> = self.holder.grants.iter().map(|g| g.number).collect();
        for &number in &held {
            self.event(Event::Yield { number }, clock)?;
        }
        // Other changes may leave room for the write backs; one that found
        // none cannot be waited for.
        if write_back != WriteBack::Apart {
            self.behind(&held, clock)?;
        }
        Ok(())
    }

    /// Stop waiting for write backs under `grants`: one cannot be answered
    /// here, so it reaches the server after the grant has gone back.
    pub fn behind(&mut self, grants: &[GrantId], clock: Clock) -> io::Result<()> {
        self.say_behind();
        for &number in grants {
            self.event(Event::Drained { number }, clock)?;
        }
        Ok(())
    }

    fn say_behind(&mut self) {
        self.behind += 1;
        crate::log(format_args!(
            "lent: given_back_behind_total={}: a write back cannot be answered here, so it follows its grant",
            self.behind
        ));
    }

    /// Whether the log's owner and boot number are on disk, kept now if they
    /// were not ([`Ring::keep_names`]). False is said and counted.
    pub fn named(&mut self) -> bool {
        let Err(e) = self.ring.keep_names() else {
            return true;
        };
        self.unrecorded += 1;
        // Tried again every second: said ever more rarely.
        if self.unrecorded.is_power_of_two() {
            crate::log(format_args!(
                "lent: boot_unrecorded_total={}: {e}; no HELLO until the boot number is on disk, no folder is borrowed and what is logged waits",
                self.unrecorded
            ));
        }
        false
    }

    /// Whether the log has room for another change ([`Ring::room`]).
    pub fn room(&mut self) -> io::Result<bool> {
        self.ring.room()
    }

    /// Take a message, and keep what it changed.
    pub fn event(&mut self, event: Event, clock: Clock) -> io::Result<Tell> {
        let given = self.holder.given;
        probe::lent(&Lent::Event {
            holder: &self.holder,
            event: &event,
        });
        let holder = std::mem::replace(&mut self.holder, placeholder());
        let (holder, tell) = holder::step(holder, event, clock);
        self.holder = holder;
        probe::lent(&Lent::Stepped {
            holder: &self.holder,
            tell: Some(tell),
        });
        say_given(given, self.holder.given);
        self.keep()?;
        Ok(tell)
    }

    /// Whether a name or attribute may be lent to the guest kernel now
    /// ([`holder::lend`]). Nothing is kept for it: a successor takes every
    /// name as lent when it starts.
    pub fn lend(&mut self, names: &[Node], opened: Option<GrantId>, clock: Clock) -> bool {
        probe::lent(&Lent::Lend {
            holder: &self.holder,
        });
        let holder = std::mem::replace(&mut self.holder, placeholder());
        let names = names.to_vec();
        let (holder, lent) = holder::lend(holder, &names, opened, clock);
        self.holder = holder;
        probe::lent(&Lent::Stepped {
            holder: &self.holder,
            tell: None,
        });
        lent
    }

    /// What is owed to the server.
    pub fn due(&self, clock: Clock) -> Vec<Due> {
        holder::due(&self.holder, clock)
    }

    /// Whether an fsync that saw the log end at `upto` may return.
    pub fn saved(&self, upto: Position) -> Saved {
        holder::saved(&self.holder, upto)
    }

    /// Where the entry at `position` is, to read it to send.
    pub fn locate(&self, position: Position) -> io::Result<Option<Located>> {
        self.ring.locate(position)
    }

    /// The entry at `position`, to send.
    pub fn entry(&self, position: Position) -> io::Result<Option<Entry>> {
        self.ring.entry(position)
    }

    /// The first few names the unsent changes made, moved or removed, for a
    /// person to find them by. A write names its file by handle only, and an
    /// entry that cannot be read is named by nothing: the count has them all.
    fn unsent_names(&self) -> Vec<String> {
        let first = self.holder.base.0.saturating_add(1);
        let unsent = self.holder.entries.len() as u64;
        let mut names = Vec::new();
        for position in (first..first.saturating_add(unsent)).map(Position) {
            let Ok(Some(entry)) = self.ring.entry(position) else {
                continue;
            };
            let Ok((_, change)) = entry.change() else {
                continue;
            };
            let name = match change {
                Change::Create { name, .. }
                | Change::Link { name, .. }
                | Change::Remove { name, .. }
                | Change::Rename { new: name, .. } => name,
                Change::Write { .. }
                | Change::Setattr { .. }
                | Change::Drop { .. }
                | Change::Skipped {} => continue,
            };
            let name = String::from_utf8_lossy(name.0).escape_debug().to_string();
            if !names.contains(&name) {
                names.push(name);
            }
            if names.len() == NAMES_SAID {
                break;
            }
        }
        names
    }

    /// Once no program can be using what was lost: the log is set aside and a
    /// new one begins. Returns the new owner id, `None` if nothing was lost, or
    /// if a request is still to be answered from an entry of the log
    /// (`awaited`).
    pub fn clear(&mut self, awaited: bool, clock: Clock) -> io::Result<Option<OwnerId>> {
        if !holder::sets_aside(&self.holder, awaited) {
            return Ok(None);
        }
        let unsent = self.holder.entries.len();
        crate::log(format_args!(
            "LOST: {unsent} changes past position {} never reached the server, among them \
             those naming [{}]; kept in {}",
            self.holder.base.0,
            self.unsent_names().join(", "),
            self.ring.aside().display()
        ));
        // The ring first: a death between leaves a lost holder with an empty
        // log, which is cleared again.
        let owner = self.ring.set_aside()?;
        self.event(Event::Cleared, clock)?;
        Ok(Some(owner))
    }

    /// Empty the log under a new owner id, which is returned. Only for a log
    /// of which the holder has no entry: the kernel starts it again from
    /// nothing.
    pub fn begin_again(&mut self) -> io::Result<OwnerId> {
        self.ring.begin_again()
    }

    /// Let go of the entries the kernel lets leave, oldest first: `awaited`
    /// says whether an entry's request still has no answer, `unhandled` is the
    /// first create the server has given no handle for. `lay` is told what each
    /// entry leaves behind before it is unlinked.
    pub fn release(
        &mut self,
        unhandled: Option<Position>,
        awaited: impl Fn(&Stamp) -> bool,
        mut lay: impl FnMut(Leaving) -> io::Result<()>,
    ) -> io::Result<()> {
        let durable = self.holder.base;
        let leaving: Vec<Position> = self
            .ring
            .stamps()
            .take_while(|s| holder::leaves(s.position, durable, unhandled, awaited(s)))
            .map(|s| s.position)
            .collect();
        for position in &leaving {
            if let Some(leaving) = self.ring.leaving(*position)? {
                lay(leaving)?;
            }
        }
        leaving
            .last()
            .map_or(Ok(()), |upto| self.ring.release(*upto))
    }
}

#[cfg(test)]
mod tests;
