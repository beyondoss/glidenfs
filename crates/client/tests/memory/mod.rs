//! The client's [`Store`] for the tests that need no records. Each includer
//! brings the `nfs` names it uses into the module above this one.
use super::{Kept, KeptRef, OpenId, OpenState, Opened, Session, Store, Unkept};
use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

/// A [`Store`] that lasts as long as the process.
#[derive(Default)]
pub struct Memory(Mutex<State>);

#[derive(Default)]
struct State {
    session: Option<Session>,
    slots: BTreeMap<u32, (u32, Option<Kept>)>,
    opens: BTreeMap<OpenId, Opened>,
}

impl Memory {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Store for Memory {
    fn session(&self) -> Option<Session> {
        self.with(|s| s.session)
    }
    fn set_session(&self, session: Session) -> Result<(), Unkept> {
        self.with(|s| {
            if s.session.is_none_or(|old| old.id != session.id) {
                s.slots.values_mut().for_each(|slot| slot.0 = 0);
            }
            s.session = Some(session);
        });
        Ok(())
    }
    fn sequence(&self, slot: u32) -> u32 {
        self.with(|s| s.slots.get(&slot).map_or(0, |slot| slot.0))
    }
    fn set_slot(&self, slot: u32, sequence: u32, kept: Option<KeptRef<'_>>) -> Result<(), Unkept> {
        let kept = kept.map(KeptRef::to_kept);
        self.with(|s| s.slots.insert(slot, (sequence, kept)));
        Ok(())
    }
    fn kept(&self) -> Vec<(u32, Kept)> {
        self.with(|s| {
            let kept = |(&slot, (_, kept)): (&u32, &(u32, Option<Kept>))| {
                kept.clone().map(|kept| (slot, kept))
            };
            s.slots.iter().filter_map(kept).collect()
        })
    }
    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened> {
        self.with(|s| {
            let opens = s.opens.values();
            let wanted = opens.filter(|open| wanted(open.state, &open.handle));
            wanted.cloned().collect()
        })
    }
    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool {
        self.with(|s| s.opens.get(&id).map(look).is_some())
    }
    fn add_open(&self, open: Opened) -> Result<bool, Unkept> {
        Ok(self.with(|s| match s.opens.entry(open.id) {
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(open);
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        }))
    }
    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept> {
        Ok(self.with(|s| s.opens.get_mut(&id).map(change).is_some()))
    }
    fn drop_open(&self, id: OpenId) {
        self.with(|s| s.opens.remove(&id));
    }
}
