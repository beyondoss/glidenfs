//! Leases and courtesy (RFC 8881 §§8.3, 8.4.3). A lease never runs out while
//! one of the client's requests is here: otherwise its running I/O could land
//! after its state was given away.

use crate::state::{Ctx, State};
use crate::types::{ClientId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::courtesy::{self, Action, Standing};

impl<T: Types> State<T> {
    /// The lease in force from now on, in the unit of the time given to
    /// `step`.
    pub fn set_lease(&mut self, lease: u64) {
        self.limits.lease = lease;
    }

    /// The periodic scan.
    pub(crate) fn tick_leases(&mut self, ctx: &mut Ctx<T>) {
        let ids: Vec<ClientId> = self.clients.iter().map(|(id, _)| id).collect();
        for id in ids {
            let Some(c) = self.clients.get(id) else {
                continue;
            };
            #[cfg(not(feature = "mut_lapse_while_running"))]
            if c.running > 0 {
                continue;
            }
            if c.busy.is_some() {
                continue;
            }
            match c.standing {
                Standing::Active => {
                    let due = c.renewed.saturating_add(self.limits.lease);
                    if ctx.now >= due {
                        self.lapse(ctx, id, due);
                    }
                }
                Standing::Courtesy { .. } => {
                    let aged = courtesy::step(c.standing, courtesy::Event::Tick, ctx.now);
                    if aged.action == Action::Discard {
                        self.write_record(ctx, id, None);
                    }
                }
                Standing::Expired => {}
            }
        }
    }

    fn lapse(&mut self, ctx: &mut Ctx<T>, id: ClientId, at: u64) {
        let Some(c) = self.clients.get(id) else {
            return;
        };
        let confirmed = c.confirmed;
        if !self.has_state(id) {
            // Nothing to keep. A confirmed record also has one on disk.
            if confirmed {
                self.write_record(ctx, id, None);
            } else {
                self.drop_state(ctx, id);
            }
            return;
        }
        // The pool of courtesy clients, oldest first, this one last.
        let mut pool: Vec<(u64, ClientId)> = self
            .clients
            .iter()
            .filter(|(_, c)| c.busy.is_none())
            .filter_map(|(id, c)| match c.standing {
                Standing::Courtesy { since } => Some((since, id)),
                _ => None,
            })
            .collect();
        let room = pool.len() < self.limits.courtesy;
        if let Some(c) = self.clients.get_mut(id) {
            let lapsed = courtesy::Event::Lapse { at, room: true };
            c.standing = courtesy::step(c.standing, lapsed, ctx.now).standing;
        }
        if !room {
            pool.push((at, id));
            let since: Vec<u64> = pool.iter().map(|(s, _)| *s).collect();
            if let Some((_, victim)) = courtesy::oldest(&since).and_then(|i| pool.get(i)) {
                self.write_record(ctx, *victim, None);
            }
        }
    }
}
