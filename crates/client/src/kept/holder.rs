//! What a holder has beside its log: grants, local locks, crossings and the
//! log's positions. The entries themselves are the ring's.
use super::Record;
use glidenfs_kernels::ownership::{
    Boot, CrossId, GrantId, LockId, Millis, Node, NodeId, Position,
    holder::{self, Crossing, Given, Holder, Lock, Room, Times},
};
use glidenfs_wire::{
    codec::Xdr,
    xdr::{Coded, Input, Malformed, Output},
};
use std::collections::VecDeque;

/// A holder as it is kept: its entries are empty.
pub struct Held(pub Holder);

fn put_node(node: &Node, out: &mut Output) -> Coded<()> {
    out.word(u32::try_from(node.len()).map_err(|_| Malformed)?);
    node.iter().for_each(|id| out.quad(id.0));
    Ok(())
}

/// Nothing is allocated for a count: each item is read before it takes memory.
fn many<'a, T>(
    x: &mut Input<'a>,
    mut one: impl FnMut(&mut Input<'a>) -> Coded<T>,
) -> Coded<Vec<T>> {
    let count = x.word()?;
    let mut all = Vec::new();
    for _ in 0..count {
        all.push(one(x)?);
    }
    Ok(all)
}

fn node(x: &mut Input<'_>) -> Coded<Node> {
    many(x, |x| x.quad().map(NodeId))
}

fn count(length: usize, out: &mut Output) -> Coded<()> {
    out.word(u32::try_from(length).map_err(|_| Malformed)?);
    Ok(())
}

fn put_grant(grant: &holder::Held, out: &mut Output) -> Coded<()> {
    out.quad(grant.number.0);
    put_node(&grant.node, out)?;
    out.word(u32::from(grant.recalled.is_some()));
    if let Some(at) = grant.recalled {
        out.quad(at.0);
    }
    out.word(u32::from(grant.adopted));
    out.word(u32::from(grant.drained));
    let Room {
        opens,
        locks,
        blocks,
        inodes,
    } = grant.room;
    [opens, locks, blocks, inodes, grant.opens]
        .into_iter()
        .for_each(|n| out.quad(n));
    Ok(())
}

fn grant(x: &mut Input<'_>) -> Coded<holder::Held> {
    Ok(holder::Held {
        number: GrantId(x.quad()?),
        node: node(x)?,
        recalled: x.boolean()?.then(|| x.quad().map(Millis)).transpose()?,
        adopted: x.boolean()?,
        drained: x.boolean()?,
        room: Room {
            opens: x.quad()?,
            locks: x.quad()?,
            blocks: x.quad()?,
            inodes: x.quad()?,
        },
        opens: x.quad()?,
        // Not kept: a successor's kernel takes every name as lent when it
        // starts ([`holder::Event::WorkerRestarted`]).
        lent_at: Millis(0),
    })
}

impl<'a> Xdr<'a> for Held {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        let Holder {
            seen,
            boot,
            grants,
            base,
            applied,
            // The ring says it: every change moves it, and a holder taken up
            // counts it again from the entries there. `applied` stands in.
            written: _,
            entries: _,
            bytes: _,
            locks,
            crossings,
            lost,
            losses,
            generation,
            lease,
            lend,
            until,
            since,
            wanted,
            synced_at,
            rejoining,
            carried,
            cap_entries,
            cap_bytes,
            given,
            ids,
            times,
            keeps,
        } = &self.0;
        for number in [
            seen.0,
            boot.0,
            base.0,
            applied.0,
            applied.0,
            carried.0,
            *generation,
            lease.0,
            lend.0,
            until.0,
            since.0,
            wanted.0,
            synced_at.0,
            *cap_entries,
            *cap_bytes,
            *losses,
            given.opens_room,
            given.other_room,
            given.own_call,
            given.server,
            *keeps,
            times.oldest.cast_unsigned(),
            times.newest.cast_unsigned(),
        ] {
            out.quad(number);
        }
        out.words(&[u32::from(*lost), u32::from(*rejoining), *ids]);
        count(grants.len(), out)?;
        grants.iter().try_for_each(|g| put_grant(g, out))?;
        count(locks.len(), out)?;
        for lock in locks {
            out.quad(lock.id.0);
            out.quad(lock.number.0);
            out.word(u32::from(lock.linked));
        }
        count(crossings.len(), out)?;
        for crossing in crossings {
            out.quad(crossing.id.0);
            out.quad(crossing.upto.0);
            count(crossing.names.len(), out)?;
            crossing.names.iter().try_for_each(|n| put_node(n, out))?;
        }
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let mut numbers = [0; 23];
        for number in &mut numbers {
            *number = x.quad()?;
        }
        let [
            seen,
            boot,
            base,
            applied,
            written,
            carried,
            generation,
            lease,
            lend,
            until,
            since,
            wanted,
            synced_at,
            cap_entries,
            cap_bytes,
            losses,
            opens_room,
            other_room,
            own_call,
            server,
            keeps,
            oldest,
            newest,
        ] = numbers;
        let (lost, rejoining, ids) = (x.boolean()?, x.boolean()?, x.word()?);
        Ok(Self(Holder {
            seen: GrantId(seen),
            boot: Boot(boot),
            grants: many(x, grant)?,
            base: Position(base),
            applied: Position(applied),
            written: Position(written),
            entries: VecDeque::new(),
            bytes: 0,
            locks: many(x, |x| {
                Ok(Lock {
                    id: LockId(x.quad()?),
                    number: GrantId(x.quad()?),
                    linked: x.boolean()?,
                })
            })?,
            crossings: many(x, |x| {
                Ok(Crossing {
                    id: CrossId(x.quad()?),
                    upto: Position(x.quad()?),
                    names: many(x, node)?,
                })
            })?,
            lost,
            losses,
            generation,
            lease: Millis(lease),
            lend: Millis(lend),
            until: Millis(until),
            since: Millis(since),
            wanted: Position(wanted),
            synced_at: Millis(synced_at),
            rejoining,
            carried: Position(carried),
            cap_entries,
            cap_bytes,
            ids,
            times: Times {
                oldest: oldest.cast_signed(),
                newest: newest.cast_signed(),
            },
            keeps,
            given: Given {
                opens_room,
                other_room,
                own_call,
                server,
            },
        }))
    }
}

impl Record for Held {
    /// 64 grants and 64 crossings at the depths programs use; a deeper set is
    /// refused when it is written.
    const CAPACITY: usize = 64 << 10;
}
