//! A node as the memory file keeps it: no names, which the kernel sends with
//! every call.
use crate::kept::{NODE_CAPACITY, Record};
use glidenfs_kernels::ownership::{NodeId, Position};
use glidenfs_wire::{
    attr::Attr,
    codec::Xdr,
    xdr::{Coded, Input, Malformed, Output},
};

/// The server's handle of an object: 16 bytes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Handle(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NodeRecord {
    pub(super) id: NodeId,
    /// None for one made here whose handle has not come.
    pub(super) handle: Option<Handle>,
    /// The folders that name it; 0 for none. An object with more names than
    /// two is not owned.
    pub(super) parents: [NodeId; 2],
    /// Its attributes as of the last entry that left the ring.
    pub(super) base: Attr,
    /// That entry.
    pub(super) laid: Position,
    /// How often the kernel was told of it. May only be too high.
    pub(super) lookups: u64,
    /// Open directory handles that were answered with a listing the kernel
    /// keeps. May only be too high.
    pub(super) listings: u32,
    /// The grant under which a listing was read through a handle that dropped
    /// the kept one: from then on a handle may keep it.
    pub(super) listed_under: u64,
    /// A change of it that was lost, and whether a program knows.
    pub(super) loss: Loss,
}

/// Linux's rule for a write that failed behind its program: the next call that
/// can say so says it, once, through whichever open.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Loss {
    #[default]
    None,
    Unseen,
    /// Told in answer to the request of this number: its rerun is told too.
    Told(u64),
}

impl<'a> Xdr<'a> for NodeRecord {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        out.quad(self.id.0);
        out.word(u32::from(self.handle.is_some()));
        if let Some(handle) = self.handle {
            handle.0.encode(out)?;
        }
        let [first, second] = self.parents;
        out.quad(first.0);
        out.quad(second.0);
        self.base.encode(out)?;
        out.quad(self.laid.0);
        out.quad(self.lookups);
        out.word(self.listings);
        out.quad(self.listed_under);
        match self.loss {
            Loss::None => out.word(0),
            Loss::Unseen => out.word(1),
            Loss::Told(unique) => {
                out.word(2);
                out.quad(unique);
            }
        }
        Ok(())
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let id = NodeId(x.quad()?);
        let handle = x.boolean()?.then(|| x.fixed().map(Handle)).transpose()?;
        let parents = [NodeId(x.quad()?), NodeId(x.quad()?)];
        Ok(Self {
            id,
            handle,
            parents,
            base: Attr::decode(x)?,
            laid: Position(x.quad()?),
            lookups: x.quad()?,
            listings: x.word()?,
            listed_under: x.quad()?,
            loss: match x.word()? {
                0 => Loss::None,
                1 => Loss::Unseen,
                2 => Loss::Told(x.quad()?),
                _ => return Err(Malformed),
            },
        })
    }
}

impl Record for NodeRecord {
    const CAPACITY: usize = NODE_CAPACITY;
}
