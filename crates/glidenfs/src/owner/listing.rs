//! META: the pages of what lies under a grant. A listed file is remembered in
//! its folder, so that a later request on its handle can be placed.
use super::{Ownership, Walking, calls::From};
use crate::{
    export::Export,
    status::{DELAY, SERVERFAULT, STALE},
    sync::lock,
    volume::{Listed, Walk},
    xdr::{Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    ownership::{
        GrantId, OwnerId,
        server::{Event, Reply},
    },
};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner as wire,
    xdr::Output,
};

impl Ownership {
    /// The page `args.cursor` of the grant into `out`, as an answer.
    pub(super) fn meta(
        &self,
        export: &Export,
        args: &wire::MetaArgs,
        principal: &Principal,
        from: From,
        out: &mut Output,
    ) -> Result<()> {
        let caller = self.caller(export, args.session, principal, from)?;
        self.end_grace(&export.core)?;
        let number = GrantId(args.grant.0);
        let (reply, effects) = self.step(Event::Renew {
            owner: caller.owner,
            number,
        })?;
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Renewed { .. } => {}
            Reply::Failed { position, errno } => {
                let at = super::calls::position(caller.boot, position.0);
                let status = Status(errno);
                return wire::Answer::<()>::Failed { at, status }
                    .encode(out)
                    .map_err(|_malformed| SERVERFAULT);
            }
            _ => return Err(STALE),
        }
        let node = self.lent(caller.owner, number)?;
        let mut walk = self.take_walk(number)?;
        if walk.is_none() {
            walk = Some(Walk::new(export.volume.folder_at(&export.core, &node)?));
        }
        let Some(mut walk) = walk else {
            return Err(SERVERFAULT);
        };
        // Taken before the names are read: a rename in between forgets them.
        let stamp = self.parents.stamp();
        let room = super::rpc::room(out);
        let page = export
            .volume
            .page(&export.core, &mut walk, args.cursor.0, room);
        self.put_walk(number, walk)?;
        let (listed, next) = page?;
        self.remember(&listed, stamp, (caller.owner, number));
        encode(&listed, next, out)
    }

    /// The walk of `grant`, `None` before its first page. NFS4ERR_DELAY while
    /// another call of the owner has it.
    fn take_walk(&self, grant: GrantId) -> Result<Option<Walk>> {
        let mut table = lock(&self.table)?;
        match table.walks.insert(grant.0, Walking::Out) {
            None => Ok(None),
            Some(Walking::Here(walk)) => Ok(Some(walk)),
            Some(Walking::Out) => Err(DELAY),
        }
    }

    /// Gone with its grant if that ended meanwhile.
    fn put_walk(&self, grant: GrantId, walk: Walk) -> Result<()> {
        let mut table = lock(&self.table)?;
        if let Some(slot) = table.walks.get_mut(&grant.0) {
            *slot = Walking::Here(walk);
        }
        Ok(())
    }

    /// A listed file is where its holder reached it under this grant, and, if
    /// it has one name, where it is for everyone.
    fn remember(&self, listed: &[Listed], stamp: u64, (owner, grant): (OwnerId, GrantId)) {
        for node in listed {
            if let Some(folder) = node.folder
                && node.attr.kind != glidenfs_wire::attr::FileType::Directory
            {
                if node.attr.links == 1 {
                    self.parents.remember(node.id, folder, stamp);
                }
                self.reached.found(owner, node.id, (grant, folder));
            }
        }
    }
}

fn encode(listed: &[Listed], next: Option<u64>, out: &mut Output) -> Result<()> {
    let nodes = listed
        .iter()
        .map(|node| wire::Node {
            parent: node.parent,
            name: Bytes(&node.name),
            handle: Bytes(&node.id),
            attr: node.attr,
            target: Bytes(&node.target),
        })
        .collect();
    let page = wire::Page {
        nodes: wire::List::new(nodes).ok_or(SERVERFAULT)?,
        next: next.map(wire::Cursor),
    };
    wire::Answer::Done(page)
        .encode(out)
        .map_err(|_malformed| SERVERFAULT)
}
