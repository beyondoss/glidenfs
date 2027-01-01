//! RENEW and ADOPT: a holder says it lives, and hands over the opens and locks
//! a grant protected before it gives the grant back. A page asked again finds
//! them there; a page cut off leaves a grant that can still finish. What State
//! refuses is answered with its status, never dropped: the pages before it
//! stand.
use super::applied::{Handed, Made};
use super::{
    Ownership, Reach,
    calls::{Caller, From},
};
use crate::{
    core::ObjectId,
    export::Export,
    session::SysCred,
    status::{ACCESS, BAD_STATE, DELAY, SERVERFAULT, STALE},
    sync::lock,
    volume::{AdoptedRange, Adopting},
    xdr::{Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    ownership::{
        Adopts, GrantId, Node, OwnerId, adopts, is_covered,
        server::{Event, Reply},
    },
};
use glidenfs_state::Conn;
use glidenfs_wire::owner as wire;
use std::{
    collections::{BTreeMap, HashSet},
    sync::atomic::Ordering,
};

impl Ownership {
    pub(super) fn renew(
        &self,
        export: &Export,
        args: &wire::RenewArgs,
        principal: &Principal,
        from: From,
    ) -> Result<wire::Renewed> {
        let caller = self.caller(export, args.session, principal, from)?;
        self.end_grace(&export.core)?;
        // The holder counts its lease from when it sent this.
        export
            .core
            .renew(glidenfs_state::SessionId(u128::from_be_bytes(
                args.session.0,
            )));
        // One step answers for all: what a RENEW does and says turns on the
        // owner's log, and on the number only for whether it is live. A list of
        // numbers that are not takes no step at all.
        let live = self.live(caller.owner)?;
        let asked = args.grants.iter().map(|grant| GrantId(grant.0));
        let mut lives = false;
        if let Some(number) = asked.clone().find(|number| live.contains(number)) {
            let (reply, effects) = self.step(Event::Renew {
                owner: caller.owner,
                number,
            })?;
            self.apply(&export.core, effects)?;
            lives = matches!(reply, Reply::Renewed { .. });
        }
        let mut recalled = Vec::new();
        let mut stale = Vec::new();
        // The step may have ended some.
        let live = self.live(caller.owner)?;
        let table = lock(&self.table)?;
        for &grant in args.grants.iter() {
            let number = GrantId(grant.0);
            if !lives || !live.contains(&number) {
                stale.push(grant);
            } else if table.server.recalled.contains(&number) {
                recalled.push(grant);
            }
        }
        drop(table);
        Ok(wire::Renewed {
            recalled: wire::List::new(recalled).ok_or(SERVERFAULT)?,
            stale: wire::List::new(stale).ok_or(SERVERFAULT)?,
        })
    }

    /// The numbers of `owner`'s grants.
    fn live(&self, owner: OwnerId) -> Result<HashSet<GrantId>> {
        let table = lock(&self.table)?;
        let grants = table.server.grants.iter();
        Ok(grants
            .filter(|grant| grant.owner == owner)
            .map(|grant| grant.number)
            .collect())
    }

    /// The folder `owner`'s live grant `number` lends.
    pub(super) fn lent(&self, owner: OwnerId, number: GrantId) -> Result<Node> {
        lock(&self.table)?
            .server
            .grants
            .iter()
            .find(|grant| grant.owner == owner && grant.number == number)
            .map(|grant| grant.node.clone())
            .ok_or(STALE)
    }

    pub(super) fn adopt(
        &self,
        export: &Export,
        args: &wire::AdoptArgs<'_>,
        principal: &Principal,
        sys: Option<&SysCred>,
        from: From,
    ) -> Result<wire::Answer<wire::Adopted>> {
        let caller = self.caller(export, args.session, principal, from)?;
        self.end_grace(&export.core)?;
        let number = GrantId(args.grant.0);
        let (reply, effects) = self.step(Event::Adopt {
            owner: caller.owner,
            number,
        })?;
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Adopted { .. } => {}
            Reply::Failed { position, errno } => {
                return Ok(wire::Answer::Failed {
                    at: super::calls::position(caller.boot, position.0),
                    status: Status(errno),
                });
            }
            _ => return Err(STALE),
        }
        let node = self.lent(caller.owner, number)?;
        let running = export.core.admit_own(
            caller.client,
            Conn(from.conn),
            crate::session::caller(principal, sys.copied()),
        )?;
        let credentials = export.volume.credentials(principal, sys)?;
        let by = Adopting {
            core: &export.core,
            running: &running,
            credentials: &credentials,
            client: caller.client,
            held: export.core.in_grace(),
        };
        let opens = {
            let log = self.log_of(caller.owner)?;
            let mut made = self.current_log(&log, &caller, from)?;
            if !made.restored {
                export.volume.restore_kept(caller.owner.0, &mut made)?;
            }
            args.opens
                .iter()
                .map(|open| self.adopt_open(export, &by, &caller, (number, &node), &made, open))
                .collect::<Result<Vec<_>>>()?
        };
        // One stateid for each lock-owner under an open: its last.
        let mut locks = BTreeMap::new();
        for lock in args.locks.iter() {
            let range = AdoptedRange {
                open: lock.open,
                owner: lock.owner,
                offset: lock.offset,
                length: lock.length,
                write: lock.write,
            };
            let stateid = export.volume.adopt_lock(&by, &range)?;
            locks.insert((lock.open, lock.owner), stateid);
        }
        self.handed_over(export, caller.owner, number, args)?;
        let locks = locks
            .into_iter()
            .map(|((open, owner), stateid)| wire::AdoptedLock {
                open,
                owner,
                stateid,
            })
            .collect();
        Ok(wire::Answer::Done(wire::Adopted {
            opens: wire::List::new(opens).ok_or(SERVERFAULT)?,
            locks: wire::List::new(locks).ok_or(SERVERFAULT)?,
        }))
    }

    /// A page that gave the server something it did not have is progress
    /// towards giving the grant back; the same page again is not.
    fn handed_over(
        &self,
        export: &Export,
        owner: OwnerId,
        grant: GrantId,
        args: &wire::AdoptArgs<'_>,
    ) -> Result<()> {
        let entry = |open, lock_owner| Handed {
            grant,
            open,
            lock_owner,
        };
        let page: Vec<Handed> = args
            .opens
            .iter()
            .map(|open| entry(open.id, None))
            .chain(args.locks.iter().map(|l| entry(l.open, Some(l.owner))))
            .collect();
        let live: Vec<GrantId> = lock(&self.table)?
            .server
            .grants
            .iter()
            .filter(|g| g.owner == owner)
            .map(|g| g.number)
            .collect();
        let log = self.log_of(owner)?;
        if log.lock()?.hand_over(&page, &live) {
            let (_, effects) = self.step(Event::HandedOver { owner })?;
            self.apply(&export.core, effects)?;
        }
        Ok(())
    }

    /// The grant answers for what lies under it. A file that cannot be placed
    /// is opened only as this user could without a grant, and only while
    /// nobody else is lent anything it might lie under, except while the
    /// server waits for reclaims; one that lies
    /// elsewhere is another's.
    fn adopt_open(
        &self,
        export: &Export,
        by: &Adopting<'_>,
        caller: &Caller,
        (number, node): (GrantId, &Node),
        made: &Made,
        open: &wire::AdoptOpen<'_>,
    ) -> Result<wire::AdoptedOpen> {
        let file = match &open.file {
            wire::Object::Held { handle } => export.volume.object_of(handle.0)?,
            // A create is named by its handle here; an id is a kept file's.
            wire::Object::Created { id } => made.kept_file(id.0).ok_or(BAD_STATE)?,
        };
        // A file with no name left is kept for the owner that removed it.
        let chain = export.volume.chain_of(&export.core, self, file)?;
        let answer = adopts(
            made.keeps(file),
            is_covered(node, &chain),
            !chain.is_empty(),
            by.held,
        );
        match answer {
            Adopts::Granted | Adopts::Held => {}
            Adopts::Elsewhere => return Err(ACCESS),
            Adopts::Ask => self.nobody_else(export, (caller.owner, number), file)?,
        }
        let granted = answer == Adopts::Granted;
        let stateid = export
            .volume
            .adopt_open(by, file, open.id, open.access, granted)?;
        // Opened under the grant: the holder's later changes of it find it.
        if granted && let Some(folder) = self.parents.of(file) {
            self.reached.found(caller.owner, file, (number, folder));
        }
        Ok(wire::AdoptedOpen {
            id: open.id,
            stateid,
            change: export.core.change_of(file),
        })
    }

    /// NFS4ERR_DELAY while another owner holds a grant `file` may lie under,
    /// which is taken back. The indexes tell which, as for a plain request:
    /// were every other grant in the way, two holders giving back such a file
    /// each would wait for one another until both had lost what they held. An
    /// index may be missing, so of two that both wait here the one lent first
    /// goes on ([`passes`](glidenfs_kernels::ownership::parents::passes)).
    fn nobody_else(
        &self,
        export: &Export,
        (owner, number): (OwnerId, GrantId),
        file: ObjectId,
    ) -> Result<()> {
        self.index_wanted.store(true, Ordering::Relaxed);
        let reach = Reach {
            touched: vec![Vec::new()],
            into: Vec::new(),
            moved: Vec::new(),
            unnamed: Vec::new(),
            taking: Vec::new(),
            seen: 0,
            lost: export
                .volume
                .inode_of(&export.core, file)
                .into_iter()
                .collect(),
        };
        let (admitted, effects) = {
            let now = self.now();
            let mut table = lock(&self.table)?;
            let (admitted, _, proceed) = table.ask(owner, &reach, (false, Some(number)), now);
            if !admitted {
                table.waiting.insert(number);
            }
            (admitted, Self::effects(&mut table, &proceed, true))
        };
        self.apply(&export.core, effects)?;
        if admitted { Ok(()) } else { Err(DELAY) }
    }
}
