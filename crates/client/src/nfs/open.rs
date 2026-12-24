//! OPEN and CLOSE (RFC 8881 §§18.16, 18.2), and the reclaim of an open. Each
//! open is an open-owner of its own, so closing one leaves the others.
use super::{
    Client, Cred, Error, Node, OpenId, Opened, Result, Session, SetAttr, attr,
    compound::{Ops, Results},
    decide::Class,
    files::{describe, described, skip_change},
    locks,
};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{status::BAD_STATE, xdr::Output};

/// How an open by name treats a missing or an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It must exist.
    Existing,
    /// Make it if it is missing, with this mode.
    Create(u32),
    /// Make it; an existing one is an error. The verifier tells a retry of
    /// this create, also after a restart, from another's file.
    Exclusive(u32, [u8; 8]),
}

/// Which file.
#[derive(Clone, Copy)]
enum Claim<'a> {
    Name(&'a [u8], &'a [u8]),
    Handle(&'a [u8]),
    Previous(&'a [u8]),
}

/// PUTFH, OPEN, GETFH, GETATTR.
fn open_ops(client: u64, id: OpenId, access: u32, how: How, claim: Claim<'_>) -> Result<Ops> {
    let (current, name) = match claim {
        Claim::Name(folder, name) => (folder, Some(name)),
        Claim::Handle(file) | Claim::Previous(file) => (file, None),
    };
    let mut ops = Ops::on(current, OpCode::Open)?;
    let out = &mut ops.bytes;
    // seqid, share access, share deny, the owner.
    out.words(&[0, access, 0]);
    out.quad(client);
    out.opaque(&id.0.to_be_bytes())?;
    let mode = |mode| SetAttr {
        mode: Some(mode),
        ..SetAttr::default()
    };
    match how {
        How::Existing => out.word(0),
        How::Create(bits) => {
            out.words(&[1, 0]);
            mode(bits).write(out)?;
        }
        How::Exclusive(bits, verifier) => {
            // EXCLUSIVE4_1.
            out.words(&[1, 3]);
            out.0.extend_from_slice(&verifier);
            mode(bits).write(out)?;
        }
    }
    match (claim, name) {
        (_, Some(name)) => {
            out.word(0);
            out.opaque(name)?;
        }
        (Claim::Previous(_), None) => out.words(&[1, 0]),
        (_, None) => out.word(4),
    }
    describe(&mut ops);
    Ok(ops)
}

/// The stateid, with a zero seqid: "the most current" (§8.2.2).
pub(super) fn stateid(x: &mut glidenfs_wire::xdr::Input<'_>) -> Result<[u8; 16]> {
    let mut id: [u8; 16] = x.fixed()?;
    if let Some(seqid) = id.first_chunk_mut::<4>() {
        *seqid = [0; 4];
    }
    Ok(id)
}

/// The results of [`open_ops`].
fn opened(results: &mut Results<'_>) -> Result<([u8; 16], Node)> {
    let x = results.on(OpCode::Open)?;
    let stateid = stateid(x)?;
    skip_change(x)?;
    x.word()?; // rflags
    attr::read_bitmap(x)?;
    // open_delegation4: this server grants none.
    match x.word()? {
        0 => {}
        3 => {
            if matches!(x.word()?, 1 | 2) {
                x.boolean()?;
            }
        }
        _ => return Err(Error::Protocol("a delegation")),
    }
    Ok((stateid, described(results)?))
}

impl Client {
    /// Open `name` of `folder`. `access`: 1 read, 2 write, 3 both.
    pub fn open(
        &self,
        cred: &Cred,
        folder: &[u8],
        name: &[u8],
        access: u32,
        how: How,
    ) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, how, Claim::Name(folder, name))
    }

    /// Open the file `handle` names.
    pub fn open_handle(&self, cred: &Cred, handle: &[u8], access: u32) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, How::Existing, Claim::Handle(handle))
    }

    fn open_as(
        &self,
        cred: &Cred,
        access: u32,
        how: How,
        claim: Claim<'_>,
    ) -> Result<(OpenId, Node)> {
        let id = self.next_open()?;
        let answer = self.call(cred, Class::Once, || {
            open_ops(self.session()?.client, id, access, how, claim)
        })?;
        let (stateid, node) = opened(&mut answer.results())?;
        self.store.set_open(Opened {
            id,
            handle: node.handle.clone(),
            cred: cred.clone(),
            access,
            stateid,
            locks: Vec::new(),
            lost: false,
        });
        Ok((id, node))
    }

    /// An open-owner no open of this boot has used.
    fn next_open(&self) -> Result<OpenId> {
        let mut last = self.last_open.lock().map_err(|_| Error::Poisoned)?;
        let used = self.store.opens().last().map_or(0, |open| open.id.0);
        *last = used.max(*last) + 1;
        Ok(OpenId(*last))
    }

    pub(super) fn opened(&self, id: OpenId) -> Result<Opened> {
        let open = self.store.open(id).ok_or(Error::Status(BAD_STATE))?;
        if open.lost {
            return Err(Error::Lost);
        }
        Ok(open)
    }

    /// The stateid of `open`, or the anonymous one (§8.2.3).
    pub(super) fn stateid(&self, open: Option<OpenId>) -> Result<[u8; 16]> {
        open.map_or(Ok([0; 16]), |id| Ok(self.opened(id)?.stateid))
    }

    /// Close an open, after unlocking what it holds.
    pub fn close(&self, id: OpenId) -> Result<()> {
        let open = match self.opened(id) {
            Err(Error::Lost) => {
                self.store.drop_open(id);
                return Ok(());
            }
            open => open?,
        };
        self.unlock_all(id)?;
        let answer = self.call(&open.cred, Class::Once, || {
            let stateid = self.opened(id)?.stateid;
            let mut ops = Ops::on(&open.handle, OpCode::Close)?;
            let out: &mut Output = &mut ops.bytes;
            out.word(0);
            out.0.extend_from_slice(&stateid);
            Ok(ops)
        })?;
        answer.results().on(OpCode::Close)?;
        self.store.drop_open(id);
        Ok(())
    }

    /// OPEN with CLAIM_PREVIOUS, then each lock with the reclaim flag.
    pub(super) fn reclaim_open(&self, session: Session, open: &mut Opened) -> Result<()> {
        let answer = self.on_new_session(session, &open.cred, || {
            open_ops(
                session.client,
                open.id,
                open.access,
                How::Existing,
                Claim::Previous(&open.handle),
            )
        })?;
        open.stateid = opened(&mut answer.results())?.0;
        for owner in &mut open.locks {
            let mut stateid = None;
            for range in &owner.held {
                let answer = self.on_new_session(session, &open.cred, || {
                    let locker = match stateid {
                        Some(lock) => locks::Locker::Existing(lock),
                        None => locks::Locker::New(open.stateid, session.client, owner.owner),
                    };
                    locks::lock_ops(&open.handle, *range, true, locker)
                })?;
                stateid = Some(self::stateid(answer.results().on(OpCode::Lock)?)?);
            }
            owner.stateid = stateid.unwrap_or(owner.stateid);
        }
        Ok(())
    }
}
