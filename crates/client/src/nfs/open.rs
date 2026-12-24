//! OPEN and CLOSE (RFC 8881 §§18.16, 18.2), and the reclaim of an open. Each
//! open is an open-owner of its own, so closing one leaves the others.
use super::{
    Client, ClientId, Cred, Error, Node, OpenId, OpenState, Opened, Request, Result, Session,
    SetAttr, Stateid, Unique, attr,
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
fn open_ops(client: ClientId, id: OpenId, access: u32, how: How, claim: Claim<'_>) -> Result<Ops> {
    let (current, name) = match claim {
        Claim::Name(folder, name) => (folder, Some(name)),
        Claim::Handle(file) | Claim::Previous(file) => (file, None),
    };
    let mut ops = Ops::on(current, OpCode::Open)?;
    let out = &mut ops.bytes;
    // seqid, share access, share deny, the owner.
    out.words(&[0, access, 0]);
    out.quad(client.0);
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
pub(super) fn stateid(x: &mut glidenfs_wire::xdr::Input<'_>) -> Result<Stateid> {
    let mut id: [u8; 16] = x.fixed()?;
    if let Some(seqid) = id.first_chunk_mut::<4>() {
        *seqid = [0; 4];
    }
    Ok(Stateid(id))
}

/// The results of [`open_ops`].
pub(super) fn opened(results: &mut Results<'_>) -> Result<(Stateid, Node)> {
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

/// PUTFH, CLOSE.
pub(super) fn close_ops(handle: &[u8], stateid: Stateid) -> Result<Ops> {
    let mut ops = Ops::on(handle, OpCode::Close)?;
    let out: &mut Output = &mut ops.bytes;
    out.word(0);
    out.0.extend_from_slice(&stateid.0);
    Ok(ops)
}

impl Client {
    /// The open `id` and its stateid, if the server has it.
    pub(super) fn opened(&self, id: OpenId) -> Result<(Opened, Stateid)> {
        let open = self.store.open(id).ok_or(Error::Status(BAD_STATE))?;
        match open.state {
            OpenState::Open(stateid) => Ok((open, stateid)),
            OpenState::Pending => Err(Error::Status(BAD_STATE)),
            OpenState::Lost => Err(Error::Lost),
        }
    }

    /// The stateid of `open`, or the anonymous one (§8.2.3).
    pub(super) fn stateid(&self, open: Option<OpenId>) -> Result<Stateid> {
        open.map_or(Ok(Stateid::default()), |id| Ok(self.opened(id)?.1))
    }

    /// The open-owner of the open `unique` asks for: the one an earlier
    /// process recorded for it, or a new one, recorded before OPEN is sent.
    fn pending_open(&self, unique: Unique, cred: &Cred, access: u32) -> Result<OpenId> {
        let mut last = self.last_open.lock().map_err(|_| Error::Poisoned)?;
        let opens = self.store.opens();
        let earlier = opens.iter().find(|open| open.unique == unique);
        if let Some(open) = earlier {
            return Ok(open.id);
        }
        let used = opens.last().map_or(0, |open| open.id.0);
        let id = OpenId(used.max(*last) + 1);
        *last = id.0;
        let added = self.store.add_open(Opened {
            id,
            unique,
            handle: Vec::new(),
            cred: cred.clone(),
            access,
            state: OpenState::Pending,
            locks: Vec::new(),
        });
        added
            .then_some(id)
            .ok_or(Error::Protocol("an open-owner used twice"))
    }

    /// OPEN with CLAIM_PREVIOUS, then each lock with the reclaim flag: `open`
    /// gets the new instance's stateids.
    pub(super) fn reclaim_open(&self, session: Session, open: &mut Opened) -> Result<()> {
        let answer = self.on_new_session(session, &open.cred, Class::Once, || {
            open_ops(
                session.client,
                open.id,
                open.access,
                How::Existing,
                Claim::Previous(&open.handle),
            )
        })?;
        let given = opened(&mut answer.results())?.0;
        open.state = OpenState::Open(given);
        for owner in &mut open.locks {
            let mut stateid = None;
            for range in &owner.held {
                let answer = self.on_new_session(session, &open.cred, Class::Once, || {
                    let locker = match stateid {
                        Some(lock) => locks::Locker::Existing(lock),
                        None => locks::Locker::New(given, session.client, owner.owner),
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

impl Request<'_> {
    /// Open `name` of `folder`. `access`: 1 read, 2 write, 3 both.
    pub fn open(
        &mut self,
        cred: &Cred,
        folder: &[u8],
        name: &[u8],
        access: u32,
        how: How,
    ) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, how, Claim::Name(folder, name))
    }

    /// Open the file `handle` names.
    pub fn open_handle(
        &mut self,
        cred: &Cred,
        handle: &[u8],
        access: u32,
    ) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, How::Existing, Claim::Handle(handle))
    }

    fn open_as(
        &mut self,
        cred: &Cred,
        access: u32,
        how: How,
        claim: Claim<'_>,
    ) -> Result<(OpenId, Node)> {
        let client = self.client;
        let id = client.pending_open(self.unique, cred, access)?;
        let answer = self.once(cred, || {
            open_ops(client.session()?.client, id, access, how, claim)
        });
        let result = answer.and_then(|answer| opened(&mut answer.results()));
        let (stateid, node) = match result {
            Ok(done) => done,
            Err(e) => {
                // With no answer it may be open at the server: the record
                // stays for a successor to close.
                if e != Error::Unreachable {
                    client.store.drop_open(id);
                }
                return Err(e);
            }
        };
        client.store.change_open(id, &mut |open| {
            open.handle.clone_from(&node.handle);
            open.state = OpenState::Open(stateid);
        });
        Ok((id, node))
    }

    /// Close an open, after unlocking what it holds. One that is gone already
    /// is closed.
    pub fn close(&mut self, id: OpenId) -> Result<()> {
        let client = self.client;
        let open = match client.opened(id) {
            Err(Error::Lost) => {
                client.store.drop_open(id);
                return Ok(());
            }
            Err(_) if client.store.open(id).is_none() => return Ok(()),
            open => open?.0,
        };
        self.unlock_all(id)?;
        let answer = self.once(&open.cred, || close_ops(&open.handle, client.opened(id)?.1))?;
        answer.results().on(OpCode::Close)?;
        client.store.drop_open(id);
        Ok(())
    }
}
