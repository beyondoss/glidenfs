//! OPEN, OPEN_DOWNGRADE, CLOSE and READ on the current filehandle. State
//! decides what an open may be given; `execute` does the disk work it asks for.
use super::{
    args::{self, Claim},
    attributes::Attributes,
    execute::{Args, Opening, Reading},
    *,
};
use crate::status::{BAD_STATE, INVAL, ISDIR, NO_GRACE, RECLAIM_BAD, SERVERFAULT};
use glidenfs_state::How;
use shared::no_work;

/// OPEN4args past its claim gates (RFC 8881 18.16.1).
struct OpenArgs<'x> {
    requested: u32,
    share: Share,
    want: u32,
    owner: &'x [u8],
    create: Creation,
    attrs: Attributes,
    claim: Claim<'x>,
}

impl Files<'_> {
    fn open_args<'x>(&self, req: &args::OpenRequest<'x>) -> Result<OpenArgs<'x>> {
        let requested = req.requested;
        let share = Share {
            access: requested & 3,
            deny: req.deny,
        };
        let want = requested & 0xff00;
        if requested & !0x3ff03 != 0 || want > 0x500 {
            return Err(INVAL);
        }
        if !(1..=3).contains(&share.access) || share.deny > 3 {
            return Err(INVAL);
        }
        let (create, attrs) = req.create.as_ref().map_err(|e| *e)?;
        let claim = req.claim.ok_or(SERVERFAULT)?;
        // RFC 8881 18.16.3: CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are
        // valid during and after grace, so RECLAIM_COMPLETE state never
        // gates them. No delegation is ever granted, so the stateid they
        // present designates nothing.
        match claim {
            Claim::DelegateCur(file) => {
                component(file)?;
                return Err(BAD_STATE);
            }
            Claim::DelegCurFh => return Err(BAD_STATE),
            _ => {}
        }
        // What grace answers comes before the checks below. State asks again
        // as it grants, in the same step.
        let reclaim = matches!(claim, Claim::Previous(_));
        if let Some(status) = self.core.grace_refusal(self.running, reclaim) {
            return Err(status);
        }
        #[cfg(test)]
        crate::seam::after_open_grant();
        // RFC 8881 18.16.3 lets a server decline CLAIM_DELEGATE_PREV and
        // CLAIM_DELEG_PREV_FH, and 15.2 omits NOTSUPP from OPEN. This server
        // never grants a delegation and CREATE_SESSION purges the previous
        // incarnation's state, so the client "has no current role in
        // reclaiming" one (15.1.9.3): NO_GRACE, after the GRACE gate above.
        match claim {
            Claim::DelegatePrev(file) => {
                component(file)?;
                return Err(NO_GRACE);
            }
            Claim::DelegPrevFh => return Err(NO_GRACE),
            _ => {}
        }
        // 18.16.3: OPEN4_CREATE names the file, so the claim must carry a
        // name: CLAIM_NULL (or a delegation claim). CLAIM_PREVIOUS and
        // CLAIM_FH carry none, so a create with them is INVAL.
        if matches!(claim, Claim::Previous(_) | Claim::Fh) && !matches!(create, Creation::Existing)
        {
            return Err(INVAL);
        }
        // open_delegation_type4 is an XDR enum (RFC 4506 4.3): NONE, READ,
        // WRITE, NONE_EXT. No delegation is ever granted, so claiming one
        // is a reclaim that could not have existed (RFC 8881 15.1.9.4).
        if matches!(claim, Claim::Previous(1..=3)) {
            return Err(RECLAIM_BAD);
        }
        Ok(OpenArgs {
            requested,
            share,
            want,
            owner: req.owner,
            create: *create,
            attrs: attrs.clone(),
            claim,
        })
    }

    pub(crate) fn open_request(
        &mut self,
        req: &args::OpenRequest<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let args = self.open_args(req)?;
        match args.claim {
            Claim::Null(name) => self.open_by_name(name, &args, out, budget),
            Claim::Previous(_) | Claim::Fh => self.open_current(&args, out, budget),
            // Delegation claims returned in `open_args`.
            _ => Err(SERVERFAULT),
        }
    }

    fn open_by_name(
        &mut self,
        name: &[u8],
        args: &OpenArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let dir = self.object()?;
        let name = component(name)?;
        self.view(dir)?;
        let how = match args.create {
            Creation::Existing => How::Existing,
            Creation::Unchecked => How::Unchecked,
            Creation::Guarded => How::Guarded,
            Creation::Exclusive(_) => How::Exclusive,
        };
        let op = Op::Open {
            dir,
            name: name.to_vec(),
            owner: args.owner.to_vec(),
            share: args.share,
            how,
            truncate: args.attrs.size == Some(0),
        };
        let fits = |attrset| budget.open(attrset, args.requested);
        // A client's first state costs a record write before the open runs:
        // what the disk would refuse is refused here, with nothing written.
        let first = self.core.records_first(self.running);
        let mut request = Args::Open(Opening {
            create: &args.create,
            asked: &args.attrs,
            access: args.share.access,
            fits: &fits,
            first,
            attrset: args.attrs.bits,
        });
        let Res::Opened { file, stateid, dir } =
            self.run(op, |work| self.volume.execute(&who, work, &mut request))?
        else {
            return Err(SERVERFAULT);
        };
        let Args::Open(Opening { attrset, .. }) = request else {
            return Err(SERVERFAULT);
        };
        self.set(Handle::Real(file));
        self.encode_open_reply(out, args, attrset, stateid, (dir.before, dir.after))
    }

    /// CLAIM_FH and CLAIM_PREVIOUS: the current filehandle is the file.
    fn open_current(
        &mut self,
        args: &OpenArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let file = self.object()?;
        let reclaim = matches!(args.claim, Claim::Previous(_));
        // A COMPOUND can hold the handle past its last name and open.
        self.view(file)?;
        let before = self.core.change_of(file);
        budget.open(args.attrs.bits, args.requested)?;
        // The check comes before State takes anything from another holder for
        // this user.
        drop(
            self.volume
                .open_for(&who, &self.view(file)?.pin, args.share.access, reclaim)?,
        );
        let op = Op::OpenFh {
            file,
            owner: args.owner.to_vec(),
            share: args.share,
            reclaim,
            held: false,
        };
        let mut request = if reclaim {
            Args::Reclaim
        } else {
            Args::Names {
                second: false,
                folder_moved: false,
            }
        };
        let Res::Opened { stateid, .. } =
            self.run(op, |work| self.volume.execute(&who, work, &mut request))?
        else {
            return Err(SERVERFAULT);
        };
        let after = self.core.change_of(file);
        self.encode_open_reply(out, args, args.attrs.bits, stateid, (before, after))
    }

    fn encode_open_reply(
        &mut self,
        out: &mut Output,
        args: &OpenArgs<'_>,
        attrset: u128,
        stateid: state::StateId,
        change: (u64, u64),
    ) -> Result<()> {
        self.answer(stateid, out);
        change_info(out, change.0, change.1);
        // LOCKTYPE_POSIX only: nothing sends CB_NOTIFY_LOCK, so MAY_NOTIFY_LOCK
        // (0x20) would promise a callback that never comes (§18.16.3).
        out.word(0x04);
        attrs::bitmap(out, attrset)?;
        match args.want {
            0 if args.requested & 0x30000 == 0 => out.word(0),
            0x400 => out.words(&[3, 0]), // WND4_NOT_WANTED
            0x500 => out.words(&[3, 7]), // WND4_CANCELLED
            _ => out.words(&[3, 3]),     // WND4_NOT_SUPP_FTYPE
        }
        Ok(())
    }

    pub(super) fn downgrade(
        &mut self,
        args: &args::DowngradeArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let stateid = self.stateid(args.stateid, true)?;
        let file = self.stateful_object()?;
        budget.check(16)?;
        let share = Share {
            access: args.access & !0xff00,
            deny: args.deny,
        };
        let op = Op::Downgrade {
            file,
            stateid,
            share,
        };
        let Res::Stateid(next) = self.run(op, no_work)? else {
            return Err(SERVERFAULT);
        };
        self.answer(next, out);
        Ok(())
    }

    pub(super) fn close(&mut self, id: StateId, out: &mut Output, budget: Budget) -> Result<()> {
        let stateid = self.stateid(id, true)?;
        let file = self.stateful_object()?;
        budget.check(16)?;
        let Res::Stateid(invalid) = self.run(Op::Close { file, stateid }, no_work)? else {
            return Err(SERVERFAULT);
        };
        self.volume.forget_unopened(self.core, file);
        self.state = None;
        StateId::from_state(invalid, self.volume.boot).encode(out);
        Ok(())
    }

    /// The current filehandle of READ and WRITE. The pseudo-root is a
    /// directory, and they have no ROFS arm for it (RFC 8881 §§18.22.3,
    /// 18.32.4).
    pub(super) fn io_object(&self) -> Result<ObjectId> {
        match *self.handle()? {
            Handle::Real(id) => Ok(id),
            Handle::Pseudo => Err(ISDIR),
        }
    }

    pub(super) fn read(
        &self,
        args: &args::ReadArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let file = self.io_object()?;
        self.view(file)?;
        let op = Op::Read {
            file,
            stateid: self.stateid(args.stateid, false)?,
        };
        let mut request = Args::Read(Reading {
            args,
            out,
            budget,
            most: self.most_read,
            uncached: self.must_not_wait.as_ref(),
            seam: crate::seam::Reader::new(self.running.client()),
        });
        self.run(op, |work| self.volume.execute(&who, work, &mut request))?;
        Ok(())
    }
}
