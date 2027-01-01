//! CREATE, LINK, REMOVE and RENAME: their checks before State is asked, the
//! call, and the reply. State decides what each may do (`files/namespace.rs`)
//! and `execute` does it.
use super::*;
use crate::budget::Budget;
use crate::status::{BADTYPE, INVAL, ISDIR, NO_FH, NOTDIR, ROFS, SERVERFAULT, XDEV};
use attributes::Attributes;
use execute::{Args, Make, New};

/// `done`, where the name that went was the object's last for every client,
/// though a hidden one keeps its file.
fn gone(kept: bool, done: execute::Outcome) -> execute::Outcome {
    done.map(|done| match done {
        Done::Gone { .. } if kept => Done::Gone { last: true },
        other => other,
    })
}

impl Files<'_> {
    pub(super) fn create(
        &mut self,
        args: &args::CreateArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let new = match args.kind {
            2 => New::Directory,
            5 => New::Link(args.link),
            6 => New::Special(fs::FileType::Socket),
            7 => New::Special(fs::FileType::Fifo),
            _ => return Err(BADTYPE), // NFS4ERR_BADTYPE, including devices
        };
        let name = component(args.name)?;
        let attrs: &Attributes = args.attrs.as_ref().map_err(|e| *e)?;
        if attrs.size.is_some() {
            return Err(INVAL);
        }
        let applied = if matches!(new, New::Link(_)) {
            0
        } else {
            attrs.bits
        };
        budget.create(applied)?;
        let dir = self.object()?;
        self.view(dir)?;
        let op = Op::Create {
            dir,
            name: name.to_vec(),
        };
        let mut request = Args::Create(Make { new, attrs });
        let Res::Changed { object, dir } =
            self.run(op, |work| self.volume.execute(&who, work, &mut request))?
        else {
            return Err(SERVERFAULT);
        };
        self.set(Handle::Real(object));
        change_info(out, dir.before, dir.after);
        attrs::bitmap(out, applied)
    }

    // LINK and RENAME require both handles to be in the same filesystem
    // (RFC 8881 §§18.9.4, 18.26.4). The pseudoroot has its own fsid.
    fn namespace_pair(&self) -> Result<(ObjectId, ObjectId)> {
        let (saved, _) = self.saved.ok_or(NO_FH)?;
        match (saved, *self.handle()?) {
            (Handle::Real(source), Handle::Real(target)) => Ok((source, target)),
            (Handle::Pseudo, Handle::Pseudo) => Err(ROFS),
            _ => Err(XDEV),
        }
    }

    pub(super) fn remove(&mut self, name: &[u8], out: &mut Output, budget: Budget) -> Result<()> {
        let who = self.caller();
        let name = component(name)?;
        budget.check(20)?;
        let dir = self.object()?;
        self.view(dir)?;
        let op = Op::Remove {
            dir,
            name: name.to_vec(),
        };
        let mut request = Args::Names {
            second: false,
            folder_moved: false,
        };
        let Res::Changed { dir, .. } = self.run(op, |work| {
            let kept = matches!(&work, Work::Remove { at, .. }
                if self.volume.keep_open(self.core, &at.pin, &at.name));
            gone(kept, self.volume.execute(&who, work, &mut request))
        })?
        else {
            return Err(SERVERFAULT);
        };
        change_info(out, dir.before, dir.after);
        Ok(())
    }

    pub(super) fn rename(
        &mut self,
        (old, new): (&[u8], &[u8]),
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let old = component(old)?;
        let new = component(new)?;
        budget.check(40)?;
        let (from, to) = self.namespace_pair()?;
        self.view(from)?;
        self.view(to)?;
        let op = Op::Rename {
            from,
            name: old.to_vec(),
            to,
            newname: new.to_vec(),
        };
        let mut request = Args::Names {
            second: false,
            folder_moved: false,
        };
        let done = self.run(op, |work| {
            // What the new name showed goes as by REMOVE.
            let kept = matches!(&work, Work::Rename { to, .. }
                if self.volume.keep_open(self.core, &to.pin, &to.name));
            gone(kept, self.volume.execute(&who, work, &mut request))
        });
        // Also when the rename failed after it had moved.
        self.moved_folder = matches!(
            request,
            Args::Names {
                folder_moved: true,
                ..
            }
        );
        let Res::Renamed { from, to } = done? else {
            return Err(SERVERFAULT);
        };
        change_info(out, from.before, from.after);
        change_info(out, to.before, to.after);
        Ok(())
    }

    pub(super) fn link(&self, name: &[u8], out: &mut Output, budget: Budget) -> Result<()> {
        let who = self.caller();
        let name = component(name)?;
        budget.check(20)?;
        let (object, dir) = self.namespace_pair()?;
        directory_or(self.view(dir)?.kind, NOTDIR)?;
        match self.view(object)?.kind {
            ObjectKind::Directory => return Err(ISDIR),
            // A symbolic link takes another name as itself: nothing follows it.
            ObjectKind::File | ObjectKind::Symlink | ObjectKind::Special => {}
        }
        let op = Op::Link {
            object,
            dir,
            name: name.to_vec(),
        };
        let mut request = Args::Names {
            second: false,
            folder_moved: false,
        };
        let Res::Changed { dir, .. } =
            self.run(op, |work| self.volume.execute(&who, work, &mut request))?
        else {
            return Err(SERVERFAULT);
        };
        change_info(out, dir.before, dir.after);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ids::ClientId, volume::tests::Served};

    #[test]
    fn missing_handles_and_read_only_pseudoroot() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("glidenfs-pair-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&root)?;
        let volume = Served::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Pseudo);
        assert_eq!(ops.namespace_pair().err(), Some(NO_FH));
        ops.saved = Some((Handle::Pseudo, None));
        assert_eq!(ops.namespace_pair().err(), Some(ROFS));
        ops.current = None;
        assert_eq!(ops.namespace_pair().err(), Some(NO_FH));
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
