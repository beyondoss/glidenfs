//! Directory mutations. Take both directory locks in handle order for rename.
use super::*;
use crate::nfs::Budget;
#[derive(Default)]
pub(super) struct Attributes {
    pub mode: Option<u32>,
    pub size: Option<u64>,
    pub bits: u128,
}
impl Attributes {
    pub fn parse(x: &mut Input<'_>) -> Result<Self> {
        let bits = attrs::mask(x)?;
        let mut a = Input(x.opaque(4096)?);
        let mut result = Self {
            bits,
            ..Default::default()
        };
        let mut left = bits;
        while left != 0 {
            let bit = left.trailing_zeros();
            left &= left - 1;
            match bit {
                4 => result.size = Some(a.quad()?),
                33 => {
                    let mode = a.word()?;
                    if mode & !0o7777 != 0 {
                        return Err(INVAL);
                    }
                    // The fixture never grants set-ID privileges.
                    result.mode = Some(mode & 0o777);
                }
                36 | 37 => {
                    if a.opaque(255)? != b"1000" {
                        return Err(Status(10039));
                    }
                }
                _ => {
                    #[cfg(debug_assertions)]
                    crate::server::report(format_args!("unsupported attribute {bit}"));
                    return Err(Status(10032));
                }
            }
        }
        a.end()?;
        Ok(result)
    }
}
impl Files<'_> {
    pub(super) fn setattrs(
        &self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let node = self.node()?;
        let mut state = Input(x.take(16)?);
        let a = Attributes::parse(x)?;
        budget.setattr(x, a.bits)?;
        let _guard = lock(&node.namespace)?;
        let mut applied = 0;
        let result = (|| -> Result<()> {
            let mode_fd = if a.mode.is_some() {
                // Never turn a metadata handle into a data descriptor for
                // a FIFO, device or socket.
                Some(match node.kind {
                    fs::FileType::Directory => {
                        self.volume.check_directory_mode(a.mode.ok_or(INVAL)?)?;
                        node.directory()?
                    }
                    fs::FileType::RegularFile => reopen(&node, 1)?,
                    fs::FileType::Symlink => return Err(NOTSUPP),
                    _ => return Err(WRONG_TYPE),
                })
            } else {
                None
            };
            let data_fd = a.size.map(|_| self.fd(&mut state, 2)).transpose()?;
            let _barrier = node.barrier(&self.volume.writeback)?;
            if let (Some(len), Some(fd)) = (a.size, &data_fd) {
                node.modify(|| fd.set_len(len))?;
                applied |= 1 << 4;
            }
            if let (Some(mode), Some(fd)) = (a.mode, &mode_fd) {
                node.modify(|| fs::fchmod(fd, Mode::from_bits_truncate(mode)).map_err(Into::into))?;
                applied |= 1 << 33;
                self.volume.writeback.sync(fd)?;
            } else if let Some(fd) = data_fd {
                self.volume.writeback.sync(&fd)?;
            }
            applied = a.bits;
            Ok(())
        })();
        attrs::bitmap(out, applied)?;
        result
    }
    pub(super) fn create(
        &mut self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let target = match x.word()? {
            2 => None,
            5 => Some(x.opaque(4096)?),
            _ => return Err(NOTSUPP),
        };
        let name = component(x)?;
        let a = Attributes::parse(x)?;
        if a.size.is_some() {
            return Err(INVAL);
        }
        let applied = if target.is_none() { a.bits } else { 0 };
        budget.create(x, applied)?;
        let dir = self.node()?;
        let _guard = lock(&dir.namespace)?;
        let before = dir.change()?;
        let parent = dir.directory()?;
        if let Some(target) = target {
            self.volume
                .publish(|| mutate_namespace([&dir], || fs::symlinkat(target, &dir.file, name)))?;
        } else {
            let mode = Mode::from_bits_truncate(a.mode.unwrap_or(0o700));
            self.volume.check_directory_mode(mode.bits())?;
            self.volume
                .publish(|| mutate_namespace([&dir], || fs::mkdirat(&dir.file, name, mode)))?;
            let fd = fs::openat2(
                &dir.file,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )?;
            fs::fchmod(&fd, mode)?;
            self.volume.writeback.sync(&File::from(fd))?;
        }
        self.volume.writeback.sync(&parent)?;
        self.set(Handle::Real(self.volume.open_child(&dir, name)?));
        change_info(out, before, dir.change()?);
        attrs::bitmap(out, applied)
    }
    fn saved(&self) -> Result<Arc<Node>> {
        match &self.saved {
            Some((Handle::Real(node), _)) => Ok(node.clone()),
            Some((Handle::Pseudo, _)) => Err(Status(30)),
            None => Err(NO_FH),
        }
    }
    pub(super) fn rename(&self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        let old = component(x)?;
        let new = component(x)?;
        budget.check(x, 40)?;
        let source = self.saved()?;
        let dest = self.node()?;
        let (first, second) = if source.id < dest.id {
            (&source, &dest)
        } else {
            (&dest, &source)
        };
        let _first = lock(&first.namespace)?;
        let _second = if Arc::ptr_eq(first, second) {
            None
        } else {
            Some(lock(&second.namespace)?)
        };
        let a = source.change()?;
        let b = dest.change()?;
        let replaced = match self.volume.open_child(&dest, new) {
            Ok(node) => Some(node),
            Err(NOENT) => None,
            Err(e) => return Err(e),
        };
        let to = dest.directory()?;
        let from = if Arc::ptr_eq(&source, &dest) {
            None
        } else {
            Some(source.directory()?)
        };
        let moved = self.volume.open_child(&source, old)?;
        if replaced
            .as_ref()
            .is_some_and(|node| Arc::ptr_eq(node, &moved))
        {
            // POSIX rename of two names for the same inode is a no-op.
            fs::renameat(&source.file, old, &dest.file, new)?;
        } else {
            let target = replaced.as_ref().unwrap_or(&moved);
            let barrier = replaced
                .as_ref()
                .map(|victim| victim.barrier(&self.volume.writeback))
                .transpose()?;
            mutate_namespace([&source, &dest, &moved, target], || {
                let rename = || fs::renameat(&source.file, old, &dest.file, new);
                match &replaced {
                    Some(victim) => victim.remove_link(self.volume, |_| rename()),
                    None => rename(),
                }
            })?;
            drop(barrier);
            if let Some(node) = replaced {
                self.volume.retire(&node)?;
            }
        }
        self.volume.writeback.sync(&to)?;
        if let Some(from) = from {
            self.volume.writeback.sync(&from)?;
        }
        change_info(out, a, source.change()?);
        change_info(out, b, dest.change()?);
        Ok(())
    }
    pub(super) fn link(&self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        let name = component(x)?;
        budget.check(x, 20)?;
        let dir = self.node()?;
        let file = self.saved()?;
        if file.kind != fs::FileType::RegularFile {
            return Err(NOTSUPP);
        }
        let _guard = lock(&dir.namespace)?;
        let before = dir.change()?;
        let path = format!("/proc/self/fd/{}", file.file.as_raw_fd());
        let parent = dir.directory()?;
        mutate_namespace([&dir, &file], || {
            fs::linkat(fs::CWD, path, &dir.file, name, AtFlags::SYMLINK_FOLLOW)
        })?;
        self.volume.writeback.sync(&parent)?;
        change_info(out, before, dir.change()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_undefined_mode_bits() {
        let mut args = Output::default();
        args.words(&[2, 0, 2, 4, 0o10000]);
        assert!(matches!(Attributes::parse(&mut Input(&args.0)), Err(INVAL)));
    }
}
