//! Per-export OPEN data descriptors.
use super::*;
use crate::status::DELAY;
use std::sync::atomic::AtomicUsize;

// State occupies memory even when every owner shares the same descriptor.
// Bound the per-export share scan and cap the invocation at 65,536 owners.
pub(super) fn state_limit(exports: usize) -> usize {
    (65_536 / exports).min(1024)
}

/// Free descriptor slots, and how many opens were refused for want of one.
pub(super) struct Slots(Arc<AtomicUsize>, crate::server::Counter);

struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) struct Descriptor {
    // Field order closes the descriptor before returning its slot.
    file: File,
    permit: Arc<Permit>,
}

impl std::ops::Deref for Descriptor {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl Slots {
    pub(super) fn new(limit: usize) -> Self {
        Self(
            Arc::new(AtomicUsize::new(limit)),
            crate::server::Counter::new(),
        )
    }

    // The caller holds opens through installation. Even a cache hit must
    // arrive with a fresh, authorized open for the final access mode.
    pub(super) fn retain(
        &self,
        file: File,
        compatible: Option<&Arc<Descriptor>>,
        replacing: Option<&Arc<Descriptor>>,
    ) -> Result<Arc<Descriptor>> {
        if let Some(shared) = compatible {
            return Ok(shared.clone());
        }
        // A sole owner can transfer its slot on upgrade or downgrade.
        // Until installation succeeds the old grant remains intact. If an
        // I/O still uses the old descriptor it keeps a separate charge.
        let permit = if let Some(old) = replacing
            && Arc::strong_count(old) == 1
        {
            old.permit.clone()
        } else {
            self.0
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .map_err(|left| {
                    self.1
                        .bump("fd_budget_refused", &format_args!("{left} slots free"));
                    DELAY
                })?;
            Arc::new(Permit(self.0.clone()))
        };
        Ok(Arc::new(Descriptor { file, permit }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{BAD_STATE, DELAY, OPENMODE};

    fn fixture(test: impl FnOnce(&mut Volume, Arc<Node>) -> Result<()>) -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("glidenfs-data-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&path)?;
        let run = || -> Result<()> {
            std::fs::write(path.join("item"), b"abc")?;
            let mut volume = Volume::build(&path, 256, false)?;
            lock(&volume.handles)?.limit = 4;
            volume.data_slots = Slots::new(4);
            let node = volume.open_child(&volume.root, b"item")?;
            test(&mut volume, node)
        };
        let result = run();
        std::fs::remove_dir_all(path)?;
        result
    }

    fn open(files: &mut Files<'_>, owner: u8, access: u32) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[0, access, 0]);
        args.quad(0);
        args.opaque(&[owner])?;
        args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
        let mut out = Output::default();
        files.reclaimed()?;
        files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    #[test]
    fn compatible_owners_share_a_descriptor_not_state() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let mut ids = std::collections::HashSet::new();
            for owner in 0..8 {
                let result = open(&mut files, owner, 1);
                assert!(result.is_ok(), "owner {owner}: {result:?}");
                assert!(ids.insert(result?.other));
            }
            let opens = lock(&volume.opens)?;
            assert_eq!(opens.len(), 8);
            let first = opens.values().next().ok_or(BAD_STATE)?;
            assert!(opens.values().all(|o| Arc::ptr_eq(&o.fd, &first.fd)));
            Ok(())
        })
    }

    fn io<'a>(files: &'a Files<'_>, id: StateId, access: u32) -> Result<IoFile<'a>> {
        let mut args = Output::default();
        id.encode(&mut args);
        files.fd_wire(&mut Input(&args.0), access)
    }

    fn close(files: &mut Files<'_>, id: StateId) -> Result<()> {
        let mut args = Output::default();
        args.word(0);
        id.encode(&mut args);
        files.operation(
            4,
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    fn downgrade(files: &mut Files<'_>, id: StateId, access: u32) -> Result<StateId> {
        let mut args = Output::default();
        id.encode(&mut args);
        args.words(&[0, access, 0]);
        let mut out = Output::default();
        files.operation(21, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    #[test]
    fn close_and_expiry_keep_a_slot_charged_until_io_finishes() -> Result<()> {
        fixture(|volume, node| {
            volume.data_slots = Slots::new(1);
            let mut left = volume.compound(ClientId(1));
            let mut right = volume.compound(ClientId(2));
            let mut in_flight = volume.compound(ClientId(1));
            for files in [&mut left, &mut right, &mut in_flight] {
                files.set(Handle::Real(node.clone()));
            }
            let a = open(&mut left, 0, 1)?;
            let b = open(&mut right, 0, 1)?;
            assert_ne!(a.other, b.other);
            let reader = io(&in_flight, a, 1)?;
            close(&mut left, a)?;
            assert!(matches!(io(&left, a, 1), Err(BAD_STATE)));
            assert_eq!(reader.as_raw_fd(), io(&right, b, 1)?.as_raw_fd());
            volume.release_clients(|c| c == ClientId(2))?;
            assert!(matches!(io(&right, b, 1), Err(BAD_STATE)));
            // The refusal is counted (`fd_budget_refused`); the reply is unchanged.
            let refused = volume.data_slots.1.get();
            assert_eq!(open(&mut left, 1, 2), Err(DELAY));
            assert_eq!(volume.data_slots.1.get(), refused + 1);
            let mut content = [0; 3];
            reader.read_exact_at(&mut content, 0)?;
            assert_eq!(&content, b"abc");
            drop(reader);
            let id = open(&mut left, 1, 2)?;
            close(&mut left, id)?;
            assert_eq!(volume.data_slots.0.load(Ordering::Relaxed), 1);
            Ok(())
        })
    }

    #[test]
    fn changed_access_transfers_only_an_exclusive_slot() -> Result<()> {
        fixture(|volume, node| {
            volume.data_slots = Slots::new(1);
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let first = open(&mut files, 0, 1)?;
            let second = open(&mut files, 1, 1)?;
            assert_eq!(open(&mut files, 0, 2), Err(DELAY));
            assert!(matches!(io(&files, first, 2), Err(OPENMODE)));
            close(&mut files, second)?;
            let both = open(&mut files, 0, 2)?;
            assert_eq!(both, first.next());
            let peer = open(&mut files, 1, 3)?;
            assert_eq!(downgrade(&mut files, both, 1), Err(DELAY));
            io(&files, both, 2)?;
            close(&mut files, peer)?;
            let read = downgrade(&mut files, both, 1)?;
            assert_eq!(read, both.next());
            assert!(matches!(io(&files, read, 2), Err(OPENMODE)));
            assert_eq!(
                fs::fcntl_getfl(&*io(&files, read, 1)?)? & OFlags::RWMODE,
                OFlags::RDONLY
            );
            Ok(())
        })
    }

    #[test]
    fn owner_limit_is_independent_of_descriptor_capacity() -> Result<()> {
        fixture(|volume, node| {
            let mut first = volume.compound(ClientId(1));
            let mut second = volume.compound(ClientId(2));
            first.set(Handle::Real(node.clone()));
            second.set(Handle::Real(node));
            for owner in 0..=u8::MAX {
                open(&mut first, owner, 1)?;
            }
            assert_eq!(open(&mut second, 0, 1), Err(DELAY));
            assert_eq!(volume.data_slots.0.load(Ordering::Relaxed), 3);
            let renewed = open(&mut first, 0, 1)?;
            close(&mut first, renewed)?;
            let peer = open(&mut second, 0, 1)?;
            volume.release_clients(|c| c == ClientId(1))?;
            io(&second, peer, 1)?;
            assert_eq!(volume.data_slots.0.load(Ordering::Relaxed), 3);
            Ok(())
        })
    }

    #[test]
    fn downgrade_reuses_an_existing_reader_at_capacity() -> Result<()> {
        fixture(|volume, node| {
            volume.data_slots = Slots::new(2);
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let peer = open(&mut files, 0, 1)?;
            open(&mut files, 1, 1)?;
            let upgraded = open(&mut files, 1, 2)?;
            let both = open(&mut files, 2, 3)?;
            let read = downgrade(&mut files, upgraded, 1)?;
            assert_eq!(
                io(&files, read, 1)?.as_raw_fd(),
                io(&files, peer, 1)?.as_raw_fd()
            );
            assert!(matches!(io(&files, read, 2), Err(OPENMODE)));
            io(&files, both, 2)?;
            Ok(())
        })
    }

    #[test]
    fn created_descriptors_match_the_grant_before_final_chmod() -> Result<()> {
        fixture(|volume, _| {
            let mut files = volume.compound(ClientId(1));
            for (access, name, flags) in
                [(1, b"read", OFlags::RDONLY), (2, b"writ", OFlags::WRONLY)]
            {
                files.set(Handle::Real(volume.root.clone()));
                let mut args = Output::default();
                args.words(&[0, access, 0, 0, 0]);
                args.opaque(b"creator")?;
                args.words(&[1, 1, 2, 0, 2, 4, 0, 0]); // GUARDED, mode 000, CLAIM_NULL
                args.opaque(name)?;
                let mut out = Output::default();
                files.reclaimed()?;
                files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
                let id = StateId::decode(&mut Input(&out.0))?;
                let fd = io(&files, id, access)?;
                assert_eq!(fs::fcntl_getfl(&*fd)? & OFlags::RWMODE, flags);
                drop(fd);
                assert!(matches!(io(&files, id, 3 ^ access), Err(OPENMODE)));
                // A privileged test process may still be allowed to reopen mode 000.
                let node = files.node()?;
                let expected = reopen(&node, access).map(|_| ());
                assert_eq!(open(&mut files, 1, access).map(|_| ()), expected);
            }
            Ok(())
        })
    }
}
