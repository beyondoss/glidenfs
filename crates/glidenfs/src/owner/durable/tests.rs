//! The descriptors of owners' written files, with the volume's budget full.
//! Audit row of onep/limits/bounds.md: owners' written files draw on the
//! server's descriptor pool.
use super::*;
use crate::status::IO;
use crate::{
    account::Machine,
    volume::{DurableDirectory, ext4::Ext4},
};
use std::{cell::Cell, io::Write, path::Path};

/// Two volumes' floors and nothing to spare.
fn volumes() -> Option<(Arc<Account>, Arc<Account>)> {
    let (memory, descriptors) = Account::FLOORS;
    let machine = Machine::new(2 * memory, 2 * descriptors, 1 << 30);
    Some((
        Account::open(&machine, 1024)?,
        Account::open(&machine, 1024)?,
    ))
}

fn ownership(disk: &Path, account: Arc<Account>) -> io::Result<Ownership> {
    let private = disk.with_file_name("owners-private");
    std::fs::create_dir(&private)?;
    let policy = Policy {
        window: u32::MAX,
        root_squash: false,
        forced: None,
    };
    Ownership::load(
        DurableDirectory::of(&File::open(private)?)?,
        File::open(disk)?,
        Millis(90_000),
        &policy,
        account,
    )
}

fn id(n: u64) -> io::Result<ObjectId> {
    ObjectId::new(&n.to_be_bytes()).ok_or_else(|| io::Error::other("an id"))
}

fn descriptors_held(owners: &Ownership) -> Result<usize> {
    let table = lock(&owners.table)?;
    Ok(table.touched.values().map(|t| t.files().len()).sum())
}

// Kept: that no descriptor is held uncharged shows only in the server's own
// count, which no reply carries.
#[test]
fn many_owners_on_a_full_budget_hold_nothing_uncharged() -> Result<()> {
    let disk = Ext4::new()?;
    let (volume, neighbour) = volumes().ok_or(SERVERFAULT)?;
    // Opens have taken every data descriptor the volume can get.
    let mut opens = 0;
    while volume.take_data() {
        opens += 1;
    }
    let owners = ownership(&disk.export(), Arc::clone(&volume))?;
    let opened = Cell::new(0_u64);
    let open = |n: u64| {
        opened.set(opened.get() + 1);
        File::create(disk.export().join(format!("f{n}"))).map_err(|_| IO)
    };
    for n in 0..96 {
        let owner = OwnerId(u128::from(n % 32) + 1);
        let file = owners.touching(owner, id(n)?, n + 1, || open(n))?;
        (&*file as &File).write_all(b"x").map_err(|_| IO)?;
        drop(file);
        assert_eq!(descriptors_held(&owners)?, 1, "the spare, after file {n}");
    }
    // The neighbour has its whole floor meanwhile.
    let theirs: Vec<_> = (0..opens).map_while(|_| neighbour.data()).collect();
    assert_eq!(theirs.len(), opens);

    // While the one descriptor is being written through, another write waits,
    // with nothing opened; the retry gets through.
    let busy = owners.touching(OwnerId(1), id(200)?, 200, || open(200))?;
    let before = opened.get();
    let waits = owners.touching(OwnerId(2), id(201)?, 201, || open(201));
    assert_eq!(waits.err(), Some(DELAY));
    assert_eq!(opened.get(), before, "nothing opened for it");
    drop(busy);
    owners.touching(OwnerId(2), id(201)?, 202, || open(201))?;
    Ok(())
}

// Kept: the kernel answers a failed write-out once, and here another owner's
// write is what asks first.
#[test]
fn a_write_out_that_fails_for_another_owner_still_fails_its_own_sync() -> Result<()> {
    let disk = Ext4::on_small_backing()?;
    let (volume, _neighbour) = volumes().ok_or(SERVERFAULT)?;
    while volume.take_data() {}
    let owners = ownership(&disk.export(), volume)?;
    let open = |name: &str| File::create(disk.export().join(name)).map_err(|_| IO);
    let file = owners.touching(OwnerId(1), id(1)?, 1, || open("first"))?;
    disk.exhaust_backing()?;
    (&*file as &File).write_all(&[7; 1 << 20]).map_err(|_| IO)?;
    drop(file);
    let second = owners.touching(OwnerId(2), id(2)?, 2, || open("second"));
    assert!(second.is_err(), "the first stays, so nothing is free");
    // What its sync does first; the mark after it is on the failed disk too.
    let files = owners.touched_by(OwnerId(1)).map_err(|_| IO)?;
    let files: Vec<_> = files.into_iter().map(|(_, file)| file).collect();
    assert!(touched::write_out(&files).is_err(), "the sync is told");
    Ok(())
}
