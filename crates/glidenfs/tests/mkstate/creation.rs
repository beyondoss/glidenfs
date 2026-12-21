//! OPEN's create modes (RFC 8881 §18.16.3) as a client sees them: the
//! attributes each mode applies, and which ones EXCLUSIVE4_1 takes.
use crate::{
    util::{MODE, OWNER, OWNER_GROUP, SIZE, getattr},
    wire::{Client, Dec, Enc, Res, nfs},
};

const INVAL: u32 = 22;
const NOENT: u32 = 2;
const SUPPATTR_EXCLCREAT: u32 = 75;

struct Opened {
    status: u32,
    fh: Vec<u8>,
    attrset: Vec<u32>,
}

/// OPEN of `name` in the client's directory with the `how` words (the
/// open-how union), access READ|WRITE, share deny none: the status, the file
/// handle and `attrset` on success.
fn open_with(c: &mut Client, name: &[u8], how: &Enc) -> Res<Opened> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&c.dir);
    ops.words(&[nfs::OPEN, 0, 3, 0])
        .quad(c.clientid)
        .opaque(b"mk-creation");
    ops.append(how);
    ops.word(0).opaque(name).word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::OPEN)?;
    if status != nfs::OK {
        return Ok(Opened {
            status,
            fh: Vec::new(),
            attrset: Vec::new(),
        });
    }
    d.stateid()?;
    d.take(20)?;
    d.word()?;
    let attrset = d.bitmap()?;
    d.word()?;
    d.ok(nfs::GETFH)?;
    Ok(Opened {
        status,
        fh: d.opaque(128)?.to_vec(),
        attrset,
    })
}

fn has(bitmap: &[u32], bit: u32) -> bool {
    bitmap
        .get((bit / 32) as usize)
        .is_some_and(|w| w >> (bit % 32) & 1 == 1)
}

/// OPEN4_NOCREATE.
fn nocreate() -> Enc {
    let mut how = Enc::default();
    how.word(0);
    how
}

/// OPEN4_CREATE, UNCHECKED4, createattrs `size` = 0.
fn unchecked_truncate() -> Enc {
    let mut how = Enc::default();
    how.words(&[1, 0, 1, 1 << SIZE, 8, 0, 0]);
    how
}

/// OPEN4_CREATE, EXCLUSIVE4_1 with `verifier` and the attributes `bits`,
/// whose values are `values` (the attribute list, already encoded).
fn exclusive(verifier: [u8; 8], bits: &[u32], values: &Enc) -> Enc {
    let mut mask = [0u32; 2];
    for bit in bits {
        mask[(bit / 32) as usize] |= 1 << (bit % 32);
    }
    let mut how = Enc::default();
    how.words(&[1, 3]).fixed(&verifier);
    how.words(&[2, mask[0], mask[1]]).opaque(&values.0);
    how
}

// RFC 8881 §18.16.3: an OPEN without a create is NFS4ERR_NOENT when "the name
// does not exist", and "creates" nothing.
#[test]
fn c1_a_plain_open_of_a_missing_name_is_noent_and_creates_nothing() -> Res<()> {
    let mut c = Client::new(2)?;
    let opened = open_with(&mut c, b"absent", &nocreate())?;
    assert_eq!(opened.status, NOENT);
    assert!(
        !c.host_dir().join("absent").exists(),
        "the OPEN created the file"
    );
    Ok(())
}

// RFC 8881 §18.16.3: "UNCHECKED4 means that the file should be created if a
// file of that name does not exist and encountering an existing regular file
// of that name is not an error"; for an existing file "the attributes are
// ignored except that a size of zero truncates it", and §18.16.4: `attrset`
// "is the set of attributes that the server actually set", so a truncation
// is reported as the size attribute set.
#[test]
fn c2_an_unchecked_open_of_an_existing_file_truncates_and_reports_size() -> Res<()> {
    let mut c = Client::new(2)?;
    std::fs::write(c.host_dir().join("old"), b"contents").map_err(|e| e.to_string())?;
    let opened = open_with(&mut c, b"old", &unchecked_truncate())?;
    assert_eq!(opened.status, nfs::OK);
    let size = std::fs::metadata(c.host_dir().join("old")).map_err(|e| e.to_string())?;
    assert_eq!(size.len(), 0);
    assert!(has(&opened.attrset, SIZE), "attrset {:?}", opened.attrset);
    Ok(())
}

/// The attribute values of an EXCLUSIVE4_1 create: size, mode, owner and
/// owner_group, in attribute-number order.
fn creation_values(owner: &[u8], group: &[u8]) -> Enc {
    let mut values = Enc::default();
    values.quad(0).word(0o640).opaque(owner).opaque(group);
    values
}

// RFC 8881 §5.8.1.14: suppattr_exclcreat is "the bit vector that would set all
// REQUIRED and RECOMMENDED attributes that are supported by the EXCLUSIVE4_1
// method of file creation via the OPEN operation", and §18.16.3: createattrs
// outside it are NFS4ERR_INVAL. So each attribute it names is taken by an
// EXCLUSIVE4_1 create and applied, and an attribute it does not name is not.
#[test]
fn c3_exclusive_4_1_takes_exactly_the_attributes_suppattr_exclcreat_names() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&c.dir)
        .word(nfs::GETATTR)
        .words(&[3, 0, 0, 1 << (SUPPATTR_EXCLCREAT - 64)]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::GETATTR)?;
    d.bitmap()?;
    let advertised = Dec(d.opaque(256)?).bitmap()?;
    let named: Vec<u32> = (0..96).filter(|bit| has(&advertised, *bit)).collect();
    assert_eq!(named, [SIZE, MODE, OWNER, OWNER_GROUP]);
    let home = c.dir.clone();
    let dir = getattr(&mut c, &home, &[OWNER, OWNER_GROUP])?;
    let (owner, group) = (dir.owner.unwrap_or_default(), dir.group.unwrap_or_default());
    let all = exclusive(*b"verifier", &named, &creation_values(&owner, &group));
    let opened = open_with(&mut c, b"x", &all)?;
    assert_eq!(opened.status, nfs::OK, "every attribute it names");
    for bit in &named {
        assert!(has(&opened.attrset, *bit), "attribute {bit} not set");
    }
    let got = getattr(&mut c, &opened.fh, &[SIZE, MODE, OWNER, OWNER_GROUP])?;
    assert_eq!(got.mode, Some(0o640));
    assert_eq!(got.size, Some(0));
    assert_eq!(got.owner.as_deref(), Some(owner.as_slice()));
    assert_eq!(got.group.as_deref(), Some(group.as_slice()));
    // Not named: type (1), numlinks (35), time_access (47), time_modify (53).
    for bit in [1, 35, 47, 53] {
        let refused = open_with(
            &mut c,
            b"y",
            &exclusive(*b"verifier", &[bit], &Enc::default()),
        )?;
        assert_eq!(refused.status, INVAL, "attribute {bit}");
    }
    Ok(())
}
