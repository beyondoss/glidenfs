//! Independent dispatcher tests for the gap rows of `verify/audit/namespace.md`.
//! Every expectation is derived from the RFC 8881 text cited at the test,
//! never from what the code returns.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "test tables on small known sizes"
)]
use super::*;
use crate::status::INVAL;

pub(super) struct Tree(pub(super) std::path::PathBuf);
impl Tree {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!(
            "glidenfs-nsgap-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&p)?;
        Ok(Self(p))
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn op(ops: &mut Files<'_>, code: u32, args: &[u8]) -> Result<Vec<u8>> {
    let mut out = Output::default();
    ops.operation(code, &mut Input(args), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}
pub(super) fn name(n: &[u8]) -> Result<Vec<u8>> {
    let mut w = Output::default();
    w.opaque(n)?;
    Ok(w.0)
}
// CREATE4args: type, name, createattrs (bitmap4 + attrlist4).
pub(super) fn create_dir(
    ops: &mut Files<'_>,
    n: &[u8],
    bitmap: &[u32],
    attrs: &[u8],
) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.word(2);
    a.opaque(n)?;
    a.word(u32::try_from(bitmap.len()).map_err(|_| INVAL)?);
    a.words(bitmap);
    a.opaque(attrs)?;
    op(ops, 6, &a.0)
}
pub(super) fn readdir(ops: &mut Files<'_>, words: &[u32]) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.quad(0);
    a.quad(0);
    a.words(&[1 << 20, 1 << 20, words.len() as u32]);
    a.words(words);
    op(ops, 26, &a.0)
}


pub(super) fn bitmap_of(n: u32) -> Vec<u32> {
    let mut words = vec![0; (n / 32 + 1) as usize];
    words[(n / 32) as usize] = 1 << (n % 32);
    words
}
pub(super) fn mask_args(n: u32, value: &[u8]) -> Result<Vec<u8>> {
    let words = bitmap_of(n);
    let mut a = Output::default();
    a.word(words.len() as u32);
    a.words(&words);
    a.opaque(value)?;
    Ok(a.0)
}
// GETATTR of one attribute: (bits in the reply bitmap, attribute data).
pub(super) fn getattr_one(ops: &mut Files<'_>, n: u32) -> Result<(Vec<u32>, Vec<u8>)> {
    let words = bitmap_of(n);
    let mut a = Output::default();
    a.word(words.len() as u32);
    a.words(&words);
    let reply = op(ops, 9, &a.0)?;
    let mut x = Input(&reply);
    let count = x.word()?;
    let mut bits = Vec::new();
    for w in 0..count {
        let word = x.word()?;
        bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    Ok((bits, x.opaque(usize::MAX)?.to_vec()))
}

pub(super) fn fixture() -> Result<(Tree, Volume)> {
    let tree = Tree::new()?;
    std::fs::write(tree.0.join("f"), b"x")?;
    std::fs::create_dir(tree.0.join("d"))?;
    std::fs::create_dir(tree.0.join("d/sub"))?;
    std::os::unix::fs::symlink("f", tree.0.join("l"))?;
    fs::mknodat(
        fs::CWD,
        tree.0.join("p"),
        fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )?;
    let volume = Volume::new(&tree.0)?;
    Ok((tree, volume))
}
pub(super) fn handle(volume: &Volume, n: &[u8]) -> Result<Handle> {
    Ok(Handle::Real(volume.open_child(&volume.root, n)?))
}

// §18.28.3 SAVEFH saves the current filehandle and stateid, replacing any
// previous one; §18.27.3 RESTOREFH restores both; §18.19.3, §18.20.3, §18.21.3
// say PUTFH, PUTPUBFH and PUTROOTFH clear the current stateid, and LOOKUP,
// LOOKUPP and CREATE set a new current filehandle with no stateid (§16.2.3.1.2).
#[test]
fn savefh_restorefh_carry_the_stateid_and_namespace_operations_clear_it() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let f = handle(&volume, b"f")?;
    let d = handle(&volume, b"d")?;
    let (first, second) = (StateId::new([0; 4], 1)?, StateId::new([0; 4], 2)?);
    ops.set(f.clone());
    ops.state = Some(first);
    op(&mut ops, 32, &[])?;
    ops.set(d.clone());
    assert!(ops.state.is_none());
    ops.state = Some(second);
    op(&mut ops, 32, &[])?; // overwrites the first save
    assert!(
        matches!(&ops.saved, Some((Handle::Real(n), Some(_))) if matches!(&d, Handle::Real(m) if Arc::ptr_eq(n, m)))
    );
    ops.set(f.clone());
    op(&mut ops, 31, &[])?;
    assert!(
        matches!(&ops.current, Some(Handle::Real(n)) if matches!(&d, Handle::Real(m) if Arc::ptr_eq(n, m)))
    );
    assert_eq!(
        ops.state.map(|s| s.other),
        Some(second.other),
        "RESTOREFH restores the saved stateid"
    );
    let putfh = {
        let mut w = Output::default();
        w.opaque(&volume.pseudo)?;
        w.0
    };
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"made")?;
    create.words(&[0, 0]);
    for (label, code, args, from) in [
        ("PUTFH", 22, putfh, d.clone()),
        ("PUTROOTFH", 24, vec![], d.clone()),
        ("PUTPUBFH", 23, vec![], d.clone()),
        ("LOOKUP", 15, name(b"sub")?, d.clone()),
        ("LOOKUPP", 16, vec![], d.clone()),
        ("CREATE", 6, create.0, d.clone()),
    ] {
        ops.set(from);
        ops.state = Some(first);
        op(&mut ops, code, &args)?;
        assert!(ops.state.is_none(), "{label} clears the current stateid");
    }
    Ok(())
}

pub(super) fn getfh(ops: &mut Files<'_>) -> Result<Vec<u8>> {
    let reply = op(ops, 10, &[])?;
    Ok(Input(&reply).opaque(usize::MAX)?.to_vec())
}
