//! Concurrency tests over the wire: several real clients, one export.
//!
//! `races` holds the deterministic-outcome races (two clients start on a
//! barrier and exactly one may win, a retry races its original, a session is
//! destroyed under a running COMPOUND). `stress` runs N clients that mix
//! OPEN, CLOSE, LOCK, LOCKU, WRITE, READ, SETATTR(size) and GETATTR against
//! shared files, seeded, and checks the invariants after every step: no two
//! incompatible shares or locks held, slot replays identical, no lost write,
//! change and size consistent. A failing seed is printed; `GNFS_SEEDS` and
//! `GNFS_STEPS` raise the budget. Rows: verify/audit/concurrency.md.
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::panic,
    reason = "test client over the shared wire helpers"
)]

#[path = "../lock_rfc/ops.rs"]
mod ops;
mod races;
mod stress;
#[path = "../properties/wire.rs"]
mod wire;

use ops::exec;
use wire::{Client, Dec, Enc, Res, StateId, fail, nfs};

pub(crate) const SHARE_DENIED: u32 = 10015;
pub(crate) const OPENMODE: u32 = 10038;

/// splitmix64: a seed fixes the whole sequence.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// A value in `0..n`.
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(crate) fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

/// OPEN of the file `fh` with `access` and `deny` for open-owner `owner`
/// (CLAIM_FH): the status and, on success, the stateid.
pub(crate) fn open_modes(
    c: &mut Client,
    fh: &[u8],
    access: u32,
    deny: u32,
    owner: &[u8],
) -> Res<(u32, Option<StateId>)> {
    let mut a = Enc::default();
    a.words(&[0, access, deny]).quad(c.clientid).opaque(owner);
    a.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let (status, body) = exec(c, fh, nfs::OPEN, &a)?;
    if status != nfs::OK {
        return Ok((status, None));
    }
    Ok((status, Some(Dec(&body).stateid()?)))
}

/// WRITE: the status and, on success, the count written.
pub(crate) fn write(
    c: &mut Client,
    fh: &[u8],
    id: StateId,
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Res<(u32, u32)> {
    let mut a = Enc::default();
    a.stateid(id).quad(offset).word(stable).opaque(data);
    let (status, body) = exec(c, fh, nfs::WRITE, &a)?;
    if status != nfs::OK {
        return Ok((status, 0));
    }
    Ok((status, Dec(&body).word()?))
}

/// WRITE with the anonymous stateid: the status and the count written.
pub(crate) fn write_anon(c: &mut Client, fh: &[u8], offset: u64, data: &[u8]) -> Res<(u32, u32)> {
    write(
        c,
        fh,
        StateId {
            seq: 0,
            other: [0; 12],
        },
        offset,
        0,
        data,
    )
}

/// READ: the status and the bytes returned.
pub(crate) fn read(
    c: &mut Client,
    fh: &[u8],
    id: StateId,
    offset: u64,
    count: u32,
) -> Res<(u32, Vec<u8>)> {
    let mut a = Enc::default();
    a.stateid(id).quad(offset).word(count);
    let (status, body) = exec(c, fh, nfs::READ, &a)?;
    if status != nfs::OK {
        return Ok((status, Vec::new()));
    }
    let mut d = Dec(&body);
    d.word()?; // eof
    Ok((status, d.opaque(1 << 20)?.to_vec()))
}

/// GETATTR of change (attribute 3) and size (attribute 4) in one call.
pub(crate) fn change_size(c: &mut Client, fh: &[u8]) -> Res<(u64, u64)> {
    let mut a = Enc::default();
    a.bitmap(&[(1 << 3) | (1 << 4)]);
    let (status, body) = exec(c, fh, nfs::GETATTR, &a)?;
    if status != nfs::OK {
        return fail(format!("GETATTR status {status}"));
    }
    let mut d = Dec(&body);
    d.bitmap()?;
    let mut v = Dec(d.opaque(64)?);
    Ok((v.quad()?, v.quad()?))
}

/// SETATTR of the size attribute alone, through `id`: the status.
pub(crate) fn set_size(c: &mut Client, fh: &[u8], id: StateId, size: u64) -> Res<u32> {
    let mut a = Enc::default();
    a.stateid(id).bitmap(&[1 << 4]).opaque(&size.to_be_bytes());
    Ok(exec(c, fh, nfs::SETATTR, &a)?.0)
}

/// One test at a time: the tests share one server and its tables.
pub(crate) fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// The budget knob: an integer from the environment, or `default`.
pub(crate) fn budget(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
