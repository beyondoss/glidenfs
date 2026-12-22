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
//!
//! Everything runs twice: on a server without recovery, and on one with
//! recovery and a courtesy client present, as release deployments are.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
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
use wire::{Client, Dec, Enc, How, Res, StateId, fail, nfs};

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
    let turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if wire::recovery() {
        // Under the turn: the holder's short lease reaches no other client.
        static HOLDER: std::sync::OnceLock<Res<Client>> = std::sync::OnceLock::new();
        if let Err(e) = HOLDER.get_or_init(courtesy_client) {
            panic!("no courtesy client: {e}");
        }
    }
    turn
}

/// A client that holds state and has stopped renewing: the server keeps it as
/// a courtesy client (RFC 8881 §8.4.3) for the rest of the run, so every
/// request that could take state from it goes through the recovery records.
/// It is kept alive by the caller and never sends again.
///
/// Two opens: one no test touches, so the client keeps state, and one with
/// deny-write that another client then opens for writing. That OPEN is only
/// granted once the holder's lease has lapsed, which proves the lapse.
fn courtesy_client() -> Res<Client> {
    let _lease = races::Lease::short(2);
    let mut holder = Client::with_owner(2, b"courtesy-holder")?;
    holder.open(1, 0, b"keep", How::Create(b"kept"))?;
    let probed = holder.open(1, 2, b"deny", How::Create(b"probed"))?;
    // Past the lease and the server's once-a-second expiry scan.
    std::thread::sleep(std::time::Duration::from_millis(4200));
    let mut other = Client::new(2)?;
    let (status, id) = open_modes(&mut other, &probed.fh, 2, 0, b"probe")?;
    let Some(id) = id else {
        return fail(format!(
            "OPEN against the lapsed holder's deny: status {status}"
        ));
    };
    ops::close(&mut other, &probed.fh, id)?;
    Ok(holder)
}

/// The whole suite again with recovery on and a courtesy client present, in a
/// process of its own: the server and its lease are process-wide.
#[test]
fn the_suite_holds_with_recovery_on_and_a_courtesy_client_present() {
    if wire::recovery() {
        return; // This is that run: the parent skips it by name.
    }
    let _turn = serial();
    let child = std::env::current_exe().and_then(|exe| {
        std::process::Command::new(exe)
            .env(wire::RECOVERY, "1")
            .args(["--skip", "the_suite_holds_with_recovery_on"])
            .output()
    });
    match child {
        Ok(out) => assert!(
            out.status.success(),
            "with recovery on:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => panic!("the recovery run did not start: {e}"),
    }
}

/// The budget knob: an integer from the environment, or `default`.
pub(crate) fn budget(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
