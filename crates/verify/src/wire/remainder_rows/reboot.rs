//! Rows of the pynfs reboot tests (RFC 8881 §8.4.2, §8.4.2.1, §18.51.3): clients that held an open when the
//! server restarted, and what each is told while it recovers. One case restarts the server once
//! (`Kind::Reboot`), twice before the first grace period ends (`Kind::DoubleReboot`), or has half the
//! clients reclaim a second time (`Kind::DoubleReclaim`); a case of `n` clients records every client but
//! names the exchanges of the first and the last one, which the rows read. The outcome each row requires lives
//! in verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py, never here.
use super::super::commit_rows::{locate, step};
use super::super::evidence::{
    Control, Offer, Recorder, Rows, create_session, ops, read_lease, sequence, then,
};
use super::super::io_recovery_rows::{Claim, close, open_read, reclaim_complete};
use super::super::locking_rows::open_stateid;
use super::super::restart_rows::{Boot, exchange};
use super::super::*;
use std::fs::File;
use std::path::Path;
use std::time::Duration;

const OP_PUTROOTFH: u32 = 24;
/// Seconds before the end of the grace period that REBT5's client starts to reclaim (pynfs `lease_time - 5`).
const LATE_BY: u64 = 5;
/// Reclaims that REBT5 spreads across the end of the lease, a quarter second apart (pynfs sends 42).
const LATE_RECLAIMS: u32 = 8;
const LATE_GAP: Duration = Duration::from_millis(250);
/// Salt that keeps every client's owner distinct from the other cases'.
const SALT: u64 = 0xeb00_0000;
/// What each client's session offers: 8 KiB each way and a 1 KiB reply cache.
const SMALL_SESSION: Offer = Offer {
    max_request: 8_192,
    max_response: 8_192,
    cached: 1_024,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// One restart, every client recovers.
    Reboot,
    /// A second restart after half the clients recovered, then every client recovers again.
    DoubleReboot,
    /// One restart, and half the clients ask to reclaim a second time.
    DoubleReclaim,
}

/// The rows each step of a recovering client carries.
#[derive(Clone, Copy, Default)]
pub(crate) struct Marks {
    pub(crate) lost: Rows<'static>,
    pub(crate) stale: Rows<'static>,
    pub(crate) reclaim: Rows<'static>,
    pub(crate) complete: Rows<'static>,
    pub(crate) fresh: Rows<'static>,
    pub(crate) again: Rows<'static>,
    pub(crate) again_complete: Rows<'static>,
}

/// Step labels of one phase, for the first client, the last, and the ones in between (no rows).
struct Names {
    lost: &'static str,
    stale: &'static str,
    reclaim: &'static str,
    complete: &'static str,
    fresh: &'static str,
}

macro_rules! names {
    ($p:literal) => {
        Names {
            lost: concat!($p, "-lost"),
            stale: concat!($p, "-stale"),
            reclaim: concat!($p, "-reclaim"),
            complete: concat!($p, "-complete"),
            fresh: concat!($p, "-fresh"),
        }
    };
}

const BOOT1_FIRST: Names = names!("boot1-first");
const BOOT1_LAST: Names = names!("boot1-last");
const BOOT1_MID: Names = names!("boot1-mid");
const BOOT2_FIRST: Names = names!("boot2-first");
const BOOT2_LAST: Names = names!("boot2-last");
const BOOT2_MID: Names = names!("boot2-mid");
const AGAIN_FIRST: Names = names!("again-first");
const AGAIN_LAST: Names = names!("again-last");
const AGAIN_MID: Names = names!("again-mid");

/// The session a client lost: what a probe of the old identifiers needs.
struct Lost {
    session: Id,
    seq: u32,
    client: u64,
}

impl Lost {
    fn of(boot: &Boot) -> Self {
        Self {
            session: boot.session,
            seq: boot.seq,
            client: boot.client,
        }
    }
}

/// What every client of the case shares.
struct Ctx {
    nonce: u64,
    /// The fore channel every client's session offers: small, so a thousand live sessions fit a server that
    /// bounds the memory they hold (RFC 8881 §18.36.3 lets the server lower what a client offers).
    offer: Offer,
    directory: Vec<u8>,
    file: Vec<u8>,
}

impl Ctx {
    fn owner(&self, i: usize) -> u64 {
        self.nonce ^ SALT ^ (i as u64)
    }

    fn open(&self, rec: &mut Recorder<'_>, i: usize) -> Result<Boot> {
        Boot::open_offering(rec, self.owner(i), self.offer)
    }
}

/// Client `i`'s lost identifiers, taken out of the table.
fn lose(current: &mut [Option<Lost>], i: usize) -> Result<Lost> {
    slot(current, i)?
        .take()
        .ok_or_else(|| "a client recovered twice".into())
}

fn slot(current: &mut [Option<Lost>], i: usize) -> Result<&mut Option<Lost>> {
    current.get_mut(i).ok_or_else(|| "no such client".into())
}

fn rows_if(marked: bool, rows: Rows<'static>) -> Rows<'static> {
    if marked { rows } else { &[] }
}

/// A client that probes its lost session, creates a new client and session, reclaims its open, completes
/// reclaim, closes the reclaimed open and asks for a new one (CLAIM_NULL).
fn recover(
    rec: &mut Recorder<'_>,
    ctx: &Ctx,
    (i, lost, names): (usize, &Lost, &Names),
    marks: (&Marks, bool),
) -> Result<Boot> {
    let (marks, marked) = marks;
    let probe = then(
        sequence(&lost.session, lost.seq + 1, 0, false),
        &ops(&[OP_PUTROOTFH]),
    );
    step(rec, names.lost, rows_if(marked, marks.lost), 2, &probe)?;
    step(
        rec,
        names.stale,
        rows_if(marked, marks.stale),
        1,
        &create_session(lost.client, 1),
    )?;
    let mut boot = ctx.open(rec, i)?;
    let reclaim = open_read(boot.client, Claim::Previous)?;
    let reply = exchange(
        rec,
        &mut boot,
        (
            names.reclaim,
            rows_if(marked, marks.reclaim),
            &ctx.file,
            reclaim,
        ),
    )?;
    let reopened = open_stateid(&reply)?;
    let done = then(boot.next(false), &reclaim_complete(false));
    step(
        rec,
        names.complete,
        rows_if(marked, marks.complete),
        2,
        &done,
    )?;
    exchange(
        rec,
        &mut boot,
        ("close-reclaimed", &[], &ctx.file, close(&reopened)),
    )?;
    let fresh = open_read(boot.client, Claim::Null("data"))?;
    exchange(
        rec,
        &mut boot,
        (
            names.fresh,
            rows_if(marked, marks.fresh),
            &ctx.directory,
            fresh,
        ),
    )?;
    Ok(boot)
}

/// A client that has already completed reclaim asks to reclaim again (RFC 8881 §18.51.3).
fn again(
    rec: &mut Recorder<'_>,
    ctx: &Ctx,
    (i, names): (usize, &Names),
    marks: (&Marks, bool),
) -> Result<()> {
    let (marks, marked) = marks;
    let mut boot = ctx.open(rec, i)?;
    let reclaim = open_read(boot.client, Claim::Previous)?;
    exchange(
        rec,
        &mut boot,
        (
            names.reclaim,
            rows_if(marked, marks.again),
            &ctx.file,
            reclaim,
        ),
    )?;
    let done = then(boot.next(false), &reclaim_complete(false));
    step(
        rec,
        names.complete,
        rows_if(marked, marks.again_complete),
        2,
        &done,
    )
}

/// Which of the three label sets client `i` of `n` uses.
fn names_of(i: usize, n: usize, set: [&Names; 3]) -> (&Names, bool) {
    if i == 0 {
        (set[0], true)
    } else if i + 1 == n {
        (set[1], true)
    } else {
        (set[2], false)
    }
}

/// Reboot cases: `n` clients, each with one open of the fixture file.
pub(crate) fn many(
    (mut stream, mut capture): (TcpStream, File),
    (case, kind, n): (&'static str, Kind, usize),
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
    (control, marks): (Control<'_>, &Marks),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let setup = Ctx {
        nonce,
        offer: SMALL_SESSION,
        directory: Vec::new(),
        file: Vec::new(),
    };
    let mut lost = Vec::new();
    let mut first = setup.open(&mut rec, 0)?;
    first.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    let (directory, file) = locate(&mut rec, &mut |cache| first.next(cache))?;
    let ctx = Ctx {
        directory,
        file,
        ..setup
    };
    let mut pending = Some(first);
    for i in 0..n {
        let mut boot = match pending.take() {
            Some(boot) => boot,
            None => {
                let mut boot = ctx.open(&mut rec, i)?;
                boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
                boot
            }
        };
        let open = open_read(boot.client, Claim::Null("data"))?;
        let reply = exchange(
            &mut rec,
            &mut boot,
            ("open-before", &[], &ctx.directory, open),
        )?;
        // A client refused here has nothing to reclaim.
        open_stateid(&reply)?;
        lost.push(Lost::of(&boot));
    }

    rec.restart()?;
    // Which clients recover after the first restart: half of them when a second restart follows.
    let recovering = if kind == Kind::Reboot { n } else { n / 2 };
    let mut current: Vec<Option<Lost>> = lost.into_iter().map(Some).collect();
    for i in 0..recovering {
        let old = lose(&mut current, i)?;
        let (names, marked) = names_of(i, recovering, [&BOOT1_FIRST, &BOOT1_LAST, &BOOT1_MID]);
        let boot = recover(&mut rec, &ctx, (i, &old, names), (marks, marked))?;
        *slot(&mut current, i)? = Some(Lost::of(&boot));
    }
    match kind {
        Kind::Reboot => {}
        Kind::DoubleReboot => {
            rec.restart()?;
            for i in 0..n {
                let old = lose(&mut current, i)?;
                let (names, marked) = names_of(i, n, [&BOOT2_FIRST, &BOOT2_LAST, &BOOT2_MID]);
                let boot = recover(&mut rec, &ctx, (i, &old, names), (marks, marked))?;
                *slot(&mut current, i)? = Some(Lost::of(&boot));
            }
        }
        Kind::DoubleReclaim => {
            let half = n / 2;
            for i in 0..half {
                let (names, marked) = names_of(i, half, [&AGAIN_FIRST, &AGAIN_LAST, &AGAIN_MID]);
                again(&mut rec, &ctx, (i, names), (marks, marked))?;
            }
            for i in half..n {
                let old = lose(&mut current, i)?;
                let (names, marked) =
                    names_of(i - half, n - half, [&BOOT2_FIRST, &BOOT2_LAST, &BOOT2_MID]);
                let boot = recover(&mut rec, &ctx, (i, &old, names), (marks, marked))?;
                *slot(&mut current, i)? = Some(Lost::of(&boot));
            }
        }
    }
    rec.finish(dir)
}

/// A client that starts to reclaim near the end of the grace period (RFC 8881 §8.4.2.1).
pub(crate) fn late(
    (mut stream, mut capture): (TcpStream, File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
    (control, marks): (Control<'_>, &Marks),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let mut boot = Boot::open(&mut rec, nonce ^ SALT)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    let (directory, file) = locate(&mut rec, &mut |cache| boot.next(cache))?;
    let open = open_read(boot.client, Claim::Null("data"))?;
    exchange(&mut rec, &mut boot, ("open-before", &[], &directory, open))?;
    boot.seq += 1;
    let lease = u64::from(read_lease(&mut rec, &boot.session, boot.seq, &[])?);
    let lost = Lost::of(&boot);

    rec.restart()?;
    std::thread::sleep(Duration::from_secs(lease.saturating_sub(LATE_BY)));
    let probe = then(
        sequence(&lost.session, lost.seq + 1, 0, false),
        &ops(&[OP_PUTROOTFH]),
    );
    step(&mut rec, "late-lost", marks.lost, 2, &probe)?;
    step(
        &mut rec,
        "late-stale",
        marks.stale,
        1,
        &create_session(lost.client, 1),
    )?;
    let mut boot = Boot::open(&mut rec, nonce ^ SALT)?;
    for k in 0..LATE_RECLAIMS {
        let reclaim = open_read(boot.client, Claim::Previous)?;
        let name = match k {
            0 => "late-reclaim-first",
            _ if k + 1 == LATE_RECLAIMS => "late-reclaim-last",
            _ => "late-reclaim",
        };
        let rows = if name == "late-reclaim" {
            &[]
        } else {
            marks.reclaim
        };
        exchange(&mut rec, &mut boot, (name, rows, &file, reclaim))?;
        std::thread::sleep(LATE_GAP);
    }
    let done = then(boot.next(false), &reclaim_complete(false));
    step(&mut rec, "late-complete", marks.complete, 2, &done)?;
    rec.finish(dir)
}
