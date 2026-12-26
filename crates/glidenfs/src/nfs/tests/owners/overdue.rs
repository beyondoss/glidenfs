//! An owner that lives and does not give a lent folder back. After a lease in
//! which it got nowhere, or five whatever it does, it is renewed no more, and a
//! lease after that whoever waits goes on. RFC 8881 §10.4.6: "it may revoke
//! the delegation" when the client does not return it.
use super::{Calls, Client, Fixture, encoded, owner};
use crate::{
    status::{ACCESS, DELAY, OK},
    xdr::{Output, Result},
};
use glidenfs_kernels::ownership::{LEASE, Millis};
use glidenfs_wire::{
    codec::Bytes,
    owner::{self as wire, Answer, procedure},
};
use std::{fs, sync::Arc};

/// Less than a lease, and more than half of one.
const STEP: Millis = Millis(LEASE.0 * 3 / 5);

/// A holder of the root that has made `lent/f`, and a plain client that has
/// been told to wait for it.
struct Held {
    fixture: Fixture,
    holder: Client,
    rival: Client,
    grant: wire::GrantId,
    seq: u64,
}

impl Held {
    fn new() -> Result<Self> {
        let fixture = Fixture::new()?;
        let calls = Arc::new(Calls::default());
        let mut holder = owner(&fixture, &calls)?;
        let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
        let rival = fixture.client(2, b"rival")?;
        let mut held = Self {
            fixture,
            holder,
            rival,
            grant,
            seq: 0,
        };
        let lent = held.fixture.lent_handle()?;
        let create = wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(b"f"),
            id: wire::Made(1),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        assert!(held.apply(1, create)?);
        held.seq = 1;
        assert_eq!(held.ask()?, DELAY);
        Ok(held)
    }

    /// The rival's GETATTR in the lent folder.
    fn ask(&mut self) -> Result<crate::xdr::Status> {
        self.fixture.look_into_lent(&mut self.rival)
    }

    fn pass(&self, time: Millis) -> Result<()> {
        let owners = self.fixture.export.owners.as_deref().ok_or(ACCESS)?;
        owners.pass_for_test(time);
        Ok(())
    }

    /// Whether the change at `seq` was taken.
    fn apply(&mut self, seq: u64, change: wire::Change<'_>) -> Result<bool> {
        let args = wire::ApplyArgs {
            session: wire::SessionId(self.holder.session),
            grant: self.grant,
            at: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
            time: glidenfs_wire::attr::Time::default(),
            change,
            redo: wire::Redo::Run {},
        };
        let mut results = Output::default();
        let answer: Answer<wire::Apply> = self.fixture.call(
            &mut self.holder,
            procedure::APPLY,
            &encoded(&args)?,
            &mut results,
        )?;
        Ok(matches!(answer, Answer::Done(wire::Apply::Taken(taken)) if taken.upto.seq.0 >= seq))
    }

    /// One more byte of `f`, at the next position.
    fn write_on(&mut self) -> Result<bool> {
        let seq = self.seq + 1;
        let taken = self.apply(seq, byte(seq - 2))?;
        if taken {
            self.seq = seq;
        }
        Ok(taken)
    }

    /// Whether RENEW says the grant is gone.
    fn renew(&mut self) -> Result<bool> {
        let args = wire::RenewArgs {
            session: wire::SessionId(self.holder.session),
            grants: wire::List::new(vec![self.grant]).ok_or(ACCESS)?,
        };
        let mut results = Output::default();
        let answer: Answer<wire::Renewed> = self.fixture.call(
            &mut self.holder,
            procedure::RENEW,
            &encoded(&args)?,
            &mut results,
        )?;
        Ok(matches!(answer, Answer::Done(renewed) if !renewed.stale.is_empty()))
    }

    /// What a holder that is only alive sends: RENEW, and its last change
    /// again.
    fn repeat(&mut self) -> Result<()> {
        assert!(!self.renew()?, "not overdue yet");
        if self.seq > 1 {
            self.apply(self.seq, byte(self.seq - 2))?;
        }
        Ok(())
    }

    /// The rival, asking now, finds the owner overdue: the holder is told so at
    /// once and has nothing taken from it, and the rival waits out the lease
    /// the holder may still trust. Then it is served, and what was taken is
    /// there.
    fn cut(&mut self) -> Result<()> {
        assert_eq!(self.ask()?, DELAY);
        assert!(self.renew()?, "an overdue owner is not renewed");
        assert!(!self.write_on()?, "nor is it progress");
        // Its names may still be in use: nothing goes before the lease does.
        let release = self.fixture.release(&mut self.holder, self.grant);
        assert_eq!(release, Err(DELAY));
        self.pass(STEP)?;
        assert_eq!(self.ask()?, DELAY, "its lease is not over");
        self.pass(STEP)?;
        // The first ask may only write out what was taken.
        let _ = self.ask()?;
        assert_eq!(self.ask()?, OK, "whoever waits goes on");
        assert!(!self.write_on()?, "the owner is over");
        let written = usize::try_from(self.seq - 1).map_err(|_| ACCESS)?;
        assert_eq!(
            fs::read(self.fixture.root.join("lent/f"))?,
            vec![b'x'; written]
        );
        Ok(())
    }
}

fn byte(offset: u64) -> wire::Change<'static> {
    wire::Change::Write {
        file: wire::Object::Created { id: wire::Made(1) },
        offset,
        data: Bytes(b"x"),
    }
}

/// A holder that renews and repeats itself and gets nowhere is ended after a
/// lease of somebody waiting.
#[test]
fn a_holder_that_never_gives_back_does_not_block_for_ever() -> Result<()> {
    let mut held = Held::new()?;
    assert!(held.write_on()?);
    assert_eq!(held.ask()?, DELAY);
    held.pass(STEP)?;
    held.repeat()?;
    assert_eq!(held.ask()?, DELAY);
    held.pass(STEP)?;
    held.cut()
}

/// A slow holder that moves on is kept beyond a lease, and gives back in its
/// own time.
#[test]
fn a_slow_holder_that_moves_on_is_kept() -> Result<()> {
    let mut held = Held::new()?;
    for _ in 0..5 {
        held.pass(STEP)?;
        assert!(held.write_on()?);
        assert_eq!(held.ask()?, DELAY);
    }
    assert_eq!(held.fixture.release(&mut held.holder, held.grant)?, 1);
    assert_eq!(held.ask()?, OK);
    assert_eq!(fs::read(held.fixture.root.join("lent/f"))?, vec![b'x'; 5]);
    Ok(())
}

/// A holder that trickles one change at a time is ended after five leases.
#[test]
fn a_trickling_holder_is_cut() -> Result<()> {
    let mut held = Held::new()?;
    // Five leases are 8 1/3 steps.
    for _ in 0..8 {
        held.pass(STEP)?;
        assert!(held.write_on()?);
        assert_eq!(held.ask()?, DELAY);
    }
    held.pass(STEP)?;
    held.cut()
}

/// A page of ADOPT that hands over something new is progress; the same page
/// again is not.
#[test]
fn a_new_page_of_adopt_is_progress_and_a_repeated_one_is_not() -> Result<()> {
    let mut held = Held::new()?;
    let mut files = Vec::new();
    for n in 0..3_u64 {
        fs::write(held.fixture.root.join(format!("lent/{n}")), b"")?;
        files.push((n + 1, held.fixture.handle_of(&format!("lent/{n}"))?));
    }
    for (open, file) in &files {
        held.pass(STEP)?;
        let page = [(*open, file.as_slice())];
        let answer = held
            .fixture
            .adopt(&mut held.holder, held.grant, &page, &[])?;
        assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
        assert_eq!(held.ask()?, DELAY);
    }
    let (open, file) = files.first().ok_or(ACCESS)?;
    held.pass(STEP)?;
    let page = [(*open, file.as_slice())];
    held.fixture
        .adopt(&mut held.holder, held.grant, &page, &[])?;
    assert_eq!(held.ask()?, DELAY);
    held.pass(STEP)?;
    held.cut()
}

/// An answered FIND is progress: a holder looking up what its log made after a
/// restart is not cut while it does, and is once it stops.
#[test]
fn an_answered_find_is_progress() -> Result<()> {
    let mut held = Held::new()?;
    let find = encoded(&wire::FindArgs {
        session: wire::SessionId(held.holder.session),
        items: wire::List::default(),
    })?;
    for _ in 0..3 {
        held.pass(STEP)?;
        let mut results = Output::default();
        let answer: Answer<wire::Found> =
            held.fixture
                .call(&mut held.holder, procedure::FIND, &find, &mut results)?;
        assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
        assert_eq!(held.ask()?, DELAY);
        assert!(!held.renew()?, "it moved");
    }
    held.pass(STEP)?;
    assert_eq!(held.ask()?, DELAY);
    held.pass(STEP)?;
    held.cut()
}
