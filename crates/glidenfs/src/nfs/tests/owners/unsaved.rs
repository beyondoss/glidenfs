//! A table of owners that cannot be saved: the change that asked for the save
//! did not run, and runs when it is sent again.
use super::{Calls, Client, Fixture, OWNER, encoded, owner};
use crate::xdr::Output;
use crate::{status::ACCESS, xdr::Result};
use glidenfs_wire::{
    codec::Bytes,
    owner::{self as wire, Answer, procedure},
};
use std::{fs, sync::Arc};

/// The save fails with a directory where the new table is written. A new boot's
/// HELLO has left a save pending, so the change's own step has to save it.
#[test]
fn a_change_whose_save_failed_runs_when_sent_again() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let blocker = fixture.root.with_extension("private").join("ownership.new");
    // A save by exchange leaves the older table there.
    if blocker.try_exists()? {
        fs::remove_file(&blocker)?;
    }
    fs::create_dir(&blocker)?;
    // Its new boot is noted and not saved.
    let greeted = fixture.hello(&mut holder, OWNER, 2);
    assert!(!matches!(greeted, Ok(Answer::Done(_))), "{greeted:?}");
    let create = wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(2),
            seq: wire::Seq(1),
        },
        time: glidenfs_wire::attr::Time::default(),
        change: wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(b"f"),
            id: wire::Made(1),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        },
        redo: wire::Redo::Run {},
    };
    let apply = |holder: &mut Client| {
        let mut results = Output::default();
        let answer: Result<Answer<wire::Apply>> =
            fixture.call(holder, procedure::APPLY, &encoded(&create)?, &mut results);
        Ok::<_, crate::xdr::Status>(matches!(answer, Ok(Answer::Done(_))))
    };
    let made = fixture.root.join("lent").join("f");
    assert!(!apply(&mut holder)?, "a change ran with its table unsaved");
    assert!(!made.try_exists()?);
    fs::remove_dir(&blocker)?;
    assert!(apply(&mut holder)?);
    assert!(made.try_exists()?, "the change sent again did not run");
    Ok(())
}
