//! SEQUENCE as an export admits it: the transitions of one slot, and what the
//! slot keeps in the replay kernel's terms. The COMMIT evidence names both
//! tests (verify/duvet/evidence.py, REPLAY_CASES).
use super::*;
use crate::{
    core::{Admission, Running},
    export::Export,
    status::{DELAY, FALSE_RETRY, MISORDERED},
    testing,
    volume::Volume,
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
use glidenfs_kernels::session_replay as replay;
use std::sync::Arc;

/// An export of an empty directory with one confirmed client's session.
fn session(test: impl FnOnce(&Export, glidenfs_state::SessionId) -> Result<()>) -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-sequence-{:x}",
        u64::from_be_bytes(crate::random::random()?)
    ));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        let export = testing::export(Volume::new(&root)?)?;
        let mut args = Output::default();
        args.quad(1);
        args.opaque(b"sequence")?;
        args.words(&[0, 0, 0]);
        let mut reply = Output::default();
        export.exchange(&args.0, &mut reply)?;
        let mut args = Output::default();
        args.quad(Input(&reply.0).quad()?);
        args.words(&[1, 0]);
        for _ in 0..2 {
            args.words(&[0, 8192, 8192, 256, 16, 8, 0]);
        }
        args.words(&[0, 0]);
        let mut reply = Output::default();
        export.create_session(&args.0, &mut reply, &mut Bindings::default())?;
        let id = u128::from_be_bytes(Input(&reply.0).fixed()?);
        test(&export, glidenfs_state::SessionId(id))
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

/// SEQUENCE for `slot` and `serial` of a request of `bytes`, `ops` long.
fn admit(
    export: &Export,
    id: glidenfs_state::SessionId,
    (slot, serial, cache): (u32, u32, bool),
    (bytes, ops): (&[u8], u32),
) -> Admission {
    let identity = match export.core.identity(bytes) {
        Ok(identity) => identity,
        Err(status) => return Admission::Refused(status),
    };
    let arrival = glidenfs_state::Arrival {
        conn: Bindings::default().conn(),
        caller: caller(&test_principal(), None),
        identity,
        bytes: bytes.len(),
        ops,
        sequence: Some(glidenfs_state::Sequence {
            session: id,
            slot,
            serial,
            cache,
            highest_granted: u32::MAX,
            refuse_run: None,
        }),
    };
    export.core.admit(arrival, |_| None)
}

fn run(admission: Admission) -> Result<Running> {
    match admission {
        Admission::Run(running, _) => Ok(running),
        _ => Err(BAD_XDR),
    }
}

fn refusal(admission: Admission) -> Option<Status> {
    match admission {
        Admission::Refused(status) => Some(status),
        _ => None,
    }
}

// RFC 8881 §2.10.6.1: the slot's next sequence ID runs; the last one is a
// retry, answered DELAY while it runs (§2.10.6.2) and from the cache after,
// or FALSE_RETRY for another request (§2.10.6.1.3.1); anything else is
// SEQ_MISORDERED. The sequence ID wraps (§2.10.6.1).
#[test]
fn check_sequence_transitions() -> Result<()> {
    for last in [1, 2, 42, u32::MAX] {
        session(|export, id| {
            let request: (&[u8], u32) = (&[4], 1);
            let at = |serial| (0, serial, false);
            let first = if last == u32::MAX {
                let seeded = export
                    .core
                    .state_for_test(|s| s.seed_before_wrap_for_test(id));
                assert!(seeded);
                last
            } else {
                1
            };
            for serial in first..last {
                let running = run(admit(export, id, at(serial), request))?;
                export.core.complete(running, None);
            }
            let running = run(admit(export, id, at(last), request))?;
            assert_eq!(refusal(admit(export, id, at(last), request)), Some(DELAY));
            export.core.complete(running, None);
            assert!(matches!(
                admit(export, id, at(last), request),
                Admission::Uncached(_)
            ));
            assert_eq!(
                refusal(admit(export, id, at(last), (&[5], 1))),
                Some(FALSE_RETRY)
            );
            assert_eq!(
                refusal(admit(export, id, at(last.wrapping_add(2)), request)),
                Some(MISORDERED)
            );
            assert!(matches!(
                admit(export, id, at(last.wrapping_add(1)), request),
                Admission::Run(..)
            ));
            assert_eq!(
                refusal(admit(export, id, (1, 0, false), request)),
                Some(MISORDERED),
                "a new slot starts at 1"
            );
            Ok(())
        })?;
    }
    Ok(())
}

// What State keeps of a slot is what the replay kernel says: started while
// the request runs, finished with its reply replayable or not.
#[test]
fn check_slot_phase_matches_kernel() -> Result<()> {
    session(|export, id| {
        let cases = [(false, 1), (false, 2), (true, 1), (true, 2)];
        for (slot, (cache, count)) in (0..).zip(cases) {
            let phase = || {
                export
                    .core
                    .state_for_test(|s| s.slot_phase_for_test(id, slot))
            };
            let running = run(admit(export, id, (slot, 1, cache), (&[4], count)))?;
            assert_eq!(phase(), Some(replay::started(1)));
            let reply = replay::replayable(cache, count).then(|| Arc::from([0_u8; 4]));
            export.core.complete(running, reply);
            assert_eq!(phase(), Some(replay::finished(1, cache, count)));
        }
        Ok(())
    })
}
