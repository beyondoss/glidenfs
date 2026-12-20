//! RFC-derived tests for the weak and wrong rows of `verify/audit/state.md`
//! (independence pass, 12-20). Every expectation is quoted from RFC 8881 in
//! the comment above its test; the server's behaviour was not consulted.
use super::state_gaps::{FH, at, code, fixture, op, open, open_args, plain, stateid_then};
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DENIED, INVAL, LOCKS_HELD, NO_GRACE, OLD_STATEID};
use std::collections::HashSet;

const WRITE_LT: u32 = 2;
const OP_CLOSE: u32 = 4;
const OP_LOCK: u32 = 12;
const OP_LOCKU: u32 = 14;
const OP_OPEN_DOWNGRADE: u32 = 21;
const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;

// LOCK with a new lock-owner on `[0, len)`, returning the lock stateid.
fn lock(files: &mut Files<'_>, open: StateId, owner: &[u8], len: u64) -> Result<StateId> {
    let mut a = Output::default();
    a.words(&[WRITE_LT, 0]);
    a.quad(0);
    a.quad(len);
    a.words(&[1, 0]);
    open.encode(&mut a);
    a.word(0);
    a.quad(0);
    a.opaque(owner)?;
    StateId::decode(&mut Input(&op(files, OP_LOCK, &a)?))
}

fn unlock(files: &mut Files<'_>, held: StateId, len: u64) -> Result<StateId> {
    let mut a = Output::default();
    a.words(&[WRITE_LT, 0]);
    held.encode(&mut a);
    a.quad(0);
    a.quad(len);
    StateId::decode(&mut Input(&op(files, OP_LOCKU, &a)?))
}

fn tested(files: &mut Files<'_>, id: StateId) -> Result<u32> {
    let out = op(files, OP_TEST_STATEID, &stateid_then(id, &[]).prefixed(1)?)?;
    // The reply is the count, then one status per stateid.
    let mut reply = Input(&out);
    reply.word()?;
    reply.word()
}

trait Prefixed {
    fn prefixed(self, count: u32) -> Result<Output>;
}
impl Prefixed for Output {
    fn prefixed(self, count: u32) -> Result<Output> {
        let mut a = Output::default();
        a.word(count);
        a.0.extend_from_slice(&self.0);
        Ok(a)
    }
}

// 18.18.3: "The bits in share_access SHOULD equal the union of the share_access
// bits ... specified for some subset of the OPENs in effect for the current
// open-owner on the current file." After OPEN(READ) and OPEN(WRITE) by one
// owner neither has been closed, so {OPEN(READ)} is a subset in effect and a
// downgrade to READ respects the constraint. "If the above constraints are
// not respected, the server SHOULD return the error NFS4ERR_INVAL": this
// request respects them, so INVAL is wrong, and the closing sentence ("it is
// not possible for the OPEN_DOWNGRADE request to be denied") leaves success.
// Share deny: the same holds for deny NONE (the union over a subset).
#[test]
fn st_d05_downgrade_to_a_subset_of_the_opens_in_effect_succeeds() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        plain(&mut files, b"o", 1, 0)?;
        let id = plain(&mut files, b"o", 2, 0)?;
        assert_eq!(
            code(op(
                &mut files,
                OP_OPEN_DOWNGRADE,
                &stateid_then(id, &[0, 1, 0])
            )),
            0
        );
        Ok(())
    })
}

// 18.18.3: a share_access that is no union of the access of any subset of
// the opens in effect "SHOULD" draw NFS4ERR_INVAL: after only OPEN(READ), a
// downgrade to BOTH or WRITE adds access the client never opened; likewise a
// share_deny no open specified (OPEN deny NONE, downgrade deny BOTH).
#[test]
fn st_d05_downgrade_cannot_add_access_or_deny_no_open_asked_for() -> Result<()> {
    for (access, deny) in [(2, 0), (3, 0), (1, 3), (1, 1), (1, 2)] {
        fixture(|volume, _| {
            let mut files = at(volume, 1, b"item")?;
            files.reclaimed()?;
            let id = plain(&mut files, b"o", 1, 0)?;
            let got = code(op(
                &mut files,
                OP_OPEN_DOWNGRADE,
                &stateid_then(id, &[0, access, deny]),
            ));
            assert_eq!(got, INVAL.0, "access {access} deny {deny}");
            Ok(())
        })?;
    }
    Ok(())
}

// 18.38.3: "The FREE_STATEID operation is used to free a stateid that no
// longer has any associated locks (including opens, byte-range locks,
// delegations, and layouts) ... If there are valid locks (of any kind)
// associated with the stateid in question, the error NFS4ERR_LOCKS_HELD will
// be returned, and the associated stateid will not be freed. ... Once a
// successful FREE_STATEID is done for a given stateid, any subsequent use of
// that stateid will result in an NFS4ERR_BAD_STATEID error." 8.2.4: a
// byte-range lock stateid "remains valid even if a LOCKU frees all remaining
// locks ... unless the client frees the stateids via the FREE_STATEID".
#[test]
fn st_f16_free_stateid_ok_only_once_no_locks_remain() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let open_id = plain(&mut files, b"o", 3, 0)?;
        let held = lock(&mut files, open_id, b"holder", 5)?;
        // A live lock: LOCKS_HELD, and the stateid is not freed.
        assert_eq!(
            code(op(&mut files, OP_FREE_STATEID, &stateid_then(held, &[]))),
            LOCKS_HELD.0
        );
        assert_eq!(tested(&mut files, held)?, 0);
        // An open is a lock "of any kind".
        assert_eq!(
            code(op(&mut files, OP_FREE_STATEID, &stateid_then(open_id, &[]))),
            LOCKS_HELD.0
        );
        // LOCKU of everything leaves the stateid valid ...
        let free = unlock(&mut files, held, 5)?;
        assert_eq!(tested(&mut files, free)?, 0);
        // ... until FREE_STATEID, which now succeeds with no result body ...
        assert!(op(&mut files, OP_FREE_STATEID, &stateid_then(free, &[]))?.is_empty());
        // ... after which every use is BAD_STATEID.
        assert_eq!(tested(&mut files, free)?, BAD_STATE.0);
        assert_eq!(
            code(op(&mut files, OP_FREE_STATEID, &stateid_then(free, &[]))),
            BAD_STATE.0
        );
        assert_eq!(code(unlock_attempt(&mut files, free)), BAD_STATE.0);
        // The open survives the free of its lock stateid.
        assert_eq!(
            code(op(
                &mut files,
                OP_CLOSE,
                &stateid_then(open_id, &[]).with_seqid()
            )),
            0
        );
        Ok(())
    })
}

fn unlock_attempt(files: &mut Files<'_>, id: StateId) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.words(&[WRITE_LT, 0]);
    id.encode(&mut a);
    a.quad(0);
    a.quad(5);
    op(files, OP_LOCKU, &a)
}

trait WithSeqid {
    fn with_seqid(self) -> Output;
}
impl WithSeqid for Output {
    // CLOSE4args is a seqid (ignored, 18.2.3) followed by the stateid.
    fn with_seqid(self) -> Output {
        let mut a = Output::default();
        a.word(0);
        a.0.extend_from_slice(&self.0);
        a
    }
}

// 8.2.4: "An 'other' value must never be reused for a different purpose
// (i.e., different filehandle, owner, or type of locks) within the context of
// a single client ID." Every OPEN by a distinct open-owner and every LOCK by a
// distinct lock-owner is a distinct purpose; each is freed again (CLOSE,
// LOCKU + FREE_STATEID) before the next, so a server that recycles freed
// values would repeat one. No two stateids ever issued may share an "other".
#[test]
fn st_f17_a_freed_other_is_never_issued_again_for_another_purpose() -> Result<()> {
    const ROUNDS: u32 = 1500;
    fixture(|volume, _| {
        let mut seen: HashSet<[u8; 12]> = HashSet::new();
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        for round in 0..ROUNDS {
            let owner = format!("owner-{round}");
            let open_id = plain(&mut files, owner.as_bytes(), 3, 0)?;
            assert!(
                seen.insert(open_id.other.0),
                "open other reused in round {round}"
            );
            let held = lock(&mut files, open_id, format!("lock-{round}").as_bytes(), 1)?;
            assert!(
                seen.insert(held.other.0),
                "lock other reused in round {round}"
            );
            let free = unlock(&mut files, held, 1)?;
            op(&mut files, OP_FREE_STATEID, &stateid_then(free, &[]))?;
            op(
                &mut files,
                OP_CLOSE,
                &stateid_then(open_id, &[]).with_seqid(),
            )?;
        }
        Ok(())
    })
}

// 18.2.3: "The server MAY free all outstanding locks on CLOSE, but some
// servers may not support the CLOSE of a file that still has byte-range locks
// held. The server MUST return failure if any locks would exist after the
// CLOSE." Both outcomes are legal; what is fixed is that a successful CLOSE
// leaves no lock behind (another client can lock the range) and a failed
// CLOSE leaves the lock in place (the other client is DENIED).
#[test]
fn st_c05_close_either_frees_the_locks_or_fails() -> Result<()> {
    fixture(|volume, _| {
        let mut a = at(volume, 1, b"item")?;
        a.reclaimed()?;
        let open_id = plain(&mut a, b"o", 3, 0)?;
        lock(&mut a, open_id, b"holder", 5)?;
        let closed = code(op(
            &mut a,
            OP_CLOSE,
            &stateid_then(open_id, &[]).with_seqid(),
        ));
        let mut b = at(volume, 2, b"item")?;
        b.reclaimed()?;
        let theirs = plain(&mut b, b"p", 3, 0)?;
        let mut lock_b = Output::default();
        lock_b.words(&[WRITE_LT, 0]);
        lock_b.quad(0);
        lock_b.quad(5);
        lock_b.words(&[1, 0]);
        theirs.encode(&mut lock_b);
        lock_b.word(0);
        lock_b.quad(0);
        lock_b.opaque(b"theirs")?;
        let other = code(op(&mut b, OP_LOCK, &lock_b));
        if closed == 0 {
            assert_eq!(other, 0, "CLOSE succeeded, so no lock may exist after it");
        } else {
            assert_eq!(
                other, DENIED.0,
                "CLOSE failed ({closed}): the lock must remain"
            );
        }
        Ok(())
    })
}

// 18.16.3: "If the server supports the new _WANT_ flags and the client sends
// one or more of the new flags, then in the event the server does not return a
// delegation, it MUST return a delegation type of OPEN_DELEGATE_NONE_EXT."
// ond_why: WND4_NOT_WANTED is "The client specified
// OPEN4_SHARE_ACCESS_WANT_NO_DELEG"; WND4_CANCELED is "The client specified
// OPEN4_SHARE_ACCESS_WANT_CANCEL". For a want of a delegation on a regular
// file with no conflicting open, no reason named by the RFC for "not wanted",
// "contention", "cancelled", "directory" or an upgrade or downgrade applies;
// which of WND4_RESOURCE, WND4_NOT_SUPP_FTYPE or (for WANT_WRITE)
// WND4_WRITE_DELEG_NOT_SUPP_FTYPE a server without delegations names is left
// to it, and only that set is asserted here (ST-O22: not resolved further).
#[test]
fn st_o22_a_declined_want_says_none_ext_with_a_reason_the_rfc_allows() -> Result<()> {
    const NONE_EXT: u32 = 3;
    const NOT_WANTED: u32 = 0;
    const RESOURCE: u32 = 2;
    const NOT_SUPP_FTYPE: u32 = 3;
    const WRITE_NOT_SUPP_FTYPE: u32 = 4;
    const CANCELED: u32 = 7;
    const WANT_READ: u32 = 0x100;
    const WANT_WRITE: u32 = 0x200;
    const WANT_ANY: u32 = 0x300;
    const WANT_NO: u32 = 0x400;
    const WANT_CANCEL: u32 = 0x500;
    fixture(|volume, _| {
        for (want, allowed) in [
            (WANT_READ, vec![RESOURCE, NOT_SUPP_FTYPE]),
            (
                WANT_WRITE,
                vec![RESOURCE, NOT_SUPP_FTYPE, WRITE_NOT_SUPP_FTYPE],
            ),
            (WANT_ANY, vec![RESOURCE, NOT_SUPP_FTYPE]),
            (WANT_NO, vec![NOT_WANTED]),
            (WANT_CANCEL, vec![CANCELED]),
        ] {
            let mut files = at(volume, 1, b"item")?;
            files.reclaimed()?;
            let reply = open(&mut files, &open_args(0, 1 | want, 0, 0, b"o", FH, b"")?)?;
            let mut x = Input(&reply);
            x.take(16)?; // stateid
            x.take(20)?; // change_info4
            x.word()?; // rflags
            let attrs = x.word()?; // attrset bitmap length
            x.take(4 * usize::try_from(attrs).map_err(|_| BAD_XDR)?)?;
            assert_eq!(x.word()?, NONE_EXT, "want {want:#x}");
            let why = x.word()?;
            assert!(allowed.contains(&why), "want {want:#x}: ond_why {why}");
        }
        Ok(())
    })
}

const OP_OPEN_PREVIOUS_TAIL: &[u32] = &[0, 1, 0]; // OPEN4_NOCREATE, CLAIM_PREVIOUS, no delegation

// 8.2.4 (validation order): wrong filehandle, then wrong client ID, then a
// type that is not valid for the context ("the server MUST return
// NFS4ERR_BAD_STATEID"), and only then "If the 'seqid' field is not zero and
// it is less than the current sequence value ..., return NFS4ERR_OLD_STATEID".
// Each fault below is combined with a stale seqid, so the answer is BAD_STATEID
// only if the earlier check ran first; the stale seqid alone is OLD_STATEID.
#[test]
fn st_s24_a_stale_seqid_loses_to_every_earlier_stateid_fault() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let stale_open = plain(&mut files, b"o", 3, 0)?;
        let current_open = StateId::decode(&mut Input(&op(
            &mut files,
            OP_OPEN_DOWNGRADE,
            &stateid_then(stale_open, &[0, 3, 0]),
        )?))?;
        assert!(
            current_open.seq > stale_open.seq,
            "a state change advances the seqid"
        );
        let close = |files: &mut Files<'_>, id: StateId| {
            code(op(files, OP_CLOSE, &stateid_then(id, &[]).with_seqid()))
        };
        // The stale seqid alone.
        assert_eq!(close(&mut files, stale_open), OLD_STATEID.0);
        // Another file's filehandle, stale seqid.
        let mut elsewhere = at(volume, 1, b"elsewhere")?;
        elsewhere.reclaimed()?;
        assert_eq!(close(&mut elsewhere, stale_open), BAD_STATE.0);
        // Another client's session, stale seqid.
        let mut stranger = at(volume, 2, b"item")?;
        stranger.reclaimed()?;
        assert_eq!(close(&mut stranger, stale_open), BAD_STATE.0);
        // A byte-range lock stateid is the wrong type for CLOSE, stale seqid.
        let first = lock(&mut files, current_open, b"holder", 4)?;
        let second = unlock(&mut files, first, 1)?;
        assert!(second.seq > first.seq);
        assert_eq!(close(&mut files, first), BAD_STATE.0);
        Ok(())
    })
}

// 18.48.3: TEST_STATEID returns "the status code that would be returned if
// that stateid were to be used in normal operation"; "The valid status values
// ... are NFS4ERR_OK, NFS4ERR_BAD_STATEID, NFS4ERR_OLD_STATEID,
// NFS4ERR_EXPIRED, NFS4ERR_ADMIN_REVOKED, and NFS4ERR_DELEG_REVOKED"; the
// last three are for revoked state (8.2.4) and nothing is revoked here.
// "Special stateids are always considered invalid (BAD_STATEID)." 8.2.4: a
// seqid of zero is not checked; above the current value is BAD_STATEID (only
// the value just above is tried: 8.2.2 wraps the seqid, so far-above values
// cannot be told from far-below ones).
#[test]
fn st_t10_test_stateid_answers_ok_old_or_bad_and_never_a_revocation() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let stale = plain(&mut files, b"o", 3, 0)?;
        let current = StateId::decode(&mut Input(&op(
            &mut files,
            OP_OPEN_DOWNGRADE,
            &stateid_then(stale, &[0, 3, 0]),
        )?))?;
        let with_seq = |id: StateId, seq: u32| StateId {
            seq,
            other: id.other,
        };
        let mut stranger = at(volume, 2, b"item")?;
        stranger.reclaimed()?;
        let cases = [
            (current, 0),
            (with_seq(current, 0), 0),
            (stale, OLD_STATEID.0),
            (with_seq(current, current.seq + 1), BAD_STATE.0),
            (
                StateId {
                    seq: 0,
                    other: Other([0; 12]),
                },
                BAD_STATE.0,
            ),
            (
                StateId {
                    seq: u32::MAX,
                    other: Other([0xff; 12]),
                },
                BAD_STATE.0,
            ),
            (
                StateId {
                    seq: 1,
                    other: Other([0x5a; 12]),
                },
                BAD_STATE.0,
            ),
        ];
        for (id, expected) in cases {
            assert_eq!(tested(&mut files, id)?, expected, "{id:?}");
        }
        // Another client's session never sees this client's stateid as valid.
        assert_eq!(tested(&mut stranger, current)?, BAD_STATE.0);
        Ok(())
    })
}

// 8.4.2.1 and 15.1.9.3 (NFS4ERR_NO_GRACE): "There is no active grace period
// applying to the file system object for which the request was made." A
// reclaim then gets exactly NFS4ERR_NO_GRACE: OPEN with CLAIM_PREVIOUS and a
// LOCK with reclaim set, from a client that has finished (or never needed)
// reclaiming, on a server that never restarted.
#[test]
fn g_07_a_reclaim_outside_a_grace_period_is_exactly_no_grace() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let args = open_args(0, 1, 0, 0, b"o", OP_OPEN_PREVIOUS_TAIL, b"")?;
        assert_eq!(code(open(&mut files, &args)), NO_GRACE.0);
        let id = plain(&mut files, b"o", 3, 0)?;
        let mut reclaim = Output::default();
        reclaim.words(&[WRITE_LT, 1]);
        reclaim.quad(0);
        reclaim.quad(5);
        reclaim.words(&[1, 0]);
        id.encode(&mut reclaim);
        reclaim.word(0);
        reclaim.quad(0);
        reclaim.opaque(b"holder")?;
        assert_eq!(code(op(&mut files, OP_LOCK, &reclaim)), NO_GRACE.0);
        Ok(())
    })
}

// open_owner4.owner is "opaque owner<NFS4_OPAQUE_LIMIT>"
// with NFS4_OPAQUE_LIMIT = 1024 (RFC 8881 section 3.1), and NFS4ERR_BADXDR (15.1.1.1) is
// returned when "the arguments for this operation do not match those
// specified in the XDR definition". An owner of exactly 1024 bytes matches,
// 1025 does not.
#[test]
fn st_o01_an_open_owner_over_the_opaque_limit_is_badxdr() -> Result<()> {
    const OPAQUE_LIMIT: usize = 1024;
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let fits = vec![b'a'; OPAQUE_LIMIT];
        assert_eq!(
            code(open(&mut files, &open_args(0, 1, 0, 0, &fits, FH, b"")?)),
            0
        );
        let over = vec![b'a'; OPAQUE_LIMIT + 1];
        assert_eq!(
            code(open(&mut files, &open_args(0, 1, 0, 0, &over, FH, b"")?)),
            BAD_XDR.0
        );
        Ok(())
    })
}

// OPEN4args tail for an OPEN4_CREATE (GUARDED, no attrs) of CLAIM_NULL.
const CREATE_NULL: &[u32] = &[1, 1, 0, 0, 0];
const OPEN_NOCREATE_NULL: &[u32] = &[0, 0];

// The rflags word of a successful OPEN reply: stateid, change_info4, rflags.
fn open_rflags(reply: &[u8]) -> Result<u32> {
    let mut x = Input(reply);
    StateId::decode(&mut x)?;
    x.take(20)?; // atomic, before, after
    x.word()
}

// 18.16.3: "OPEN4_RESULT_CONFIRM is deprecated and MUST NOT be returned by an
// NFSv4.1 server." The other defined result flags are LOCKTYPE_POSIX (0x4),
// PRESERVE_UNLINKED (0x8, "MAY return") and MAY_NOTIFY_LOCK (0x20, "a hint
// only"); the RFC leaves their setting to the server, so a conforming reply
// carries no bit outside those three and never CONFIRM, for a create and for
// an open of an existing file.
#[test]
fn st_o15_open_result_flags_are_only_the_defined_optional_ones() -> Result<()> {
    const ALLOWED: u32 = 0x4 | 0x8 | 0x20;
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"")?;
        files.reclaimed()?;
        for (tail, name) in [(CREATE_NULL, &b"made"[..]), (OPEN_NOCREATE_NULL, b"item")] {
            files.set(Handle::Real(volume.root.clone()));
            let out = open(&mut files, &open_args(0, 3, 0, 0, b"o", tail, name)?)?;
            let flags = open_rflags(&out)?;
            assert_eq!(flags & 0x2, 0, "CONFIRM returned: {flags:#x}");
            assert_eq!(flags & !ALLOWED, 0, "undefined result flag: {flags:#x}");
        }
        Ok(())
    })
}

// 18.16.3: "If the component is of zero length, NFS4ERR_INVAL will be
// returned." This holds for a plain open of an existing directory's
// component and for a create; nothing is opened or created by either.
#[test]
fn st_o17_a_zero_length_component_is_inval() -> Result<()> {
    fixture(|volume, path| {
        let mut files = at(volume, 1, b"")?;
        files.reclaimed()?;
        for tail in [OPEN_NOCREATE_NULL, CREATE_NULL] {
            files.set(Handle::Real(volume.root.clone()));
            let mut args = open_args(0, 3, 0, 0, b"o", tail, b"")?;
            args.opaque(b"")?; // the zero-length component open_args omits
            assert_eq!(code(open(&mut files, &args)), INVAL.0, "{tail:?}");
        }
        assert_eq!(std::fs::read_dir(path)?.count(), 5, "nothing was created");
        Ok(())
    })
}
