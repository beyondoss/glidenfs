//! COMMIT status table and boundary cases for local batch decisions.
use glidenfs_kernels::commit::storage_error;

// Generated from RFC 8881 tables 12 and 14 and RFC 5662.
const ALLOWED: [u32; 19] = include!("../../../verify/fixtures/commit-errors.in");

#[test]
fn storage_failures_stay_within_commit_errors() {
    // All Linux errno values and NFSv4.1 status codes, plus a non-enum extreme.
    for code in (0..=u32::from(u16::MAX)).chain([u32::MAX]) {
        assert!(ALLOWED.contains(&storage_error(code, false)));
        assert_eq!(storage_error(code, true), 5);
    }
    for code in [5, 13, 21, 70, 10006, 10008, 10029, 10083] {
        assert_eq!(storage_error(code, false), code);
    }
    assert_eq!(storage_error(1, false), 13);
    assert_eq!(storage_error(0, false), 10006);
}

#[test]
fn observed_target_tracks_the_dirty_counter_and_flush_generation() {
    use glidenfs_kernels::commit::{Target, observe};
    for taken in [0, 1, u64::MAX - 1, u64::MAX] {
        let other = taken.wrapping_add(1);
        for (generations, clean) in [
            (None, Target::Empty),
            (Some((taken, taken)), Target::InFlight),
            (Some((other, other)), Target::InFlight),
            (Some((taken, other)), Target::Empty),
            (Some((other, taken)), Target::Empty),
        ] {
            assert_eq!(observe(true, taken, generations), Target::Waiting(taken));
            assert_eq!(observe(false, taken, generations), clean);
        }
    }
}

#[test]
fn only_an_observed_flush_may_cover_an_outstanding_commit() {
    use glidenfs_kernels::commit::{Batch, Target, select};
    for taken in [0, 1, u64::MAX - 1, u64::MAX] {
        for target in [Target::Empty, Target::Waiting(taken)] {
            assert_eq!(select(target, taken, false), Batch::Sync);
            assert_eq!(
                select(target, taken, true),
                Batch::Detach(taken.wrapping_add(1))
            );
        }
        for target in [Target::InFlight, Target::Waiting(taken.wrapping_sub(1))] {
            for dirty in [false, true] {
                assert_eq!(select(target, taken, dirty), Batch::Covered);
            }
        }
    }
}

#[test]
fn success_preserves_the_prefix_and_appends_one_opaque_verifier() {
    for verifier in [[0; 8], [0xff; 8], [0x80, 1, 0, 2, 0xfe, 3, 4, 5]] {
        for prefix in [b"".as_slice(), b"previous result", &[0; 128]] {
            let mut out = prefix.to_vec();
            glidenfs_kernels::commit::append_verifier(&mut out, &verifier);
            assert_eq!(out, [prefix, &verifier].concat());
        }
    }
}

#[test]
fn commit_finishes_on_each_error_without_an_error_payload() {
    use glidenfs_kernels::{opcode::OpCode, reply::finish_operation};

    for index in [0, 1, 6, u32::MAX - 1] {
        for status in ALLOWED {
            let mut out = b"prefix".to_vec();
            out.extend_from_slice(&5_u32.to_be_bytes());
            out.extend_from_slice(&status.to_be_bytes());
            let header = out.clone();
            out.extend_from_slice(b"leftover");
            assert_eq!(
                finish_operation(&mut out, header.len(), OpCode::Commit, index, Some(status)),
                Some((status, index + 1))
            );
            assert_eq!(out, header);
        }
    }
    let mut out = b"prefixverifier".to_vec();
    assert_eq!(finish_operation(&mut out, 6, OpCode::Commit, 2, None), None);
    assert_eq!(out, b"prefixverifier");
}

#[test]
fn result_cleanup_preserves_setattr_and_denied_lock_payloads() {
    use glidenfs_kernels::opcode::OpCode;
    for (opcode, status) in [
        (OpCode::Setattr, 5),
        (OpCode::Lock, 10010),
        (OpCode::Lockt, 10010),
    ] {
        let mut out = b"headerbody".to_vec();
        assert_eq!(
            glidenfs_kernels::reply::finish_operation(&mut out, 6, opcode, 3, Some(status)),
            Some((status, 4))
        );
        assert_eq!(out, b"headerbody");
    }
}

#[test]
fn rpc_fragment_length_counts_only_contents() {
    use glidenfs_kernels::session_replay::reserve_fragment;
    for last in [0, 1 << 31] {
        for bytes in [0_u32, 1, 3, 4, 8192] {
            let mut record = vec![7; 12];
            let before = record.clone();
            let total = record.len() + bytes as usize;
            assert!(!reserve_fragment(&mut record, last | bytes, total - 1));
            assert_eq!(record, before);
            assert!(reserve_fragment(&mut record, last | bytes, total));
            assert_eq!(record.len(), total);
            assert!(record.starts_with(&before));
        }
    }
}

#[test]
fn session_flags_never_grant_persistence_or_rdma() {
    use glidenfs_kernels::session_replay::grant_flags;

    // RFC 8881 §18.36.1. PERSIST=1, CONN_BACK_CHAN=2, CONN_RDMA=4.
    for (offer, expected) in (0..8).zip([0, 0, 2, 2, 0, 0, 2, 2]) {
        assert_eq!(grant_flags(offer), expected);
    }
}

#[test]
fn slot_keeps_request_and_only_the_requested_reply() {
    use glidenfs_kernels::session_replay::record_reply;
    for (cache, count, tail) in [
        (false, 1, b"".as_slice()),
        (false, 2, b"error"),
        (true, 2, b"error"),
        (true, 4, b"success"),
        (true, 5, b"success then error"),
    ] {
        let mut buffer = Vec::with_capacity(50);
        buffer.extend_from_slice(b"request");
        let replay = record_reply(&mut buffer, tail, cache, count);
        assert_eq!(replay, cache || count == 1);
        let expected = if cache { tail } else { b"" };
        assert_eq!(buffer, [b"request".as_slice(), expected].concat());
    }
}

#[test]
fn rpc_reply_capacity_excludes_only_the_record_marker() {
    use glidenfs_kernels::reply::capacity;

    for bound in [0, 1, 256, 512, 515, 69632, u32::MAX] {
        for framed in [0, 3, 4, 5, 84, 256, 260, 261, 516, usize::MAX] {
            for trailer in [0, 1, 4, 32, 256, usize::MAX] {
                let expected = (bound as usize)
                    .checked_sub(trailer)
                    .and_then(|limit| Some((limit, limit.checked_sub(framed.checked_sub(4)?)?)));
                assert_eq!(capacity(bound, framed, trailer), expected);
            }
        }
    }
}
