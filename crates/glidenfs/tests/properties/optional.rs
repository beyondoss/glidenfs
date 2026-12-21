//! Optional operations the server does not offer, over the wire.
use crate::check;
use crate::wire::{Client, Dec, Enc, nfs};

const GET_DIR_DELEGATION: u32 = 46;
const NOTSUPP: u32 = 10004;

/// RFC 8881 §18.39 (GET_DIR_DELEGATION) is optional, and §15.2 lists
/// NFS4ERR_NOTSUPP as "Operation not supported", the answer of a server that
/// offers no directory delegations. Every directory delegation request, with
/// or without a callback-path signal and with any notification set, is
/// NOTSUPP on a directory handle, and the reply ends there (§15.1: a COMPOUND
/// stops at its first failing operation), so the refusal is a status and not
/// a dropped connection. Since no delegation is granted, no notification (§18.39,
/// CB_NOTIFY) can follow. Closes NC-12 and NN-06.
#[test]
fn directory_delegations_are_not_supported() {
    check(|| {
        let mut c = Client::new(2)?;
        for signal in [0, 1] {
            for notifications in [&[0][..], &[1, 0b11_1111]] {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&c.dir);
                ops.word(GET_DIR_DELEGATION).word(signal);
                ops.words(notifications);
                // child and directory attribute delays (nfstime4 each),
                // then the two attribute bitmaps, both empty.
                ops.words(&[0, 0, 0, 0, 0, 0, 0, 0]);
                let reply = c.run(&ops, 2)?;
                let mut d = Dec(&reply.rest);
                d.ok(nfs::PUTFH)?;
                let got = d.op(GET_DIR_DELEGATION)?;
                if got != NOTSUPP {
                    return Err(format!(
                        "GET_DIR_DELEGATION signal {signal} {notifications:?} gave {got}"
                    ));
                }
                if !d.0.is_empty() {
                    return Err("bytes follow the refusal".to_string());
                }
            }
        }
        Ok::<(), String>(())
    });
}
