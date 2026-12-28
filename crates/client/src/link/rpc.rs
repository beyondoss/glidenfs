//! ONC RPC records of the ownership program (RFC 5531 §9, §11): the holder's
//! calls and their replies, and the server's calls on the same connection.
use super::Cred;
use glidenfs_wire::{
    codec::Xdr,
    owner::{PROGRAM, VERSION},
    xdr::{Coded, Input, Malformed, Output},
};
use std::io::{self, IoSlice, Read, Write};

/// The record mark's last-fragment bit (RFC 5531 §11).
const LAST: u32 = 1 << 31;
/// The largest record taken: a page of META and what surrounds it.
const MAX_RECORD: usize = (1 << 20) + (1 << 16);
/// msg_type CALL and REPLY.
const CALL: u32 = 0;
const REPLY: u32 = 1;
/// auth_flavor AUTH_SYS.
const AUTH_SYS: u32 = 1;
/// The supplementary groups AUTH_SYS carries.
const GROUPS: usize = 16;

/// A record that came in.
pub(super) enum Message<'a> {
    /// The reply to call `xid`: its results, or none if it was not accepted.
    Reply { xid: u32, results: Option<&'a [u8]> },
    /// A call of the server's.
    Call {
        xid: u32,
        procedure: u32,
        args: &'a [u8],
    },
}

/// One call as a whole record, its mark included.
pub(super) fn call<'a>(
    xid: u32,
    cred: &Cred,
    procedure: u32,
    args: &impl Xdr<'a>,
) -> Coded<Vec<u8>> {
    let mut auth = Output::default();
    auth.word(0);
    auth.opaque(b"glidenfs")?;
    auth.words(&[cred.uid, cred.gid]);
    let groups = cred.groups.get(..GROUPS).unwrap_or(&cred.groups);
    auth.word(u32::try_from(groups.len()).map_err(|_| Malformed)?);
    auth.words(groups);
    let mut out = Output::default();
    out.words(&[0, xid, CALL, 2, PROGRAM, VERSION, procedure, AUTH_SYS]);
    out.opaque(&auth.0)?;
    out.words(&[0, 0]);
    args.encode(&mut out)?;
    mark(out)
}

/// The holder's answer to a call of the server's: accepted, with no results.
pub(super) fn answer(xid: u32) -> Coded<Vec<u8>> {
    let mut out = Output::default();
    // Accepted, AUTH_NONE verifier, SUCCESS.
    out.words(&[0, xid, REPLY, 0, 0, 0, 0]);
    mark(out)
}

fn mark(mut out: Output) -> Coded<Vec<u8>> {
    let length = u32::try_from(out.0.len() - 4).map_err(|_| Malformed)?;
    out.patch(0, LAST | length)?;
    Ok(out.0)
}

/// Write `records`, in their order, in as few writes as the connection takes:
/// one where there is room for all. `current` is asked before each write; once
/// it is false nothing more leaves.
pub(super) fn write(
    to: &mut dyn Write,
    records: &[Vec<u8>],
    mut current: impl FnMut() -> bool,
) -> io::Result<()> {
    let mut slices: Vec<IoSlice<'_>> = records.iter().map(|r| IoSlice::new(r)).collect();
    let mut left = slices.as_mut_slice();
    while !left.is_empty() {
        if !current() {
            return Err(io::Error::other("restored with records unsent"));
        }
        match to.write_vectored(left) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => IoSlice::advance_slices(&mut left, n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read one record, without its marks.
pub(super) fn read(from: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut record = Vec::new();
    loop {
        let mut mark = [0; 4];
        from.read_exact(&mut mark)?;
        let mark = u32::from_be_bytes(mark);
        let length = usize::try_from(mark & !LAST).map_err(io::Error::other)?;
        if length > MAX_RECORD - record.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a record too long",
            ));
        }
        let start = record.len();
        record.resize(start + length, 0);
        let room = record.get_mut(start..).unwrap_or_default();
        from.read_exact(room)?;
        if mark & LAST != 0 {
            return Ok(record);
        }
    }
}

/// What `record` is.
pub(super) fn parse(record: &[u8]) -> Coded<Message<'_>> {
    let mut x = Input(record);
    let xid = x.word()?;
    match x.word()? {
        CALL => {
            // RPC version, program, version, procedure, credential, verifier.
            let [rpc, program, version] = [x.word()?, x.word()?, x.word()?];
            if (rpc, program, version) != (2, PROGRAM, VERSION) {
                return Err(Malformed);
            }
            let procedure = x.word()?;
            for _ in 0..2 {
                x.word()?;
                x.opaque(400)?;
            }
            Ok(Message::Call {
                xid,
                procedure,
                args: x.0,
            })
        }
        REPLY => {
            // MSG_ACCEPTED, then a verifier and SUCCESS.
            if x.word()? != 0 {
                return Ok(Message::Reply { xid, results: None });
            }
            x.word()?;
            x.opaque(400)?;
            let results = (x.word()? == 0).then_some(x.0);
            Ok(Message::Reply { xid, results })
        }
        _ => Err(Malformed),
    }
}
