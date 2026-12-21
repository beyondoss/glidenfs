//! WRITE, READ and SETATTR(size) on files this case creates in a scratch directory inside the export and
//! removes again, so the fixture the paired run compares before and after is unchanged (verify/EVIDENCE.md).
//! The first client writes real bytes and reads them back, takes share reservations, and closes; a second
//! client and a replacement incarnation of the first show what other clients may not do. Every file is
//! created with mode 0600: nfsd would otherwise create it with mode 0.
use super::*;
use crate::wire::commit_rows::{OP_LOOKUP, handle_after, lookup};
use crate::wire::evidence::{
    Granted, READ_REPLY_FIXED, compound_results, create_session, data_fitting, exchange_id,
    exchange_id_as,
};
use crate::wire::locking_rows::open_result;

const OP_CREATE: u32 = 6;
const OP_REMOVE: u32 = 28;
const NF4DIR: u32 = 2;
/// The mode attribute is bit 33: bit 1 of the second bitmap word, four bytes of value (§5.8.2.14).
const MODE_WORD: u32 = 0b10;
const MODE_BYTES: u32 = 4;
const MODE_RWX_OWNER: u32 = 0o700;
const MODE_RW_OWNER: u32 = 0o600;
const ACCESS_WRITE: u32 = 2;
const ACCESS_BOTH: u32 = 3;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;
const SCRATCH: &str = "scratch";
/// Salts that make the second client and the replacement incarnation differ from the first.
const SECOND_CLIENT_SALT: u64 = 0xb0b;
const REPLACEMENT_SALT: u64 = 0xc0de;
/// The large WRITE of W-01 carries this fraction of what a request may hold (RFC 8881 §18.36.3
/// `ca_maxrequestsize`); W-24 fills the request. Both are sized from the CREATE_SESSION grant.
const LARGE_WRITE_DIVISOR: usize = 4;
/// Where the large WRITEs and the large READ start in the scratch file.
const LARGE_OFFSET: u64 = 8192;
const HEAD: &[u8; 16] = b"0123456789abcdef";
/// `size` (bit 4) alone, so the reply's attribute bytes are one 8-byte size (§5.8.1.5).
const SIZE_ONLY: [u32; 2] = [1, 1 << 4];

pub(in crate::wire) fn create_dir(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, NF4DIR]);
    call.opaque(name.as_bytes())?;
    call.words(&[2, 0, MODE_WORD, MODE_BYTES, MODE_RWX_OWNER]);
    Ok(call)
}

pub(in crate::wire) fn remove(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_REMOVE]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

/// OPEN with UNCHECKED4 creation, mode 0600, by the open-owner `owner`.
fn open_create(client: u64, name: &str, access: u32, deny: u32) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, access, deny]);
    call.quad(client);
    call.opaque(name.as_bytes())?;
    call.words(&[1, 0, 2, 0, MODE_WORD, MODE_BYTES, MODE_RW_OWNER, 0]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

/// OPEN of an existing file by name, without creation.
fn open_existing(client: u64, name: &str, access: u32) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, access, DENY_NONE]);
    call.quad(client);
    call.opaque(name.as_bytes())?;
    call.words(&[0, 0]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

fn getattr_size() -> Call {
    let mut call = ops(&[OP_GETATTR]);
    call.words(&SIZE_ONLY);
    call
}

/// The client that runs the case, with the operations it sends.
struct First<'a, 'r> {
    rec: &'a mut Recorder<'r>,
    next: &'a mut dyn FnMut(bool) -> Call,
}

impl First<'_, '_> {
    /// SEQUENCE, then `tail`; returns the reply bytes.
    fn send(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        count: u32,
        tail: &Call,
    ) -> Result<Vec<u8>> {
        let call = then((self.next)(false), tail);
        Ok(self.rec.call(step, rows, count, &call)?.reply)
    }

    /// SEQUENCE, PUTFH `file`, then `op`.
    fn on(
        &mut self,
        file: &[u8],
        step: &'static str,
        rows: Rows<'_>,
        op: &Call,
    ) -> Result<Vec<u8>> {
        self.send(step, rows, 3, &then(putfh(file)?, op))
    }

    /// OPEN-with-creation of `name` in `scratch`; returns the open stateid and the file's handle.
    fn create(
        &mut self,
        scratch: &[u8],
        client: u64,
        name: &str,
        (access, deny): (u32, u32),
    ) -> Result<([u8; 16], Vec<u8>)> {
        let tail = then(
            putfh(scratch)?,
            &then(open_create(client, name, access, deny)?, &getfh()),
        );
        open_result(&self.send("sc-open", &[], 4, &tail)?)
    }
}

/// A second client of the same server: its client id, its session and the next slot-0 sequence id.
struct Second {
    id: u64,
    session: Id,
    seq: u32,
}

impl Second {
    fn join(rec: &mut Recorder<'_>, exchange: &Call) -> Result<Self> {
        let sent = rec.call("sc-exchange-id", &[], 1, exchange)?;
        let mut res = compound_results(&sent.reply)?;
        res.op(42)?;
        let (id, first) = (res.quad()?, res.word()?);
        let sent = rec.call("sc-create-session", &[], 1, &create_session(id, first))?;
        let mut res = compound_results(&sent.reply)?;
        res.op(43)?;
        Ok(Self {
            id,
            session: res.fixed()?,
            seq: 0,
        })
    }

    fn send(
        &mut self,
        rec: &mut Recorder<'_>,
        step: &'static str,
        rows: Rows<'_>,
        count: u32,
        tail: &Call,
    ) -> Result<()> {
        self.seq += 1;
        let call = then(sequence(&self.session, self.seq, 0, false), tail);
        rec.call(step, rows, count, &call).map(|_| ())
    }
}

pub(super) fn run(
    rec: &mut Recorder<'_>,
    next: &mut dyn FnMut(bool) -> Call,
    (client, directory, nonce): (u64, &[u8], u64),
    sizes: Granted,
) -> Result<()> {
    let mut a = First { rec, next };
    a.send(
        "sc-mkdir",
        &[],
        3,
        &then(putfh(directory)?, &create_dir(SCRATCH)?),
    )?;
    let reply = a.send(
        "sc-lookup",
        &[],
        4,
        &then(putfh(directory)?, &then(lookup(SCRATCH)?, &getfh())),
    )?;
    let scratch = handle_after(&reply, &[22, OP_LOOKUP])?;

    // Bytes written under an open stateid are read back under it, and an overwrite replaces them (§18.32.3).
    let (open, file) = a.create(&scratch, client, "w", (ACCESS_BOTH, DENY_NONE))?;
    a.on(
        &file,
        "sc-write-open",
        &[W_10],
        &write(&open, 0, UNSTABLE4, HEAD)?,
    )?;
    a.on(&file, "sc-read-open", &[W_10], &read(&open, 0, 16))?;
    a.on(
        &file,
        "sc-overwrite",
        &[W_10],
        &write(&open, 8, UNSTABLE4, b"XY")?,
    )?;
    a.on(&file, "sc-read-overwritten", &[W_10], &read(&open, 0, 16))?;

    // A WRITE past the end extends the file and changes the change and time_modify attributes (§18.32.4).
    a.on(&file, "sc-attr-before-extend", &[W_30], &getattr())?;
    a.on(
        &file,
        "sc-write-extend",
        &[W_30],
        &write(&open, 4096, UNSTABLE4, &[b'E'; 16])?,
    )?;
    a.on(&file, "sc-size-after-extend", &[W_30], &getattr_size())?;
    a.on(&file, "sc-attr-after-extend", &[W_30], &getattr())?;

    // The server may write fewer bytes (§18.32.3); a READ may return fewer (§18.22.3). Every size comes from
    // what CREATE_SESSION granted (§18.36.3): a request that fills ca_maxrequestsize is accepted (W-24), and
    // the READ asks for the most a reply of ca_maxresponsesize can carry.
    let probe = then(
        then(sequence(&[0; 16], 0, 0, false), &putfh(&file)?),
        &write(&open, LARGE_OFFSET, UNSTABLE4, &[])?,
    );
    let fit = data_fitting(sizes.max_request, &probe)?;
    let large = vec![b'z'; (fit / LARGE_WRITE_DIVISOR) & !3];
    let data = vec![b'z'; fit];
    a.on(
        &file,
        "sc-write-big",
        &[W_01],
        &write(&open, LARGE_OFFSET, UNSTABLE4, &large)?,
    )?;
    a.on(
        &file,
        "sc-write-max",
        &[W_24],
        &write(&open, LARGE_OFFSET, UNSTABLE4, &data)?,
    )?;
    let count = sizes.max_response.saturating_sub(READ_REPLY_FIXED) & !3;
    a.on(
        &file,
        "sc-read-big",
        &[R_04],
        &read(&open, LARGE_OFFSET, count),
    )?;

    // SETATTR(size) discards the tail and changes change and time_modify (§18.30.4).
    a.on(&file, "sc-attr-before-shrink", &[S_04], &getattr())?;
    a.on(&file, "sc-shrink", &[S_04], &set_size(&open, 5))?;
    a.on(&file, "sc-attr-after-shrink", &[S_04], &getattr())?;
    a.on(&file, "sc-read-shrunk", &[S_04], &read(&open, 0, 100))?;

    // SETATTR(size) is refused on a directory (§18.30.3, error list of SETATTR).
    a.on(
        &scratch,
        "sc-setattr-dir",
        &[S_03],
        &set_size(&ANONYMOUS, 0),
    )?;

    // A closed stateid designates no state (§8.2.4, §15.1.5.2).
    let (closed, closed_file) = a.create(&scratch, client, "c", (ACCESS_BOTH, DENY_NONE))?;
    a.on(
        &closed_file,
        "sc-write-before-close",
        &[],
        &write(&closed, 0, UNSTABLE4, b"x")?,
    )?;
    a.on(&closed_file, "sc-close", &[], &close(&closed))?;
    a.on(
        &closed_file,
        "sc-write-closed",
        &[W_11],
        &write(&closed, 0, UNSTABLE4, b"x")?,
    )?;
    a.on(
        &closed_file,
        "sc-read-closed",
        &[W_11],
        &read(&closed, 0, 1),
    )?;

    // A share reservation refuses I/O under the special stateids too (§9.1.2, §15.1.8.4).
    let (deny_write, dw_file) = a.create(&scratch, client, "dw", (ACCESS_READ, DENY_WRITE))?;
    a.on(
        &dw_file,
        "sc-write-deny",
        &[W_12, W_29],
        &write(&ANONYMOUS, 0, UNSTABLE4, b"x")?,
    )?;
    a.on(
        &dw_file,
        "sc-write-ones-deny",
        &[W_13, W_29],
        &write(&BYPASS, 0, UNSTABLE4, b"x")?,
    )?;
    a.on(
        &dw_file,
        "sc-setattr-deny",
        &[S_05],
        &set_size(&ANONYMOUS, 1),
    )?;
    a.on(
        &dw_file,
        "sc-setattr-ones-deny",
        &[S_05],
        &set_size(&BYPASS, 1),
    )?;
    let (deny_read, dr_file) = a.create(&scratch, client, "dr", (ACCESS_READ, DENY_READ))?;
    a.on(&dr_file, "sc-read-deny", &[R_07], &read(&ANONYMOUS, 0, 1))?;
    a.on(&dr_file, "sc-read-ones-deny", &[R_08], &read(&BYPASS, 0, 1))?;

    // A READ on a write-only open is allowed or refused (§9.1.2).
    let (write_only, wo_file) = a.create(&scratch, client, "wo", (ACCESS_WRITE, DENY_NONE))?;
    a.on(
        &wo_file,
        "sc-read-write-only",
        &[R_10],
        &read(&write_only, 0, 1),
    )?;

    // A second client: no OPEN before its RECLAIM_COMPLETE, no reclaim, and no use of the first one's stateid.
    let mut b = Second::join(a.rec, &exchange_id(nonce ^ SECOND_CLIENT_SALT)?)?;
    let tail = then(putfh(&scratch)?, &open_existing(b.id, "w", ACCESS_READ)?);
    b.send(a.rec, "sc-open-before-reclaim-complete", &[G_09], 3, &tail)?;
    let tail = then(putfh(&file)?, &open_read(b.id, Claim::Previous)?);
    b.send(a.rec, "sc-reclaim-by-new-client", &[G_02, G_23], 3, &tail)?;
    b.send(
        a.rec,
        "sc-reclaim-complete",
        &[],
        2,
        &reclaim_complete(false),
    )?;
    let tail = then(putfh(&file)?, &read(&open, 0, 1));
    b.send(a.rec, "sc-read-foreign-stateid", &[R_14], 3, &tail)?;

    // Remove what the case made, so the export is as it was.
    for (name, held, handle) in [
        ("w", &open, &file),
        ("dw", &deny_write, &dw_file),
        ("dr", &deny_read, &dr_file),
        ("wo", &write_only, &wo_file),
    ] {
        a.on(handle, "sc-close-held", &[], &close(held))?;
        a.on(&scratch, "sc-remove-file", &[], &remove(name)?)?;
    }
    a.on(&scratch, "sc-remove-closed", &[], &remove("c")?)?;
    a.send(
        "sc-rmdir",
        &[],
        3,
        &then(putfh(directory)?, &remove(SCRATCH)?),
    )?;

    // A new incarnation of the first client must complete reclaim again (§18.51.3).
    let again = exchange_id_as(nonce, nonce ^ REPLACEMENT_SALT)?;
    let mut replacement = Second::join(a.rec, &again)?;
    replacement.send(
        a.rec,
        "sc-replacement-reclaim-complete",
        &[G_21],
        2,
        &reclaim_complete(false),
    )
}
