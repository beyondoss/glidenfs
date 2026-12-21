//! Rows of the pynfs RENAME, OPEN and current-stateid tests that change the tree (RFC 8881 §18.26.3,
//! §18.16, §18.32, §16.2.3.1.2). The case makes a scratch directory inside the fixture directory, works in it
//! and removes everything again, so the tree the paired run compares before and after is unchanged. Files
//! are created with mode 0600 and directories 0700: nfsd creates mode 0 otherwise.
use super::super::commit_rows::{getfh, handle_after, lookup, putfh};
use super::super::evidence::{Recorder, Rows, Sent, ops, then};
use super::super::io_recovery_rows::{ANONYMOUS, close, read, write};
use super::super::locking_rows::open_result;
use super::super::*;
mod extra;
use super::{
    CSID1, CSID3, CSID6, OPEN1, OPEN2, OPEN30, OPEN31, PUTFH1D, PUTFH1R, RNM1A, RNM1D, RNM1R,
    RNM2R, RNM3R, RNM4, RNM5, RNM6, RNM7, RNM10, RNM11, RNM12, RNM13, RNM14, RNM15, RNM16, RNM17,
    RNM18, RNM19, RNM20, Slot, directory_handle,
};

const OP_CREATE: u32 = 6;
const OP_OPEN: u32 = 18;
const OP_LINK: u32 = 11;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_SAVEFH: u32 = 32;
const OP_PUTROOTFH: u32 = 24;
const OP_PUTFH: u32 = 22;
const OP_LOOKUP: u32 = 15;
/// createtype4 NF4DIR and NF4LNK (RFC 8881 §18.4.1).
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
/// mode4 (attribute 33) is bit 1 of the second bitmap word.
const MODE_WORD: u32 = 0b10;
const MODE_DIRECTORY: u32 = 0o700;
const MODE_FILE: u32 = 0o600;
/// OPEN4_SHARE_ACCESS_BOTH, share_deny NONE, OPEN4_CREATE with UNCHECKED4 (RFC 8881 §18.16.1).
const SHARE_BOTH: u32 = 3;
const OPEN4_CREATE: u32 = 1;
const UNCHECKED4: u32 = 0;
const FILE_SYNC4: u32 = 2;
/// seqid 1, other 0: the stateid that stands for the current stateid (RFC 8881 §16.2.3.1.2).
const CURRENT: [u8; 16] = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const OWNER: &[u8] = b"r3-scratch";
const SCRATCH: &str = "r3sc";
const PAYLOAD: &[u8; 16] = b"0123456789abcdef";

fn name_op(opcode: u32, name: &[u8]) -> Result<Call> {
    let mut call = ops(&[opcode]);
    call.opaque(name)?;
    Ok(call)
}

fn rename_of(old: &[u8], new: &[u8]) -> Result<Call> {
    let mut call = ops(&[OP_RENAME]);
    call.opaque(old)?;
    call.opaque(new)?;
    Ok(call)
}

fn create_dir(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, NF4DIR]);
    call.opaque(name.as_bytes())?;
    call.words(&[2, 0, MODE_WORD, 4, MODE_DIRECTORY]);
    Ok(call)
}

fn create_link(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, NF4LNK]);
    call.opaque(b"target")?;
    call.opaque(name.as_bytes())?;
    call.words(&[0, 0]);
    Ok(call)
}

/// OPEN of `name` for creation with mode 0600.
fn open_create(client: u64, name: &str) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, SHARE_BOTH, 0]);
    call.quad(client);
    call.opaque(OWNER)?;
    call.words(&[OPEN4_CREATE, UNCHECKED4, 2, 0, MODE_WORD, 4, MODE_FILE, 0]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

/// What a step needs: the recorder, the slot, the client and the scratch directory's handle.
struct Tree<'r, 'a> {
    rec: &'r mut Recorder<'a>,
    slot: &'r mut Slot,
    client: u64,
    handle: Vec<u8>,
}

impl Tree<'_, '_> {
    /// One COMPOUND of `body`, `count` operations after SEQUENCE.
    fn go(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        (body, count): (&Call, u32),
    ) -> Result<Sent> {
        self.slot.call(self.rec, step, rows, (body, count))
    }

    fn in_scratch(&self) -> Result<Call> {
        putfh(&self.handle)
    }

    /// Create regular file `name` and close it again.
    fn make_file(
        &mut self,
        (open, shut): (&'static str, &'static str),
        rows: Rows<'_>,
        name: &str,
    ) -> Result<Vec<u8>> {
        let body = then(
            then(self.in_scratch()?, &open_create(self.client, name)?),
            &getfh(),
        );
        let sent = self.go(open, rows, (&body, 3))?;
        let (stateid, handle) = open_result(&sent.reply)?;
        let body = then(putfh(&handle)?, &close(&stateid));
        self.go(shut, &[], (&body, 2))?;
        Ok(handle)
    }

    /// Create directory `name`; the handle comes from a LOOKUP.
    fn make_dir(
        &mut self,
        (made, looked): (&'static str, &'static str),
        rows: Rows<'_>,
        name: &str,
    ) -> Result<Vec<u8>> {
        let body = then(self.in_scratch()?, &create_dir(name)?);
        self.go(made, &[], (&body, 2))?;
        self.handle_of(looked, rows, name)
    }

    fn handle_of(&mut self, step: &'static str, rows: Rows<'_>, name: &str) -> Result<Vec<u8>> {
        let body = then(then(self.in_scratch()?, &lookup(name)?), &getfh());
        let sent = self.go(step, rows, (&body, 3))?;
        handle_after(&sent.reply, &[OP_PUTFH, OP_LOOKUP])
    }

    /// SAVEFH of the scratch directory, then RENAME in it: the shape every pynfs RENAME test sends.
    fn rename(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        (old, new): (&[u8], &[u8]),
    ) -> Result<Sent> {
        let body = then(
            then(
                then(self.in_scratch()?, &ops(&[OP_SAVEFH])),
                &self.in_scratch()?,
            ),
            &then(rename_of(old, new)?, &getfh()),
        );
        self.go(step, rows, (&body, 5))
    }

    fn remove(&mut self, step: &'static str, name: &[u8]) -> Result<()> {
        let body = then(self.in_scratch()?, &name_op(OP_REMOVE, name)?);
        self.go(step, &[], (&body, 2)).map(|_| ())
    }
}

/// Everything the case does inside the scratch directory, and the removal of what is left.
pub(super) fn run(rec: &mut Recorder<'_>, slot: &mut Slot, client: u64) -> Result<()> {
    let body = then(directory_handle()?, &create_dir(SCRATCH)?);
    slot.step(rec, "r3-mkdir", &[], (&body, 4))?;
    let body = then(then(directory_handle()?, &lookup(SCRATCH)?), &getfh());
    let sent = slot.call(rec, "r3-lookup-dir", &[RNM1R, RNM1D, RNM1A], (&body, 5))?;
    let handle = handle_after(
        &sent.reply,
        &[OP_PUTROOTFH, OP_LOOKUP, OP_LOOKUP, OP_LOOKUP],
    )?;
    let mut t = Tree {
        rec,
        slot,
        client,
        handle,
    };

    // RFC 8881 §18.26.3: a target that exists and is compatible is replaced.
    t.make_file(("r3-open-f1", "r3-close-f1"), &[OPEN1, OPEN2], "f1")?;
    t.make_file(("r3-open-f2", "r3-close-f2"), &[], "f2")?;
    t.rename("r3-rename-file-file", &[RNM15], (b"f1", b"f2"))?;
    // A target that does not exist: the current filehandle stays the target directory.
    t.make_file(("r3-open-f3", "r3-close-f3"), &[], "f3")?;
    t.rename("r3-rename-valid-file", &[RNM1R], (b"f3", b"f3n"))?;
    t.rename("r3-rename-missing", &[RNM5], (b"nope", b"nope2"))?;
    // Self renames and renames onto a hard link of the same file do nothing.
    t.make_file(("r3-open-f4", "r3-close-f4"), &[], "f4")?;
    t.rename("r3-rename-self-file", &[RNM19], (b"f4", b"f4"))?;
    let f4 = t.handle_of("r3-lookup-f4", &[], "f4")?;
    let link = then(
        then(putfh(&f4)?, &ops(&[OP_SAVEFH])),
        &then(t.in_scratch()?, &name_op(OP_LINK, b"l4")?),
    );
    t.go("r3-link-f4", &[], (&link, 4))?;
    t.rename("r3-rename-onto-link", &[RNM20], (b"f4", b"l4"))?;
    let body = then(t.in_scratch()?, &create_link("lnk")?);
    t.go("r3-symlink", &[], (&body, 2))?;
    t.rename("r3-rename-symlink", &[RNM1A], (b"lnk", b"lnk2"))?;

    // Directories: renamed, replacing an empty directory, refused over a full one, over a file.
    t.make_dir(("r3-mkdir-d1", "r3-lookup-d1"), &[], "d1")?;
    t.rename("r3-rename-valid-dir", &[RNM1D], (b"d1", b"d1n"))?;
    t.make_dir(("r3-mkdir-d2", "r3-lookup-d2"), &[], "d2")?;
    t.make_dir(("r3-mkdir-d3", "r3-lookup-d3"), &[], "d3")?;
    t.rename("r3-rename-dir-dir", &[RNM13], (b"d2", b"d3"))?;
    t.rename("r3-rename-self-dir", &[RNM18], (b"d3", b"d3"))?;
    t.make_dir(("r3-mkdir-d4", "r3-lookup-d4"), &[], "d4")?;
    let d5 = t.make_dir(("r3-mkdir-d5", "r3-lookup-d5"), &[PUTFH1D], "d5")?;
    let body = then(putfh(&d5)?, &open_create(t.client, "child")?);
    let sent = t.go("r3-open-child", &[], (&then(body, &getfh()), 3))?;
    let (stateid, _) = open_result(&sent.reply)?;
    let body = then(putfh(&d5)?, &close(&stateid));
    t.go("r3-close-child", &[], (&body, 2))?;
    t.rename("r3-rename-dir-full-dir", &[RNM16], (b"d4", b"d5"))?;
    t.make_file(("r3-open-f5", "r3-close-f5"), &[], "f5")?;
    t.rename("r3-rename-file-full-dir", &[RNM17], (b"f5", b"d5"))?;
    t.make_dir(("r3-mkdir-d6", "r3-lookup-d6"), &[], "d6")?;
    t.rename("r3-rename-file-dir", &[RNM14], (b"f5", b"d6"))?;
    t.rename("r3-rename-dir-file", &[RNM12], (b"d6", b"f5"))?;

    // Names a server must refuse (§18.26.3, §15.1.7): empty, "." and "..". Invalid UTF-8 is a documented departure (audit NL-04, D-1).
    t.rename("r3-rename-empty-old", &[RNM6], (b"", b"x"))?;
    t.rename("r3-rename-empty-new", &[RNM7], (b"f5", b""))?;
    t.rename("r3-rename-dot-old", &[RNM10], (b".", b"x"))?;
    t.rename("r3-rename-dotdot-old", &[RNM10], (b"..", b"x"))?;
    t.rename("r3-rename-dot-new", &[RNM11], (b"f5", b"."))?;
    t.rename("r3-rename-dotdot-new", &[RNM11], (b"f5", b".."))?;
    // Saved or current filehandle that is not a directory (§15.1.2.6), and no saved filehandle (§15.1.2.? NOFILEHANDLE).
    let f5 = t.handle_of("r3-lookup-f5", &[PUTFH1R], "f5")?;
    // PUTFH then GETFH gives back the handle that was put (RFC 8881 §18.19.3).
    t.go(
        "r3-putfh-file",
        &[PUTFH1R],
        (&then(putfh(&f5)?, &getfh()), 2),
    )?;
    t.go(
        "r3-putfh-dir",
        &[PUTFH1D],
        (&then(putfh(&d5)?, &getfh()), 2),
    )?;
    let body = then(
        then(then(putfh(&f5)?, &ops(&[OP_SAVEFH])), &t.in_scratch()?),
        &rename_of(b"a", b"b")?,
    );
    t.go("r3-rename-saved-file", &[RNM2R], (&body, 4))?;
    let body = then(
        then(then(t.in_scratch()?, &ops(&[OP_SAVEFH])), &putfh(&f5)?),
        &rename_of(b"a", b"b")?,
    );
    t.go("r3-rename-current-file", &[RNM3R], (&body, 4))?;
    let body = then(t.in_scratch()?, &rename_of(b"a", b"b")?);
    t.go("r3-rename-no-saved", &[RNM4], (&body, 2))?;

    // OPEN and the stateids of WRITE: the open stateid, the current stateid, the anonymous stateid.
    let w1 = t.make_file(("r3-open-w1", "r3-close-w1"), &[], "w1")?;
    let sent = t.go(
        "r3-open-w1-again",
        &[],
        (
            &then(
                then(t.in_scratch()?, &open_create(t.client, "w1")?),
                &getfh(),
            ),
            3,
        ),
    )?;
    let (open, _) = open_result(&sent.reply)?;
    t.go(
        "r3-write-open",
        &[OPEN30],
        (
            &then(putfh(&w1)?, &write(&open, 0, FILE_SYNC4, PAYLOAD)?),
            2,
        ),
    )?;
    t.go(
        "r3-read-open",
        &[OPEN30],
        (&then(putfh(&w1)?, &read(&open, 0, 16)), 2),
    )?;
    t.go(
        "r3-close-w1-again",
        &[],
        (&then(putfh(&w1)?, &close(&open)), 2),
    )?;
    t.go(
        "r3-write-anon",
        &[OPEN31],
        (
            &then(putfh(&w1)?, &write(&ANONYMOUS, 0, FILE_SYNC4, PAYLOAD)?),
            2,
        ),
    )?;
    t.go(
        "r3-read-anon",
        &[OPEN31],
        (&then(putfh(&w1)?, &read(&ANONYMOUS, 0, 16)), 2),
    )?;
    let body = then(
        then(t.in_scratch()?, &open_create(t.client, "w2")?),
        &close(&CURRENT),
    );
    t.go("r3-open-close-current", &[CSID1], (&body, 3))?;
    let body = then(
        then(
            then(t.in_scratch()?, &open_create(t.client, "w3")?),
            &write(&CURRENT, 0, FILE_SYNC4, PAYLOAD)?,
        ),
        &close(&CURRENT),
    );
    t.go("r3-open-write-close-current", &[CSID3], (&body, 4))?;
    t.go(
        "r3-close-current-unset",
        &[CSID6],
        (&then(putfh(&w1)?, &close(&CURRENT)), 2),
    )?;

    extra::special_nodes(&mut t)?;
    extra::opens(&mut t)?;
    extra::current_stateid(&mut t)?;
    extra::stale_rename(&mut t)?;
    extra::replayed_renames(&mut t)?;
    extra::fixture_objects(&mut t)?;

    // Remove everything either peer may have left (each name, then the directory); a name that is gone
    // answers NOENT and nothing reads that status.
    let in_d5 = putfh(&d5)?;
    t.go(
        "r3-remove-child",
        &[],
        (&then(in_d5, &name_op(OP_REMOVE, b"child")?), 2),
    )?;
    for (step, name) in [
        ("r3-remove-f1", "f1"),
        ("r3-remove-f2", "f2"),
        ("r3-remove-f3", "f3"),
        ("r3-remove-f3n", "f3n"),
        ("r3-remove-f4", "f4"),
        ("r3-remove-l4", "l4"),
        ("r3-remove-lnk", "lnk"),
        ("r3-remove-lnk2", "lnk2"),
        ("r3-remove-d1", "d1"),
        ("r3-remove-d1n", "d1n"),
        ("r3-remove-d2", "d2"),
        ("r3-remove-d3", "d3"),
        ("r3-remove-d4", "d4"),
        ("r3-remove-d5", "d5"),
        ("r3-remove-d6", "d6"),
        ("r3-remove-f5", "f5"),
        ("r3-remove-w1", "w1"),
        ("r3-remove-w2", "w2"),
        ("r3-remove-w3", "w3"),
        ("r4-remove-p1", "p1"),
        ("r4-remove-p1n", "p1n"),
        ("r4-remove-k1", "k1"),
        ("r4-remove-k1n", "k1n"),
        ("r4-remove-b1", "b1"),
        ("r4-remove-c1", "c1"),
        ("r4-remove-x1", "x1"),
        ("r4-remove-o7", "o7"),
        ("r4-remove-o8", "o8"),
        ("r4-remove-c2", "c2"),
        ("r4-remove-c4", "c4"),
        ("r4-remove-c5", "c5"),
        ("r4-remove-c8", "c8"),
        ("r4-remove-c9", "c9"),
        ("r4-remove-c10", "c10"),
        ("r4-remove-s1", "s1"),
        ("r4-remove-s2", "s2"),
        ("r4-remove-q9bn", "q9bn"),
        ("r4-remove-q9dn", "q9dn"),
        ("r4-remove-q10", "q10"),
        ("r4-remove-q10n", "q10n"),
    ] {
        t.remove(step, name.as_bytes())?;
    }
    let body = then(
        directory_handle()?,
        &name_op(OP_REMOVE, SCRATCH.as_bytes())?,
    );
    t.slot.step(t.rec, "r3-rmdir", &[], (&body, 4))
}
