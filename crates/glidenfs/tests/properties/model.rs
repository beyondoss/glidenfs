//! Stateful sequences against a reference model of what two clients can see
//! (RFC 8881 §9 share reservations and byte-range locks, §18 operations).
//!
//! The model is the file system as the RFC describes it: each name maps to a
//! file, a file is its bytes, and every open and lock is a fact about which
//! client holds what. A history only takes steps whose outcome the RFC fixes:
//! a step that would land in a case the RFC leaves to the server (an access
//! the open does not allow, a write under another client's lock, a rename
//! over an open file) is skipped, not guessed.

use crate::generators::model::{CLIENTS, NAMES, Step};
use crate::generators::{self as g, Kind, Span};
use crate::locks::Model as Locks;
use crate::wire::{Client, Dec, Enc, How, Open, Res, StateId, fail, nfs};
use crate::{check, settings};
use hegel::TestCase;

/// The access bits of an open (RFC 8881 §18.16.1).
const READ: u32 = 1;
const WRITE: u32 = 2;
/// The size attribute (§5.8.1.5) is bit 4 of word 0.
const SIZE: u32 = 1 << 4;

struct Held {
    fh: Vec<u8>,
    id: StateId,
    access: u32,
    deny: u32,
    /// The client's lock stateid for this file, once a lock was granted.
    lock: Option<StateId>,
}

#[derive(Default)]
struct File {
    bytes: Vec<u8>,
    fh: Option<Vec<u8>>,
    locks: Locks,
    held: [Option<Held>; CLIENTS],
}

pub(crate) struct World {
    clients: Vec<Client>,
    names: [Option<usize>; NAMES],
    files: Vec<File>,
    verifier: Option<[u8; 8]>,
    fill: u8,
}

fn name(n: usize) -> Vec<u8> {
    format!("n{n}").into_bytes()
}

impl World {
    /// The two clients of a history, made by `make` (their index is the argument).
    pub(crate) fn new(make: impl Fn(usize) -> Res<Client>) -> Res<Self> {
        let mut first = make(0)?;
        let mut second = make(1)?;
        second.dir.clone_from(&first.dir);
        first.replay_every = 3;
        second.replay_every = 3;
        Ok(Self {
            clients: vec![first, second],
            names: [None; NAMES],
            files: Vec::new(),
            verifier: None,
            fill: 1,
        })
    }

    /// A client of this world, for what a probe sends on its listener.
    pub(crate) fn client(&mut self, client: usize) -> Res<&mut Client> {
        self.clients
            .get_mut(client)
            .ok_or_else(|| "no client".into())
    }

    /// A handle this world's clients know: its directory, or a file one of
    /// them has open (the first, when there is one).
    pub(crate) fn handle(&self, file: bool) -> Vec<u8> {
        let open = (0..self.files.len())
            .flat_map(|f| (0..CLIENTS).map(move |c| (f, c)))
            .find_map(|(f, c)| self.held(f, c).map(|h| h.fh.clone()));
        match (file, open) {
            (true, Some(fh)) => fh,
            _ => self
                .clients
                .first()
                .map(|c| c.dir.clone())
                .unwrap_or_default(),
        }
    }

    fn file(&self, name: usize) -> Option<usize> {
        self.names.get(name).copied().flatten()
    }

    fn held(&self, file: usize, client: usize) -> Option<&Held> {
        self.files.get(file)?.held.get(client)?.as_ref()
    }

    fn held_mut(&mut self, file: usize, client: usize) -> Res<&mut Held> {
        self.files
            .get_mut(file)
            .and_then(|f| f.held.get_mut(client))
            .and_then(Option::as_mut)
            .ok_or_else(|| "no open".to_string())
    }

    /// Whether any client holds a lock on the file.
    fn locked(&self, file: usize) -> bool {
        self.files.get(file).is_some_and(|f| {
            (0..CLIENTS).any(|c| (0..=g::CELLS).any(|cell| f.locks.at(c, cell).is_some()))
        })
    }

    fn fh_id(&self, file: usize, client: usize) -> Res<(Vec<u8>, StateId)> {
        let h = self.held(file, client).ok_or("open")?;
        Ok((h.fh.clone(), h.id))
    }

    fn holds_locks(&self, file: usize, client: usize) -> bool {
        self.files
            .get(file)
            .is_some_and(|f| (0..=g::CELLS).any(|cell| f.locks.at(client, cell).is_some()))
    }

    /// RFC 8881 §9.7: an OPEN is refused when its access is denied by a
    /// current open, or its deny forbids a current open's access. "The
    /// current file_state ... includes bits that reflect all current opens,
    /// including those for the open-owner making the new OPEN request."
    fn share_conflict(&self, file: usize, access: u32, deny: u32) -> bool {
        (0..CLIENTS).any(|o| {
            self.held(file, o)
                .is_some_and(|h| access & h.deny != 0 || deny & h.access != 0)
        })
    }

    pub(crate) fn step(&mut self, step: &Step) -> Res<()> {
        match *step {
            Step::Open {
                client,
                name: n,
                create,
                access,
                deny,
            } => self.open(client, n, create, access, deny),
            Step::Close { pick } => self.close(pick),
            Step::Write {
                pick,
                offset,
                len,
                stable,
            } => self.write(pick, offset, len, stable),
            Step::Read {
                pick,
                offset,
                count,
            } => self.read(pick, offset, count),
            Step::Resize { pick, size } => self.resize(pick, size),
            Step::Commit { pick } => self.commit(pick),
            Step::Rename { from, to } => self.rename(from, to),
            Step::Remove { name: n } => self.remove(n),
            Step::Lock { pick, kind, span } => self.lock(pick, kind, span),
            Step::Unlock { pick, span } => self.unlock(pick, span),
            Step::Resession { client } => self.client(client)?.resession(),
        }?;
        self.audit()
    }

    /// The `pick`th open (modulo how many) that `fits`, as (file, client).
    fn pick_open(
        &self,
        pick: usize,
        fits: impl Fn(&Self, usize, &Held) -> bool,
    ) -> Option<(usize, usize)> {
        let all: Vec<(usize, usize)> = (0..self.files.len())
            .flat_map(|f| (0..CLIENTS).map(move |c| (f, c)))
            .filter(|&(f, c)| self.held(f, c).is_some_and(|h| fits(self, f, h)))
            .collect();
        all.get(pick.checked_rem(all.len())?).copied()
    }

    /// An open that allows `access` on a file nobody has locked: the RFC
    /// leaves a data operation under a lock to the server (§18.32.3,
    /// mandatory locking is optional).
    fn pick_data(&self, pick: usize, access: u32) -> Option<(usize, usize)> {
        self.pick_open(pick, |w, f, h| h.access & access == access && !w.locked(f))
    }

    fn open(&mut self, client: usize, n: usize, create: bool, access: u32, deny: u32) -> Res<()> {
        let file = self.file(n);
        let wanted = match file {
            None if !create => nfs::NOENT,
            Some(f) if self.share_conflict(f, access, deny) => nfs::SHARE_DENIED,
            _ => nfs::OK,
        };
        let owner = format!("model-owner-{client}");
        let nm = name(n);
        let how = if create {
            How::Create(&nm)
        } else {
            How::Existing(&nm)
        };
        let got = self
            .client(client)?
            .try_open(access, deny, owner.as_bytes(), how)?;
        let open = match (got, wanted) {
            (Ok(open), nfs::OK) => open,
            (Err(status), want) if status == want && want != nfs::OK => return Ok(()),
            (got, want) => {
                return fail(format!(
                    "OPEN of n{n} (create {create}, access {access}, deny {deny}) by client \
                     {client} gave {:?}, wanted status {want}",
                    got.map(|o| o.id)
                ));
            }
        };
        let f = match file {
            Some(f) => f,
            None => {
                self.files.push(File::default());
                let f = self.files.len() - 1;
                *self.names.get_mut(n).ok_or("name")? = Some(f);
                f
            }
        };
        let entry = self.files.get_mut(f).ok_or("file")?;
        match &entry.fh {
            Some(fh) if *fh != open.fh => return fail("two handles for one file"),
            Some(_) => {}
            None => entry.fh = Some(open.fh.clone()),
        }
        let slot = entry.held.get_mut(client).ok_or("client")?;
        // RFC 8881 §18.16.3: a second OPEN by the same open-owner is one open
        // with the union of the share modes.
        let (old_access, old_deny, lock) = slot
            .as_ref()
            .map_or((0, 0, None), |h| (h.access, h.deny, h.lock));
        *slot = Some(Held {
            fh: open.fh,
            id: open.id,
            access: old_access | access,
            deny: old_deny | deny,
            lock,
        });
        Ok(())
    }

    fn close(&mut self, pick: usize) -> Res<()> {
        let Some((f, client)) = self.pick_open(pick, |_, _, _| true) else {
            return Ok(());
        };
        if self.holds_locks(f, client) {
            return Ok(());
        }
        let h = self.held(f, client).ok_or("open")?;
        let open = Open {
            fh: h.fh.clone(),
            id: h.id,
        };
        let status = self.client(client)?.close(&open)?;
        if status != nfs::OK {
            return fail(format!(
                "CLOSE of file {f} by client {client}: status {status}"
            ));
        }
        let entry = self.files.get_mut(f).ok_or("file")?;
        *entry.held.get_mut(client).ok_or("client")? = None;
        Ok(())
    }

    fn write(&mut self, pick: usize, offset: u32, len: u32, stable: u32) -> Res<()> {
        let Some((f, client)) = self.pick_data(pick, WRITE) else {
            return Ok(());
        };
        let (fh, id) = self.fh_id(f, client)?;
        let data: Vec<u8> = (0..len)
            .map(|i| {
                self.fill = self.fill.wrapping_add(1);
                self.fill.wrapping_add(u8::try_from(i % 251).unwrap_or(0))
            })
            .collect();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&fh)
            .word(nfs::WRITE)
            .stateid(id)
            .quad(u64::from(offset))
            .word(stable)
            .opaque(&data);
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::WRITE)?;
        let (count, committed) = (d.word()?, d.word()?);
        let verifier = d.fixed::<8>()?;
        if count != len {
            return fail(format!("WRITE of {len} bytes at {offset} wrote {count}"));
        }
        // RFC 8881 §18.32.3: the server may commit at a higher level, never
        // at a lower one than asked.
        if committed < stable || committed > 2 {
            return fail(format!("WRITE stable {stable} committed {committed}"));
        }
        if *self.verifier.get_or_insert(verifier) != verifier {
            return fail("the write verifier changed");
        }
        if len > 0 {
            let bytes = &mut self.files.get_mut(f).ok_or("file")?.bytes;
            let end = usize::try_from(offset + len).map_err(|e| e.to_string())?;
            bytes.resize(bytes.len().max(end), 0);
            let start = usize::try_from(offset).map_err(|e| e.to_string())?;
            bytes
                .get_mut(start..end)
                .ok_or("range")?
                .copy_from_slice(&data);
        }
        Ok(())
    }

    /// One READ, as (data, eof).
    fn read_at(
        &mut self,
        client: usize,
        fh: &[u8],
        id: StateId,
        offset: u64,
        count: u32,
    ) -> Res<(Vec<u8>, bool)> {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(fh)
            .word(nfs::READ)
            .stateid(id)
            .quad(offset)
            .word(count);
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::READ)?;
        let eof = d.boolean()?;
        Ok((d.opaque(1 << 20)?.to_vec(), eof))
    }

    fn read(&mut self, pick: usize, offset: u32, count: u32) -> Res<()> {
        let Some((f, client)) = self.pick_data(pick, READ) else {
            return Ok(());
        };
        let (fh, id) = self.fh_id(f, client)?;
        let (data, eof) = self.read_at(client, &fh, id, u64::from(offset), count)?;
        let bytes = &self.files.get(f).ok_or("file")?.bytes;
        let len = bytes.len();
        let start = usize::try_from(offset).map_err(|e| e.to_string())?.min(len);
        let end = (start + usize::try_from(count).map_err(|e| e.to_string())?).min(len);
        let want = bytes.get(start..end).ok_or("range")?;
        // RFC 8881 §18.22.3: eof is set when the read reaches the end of the file.
        let want_eof = usize::try_from(offset).map_err(|e| e.to_string())? + data.len() >= len;
        if data != want || eof != want_eof {
            return fail(format!(
                "READ file {f} at {offset} count {count} of a {len}-byte file gave {} bytes eof {eof}, \
                 wanted {} bytes eof {want_eof}",
                data.len(),
                want.len()
            ));
        }
        Ok(())
    }

    fn resize(&mut self, pick: usize, size: u32) -> Res<()> {
        let Some((f, client)) = self.pick_data(pick, WRITE) else {
            return Ok(());
        };
        let (fh, id) = self.fh_id(f, client)?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&fh)
            .word(nfs::SETATTR)
            .stateid(id);
        ops.bitmap(&[SIZE]).opaque(&u64::from(size).to_be_bytes());
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::SETATTR)?;
        let bytes = &mut self.files.get_mut(f).ok_or("file")?.bytes;
        bytes.resize(usize::try_from(size).map_err(|e| e.to_string())?, 0);
        Ok(())
    }

    fn commit(&mut self, pick: usize) -> Res<()> {
        let Some((f, client)) = self.pick_open(pick, |_, _, _| true) else {
            return Ok(());
        };
        let h = self.held(f, client).ok_or("open")?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&h.fh)
            .word(nfs::COMMIT)
            .quad(0)
            .word(0);
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::COMMIT)?;
        let seen = d.fixed::<8>()?;
        if self.verifier.is_some_and(|v| v != seen) {
            return fail("the commit verifier differs from the write verifier");
        }
        Ok(())
    }

    fn has_opens(&self, file: usize) -> bool {
        self.files
            .get(file)
            .is_some_and(|f| f.held.iter().any(Option::is_some))
    }

    fn rename(&mut self, from: usize, to: usize) -> Res<()> {
        if self.file(to).is_some_and(|t| self.has_opens(t)) && from != to {
            return Ok(());
        }
        let wanted = if self.file(from).is_some() {
            nfs::OK
        } else {
            nfs::NOENT
        };
        let dir = self.clients.first().ok_or("client")?.dir.clone();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&dir).word(nfs::SAVEFH);
        ops.word(nfs::PUTFH).opaque(&dir);
        ops.word(nfs::RENAME).opaque(&name(from)).opaque(&name(to));
        let done = self.client(0)?.run(&ops, 4)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::SAVEFH)?;
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::RENAME)?;
        if status != wanted {
            return fail(format!(
                "RENAME n{from} to n{to}: status {status}, wanted {wanted}"
            ));
        }
        if status == nfs::OK && from != to {
            let moved = self.names.get_mut(from).ok_or("name")?.take();
            *self.names.get_mut(to).ok_or("name")? = moved;
        }
        Ok(())
    }

    fn remove(&mut self, n: usize) -> Res<()> {
        let file = self.file(n);
        if file.is_some_and(|f| self.has_opens(f)) {
            return Ok(());
        }
        let wanted = if file.is_some() { nfs::OK } else { nfs::NOENT };
        let dir = self.clients.first().ok_or("client")?.dir.clone();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&dir)
            .word(nfs::REMOVE)
            .opaque(&name(n));
        let done = self.client(0)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::REMOVE)?;
        if status != wanted {
            return fail(format!("REMOVE n{n}: status {status}, wanted {wanted}"));
        }
        *self.names.get_mut(n).ok_or("name")? = None;
        Ok(())
    }

    fn lock(&mut self, pick: usize, kind: Kind, span: Span) -> Res<()> {
        // RFC 8881 §18.10.3: a lock the open's access does not allow is
        // OPENMODE, so the lock is taken on an open that allows it.
        let need = if kind == Kind::Read { READ } else { WRITE };
        let Some((f, client)) = self.pick_open(pick, |_, _, h| h.access & need != 0) else {
            return Ok(());
        };
        let h = self.held(f, client).ok_or("open")?;
        let n = self
            .names
            .iter()
            .position(|x| *x == Some(f))
            .ok_or("unnamed")?;
        let wanted = self
            .files
            .get(f)
            .ok_or("file")?
            .locks
            .conflict(client, kind, span);
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&h.fh);
        let code = if kind == Kind::Read { 1 } else { 2 };
        ops.words(&[nfs::LOCK, code, 0])
            .quad(span.lo)
            .quad(span.len);
        match h.lock {
            None => {
                ops.word(1).word(0).stateid(h.id).word(0);
                ops.quad(self.clients.get(client).ok_or("client")?.clientid);
                ops.opaque(format!("model-lock-{client}").as_bytes());
            }
            Some(id) => {
                ops.word(0).stateid(id).word(0);
            }
        }
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        match (d.op(nfs::LOCK)?, wanted) {
            (nfs::OK, None) => {
                let id = d.stateid()?;
                self.held_mut(f, client)?.lock = Some(id);
                self.files
                    .get_mut(f)
                    .ok_or("file")?
                    .locks
                    .set(client, Some(kind), span);
                Ok(())
            }
            (nfs::DENIED, Some(_)) => Ok(()),
            (status, wanted) => fail(format!(
                "LOCK {kind:?} {span:?} on n{n} by client {client}: status {status}, model conflict {wanted:?}"
            )),
        }
    }

    fn unlock(&mut self, pick: usize, span: Span) -> Res<()> {
        let Some((f, client)) = self.pick_open(pick, |_, _, h| h.lock.is_some()) else {
            return Ok(());
        };
        let h = self.held(f, client).ok_or("open")?;
        let lock = h.lock.ok_or("lock state")?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&h.fh);
        ops.words(&[nfs::LOCKU, 2, 0])
            .stateid(lock)
            .quad(span.lo)
            .quad(span.len);
        let done = self.client(client)?.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::LOCKU)?;
        let id = d.stateid()?;
        self.held_mut(f, client)?.lock = Some(id);
        self.files
            .get_mut(f)
            .ok_or("file")?
            .locks
            .set(client, None, span);
        Ok(())
    }

    /// Everything the clients can see now is what the model says: the
    /// directory's names, each file's size, and each readable file's bytes.
    pub(crate) fn audit(&mut self) -> Res<()> {
        let dir = self.clients.first().ok_or("client")?.dir.clone();
        let mut want: Vec<Vec<u8>> = (0..NAMES)
            .filter(|&n| self.file(n).is_some())
            .map(name)
            .collect();
        want.sort();
        let (mut names, complete) = self.client(1)?.list()?;
        names.sort();
        if names != want || !complete {
            return fail(format!(
                "directory lists {names:?} (complete {complete}), model {want:?}"
            ));
        }
        for n in 0..NAMES {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH)
                .opaque(&dir)
                .word(nfs::LOOKUP)
                .opaque(&name(n));
            ops.word(nfs::GETATTR).bitmap(&[SIZE]);
            let done = self.client(n % CLIENTS)?.run(&ops, 3)?;
            let mut d = Dec(&done.rest);
            d.ok(nfs::PUTFH)?;
            let looked = d.op(nfs::LOOKUP)?;
            match (self.file(n), looked) {
                (None, nfs::NOENT) => continue,
                (Some(f), nfs::OK) => {
                    d.ok(nfs::GETATTR)?;
                    d.bitmap()?;
                    let size = u64::from_be_bytes(
                        d.opaque(8)?
                            .try_into()
                            .map_err(|_| "size is not 8 bytes".to_string())?,
                    );
                    let len = self.files.get(f).ok_or("file")?.bytes.len() as u64;
                    if size != len {
                        return fail(format!("n{n} has size {size}, model {len}"));
                    }
                }
                (model, status) => {
                    return fail(format!(
                        "LOOKUP n{n}: status {status}, model file {model:?}"
                    ));
                }
            }
        }
        for f in 0..self.files.len() {
            let readable = (0..CLIENTS).find_map(|c| {
                let h = self.held(f, c)?;
                (h.access & READ != 0).then(|| (c, h.fh.clone(), h.id))
            });
            // A file nobody can reach by name is gone; its bytes are not checked.
            let reachable = self.names.contains(&Some(f));
            if let (Some((c, fh, id)), true) = (readable, reachable) {
                let (data, eof) = self.read_at(c, &fh, id, 0, 1024)?;
                let bytes = &self.files.get(f).ok_or("file")?.bytes;
                if data != *bytes || !eof {
                    return fail(format!(
                        "file {f}: read {} bytes eof {eof}, model {} bytes",
                        data.len(),
                        bytes.len()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Release every lock and open, so a failing case leaves nothing behind.
    pub(crate) fn finish(&mut self) -> Res<()> {
        for f in 0..self.files.len() {
            for c in 0..CLIENTS {
                let Some(h) = self.held(f, c) else { continue };
                let (fh, id, lock) = (h.fh.clone(), h.id, h.lock);
                if let Some(lock) = lock {
                    let mut ops = Enc::default();
                    ops.word(nfs::PUTFH).opaque(&fh);
                    ops.words(&[nfs::LOCKU, 2, 0])
                        .stateid(lock)
                        .quad(0)
                        .quad(g::EOF);
                    let done = self.client(c)?.run(&ops, 2)?;
                    let mut d = Dec(&done.rest);
                    d.ok(nfs::PUTFH)?;
                    d.ok(nfs::LOCKU)?;
                }
                if self.client(c)?.close(&Open { fh, id })? != nfs::OK {
                    return fail("CLOSE at the end of the history failed");
                }
            }
        }
        Ok(())
    }
}

/// RFC 8881 §9.7 (share reservations), §9.1.2 and §18.10 (byte-range locks
/// between clients), §18.16 (OPEN), §18.22 (READ), §18.26 (RENAME), §18.25
/// (REMOVE), §18.30 (SETATTR of the size), §18.32 (WRITE), §18.3 (COMMIT) and
/// §18.37 (DESTROY_SESSION): after any history of these by two clients on
/// three colliding names, with every request also replayed on its slot
/// (§2.10.6.1.3), the directory lists exactly the names the model has, every
/// file has the model's size and bytes, and each step has the model's status.
/// Hegel shrinks a failing history to the fewest steps.
#[hegel::test(settings())]
fn two_clients_see_what_the_rfc_model_says(tc: TestCase) {
    let history = tc.draw(g::model::history());
    check(|| {
        let mut world = World::new(|_| Client::new(3))?;
        for (i, step) in history.iter().enumerate() {
            world
                .step(step)
                .map_err(|e| format!("step {i} {step:?}: {e}"))?;
        }
        world.finish()
    });
}
