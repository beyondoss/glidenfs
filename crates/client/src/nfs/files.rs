//! Names, attributes and folders. A node is named by its filehandle, which
//! stays good across a server restart.
use super::{
    Client, Cred, Limits, Request, Result, SetAttr, attr,
    compound::{Ops, Results},
    session::Getattr,
};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    attr::{Attr, FileType},
    xdr::{Input, Output},
};
use std::time::Duration;

/// An object and what it says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Its filehandle.
    pub handle: Vec<u8>,
    /// Its attributes.
    pub attr: Attr,
}

/// One name of a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<A = Attr> {
    /// The name.
    pub name: Vec<u8>,
    /// Where a listing goes on from after this name.
    pub cookie: u64,
    /// What was asked for of the object.
    pub object: A,
}

/// Part of a folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing<A = Attr> {
    /// The names.
    pub entries: Vec<Entry<A>>,
    /// To go on: pass with the last entry's cookie.
    pub verifier: [u8; 8],
    /// There are no more.
    pub end: bool,
}

/// What [`Client::make`] makes: everything but a regular file, which is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special<'a> {
    /// A directory.
    Directory,
    /// A symbolic link to this text.
    Symlink(&'a [u8]),
    /// A socket.
    Socket,
    /// A named pipe.
    Fifo,
}

impl Special<'_> {
    fn kind(self) -> FileType {
        match self {
            Self::Directory => FileType::Directory,
            Self::Symlink(_) => FileType::Symlink,
            Self::Socket => FileType::Socket,
            Self::Fifo => FileType::Fifo,
        }
    }
}

/// The most bytes of one READDIR reply asked for.
const LISTING: u32 = 1 << 16;

/// GETFH and GETATTR: what to add to the operation that found an object.
pub(super) fn describe(ops: &mut Ops) {
    ops.op(OpCode::Getfh);
    attr::wanted(ops.op(OpCode::Getattr));
}

/// Their results.
pub(super) fn described(results: &mut Results<'_>) -> Result<Node> {
    let handle = results.ok(OpCode::Getfh)?.opaque(128)?.to_vec();
    let attr = attr::read(results.ok(OpCode::Getattr)?)?;
    Ok(Node { handle, attr })
}

/// change_info4, which this client does not use.
pub(super) fn skip_change(x: &mut Input<'_>) -> Result<()> {
    x.take(4 + 8 + 8)?;
    Ok(())
}

impl Client {
    pub(super) fn read_limits(&self) -> Result<()> {
        let answer = self.call(&Cred::default(), || {
            let mut ops = Ops::default();
            ops.op(OpCode::Putrootfh);
            attr::wanted_limits(ops.op(OpCode::Getattr));
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.ok(OpCode::Putrootfh)?;
        let (lease, read, write) = attr::read_limits(results.ok(OpCode::Getattr)?)?;
        let clamp = |most: u64| u32::try_from(most.clamp(4096, 1 << 20)).unwrap_or(1 << 20);
        self.set_limits(Limits {
            lease: Duration::from_secs(lease.into()),
            read: clamp(read),
            write: clamp(write),
        })
    }

    /// The room of the file system `handle` is in.
    pub fn space(&self, cred: &Cred, handle: &[u8]) -> Result<attr::Usage> {
        let answer = self.call(cred, || {
            let mut ops = Ops::on(handle, OpCode::Getattr)?;
            attr::wanted_space(&mut ops.bytes);
            Ok(ops)
        })?;
        attr::read_space(answer.results().on(OpCode::Getattr)?)
    }

    /// The export's root.
    pub fn root(&self, cred: &Cred) -> Result<Node> {
        let answer = self.call(cred, || {
            let mut ops = Ops::default();
            ops.op(OpCode::Putrootfh);
            describe(&mut ops);
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.ok(OpCode::Putrootfh)?;
        described(&mut results)
    }

    /// The object an inode and generation name, as an 8-byte handle, which the
    /// server judges (ARCHITECTURE.md, Filehandles).
    pub fn object(&self, cred: &Cred, native: &[u8; 8]) -> Result<Node> {
        let answer = self.call(cred, || {
            let mut ops = Ops::default();
            ops.put_handle(native)?;
            describe(&mut ops);
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.ok(OpCode::Putfh)?;
        described(&mut results)
    }

    /// The folder `folder` is in.
    pub fn parent(&self, cred: &Cred, folder: &[u8]) -> Result<Node> {
        let answer = self.call(cred, || {
            let mut ops = Ops::on(folder, OpCode::Lookupp)?;
            describe(&mut ops);
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.on(OpCode::Lookupp)?;
        described(&mut results)
    }

    /// The object `name` of `folder` names.
    pub fn lookup(&self, cred: &Cred, folder: &[u8], name: &[u8]) -> Result<Node> {
        let answer = self.call(cred, || {
            let mut ops = Ops::on(folder, OpCode::Lookup)?;
            ops.bytes.opaque(name)?;
            describe(&mut ops);
            Ok(ops)
        })?;
        let mut results = answer.results();
        results.on(OpCode::Lookup)?;
        described(&mut results)
    }

    /// The attributes of `handle`.
    pub fn getattr(&self, cred: &Cred, handle: &[u8]) -> Result<Attr> {
        let answer = self.call(cred, || {
            let mut ops = Ops::on(handle, OpCode::Getattr)?;
            attr::wanted(&mut ops.bytes);
            Ok(ops)
        })?;
        attr::read(answer.results().on(OpCode::Getattr)?)
    }

    /// The names of `folder` from `cookie` on: 0 and a zero verifier first.
    pub fn readdir(
        &self,
        cred: &Cred,
        folder: &[u8],
        cookie: u64,
        verifier: [u8; 8],
    ) -> Result<Listing> {
        self.page(cred, folder, (cookie, verifier), attr::wanted, attr::read)
    }

    /// [`Client::readdir`] with each name's object, so that none is looked up:
    /// `None` for one the server could not describe.
    pub fn readdir_found(
        &self,
        cred: &Cred,
        folder: &[u8],
        cookie: u64,
        verifier: [u8; 8],
    ) -> Result<Listing<Option<Node>>> {
        let found = |x: &mut Input<'_>| {
            let found = attr::read_found(x)?;
            Ok(found.map(|(handle, attr)| Node { handle, attr }))
        };
        self.page(cred, folder, (cookie, verifier), attr::wanted_found, found)
    }

    fn page<A>(
        &self,
        cred: &Cred,
        folder: &[u8],
        (cookie, verifier): (u64, [u8; 8]),
        wanted: fn(&mut Output),
        read: impl Fn(&mut Input<'_>) -> Result<A>,
    ) -> Result<Listing<A>> {
        let answer = self.call(cred, || {
            let mut ops = Ops::on(folder, OpCode::Readdir)?;
            ops.bytes.quad(cookie);
            ops.bytes.0.extend_from_slice(&verifier);
            ops.bytes.words(&[LISTING, LISTING]);
            wanted(&mut ops.bytes);
            Ok(ops)
        })?;
        let mut results = answer.results();
        let x = results.on(OpCode::Readdir)?;
        let verifier = x.fixed()?;
        let mut entries = Vec::new();
        while x.boolean()? {
            entries.push(Entry {
                cookie: x.quad()?,
                name: x.opaque(255)?.to_vec(),
                object: read(x)?,
            });
        }
        let end = x.boolean()?;
        Ok(Listing {
            entries,
            verifier,
            end,
        })
    }

    /// The text of the symbolic link `handle`.
    pub fn readlink(&self, cred: &Cred, handle: &[u8]) -> Result<Vec<u8>> {
        let answer = self.call(cred, || Ops::on(handle, OpCode::Readlink))?;
        let text = answer
            .results()
            .on(OpCode::Readlink)?
            .opaque(4096)?
            .to_vec();
        Ok(text)
    }
}

impl Request<'_> {
    /// What [`describe`] asked for after a change that ran.
    pub(super) fn described(
        &self,
        cred: &Cred,
        getattr: Getattr,
        results: &mut Results<'_>,
    ) -> Result<Node> {
        let handle = results.ok(OpCode::Getfh)?.opaque(128)?.to_vec();
        let attr = self.attributes(cred, &handle, getattr, results)?;
        Ok(Node { handle, attr })
    }

    /// The same of GETATTR alone. One put off is waited for here, holding no
    /// lent folder, for the change is not made again.
    fn attributes(
        &self,
        cred: &Cred,
        handle: &[u8],
        getattr: Getattr,
        results: &mut Results<'_>,
    ) -> Result<Attr> {
        match getattr {
            Getattr::Answered => return attr::read(results.ok(OpCode::Getattr)?),
            Getattr::PutOff => {}
        }
        let asked = self.following().once(cred, || {
            let mut ops = Ops::on(handle, OpCode::Getattr)?;
            attr::wanted(&mut ops.bytes);
            Ok(ops)
        })?;
        // GETATTR is all of it: nothing follows to be put off.
        let answer = asked.without_attributes();
        attr::read(answer.results().on(OpCode::Getattr)?)
    }

    /// Make `name` in `folder`.
    pub fn make(
        &mut self,
        cred: &Cred,
        folder: &[u8],
        name: &[u8],
        new: Special<'_>,
        mode: u32,
    ) -> Result<Node> {
        let attrs = SetAttr {
            mode: Some(mode),
            ..SetAttr::default()
        };
        let answer = self.once(cred, || {
            let mut ops = Ops::on(folder, OpCode::Create)?;
            let out = &mut ops.bytes;
            out.word(new.kind() as u32);
            match new {
                Special::Symlink(target) => out.opaque(target)?,
                Special::Directory | Special::Socket | Special::Fifo => {}
            }
            out.opaque(name)?;
            attr::write_set(out, &attrs)?;
            describe(&mut ops);
            Ok(ops)
        })?;
        let (answer, getattr) = answer.with_attributes();
        let mut results = answer.results();
        let x = results.on(OpCode::Create)?;
        skip_change(x)?;
        attr::read_bitmap(x)?;
        self.described(cred, getattr, &mut results)
    }

    /// Set attributes. A size is set as `open` when the file is open.
    pub fn setattr(
        &mut self,
        cred: &Cred,
        handle: &[u8],
        open: Option<super::OpenId>,
        set: &SetAttr,
    ) -> Result<Attr> {
        let client = self.client;
        let answer = self.once(cred, || {
            let stateid = client.stateid(open)?;
            let mut ops = Ops::on(handle, OpCode::Setattr)?;
            ops.bytes.0.extend_from_slice(&stateid.0);
            attr::write_set(&mut ops.bytes, set)?;
            attr::wanted(ops.op(OpCode::Getattr));
            Ok(ops)
        })?;
        let (answer, getattr) = answer.with_attributes();
        let mut results = answer.results();
        attr::read_bitmap(results.on(OpCode::Setattr)?)?;
        self.attributes(cred, handle, getattr, &mut results)
    }

    /// Move `old` of `from` to `new` of `to`, over what had that name.
    pub fn rename(
        &mut self,
        cred: &Cred,
        from: &[u8],
        old: &[u8],
        to: &[u8],
        new: &[u8],
    ) -> Result<()> {
        let answer = self
            .once(cred, || {
                let mut ops = Ops::on(from, OpCode::Savefh)?;
                ops.put_handle(to)?;
                let out = ops.op(OpCode::Rename);
                out.opaque(old)?;
                out.opaque(new)?;
                Ok(ops)
            })?
            .without_attributes();
        let mut results = answer.results();
        results.on(OpCode::Savefh)?;
        results.on(OpCode::Rename)?;
        Ok(())
    }

    /// Give `handle` the further name `name` in `folder`.
    /// The file as it is then, asked in the same call: by the next one another
    /// client may have removed the name.
    pub fn link(&mut self, cred: &Cred, handle: &[u8], folder: &[u8], name: &[u8]) -> Result<Node> {
        let answer = self.once(cred, || {
            let mut ops = Ops::on(handle, OpCode::Savefh)?;
            ops.put_handle(folder)?;
            ops.op(OpCode::Link).opaque(name)?;
            ops.op(OpCode::Restorefh);
            describe(&mut ops);
            Ok(ops)
        })?;
        let (answer, getattr) = answer.with_attributes();
        let mut results = answer.results();
        results.on(OpCode::Savefh)?;
        skip_change(results.on(OpCode::Link)?)?;
        results.ok(OpCode::Restorefh)?;
        self.described(cred, getattr, &mut results)
    }

    /// Remove `name` of `folder`: a file or an empty directory.
    pub fn remove(&mut self, cred: &Cred, folder: &[u8], name: &[u8]) -> Result<()> {
        let answer = self
            .once(cred, || {
                let mut ops = Ops::on(folder, OpCode::Remove)?;
                ops.bytes.opaque(name)?;
                Ok(ops)
            })?
            .without_attributes();
        answer.results().on(OpCode::Remove)?;
        Ok(())
    }
}
