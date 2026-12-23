//! The ownership program: the second RPC program on the NFS port, over which a
//! holder is granted a folder, reads it, and sends its changes.
//!
//! Every call's arguments start with the session ID of a live NFS session of
//! the same principal. Every result is an nfsstat4 and, when that is OK, the
//! procedure's value: NFS4ERR_DELAY says ask again, NFS4ERR_STALE that the
//! grant is gone.
//!
//! A holder sends entries before it has the answer to the ones ahead of them,
//! so an entry names an object an earlier one creates by that entry's position
//! ([`Object::Created`]); the server has the handle by the time it runs.
mod entry;
pub use entry::{Caller, Change, Entry, New, Object, SetAttr, SetTime};

use crate::{
    attr::Attr,
    codec::{FH_SIZE, NAME_SIZE, Xdr},
    status::OK,
    xdr::{Input, Output, Result, Status},
};

/// The program number, in the range RFC 5531 §12 leaves to users.
pub const PROGRAM: u32 = 0x2047_4e46;
/// Its one version.
pub const VERSION: u32 = 1;
/// The longest linktext (the server's CREATE limit).
pub const TARGET_SIZE: usize = 4096;

/// The procedures, as arguments to results.
pub mod procedure {
    /// Nothing.
    pub const NULL: u32 = 0;
    /// [`super::GrantArgs`] to `Option<`[`super::Granted`]`>`, `None` when
    /// refused.
    pub const GRANT: u32 = 1;
    /// [`super::MetaArgs`] to [`super::Page`].
    pub const META: u32 = 2;
    /// [`super::ApplyArgs`] to [`super::Applied`].
    pub const APPLY: u32 = 3;
    /// [`super::GrantRef`] to the durable position, a `u64`.
    pub const SYNC: u32 = 4;
    /// [`super::GrantRef`] to nothing.
    pub const RELEASE: u32 = 5;
    /// [`super::Session`] to [`super::Holdings`].
    pub const WAIT: u32 = 6;
    /// [`super::Session`] to nothing.
    pub const SLEEP: u32 = 7;
    /// [`super::Session`] to nothing.
    pub const WOKE: u32 = 8;
}

/// The NFSv4.1 session a call is made under.
pub type Session = [u8; 16];

impl<'a> Xdr<'a> for Session {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.0.extend_from_slice(self);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.fixed()
    }
}

/// Write a procedure's results.
pub fn reply<'a, T: Xdr<'a>>(out: &mut Output, result: &Result<T>) -> Result<()> {
    match result {
        Ok(value) => {
            out.word(OK.0);
            value.encode(out)
        }
        Err(status) => {
            out.word(status.0);
            Ok(())
        }
    }
}

/// Read a procedure's results. The outer error says they do not decode, the
/// inner one is what the server said.
pub fn read_reply<'a, T: Xdr<'a>>(x: &mut Input<'a>) -> Result<Result<T>> {
    let status = Status(x.word()?);
    let value = if status == OK {
        Ok(T::decode(x)?)
    } else {
        Err(status)
    };
    x.end()?;
    Ok(value)
}

/// GRANT: own the folder or file `handle` names.
#[derive(Debug, PartialEq, Eq)]
pub struct GrantArgs<'a> {
    /// The caller.
    pub session: Session,
    /// An NFS filehandle.
    pub handle: &'a [u8],
}

impl<'a> Xdr<'a> for GrantArgs<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.session.encode(out)?;
        out.opaque(self.handle)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            session: Session::decode(x)?,
            handle: x.opaque(FH_SIZE)?,
        })
    }
}

/// A grant made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted {
    /// Names the grant; never given twice.
    pub number: u64,
    /// The changes of this holder the server has applied: the next is one more.
    pub position: u64,
}

impl<'a> Xdr<'a> for Granted {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.quad(self.number);
        out.quad(self.position);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            number: x.quad()?,
            position: x.quad()?,
        })
    }
}

/// A grant of the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantRef {
    /// The caller.
    pub session: Session,
    /// The grant.
    pub number: u64,
}

impl<'a> Xdr<'a> for GrantRef {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.session.encode(out)?;
        out.quad(self.number);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            session: Session::decode(x)?,
            number: x.quad()?,
        })
    }
}

/// META: a page of what is under a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaArgs {
    /// The grant.
    pub grant: GrantRef,
    /// 0, then [`Page::next`].
    pub cursor: u64,
}

impl<'a> Xdr<'a> for MetaArgs {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.grant.encode(out)?;
        out.quad(self.cursor);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            grant: GrantRef::decode(x)?,
            cursor: x.quad()?,
        })
    }
}

/// One name under a grant. A folder is listed before what is in it.
#[derive(Debug, PartialEq, Eq)]
pub struct Node<'a> {
    /// The fileid of the folder that has the name; 0 for the grant's root.
    pub parent: u64,
    /// Empty for the grant's root.
    pub name: &'a [u8],
    /// The object's NFS filehandle.
    pub handle: &'a [u8],
    /// The object's attributes.
    pub attr: Attr,
    /// The linktext of a symbolic link, else empty.
    pub target: &'a [u8],
}

impl<'a> Xdr<'a> for Node<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.quad(self.parent);
        out.opaque(self.name)?;
        out.opaque(self.handle)?;
        self.attr.encode(out)?;
        out.opaque(self.target)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            parent: x.quad()?,
            name: x.opaque(NAME_SIZE)?,
            handle: x.opaque(FH_SIZE)?,
            attr: Attr::decode(x)?,
            target: x.opaque(TARGET_SIZE)?,
        })
    }
}

/// A page of META, at most [`crate::codec::TRANSFER`] bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Page<'a> {
    /// Names, with their objects.
    pub nodes: Vec<Node<'a>>,
    /// Where the next page starts; `None` after the last.
    pub next: Option<u64>,
}

impl<'a> Xdr<'a> for Page<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.nodes.encode(out)?;
        self.next.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            nodes: Vec::decode(x)?,
            next: Option::decode(x)?,
        })
    }
}

/// APPLY: change number `seq` of the holder's log.
#[derive(Debug, PartialEq, Eq)]
pub struct ApplyArgs<'a> {
    /// The grant it was made under.
    pub grant: GrantRef,
    /// Its position in the log.
    pub seq: u64,
    /// The change.
    pub entry: Entry<'a>,
}

impl<'a> Xdr<'a> for ApplyArgs<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.grant.encode(out)?;
        out.quad(self.seq);
        self.entry.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            grant: GrantRef::decode(x)?,
            seq: x.quad()?,
            entry: Entry::decode(x)?,
        })
    }
}

/// What the server did with an entry. A change the file system refused is an
/// error status instead.
#[derive(Debug, PartialEq, Eq)]
pub struct Applied<'a> {
    /// Changes applied now: `seq` or more when this one is.
    pub position: u64,
    /// The handle of what the entry created.
    pub created: Option<&'a [u8]>,
}

impl<'a> Xdr<'a> for Applied<'a> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.quad(self.position);
        out.word(u32::from(self.created.is_some()));
        self.created.map_or(Ok(()), |handle| out.opaque(handle))
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            position: x.quad()?,
            created: x.boolean()?.then(|| x.opaque(FH_SIZE)).transpose()?,
        })
    }
}

/// WAIT: the grants the server wants back, and all it holds the caller to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Holdings {
    /// Give these back.
    pub recalled: Vec<u64>,
    /// Every grant of the caller. One it does not know of came from a reply it
    /// lost: it releases it.
    pub held: Vec<u64>,
}

impl<'a> Xdr<'a> for Holdings {
    fn encode(&self, out: &mut Output) -> Result<()> {
        self.recalled.encode(out)?;
        self.held.encode(out)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            recalled: Vec::decode(x)?,
            held: Vec::decode(x)?,
        })
    }
}

#[cfg(test)]
mod tests;
