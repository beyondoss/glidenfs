//! What a change does to the attributes of the objects it is about.
use glidenfs_wire::{
    attr::{Attr, FileType, Time},
    owner::{Change, New, SetTime},
};

/// What one object has to do with a change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    /// The object the change is made to, moved, linked or removed.
    Object,
    /// A folder whose names it changes; `folders` is by how much the number of
    /// folders in it changes.
    Folder { folders: i8 },
}

/// The attributes after `change`, made at `time`, of an object that had
/// `attr`. The server sets the same times when it applies the change.
pub(super) fn after(attr: Attr, role: Role, change: &Change<'_>, time: Time) -> Attr {
    let mut attr = touched(attr, time);
    let folder = match role {
        Role::Folder { folders } => {
            attr.links = attr.links.saturating_add_signed(folders.into());
            attr.modified = time;
            return attr;
        }
        Role::Object => attr.kind == FileType::Directory,
    };
    match *change {
        Change::Write { offset, data, .. } => {
            grow(&mut attr, offset.saturating_add(data.0.len() as u64), time);
        }
        Change::Setattr { set, .. } => {
            attr.mode = set.mode.unwrap_or(attr.mode);
            attr.uid = set.uid.unwrap_or(attr.uid);
            attr.gid = set.gid.unwrap_or(attr.gid);
            if let Some(size) = set.size {
                resize(&mut attr, size);
                attr.modified = time;
            }
            let at = |to: SetTime| match to {
                SetTime::Server {} => time,
                SetTime::Client { time } => time,
            };
            attr.accessed = set.accessed.map_or(attr.accessed, at);
            attr.modified = set.modified.map_or(attr.modified, at);
        }
        Change::Link { .. } => attr.links = attr.links.saturating_add(1),
        // A folder has one name: without it, nothing names it.
        Change::Remove { .. } if folder => attr.links = 0,
        Change::Remove { .. } => attr.links = attr.links.saturating_sub(1),
        Change::Create {
            new,
            mode,
            uid,
            gid,
            ..
        } => attr = made(attr.fileid, new, mode, uid, gid, time),
        Change::Rename { .. } | Change::Drop { .. } => {}
    }
    attr
}

/// What is shown of the atime after the server, holding what `attr` says, has
/// read the file. Its `relatime` leaves it after the last change of the data
/// and the attributes; no later time is certain, and one later than the
/// server's would go backwards when the grant goes. Never written there: that
/// would move the change time, which a read does not.
pub(super) fn atime_after_read(attr: &Attr) -> Time {
    [attr.modified, attr.changed]
        .into_iter()
        .fold(attr.accessed, |latest, t| {
            if (t.seconds, t.nanos) > (latest.seconds, latest.nanos) {
                t
            } else {
                latest
            }
        })
}

/// The attributes after a write made at `time` that ends before byte `end`.
pub(super) fn written(attr: Attr, end: u64, time: Time) -> Attr {
    let mut attr = touched(attr, time);
    grow(&mut attr, end, time);
    attr
}

/// Every change counts and is timed.
fn touched(mut attr: Attr, time: Time) -> Attr {
    attr.change = attr.change.saturating_add(1);
    attr.changed = time;
    attr
}

fn grow(attr: &mut Attr, end: u64, time: Time) {
    let size = attr.size.max(end);
    resize(attr, size);
    attr.modified = time;
}

/// A file's length set, and the storage that goes with it as far as it is
/// known before the server says.
fn resize(attr: &mut Attr, size: u64) {
    let blocks = |bytes: u64| bytes.next_multiple_of(4096);
    attr.used = if size < attr.size {
        attr.used.min(blocks(size))
    } else {
        attr.used
            .saturating_add(blocks(size).saturating_sub(blocks(attr.size)))
    };
    attr.size = size;
}

/// The attributes of an object just made.
pub(super) fn made(fileid: u64, new: New<'_>, mode: u32, uid: u32, gid: u32, time: Time) -> Attr {
    let (kind, links, size) = match new {
        New::File {} => (FileType::Regular, 1, 0),
        New::Folder {} => (FileType::Directory, 2, 4096),
        New::Symlink { target } => (FileType::Symlink, 1, target.0.len() as u64),
        New::Fifo {} => (FileType::Fifo, 1, 0),
        New::Socket {} => (FileType::Socket, 1, 0),
    };
    Attr {
        kind,
        mode,
        uid,
        gid,
        links,
        size,
        used: if kind == FileType::Directory { size } else { 0 },
        fileid,
        change: 1,
        accessed: time,
        modified: time,
        changed: time,
        ..Attr::default()
    }
}
