//! META: what lies under a lent folder, a page at a time, a folder before what
//! is in it. The server's own authority reads it: the grant gives the holder
//! the whole tree.
use super::*;
use crate::status::{INVAL, SERVERFAULT};
use glidenfs_wire::attr::{Attr, FileType, Time};

/// The most folders one walk goes through, about 3 MB while it runs; a larger
/// tree is not listed and stays plain NFS.
const FOLDERS: usize = 1 << 17;
/// A page's bytes, leaving room for the reply around it.
const PAGE: usize = crate::limits::MAX_TRANSFER - 4096;
/// What a node takes besides its name and a link's text: the parent, the two
/// lengths, a handle and its attributes.
const NODE: usize = 8 + 4 + 4 + 4 + 32 + 4 + 120;

/// One name under the grant.
pub(crate) struct Listed {
    /// The fileid of the folder that has the name; 0 for the grant's root.
    pub(crate) parent: u64,
    /// The folder that has the name; none for the grant's root.
    pub(crate) folder: Option<ObjectId>,
    pub(crate) name: Vec<u8>,
    pub(crate) id: ObjectId,
    pub(crate) attr: Attr,
    pub(crate) target: Vec<u8>,
}

/// Where a page starts.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Mark {
    folder: usize,
    /// The directory position after the last name sent of it.
    position: Option<u64>,
    /// How many folders had been found.
    found: usize,
}

/// One walk of a lent folder. A page asked again is made again from where it
/// started.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Walk {
    root: ObjectId,
    folders: Vec<ObjectId>,
    /// Where page `n` starts.
    marks: Vec<Mark>,
}

impl Walk {
    pub(crate) fn new(root: ObjectId) -> Self {
        Self {
            root,
            folders: Vec::new(),
            marks: Vec::new(),
        }
    }
}

fn time(seconds: i64, nanos: i64) -> Time {
    Time {
        // Two's complement on the wire.
        seconds: seconds.cast_unsigned(),
        nanos: u32::try_from(nanos).unwrap_or(0),
    }
}

fn attributes(metadata: &Metadata, change: u64) -> Attr {
    let kind = match fs::FileType::from_raw_mode(metadata.mode()) {
        fs::FileType::Directory => FileType::Directory,
        fs::FileType::Symlink => FileType::Symlink,
        fs::FileType::BlockDevice => FileType::Block,
        fs::FileType::CharacterDevice => FileType::Character,
        fs::FileType::Socket => FileType::Socket,
        fs::FileType::Fifo => FileType::Fifo,
        fs::FileType::RegularFile | fs::FileType::Unknown => FileType::Regular,
    };
    Attr {
        kind,
        mode: metadata.mode() & 0o7777,
        uid: stat::shown(metadata.uid()),
        gid: stat::shown(metadata.gid()),
        links: u32::try_from(metadata.nlink()).unwrap_or(u32::MAX),
        size: metadata.len(),
        used: metadata.blocks().saturating_mul(512),
        major: fs::major(metadata.rdev()),
        minor: fs::minor(metadata.rdev()),
        fileid: metadata.ino(),
        change,
        accessed: time(metadata.atime(), metadata.atime_nsec()),
        modified: time(metadata.mtime(), metadata.mtime_nsec()),
        changed: time(metadata.ctime(), metadata.ctime_nsec()),
    }
}

impl Volume {
    /// Page `cursor` of `walk`, and the cursor of the next; none after the
    /// last. INVAL for a page this walk has not come to. A page ends with the
    /// entry that reaches `room` bytes.
    pub(crate) fn page(
        &self,
        core: &Core,
        walk: &mut Walk,
        cursor: u64,
        room: usize,
    ) -> Result<(Vec<Listed>, Option<u64>)> {
        let room = room.min(PAGE);
        let mut page = Vec::new();
        let mut bytes = 0usize;
        let page_number =
            usize::try_from(cursor).map_err(|_range: std::num::TryFromIntError| INVAL)?;
        let start = if page_number == 0 {
            let pin = self.pin_of(core, walk.root)?;
            let metadata = Self::metadata(&pin)?;
            walk.folders = vec![walk.root];
            walk.marks = vec![Mark {
                folder: 0,
                position: None,
                found: 1,
            }];
            bytes = bytes.saturating_add(NODE);
            page.push(Listed {
                parent: 0,
                folder: None,
                name: Vec::new(),
                id: walk.root,
                attr: Attr {
                    links: u32::try_from(self.links_shown(walk.root, metadata.nlink())?)
                        .unwrap_or(u32::MAX),
                    ..attributes(&metadata, core.change_of(walk.root))
                },
                target: Vec::new(),
            });
            walk.marks.first().copied()
        } else {
            walk.marks.get(page_number).copied()
        }
        .ok_or(INVAL)?;
        walk.folders.truncate(start.found);
        walk.marks.truncate(page_number.saturating_add(1));
        let mut at = start;
        while let Some(&folder) = walk.folders.get(at.folder) {
            let filling = (&mut page, &mut bytes, room);
            if let Some(position) = self.list_into(core, walk, folder, at.position, filling)? {
                walk.marks.push(Mark {
                    folder: at.folder,
                    position,
                    found: walk.folders.len(),
                });
                return Ok((page, Some(cursor.saturating_add(1))));
            }
            at.folder = at.folder.saturating_add(1);
            at.position = None;
        }
        Ok((page, None))
    }

    /// The names of `folder` after `position` into `page`. `Some` when the page
    /// filled first: where the next one resumes.
    fn list_into(
        &self,
        core: &Core,
        walk: &mut Walk,
        folder: ObjectId,
        position: Option<u64>,
        (page, bytes, room): (&mut Vec<Listed>, &mut usize, usize),
    ) -> Result<Option<Option<u64>>> {
        let server = AsServer::server();
        let pin = self.pin_of(core, folder)?;
        let parent = Self::metadata(&pin)?.ino();
        let dir = disk::server::flushable(&server, &pin)?;
        if let Some(position) = position {
            fs::seek(&dir, fs::SeekFrom::Start(position))?;
        }
        let mut last = position;
        for entry in fs::Dir::new(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") || private(name) {
                continue;
            }
            if page.len() >= glidenfs_wire::owner::NODES || *bytes >= room {
                return Ok(Some(last));
            }
            last = Some(
                u64::try_from(entry.offset())
                    .map_err(|_negative: std::num::TryFromIntError| SERVERFAULT)?,
            );
            let file = disk::server::lookup(&server, &pin, name, None)?;
            let metadata = Self::metadata(&file)?;
            let id = object::of(&self.identity_key, &file)?;
            let target = if metadata.is_symlink() {
                disk::held::target(&file)?.into_bytes()
            } else {
                Vec::new()
            };
            if metadata.is_dir() {
                if walk.folders.len() >= FOLDERS {
                    return Err(SERVERFAULT);
                }
                walk.folders.push(id);
            }
            *bytes = bytes
                .saturating_add(NODE)
                .saturating_add(name.len().next_multiple_of(4))
                .saturating_add(target.len().next_multiple_of(4));
            page.push(Listed {
                parent,
                folder: Some(folder),
                name: name.to_vec(),
                id,
                attr: attributes(&metadata, core.change_of(id)),
                target,
            });
        }
        Ok(None)
    }
}
