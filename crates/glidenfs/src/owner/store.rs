//! What of the table must survive a restart: the grants, the numbers never to
//! be given again, and who each owner is and whether its log can still be
//! saved. And each owner's mark, an attribute of a file of its own: how far its
//! changes have run, how far they are saved, a count that never stands still,
//! and the room left to each of its grants. A sync moves only the mark, so the
//! table's `durable` and room may be behind: for a grant the mark lists, the
//! mark's room is the one a restart takes.
//!
//! The clients may leave the volume no room: the table's two files are made
//! at start and saved by exchange, and an owner's mark file is made, its
//! attribute at its full length, before its first grant is answered, so that no
//! later save needs an inode, a directory entry or a block.
use crate::{
    invalid, report::report, volume::DurableDirectory, volume::NO_RECORD, xdr::Input, xdr::Output,
};
use glidenfs_kernels::ownership::{
    Boot, GrantId, Millis, NodeId, OwnerId, Position, Principal,
    redo::{self, Mark},
    room::{Disk, Promise, SHARE, raised, room_at_saved, rooms_reloaded},
    server::{
        self, CLIENT_GRANTS, Event, Failure, Grant, Log, MAX_CHAINS, MAX_GRANTS, MAX_LOGS, Server,
    },
};
use glidenfs_wire::xdr::{Coded, Malformed};
use rustix::fs::OFlags;
use std::{
    io,
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};

const NAME: &str = "ownership";
const TEMPORARY: &str = "ownership.new";
/// The table and the marks beside it: a change to either's layout takes a new
/// number, and a volume of another number is refused at start.
const VERSION: u32 = 3;
const MARK_PREFIX: &str = "mark-";
/// The attribute of an owner's mark file that holds its mark.
const MARK: &str = "user.glidenfs.mark";
/// Its length, always: the mark, the owner, so that no two files hold the same
/// block (ext4 would share it, and a later write would need one of its own),
/// and a row for each grant one client may have; number 0 is an empty row.
const RECORD: usize = 24 + 16 + CLIENT_GRANTS * ROW;
/// A row of it: the grant's number, then the blocks and inodes left to it, in
/// the widths a [`SHARE`] fits.
const ROW: usize = 8 + 4 + 2;
/// The longest a mark may be. An attribute must fit one block of the file
/// system with ext4's header and its name, and a volume under 512 MiB is made
/// with blocks of 1 KiB (`mke2fs.conf`, "small").
const MOST_IN_A_SMALL_BLOCK: usize = 936;
#[allow(clippy::disallowed_macros, reason = "the compiler evaluates it")]
const _: () = assert!(RECORD <= MOST_IN_A_SMALL_BLOCK);
#[allow(clippy::cast_lossless, reason = "`From` is not const")]
#[allow(clippy::disallowed_macros, reason = "the compiler evaluates it")]
const _: () = assert!(SHARE.blocks <= u32::MAX as u64 && SHARE.inodes <= u16::MAX as u64);
/// What the largest table a server makes takes: its head, then every grant,
/// every folder of their chains and every log there may be ([`encode`]).
pub(super) const LARGEST: u64 =
    (4 + 8 + 8 + 4 + 4 + MAX_GRANTS * 44 + MAX_CHAINS * 8 + MAX_LOGS * 60) as u64;

pub(super) struct Store {
    directory: DurableDirectory,
    written: u64,
}

impl Store {
    pub(super) fn new(directory: DurableDirectory) -> Self {
        Self {
            directory,
            written: 0,
        }
    }

    /// The store of a server that goes on: the files are there, and hold the
    /// table as of `written`.
    pub(super) fn at(directory: DurableDirectory, written: u64) -> Self {
        Self { directory, written }
    }

    /// Make the table's files, if a volume does not have them yet.
    pub(super) fn provision(&self) -> io::Result<()> {
        self.directory.provision(NAME, TEMPORARY)
    }

    /// The file the owner's mark is set on, holding a mark: every later one
    /// replaces it where it is.
    pub(super) fn ensure_mark(&self, owner: OwnerId) -> io::Result<()> {
        let name = mark_name(owner);
        self.directory.create(&name)?;
        if self.directory.attribute::<RECORD>(&name, MARK)?.is_some() {
            return Ok(());
        }
        let none = Mark {
            position: Position(0),
            saved: Position(0),
            count: 0,
        };
        self.set_mark(owner, none, &[], true)
    }

    /// The owner's log has gone.
    pub(super) fn remove_mark(&self, owner: OwnerId) -> io::Result<()> {
        self.directory.remove(&mark_name(owner))
    }

    /// Every owner that has a mark file.
    pub(super) fn marked_owners(&self) -> io::Result<Vec<OwnerId>> {
        Ok(self
            .directory
            .names()?
            .iter()
            .filter_map(|name| name.strip_prefix(MARK_PREFIX))
            .filter_map(|owner| u128::from_str_radix(owner, 16).ok())
            .map(OwnerId)
            .collect())
    }

    pub(super) fn written(&self) -> u64 {
        self.written
    }

    pub(super) fn write(&mut self, generation: u64, bytes: &[u8]) -> io::Result<()> {
        self.directory.replace(NAME, TEMPORARY, bytes)?;
        self.written = generation;
        Ok(())
    }

    /// The mark of `owner` and the room it lists; at zero, and none, when it
    /// has no mark.
    pub(super) fn record(&self, owner: OwnerId) -> io::Result<(Mark, Vec<Promise>)> {
        let value: Option<[u8; RECORD]> = self.directory.attribute(&mark_name(owner), MARK)?;
        let value = value.unwrap_or([0; RECORD]);
        let mut bytes = value.iter().copied();
        let mut read = |width: usize| {
            let number = bytes.by_ref().take(width);
            number.fold(0_u64, |number, byte| number << 8 | u64::from(byte))
        };
        let mark = Mark {
            position: Position(read(8)),
            saved: Position(read(8)),
            count: read(8),
        };
        // The owner, two words: nothing reads it.
        read(8);
        read(8);
        let rooms = std::iter::repeat_with(|| Promise {
            number: GrantId(read(8)),
            left: Disk {
                blocks: read(4),
                inodes: read(2),
            },
        })
        .take(CLIENT_GRANTS)
        .filter(|room| room.number.0 != 0)
        .collect();
        Ok((mark, rooms))
    }

    /// Move the mark of `owner` to `reached`, never back. It is on disk before
    /// any change made after it. With `saved`, for a caller that has written
    /// out the data up to `reached`, it is on disk on return, says that
    /// `reached` is saved, and lists `saved` as the room left to the owner's
    /// grants. Without, the room listed stays.
    pub(super) fn mark(
        &self,
        owner: OwnerId,
        reached: Position,
        saved: Option<&[Promise]>,
    ) -> io::Result<()> {
        let (old, listed) = self.record(owner)?;
        self.set_mark(
            owner,
            redo::marked(old, reached, saved.is_some()),
            saved.unwrap_or(&listed),
            saved.is_some(),
        )
    }

    /// List `now` as the room left to the grants of `owner`, on disk on return,
    /// where some grant has more than a restart would give it: before its
    /// holder is told of room set aside again. Nothing is written otherwise.
    pub(super) fn keep_rooms(&self, owner: OwnerId, now: &Vec<Promise>) -> io::Result<()> {
        let (old, listed) = self.record(owner)?;
        if !raised(&listed, now) {
            return Ok(());
        }
        self.set_mark(owner, redo::marked(old, Position(0), false), now, true)
    }

    /// The mark of `owner`, whose log a restarted server is told ends at `end`:
    /// taken back to that where it says more ([`redo::cut`]), on disk on
    /// return.
    pub(super) fn mark_within(&self, owner: OwnerId, end: Position) -> io::Result<Mark> {
        let (old, listed) = self.record(owner)?;
        let new = redo::cut(old, end);
        if new.position == old.position {
            return Ok(old);
        }
        self.set_mark(owner, new, &listed, true)?;
        Ok(new)
    }

    fn set_mark(&self, owner: OwnerId, new: Mark, rooms: &[Promise], sync: bool) -> io::Result<()> {
        if rooms.len() > CLIENT_GRANTS {
            return Err(invalid("more grants than one client may have"));
        }
        let mut bytes = Vec::with_capacity(RECORD);
        for word in [new.position.0, new.saved.0, new.count] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        bytes.extend_from_slice(&owner.0.to_be_bytes());
        for room in rooms {
            let (Ok(blocks), Ok(inodes)) = (
                u32::try_from(room.left.blocks),
                u16::try_from(room.left.inodes),
            ) else {
                return Err(invalid("more room than a share"));
            };
            bytes.extend_from_slice(&room.number.0.to_be_bytes());
            bytes.extend_from_slice(&blocks.to_be_bytes());
            bytes.extend_from_slice(&inodes.to_be_bytes());
        }
        bytes.resize(RECORD, 0);
        self.directory
            .set_attribute(&mark_name(owner), MARK, &bytes, sync)
    }

    /// The saved table after a restart, and whether it holds anything. Where
    /// the export no longer `lends`, every grant in it ends here, and that is
    /// on disk before the table is used.
    pub(super) fn load(&mut self, lease: Millis, lends: bool) -> io::Result<(Server, bool)> {
        let Some(file) = self.directory.existing(NAME, OFlags::RDONLY)? else {
            return Ok((Server::after(lease, unused_numbers()?), false));
        };
        let mut bytes = Vec::new();
        file.take(LARGEST + 1).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > LARGEST) {
            return Err(invalid("ownership table too large"));
        }
        if bytes == NO_RECORD {
            return Ok((Server::after(lease, unused_numbers()?), false));
        }
        let mut server =
            decode(&bytes, lease).map_err(|Malformed| invalid("ownership table malformed"))?;
        // The table may be an older copy put back: its holders remember numbers
        // it has not counted, and take no grant numbered at or below them.
        server.last = GrantId(server.last.0.max(unused_numbers()?.0));
        // The room a sync or a top-up listed since the table was written.
        for log in &server.logs {
            server.rooms = rooms_reloaded(&server.rooms, &self.record(log.owner)?.1);
        }
        for log in &mut server.logs {
            let saved = redo::reloaded(log.durable, self.record(log.owner)?.0, log.unsaved);
            // Nothing that was running counts until its holder sends it again.
            (log.started, log.applied, log.durable) = (saved, saved, saved);
        }
        let (mut server, _) = server::step(server, Event::Restarted, Millis(0));
        if !lends && !server.grants.is_empty() {
            report(format_args!(
                "the export lends no folder: {} grants end, what their holders had not sent is lost",
                server.grants.len()
            ));
            // Nothing runs just after a restart, so each owner ends at once.
            while let Some(owner) = server.grants.first().map(|grant| grant.owner) {
                let held = server.grants.len();
                (server, _) = server::step(server, Event::OwnerEnded { owner }, Millis(0));
                if server.grants.len() == held {
                    return Err(invalid("an owner's grants did not end"));
                }
            }
            let bytes =
                encode(&server).map_err(|Malformed| invalid("ownership table too large"))?;
            self.write(0, &bytes)?;
        }
        let held = !server.grants.is_empty() || !server.logs.is_empty();
        Ok((server, held))
    }
}

/// Where an export with no table, or one read back, starts its grant numbers:
/// microseconds since 1970, which is past every number a lost or newer table
/// gave unless it gave more than one a microsecond. With a clock that stands
/// before the lost table's start
/// the numbers come out lower: such a holder is then not lent the folder, which
/// stays plain NFS.
fn unused_numbers() -> io::Result<GrantId> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(since.as_micros())
        .map(GrantId)
        .map_err(io::Error::other)
}

fn mark_name(owner: OwnerId) -> String {
    format!("{MARK_PREFIX}{:032x}", owner.0)
}

fn wide(out: &mut Output, value: u128) {
    out.0.extend_from_slice(&value.to_be_bytes());
}

fn read_wide(x: &mut Input<'_>) -> Coded<u128> {
    Ok(u128::from_be_bytes(x.fixed()?))
}

pub(super) fn encode(server: &Server) -> Coded<Vec<u8>> {
    let mut out = Output::default();
    let count = |n: usize| u32::try_from(n).map_err(|_range: std::num::TryFromIntError| Malformed);
    out.word(VERSION);
    out.quad(server.last.0);
    out.quad(server.floor.0);
    out.word(count(server.grants.len())?);
    for grant in &server.grants {
        out.quad(grant.number.0);
        wide(&mut out, grant.owner.0);
        out.word(count(grant.node.len())?);
        grant.node.iter().for_each(|node| out.quad(node.0));
        // As a restart is to keep it, with the log saved as far as this table
        // says: what the changes past that took is not taken. A later sync
        // lists it in the owner's mark.
        let log = server.logs.iter().find(|log| log.owner == grant.owner);
        let upto = log.map_or(Position(0), |log| log.durable);
        let left = room_at_saved(&server.rooms, &server.taken, grant.number, upto);
        out.quad(left.blocks);
        out.quad(left.inodes);
    }
    out.word(count(server.logs.len())?);
    for log in &server.logs {
        wide(&mut out, log.owner.0);
        out.quad(log.principal.0);
        out.quad(log.boot.0);
        out.quad(log.durable.0);
        out.word(u32::from(log.unsaved));
        match log.failed {
            None => out.word(0),
            Some(failure) => {
                out.word(1);
                out.quad(failure.position.0);
                out.word(failure.errno);
            }
        }
    }
    Ok(out.0)
}

/// Lengths are checked against what is left: nothing is allocated for a count.
fn decode(bytes: &[u8], lease: Millis) -> Coded<Server> {
    let mut x = Input(bytes);
    if x.word()? != VERSION {
        return Err(Malformed);
    }
    let mut server = Server::new(lease);
    server.last = GrantId(x.quad()?);
    server.floor = Position(x.quad()?);
    for _ in 0..x.word()? {
        let number = GrantId(x.quad()?);
        let owner = OwnerId(read_wide(&mut x)?);
        let mut node = Vec::new();
        for _ in 0..x.word()? {
            node.push(NodeId(x.quad()?));
        }
        server.grants.push(Grant {
            number,
            owner,
            // Its owner's log says, below.
            principal: Principal(0),
            node,
        });
        let left = Disk {
            blocks: x.quad()?,
            inodes: x.quad()?,
        };
        server.rooms.push(Promise { number, left });
    }
    for _ in 0..x.word()? {
        let owner = OwnerId(read_wide(&mut x)?);
        let principal = Principal(x.quad()?);
        let boot = Boot(x.quad()?);
        let durable = Position(x.quad()?);
        let unsaved = x.boolean()?;
        let failed = if x.boolean()? {
            Some(Failure {
                position: Position(x.quad()?),
                errno: x.word()?,
            })
        } else {
            None
        };
        server.logs.push(Log {
            owner,
            principal,
            boot,
            started: durable,
            applied: durable,
            durable,
            failed,
            unsaved,
            ending: false,
            lapsed: false,
            fenced: None,
            heard: false,
            asked: Position(0),
            flushing: false,
            restarted: false,
        });
    }
    for grant in &mut server.grants {
        let of = server.logs.iter().find(|log| log.owner == grant.owner);
        grant.principal = of.ok_or(Malformed)?.principal;
    }
    x.end()?;
    Ok(server)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Scratch;
    use glidenfs_kernels::ownership::{
        LEASE,
        room::{Taken, left_of},
    };
    use std::{error::Error, fs};

    /// Every grant, every folder of chains and every log a server may hold,
    /// each log with its failure.
    fn largest() -> Server {
        let mut server = Server::new(LEASE);
        let each = MAX_CHAINS / MAX_GRANTS;
        for n in 0..MAX_GRANTS as u64 {
            server.grants.push(Grant {
                number: GrantId(n + 1),
                owner: OwnerId(u128::from(n + 1)),
                principal: Principal(n + 1),
                node: (0..each).map(|_| NodeId(n + 1)).collect(),
            });
        }
        server.last = GrantId(MAX_GRANTS as u64);
        for n in 0..MAX_LOGS as u64 {
            server.logs.push(Log {
                owner: OwnerId(u128::from(n + 1)),
                principal: Principal(n + 1),
                boot: Boot(1),
                started: Position(0),
                applied: Position(0),
                durable: Position(0),
                failed: Some(Failure {
                    position: Position(1),
                    errno: 5,
                }),
                unsaved: true,
                ending: false,
                lapsed: false,
                fenced: None,
                heard: true,
                asked: Position(0),
                flushing: false,
                restarted: false,
            });
        }
        server
    }

    /// The table says of a grant what a restart is to keep for it: what a
    /// change not yet saved took is not taken (audit 10 M1). The room lowered
    /// before a crash is what a restart gives, not the table's older figure; a batch mark keeps it; a top-up listed after it is
    /// given too.
    #[test]
    fn a_restart_takes_the_room_the_mark_lists() -> Result<(), Box<dyn Error>> {
        let scratch = Scratch::new()?;
        let directory = DurableDirectory::of(&fs::File::open(&scratch.0)?)?;
        let mut store = Store::new(directory);
        store.provision()?;
        let mut server = largest();
        server.grants.truncate(1);
        server.logs.truncate(1);
        let log = server.logs.first_mut().ok_or("no log")?;
        (log.failed, log.unsaved) = (None, false);
        let grant = server.grants.first().ok_or("no grant")?;
        let (number, owner) = (grant.number, grant.owner);
        let room = |blocks| Promise {
            number,
            left: Disk { blocks, inodes: 7 },
        };
        server.rooms = vec![room(1000)];
        server.taken = vec![Taken {
            owner,
            number,
            cut: Position(0),
            before: Disk::default(),
            after: Disk {
                blocks: 30,
                inodes: 0,
            },
        }];
        store.ensure_mark(owner)?;
        let bytes = encode(&server).map_err(|Malformed| "too large to encode")?;
        store.write(1, &bytes)?;
        let restored = |store: &mut Store| -> io::Result<u64> {
            let (loaded, _) = store.load(LEASE, true)?;
            Ok(left_of(&loaded.rooms, number).blocks)
        };
        assert_eq!(restored(&mut store)?, 1030);
        store.mark(owner, Position(3), Some(&[room(400)]))?;
        store.mark(owner, Position(5), None)?;
        assert_eq!(restored(&mut store)?, 400);
        store.keep_rooms(owner, &vec![room(900)])?;
        assert_eq!(restored(&mut store)?, 900);
        store.keep_rooms(owner, &vec![room(100)])?;
        assert_eq!(restored(&mut store)?, 900, "only a raise is written");
        Ok(())
    }

    /// A table put back from an older copy gives no number again that a holder
    /// may have been given since: it would take no grant of that number.
    #[test]
    fn a_table_read_back_counts_past_what_was_given_since() -> Result<(), Box<dyn Error>> {
        let scratch = Scratch::new()?;
        let directory = DurableDirectory::of(&fs::File::open(&scratch.0)?)?;
        let mut store = Store::new(directory);
        store.provision()?;
        let older = Server::after(LEASE, GrantId(5));
        let bytes = encode(&older).map_err(|Malformed| "too large to encode")?;
        store.write(1, &bytes)?;
        let given_since = unused_numbers()?;
        let (loaded, _) = store.load(LEASE, true)?;
        assert!(loaded.last.0 >= given_since.0);
        Ok(())
    }

    /// What the server may write, it reads again.
    #[test]
    fn the_largest_table_is_saved_and_loaded() -> Result<(), Box<dyn Error>> {
        let scratch = Scratch::new()?;
        let directory = DurableDirectory::of(&fs::File::open(&scratch.0)?)?;
        let mut store = Store::new(directory);
        store.provision()?;
        let bytes = encode(&largest()).map_err(|Malformed| "too large to encode")?;
        assert_eq!(bytes.len() as u64, LARGEST);
        store.write(1, &bytes)?;
        let (loaded, held) = store.load(LEASE, true)?;
        assert!(held);
        assert_eq!(loaded.grants.len(), MAX_GRANTS);
        assert_eq!(loaded.logs.len(), MAX_LOGS);
        Ok(())
    }
}
