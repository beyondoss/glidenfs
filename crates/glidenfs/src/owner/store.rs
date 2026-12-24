//! What of the table must survive a restart: the grants, the numbers never to
//! be given again, and who each owner is and how far its log is durable. And
//! each owner's mark, a file of its own: the position up to which what it sent
//! is on disk, with a count that never stands still.
use crate::{invalid, report::report, volume::DurableDirectory, xdr::Input, xdr::Output};
use glidenfs_kernels::ownership::{
    Boot, GrantId, Millis, NodeId, OwnerId, Position, Principal,
    redo::{self, Mark},
    server::{self, Event, Failure, Grant, Log, Server},
};
use glidenfs_wire::xdr::{Coded, Malformed};
use rustix::fs::OFlags;
use std::{io, io::Read};

const NAME: &str = "ownership";
const TEMPORARY: &str = "ownership.new";
const VERSION: u32 = 1;
/// Above what `MAX_GRANTS` grants with chains of thousands encode to.
const LARGEST: u64 = 16 << 20;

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

    pub(super) fn written(&self) -> u64 {
        self.written
    }

    pub(super) fn write(&mut self, generation: u64, bytes: &[u8]) -> io::Result<()> {
        self.directory.replace(NAME, TEMPORARY, bytes)?;
        self.written = generation;
        Ok(())
    }

    /// Move the mark of `owner` to `reached`, never back.
    pub(super) fn mark(&self, owner: OwnerId, reached: Position) -> io::Result<()> {
        let name = format!("mark-{:032x}", owner.0);
        let old = match self.directory.existing(&name, OFlags::RDONLY)? {
            Some(mut file) => {
                let mut position = [0; 8];
                let mut count = [0; 8];
                file.read_exact(&mut position)?;
                file.read_exact(&mut count)?;
                Mark {
                    position: Position(u64::from_be_bytes(position)),
                    count: u64::from_be_bytes(count),
                }
            }
            None => Mark {
                position: Position(0),
                count: 0,
            },
        };
        let new = redo::marked(old, reached);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&new.position.0.to_be_bytes());
        bytes[8..].copy_from_slice(&new.count.to_be_bytes());
        self.directory
            .replace(&name, &format!("{name}.new"), &bytes)
    }

    /// The saved table after a restart, and whether it holds anything. Where
    /// the export no longer `lends`, every grant in it ends here, and that is
    /// on disk before the table is used.
    pub(super) fn load(&mut self, lease: Millis, lends: bool) -> io::Result<(Server, bool)> {
        let Some(file) = self.directory.existing(NAME, OFlags::RDONLY)? else {
            return Ok((Server::new(lease), false));
        };
        let mut bytes = Vec::new();
        file.take(LARGEST + 1).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > LARGEST) {
            return Err(invalid("ownership table too large"));
        }
        let server =
            decode(&bytes, lease).map_err(|Malformed| invalid("ownership table malformed"))?;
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

fn wide(out: &mut Output, value: u128) {
    out.0.extend_from_slice(&value.to_be_bytes());
}

fn read_wide(x: &mut Input<'_>) -> Coded<u128> {
    Ok(u128::from_be_bytes(x.fixed()?))
}

pub(super) fn encode(server: &Server) -> Coded<Vec<u8>> {
    let mut out = Output::default();
    let count = |n: usize| u32::try_from(n).map_err(|_| Malformed);
    out.word(VERSION);
    out.quad(server.last.0);
    out.quad(server.floor.0);
    out.word(count(server.grants.len())?);
    for grant in &server.grants {
        out.quad(grant.number.0);
        wide(&mut out, grant.owner.0);
        out.word(count(grant.node.len())?);
        grant.node.iter().for_each(|node| out.quad(node.0));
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
            node,
        });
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
            heard: false,
            asked: Position(0),
            flushing: false,
        });
    }
    x.end()?;
    Ok(server)
}
