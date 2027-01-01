//! ADOPT: the opens and locks a holder answered alone, made at the server
//! before its grant goes back. State decides each one as it would an OPEN or a
//! LOCK; only the permission check differs, for a file under the grant.
use super::*;
use crate::core::Server;
use crate::status::{BAD_STATE, DENIED, SERVERFAULT};
use execute::{Args, Outcome};
use glidenfs_state::ClientId;
use shared::no_work;
use stateid::StateId;

/// The request the server runs for one page, in the owner's name.
pub(crate) struct Adopting<'a> {
    pub(crate) core: &'a Core,
    pub(crate) running: &'a Running,
    pub(crate) credentials: &'a Credentials,
    pub(crate) client: ClientId,
    /// The server still waits for reclaims: the page is admitted as what the
    /// holder held before the restart.
    pub(crate) held: bool,
}

/// A stateid as the wire carries it.
pub(crate) type Named = [u8; 16];

/// A lock the holder took under its open `open`, for its lock-owner `owner`.
pub(crate) struct Range {
    pub(crate) open: u64,
    pub(crate) owner: u64,
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) write: bool,
}

impl Volume {
    fn wire_id(&self, id: state::StateId) -> Result<Named> {
        let mut out = Output::default();
        StateId::from_state(id, self.boot).encode(&mut out);
        out.0.try_into().map_err(|_length: Vec<u8>| SERVERFAULT)
    }

    /// Open `file` for the open-owner `open`; `granted` says it lies under the
    /// grant. The same page again finds the open there and adds nothing.
    pub(crate) fn adopt_open(
        &self,
        by: &Adopting<'_>,
        file: ObjectId,
        open: u64,
        access: u32,
        granted: bool,
    ) -> Result<Named> {
        let mut files = self.compound(by.core, by.running, by.credentials, None);
        files.set(Handle::Real(file));
        files.view(file)?;
        let who = files.caller();
        let op = Op::OpenFh {
            file,
            owner: open.to_be_bytes().to_vec(),
            share: Share { access, deny: 0 },
            reclaim: false,
            held: by.held,
        };
        let mut args = if granted {
            Args::Adopt
        } else {
            Args::Names {
                second: false,
                folder_moved: false,
            }
        };
        let Res::Opened { stateid, .. } =
            files.run(op, |work| self.execute(&who, work, &mut args))?
        else {
            return Err(SERVERFAULT);
        };
        self.wire_id(stateid)
    }

    /// Lock `range`. NFS4ERR_BAD_STATEID for a lock under no open,
    /// NFS4ERR_DENIED for one another holds.
    pub(crate) fn adopt_lock(&self, by: &Adopting<'_>, range: &Range) -> Result<Named> {
        let (file, open) = by
            .core
            .open_under(by.client, &range.open.to_be_bytes())
            .ok_or(BAD_STATE)?;
        let mut files = self.compound(by.core, by.running, by.credentials, None);
        files.set(Handle::Real(file));
        files.view(file)?;
        let op = Op::Lock {
            file,
            locker: Locker::New {
                open,
                owner: range.owner.to_be_bytes().to_vec(),
            },
            offset: range.offset,
            length: range.length,
            write: range.write,
            reclaim: false,
            held: by.held,
        };
        match files.run(op, no_work)? {
            Res::Stateid(id) => self.wire_id(id),
            Res::Denied { .. } => Err(DENIED),
            _ => Err(SERVERFAULT),
        }
    }

    /// The descriptor of an adopted open, with the yes its holder gave kept on
    /// it, so that a later chmod does not take the open's I/O away.
    pub(super) fn open_adopted(&self, who: &AsCaller<'_>, pin: &File, access: u32) -> Outcome {
        disk::require_regular(&pin.metadata()?)?;
        let opened = disk::server::open_allowed(&AsServer::server(), pin, access)?;
        let fd: Arc<data::Descriptor> =
            self.data_slots
                .retain(opened, Key::from(&pin.metadata()?), access)?;
        self.approve(who, pin, &fd, access)?;
        Ok(Done::Opened::<Server>(fd))
    }
}
