use super::*;
use crate::status::{BADNAME, COMPLETE_ALREADY, INVAL, NAMETOOLONG};
use crate::{export::Export, ids::ClientId, testing};
use glidenfs_kernels::identity::Credentials;
use std::sync::OnceLock;

/// A volume served by an export, for the tests that call `Files` directly:
/// `compound(ClientId(n))` runs as client `n`'s session on the export's core.
pub(super) struct Served {
    pub(super) export: Export,
    clients: [OnceLock<Running>; 8],
}

impl std::ops::Deref for Served {
    type Target = Volume;
    fn deref(&self) -> &Volume {
        &self.export.volume
    }
}

impl Served {
    pub(super) fn new(path: &Path) -> Result<Self> {
        Self::over(Volume::new(path)?)
    }

    pub(super) fn over(volume: Volume) -> Result<Self> {
        Ok(Self {
            export: testing::export(volume)?,
            clients: Default::default(),
        })
    }

    /// Client `client`'s session, with its RECLAIM_COMPLETE not yet sent.
    fn session(&self, client: ClientId) -> Result<Running> {
        let mut args = Output::default();
        args.quad(1);
        args.opaque(&client.0.to_be_bytes())?;
        args.words(&[0, 0, 0]);
        let mut reply = Output::default();
        self.export.exchange(&args.0, &mut reply)?;
        let mut args = Output::default();
        args.quad(Input(&reply.0).quad()?);
        args.words(&[1, 0]);
        for _ in 0..2 {
            args.words(&[0, 65536, 65536, 256, 16, 1, 0]);
        }
        args.words(&[0, 0]);
        let mut reply = Output::default();
        self.export
            .create_session(&args.0, &mut reply, &mut Default::default())?;
        let session: [u8; 16] = Input(&reply.0).fixed()?;
        self.export.hold_slot(session, 0, 1)
    }

    pub(super) fn compound(&self, client: ClientId) -> Files<'_> {
        let at = usize::try_from(client.0).unwrap_or(usize::MAX);
        // A test helper over a table the tests size: a miss is a test bug.
        #[allow(clippy::expect_used)]
        let running = self
            .clients
            .get(at)
            .expect("a client below 8")
            .get_or_init(|| self.session(client).expect("a test session"));
        let volume = &self.export.volume;
        volume.compound(&self.export.core, running, volume.own())
    }
}

/// A user who owns nothing here, so that a permission check rests on the
/// kernel's answer and not on the owner's allowance.
static STRANGER: Credentials = Credentials {
    uid: u32::MAX - 2,
    gid: u32::MAX - 2,
    groups: Vec::new(),
};

impl Served {
    /// [`Served::compound`] for a user who owns none of the files.
    pub(super) fn stranger(&self, client: ClientId) -> Files<'_> {
        let mut files = self.compound(client);
        files.credentials = &STRANGER;
        files
    }

    pub(super) fn root_id(&self) -> ObjectId {
        self.export.volume.root.id
    }

    /// LOOKUP of `name` in `dir`, by client 7.
    pub(super) fn child(&self, dir: ObjectId, name: &[u8]) -> Result<ObjectId> {
        self.compound(ClientId(7)).child(dir, name)
    }

    /// The object a cold or resident handle names.
    pub(super) fn resolve(&self, id: ObjectId) -> Result<ObjectId> {
        self.compound(ClientId(7)).open_handle(&id)
    }

    pub(super) fn resident(&self, id: ObjectId) -> bool {
        self.export.core.view(id).is_some()
    }

    pub(super) fn change(&self, id: ObjectId) -> u64 {
        self.export.core.change_of(id)
    }

    /// The inode behind a handle.
    pub(super) fn inode(&self, id: ObjectId) -> Result<u64> {
        Ok(self.compound(ClientId(7)).view(id)?.pin.metadata()?.ino())
    }
}

impl Files<'_> {
    /// The client's RECLAIM_COMPLETE; a repeat is not a failure here.
    pub(super) fn reclaimed(&self) -> Result<()> {
        match self.run(Op::ReclaimComplete, shared::no_work) {
            Ok(_) | Err(COMPLETE_ALREADY) => Ok(()),
            Err(status) => Err(status),
        }
    }
}

mod recovery;

// A component4 as it arrives: XDR first, then the name rules.
fn wire_component(bytes: &[u8]) -> Result<&[u8]> {
    component(Input(bytes).opaque(usize::MAX)?)
}

#[test]
fn component_limits_apply_after_xdr_decoding() -> Result<()> {
    let mut args = Output::default();
    args.opaque(&[b'a'; 255])?;
    assert_eq!(wire_component(&args.0)?, &[b'a'; 255]);
    args.0.clear();
    args.opaque(&[b'a'; 256])?;
    assert_eq!(wire_component(&args.0), Err(NAMETOOLONG));
    args.0.pop();
    assert_eq!(wire_component(&args.0), Err(crate::xdr::BAD_XDR));
    Ok(())
}

#[test]
fn name_is_one_component() {
    assert_eq!(wire_component(&[0; 4]), Err(INVAL));
    for name in [b"..".as_slice(), b".", b"/", b"other/path", b"x\0y"] {
        let mut wire = Output::default();
        assert!(wire.opaque(name).is_ok());
        assert_eq!(wire_component(&wire.0), Err(BADNAME));
    }
}
