//! The decoded arguments of EXCHANGE_ID, CREATE_SESSION and SEQUENCE, and
//! who sent the request (RFC 8881 §18.35, §18.36, §18.46).
use super::{Offer, StateProtection, read_channel};
use crate::limits::{MAX_REQUEST, SMALL_REQUEST};
use crate::nfs::error_size;
use crate::xdr::{Input, Result, refusable};
use glidenfs_kernels::admission::Principal;
use glidenfs_state::{Caller, Channel, ClientId, SessionId, User};

/// EXCHANGE_ID4args (RFC 8881 §18.35.1), decoded whole.
pub(crate) struct ExchangeArgs<'a> {
    pub(super) verifier: u64,
    pub(super) owner: &'a [u8],
    pub(super) flags: u32,
    pub(super) protection: StateProtection,
    /// nii_date is an nfstime4, whose nseconds must stay below 10^9
    /// (RFC 8881 §3.3.1), and nii_domain and nii_name are utf8str_cis, so
    /// INVAL for non-UTF-8 outside filenames is allowed by §14.4.
    pub(super) valid_impl: bool,
}

impl<'a> ExchangeArgs<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        let verifier = x.quad()?;
        let owner = x.opaque(1024)?;
        let flags = x.word()?;
        let protection = StateProtection::read(x)?;
        let valid_impl = if x.boolean()? {
            let domain = x.opaque(usize::MAX)?;
            let name = x.opaque(usize::MAX)?;
            x.quad()?;
            x.word()? < 1_000_000_000
                && std::str::from_utf8(domain).is_ok()
                && std::str::from_utf8(name).is_ok()
        } else {
            true
        };
        Ok(Self {
            verifier,
            owner,
            flags,
            protection,
            valid_impl,
        })
    }
}

/// CREATE_SESSION4args (RFC 8881 §18.36.1). The callback offer is decoded
/// whole, but a refusal in it is the operation's own answer, so it is kept
/// for [`super::create_session`] to report.
pub(crate) struct CreateSessionArgs {
    pub(super) client: ClientId,
    pub(super) seq: u32,
    pub(super) flags: u32,
    pub(super) fore: Channel,
    pub(super) back: Channel,
    pub(super) offer: Result<Offer>,
}

impl CreateSessionArgs {
    /// The callback offer was refused: the COMPOUND ends at this operation.
    pub(crate) fn refused(&self) -> bool {
        self.offer.is_err()
    }
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        let client = ClientId(x.quad()?);
        let seq = x.word()?;
        let flags = x.word()?;
        //= rfc8881.txt#section-2.10.6.4
        //# When the
        //# session is created (Section 18.36), for each channel (fore and back),
        //# the client and server negotiate the maximum-sized request they will
        //# send or process (ca_maxrequestsize), the maximum-sized reply they
        //# will return or process (ca_maxresponsesize), and the maximum-sized
        //# reply they will store in the reply cache (ca_maxresponsesize_cached).
        let fore = read_channel(x, MAX_REQUEST)?;
        let back = read_channel(x, SMALL_REQUEST)?;
        let offer = refusable(Offer::read(x))?;
        Ok(Self {
            client,
            seq,
            flags,
            fore,
            back,
            offer,
        })
    }
}

/// The most supplementary groups an AUTH_SYS credential carries (RFC 5531 §8.2).
pub(crate) const AUTH_SYS_MAX_GIDS: usize = 16;

/// The user an AUTH_SYS RPC names: client-asserted, so it never selects a
/// principal, but a retry under another one is a false retry (RFC 8881
/// §2.10.6.1.3.1). The stamp and machine name are not the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SysCred {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) gids: [u32; AUTH_SYS_MAX_GIDS],
    pub(crate) count: usize,
}

/// Who sent a request, as the replay check compares it. An unused group is
/// the invalid gid, so two group lists of different length never match.
pub(crate) fn caller(principal: &Principal, sys: Option<SysCred>) -> Caller {
    let user = sys.map(|sys| {
        let mut gids = [u32::MAX; AUTH_SYS_MAX_GIDS];
        for (to, from) in gids.iter_mut().zip(sys.gids.iter().take(sys.count)) {
            *to = *from;
        }
        User {
            uid: sys.uid,
            gid: sys.gid,
            gids,
        }
    });
    Caller {
        principal: principal.clone(),
        user,
    }
}

/// SEQUENCE4args (§18.46.1).
#[derive(Clone, Copy)]
pub(crate) struct Sequence {
    pub id: SessionId,
    pub(crate) serial: u32,
    pub(crate) slot: u32,
    pub(crate) highest: u32,
    pub(crate) cache: bool,
    pub(crate) next_error: usize,
}
impl Sequence {
    pub(crate) fn read(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            id: SessionId(u128::from_be_bytes(x.fixed()?)),
            serial: x.word()?,
            slot: x.word()?,
            highest: x.word()?,
            cache: x.boolean()?,
            next_error: error_size(x),
        })
    }
}
