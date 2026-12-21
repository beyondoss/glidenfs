//! The decoded arguments of EXCHANGE_ID, CREATE_SESSION and SEQUENCE, and
//! who sent the request (RFC 8881 §18.35, §18.36, §18.46).
use super::*;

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
/// for [`Sessions::create_for`] to report.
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
        let fore = Channel::read(x)?;
        let back = Channel::read(x)?;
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

/// Who sent a request: the admitted principal (GSS name or attested peer) and,
/// under AUTH_SYS, the user it named.
#[derive(Clone, Default)]
pub(crate) struct Caller {
    pub(super) principal: Option<Arc<Principal>>,
    pub(super) sys: Option<SysCred>,
}
impl Caller {
    pub(crate) fn new(principal: Option<Arc<Principal>>, sys: Option<SysCred>) -> Self {
        Self { principal, sys }
    }

    pub(super) fn same(&self, other: &Self) -> bool {
        self.sys == other.sys
            && match (&self.principal, &other.principal) {
                (Some(a), Some(b)) => same_principal(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

#[derive(Clone)]
pub(crate) struct Sequence {
    /// Who sent this request. Set by the dispatcher, never decoded.
    pub(crate) caller: Caller,
    pub id: SessionId,
    pub(super) serial: u32,
    pub(super) slot: u32,
    pub(super) highest: u32,
    pub(super) cache: bool,
    pub(super) next_error: usize,
    /// The client owes a reclaim: set by the dispatcher from `Volume::reclaim_needed`.
    pub(crate) reclaim_needed: bool,
    /// The client lost state to a conflict while its lease had lapsed: set by
    /// the dispatcher from `Volume::some_state_revoked`.
    pub(crate) revoked: bool,
}
impl Sequence {
    /// The sequence ID of the request, for tests.
    #[cfg(test)]
    pub(crate) fn serial(&self) -> u32 {
        self.serial
    }

    /// The slot of the request, for tests.
    #[cfg(test)]
    pub(crate) fn slot(&self) -> u32 {
        self.slot
    }

    pub(crate) fn read(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            caller: Caller::default(),
            id: x.fixed()?,
            serial: x.word()?,
            slot: x.word()?,
            highest: x.word()?,
            cache: x.boolean()?,
            next_error: error_size(x),
            reclaim_needed: false,
            revoked: false,
        })
    }
}
