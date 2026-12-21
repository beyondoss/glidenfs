//! Callback negotiation and path health (RFC 8881 §§18.33–36, 18.46, 19.1).
#[cfg(test)]
pub(crate) mod credentials;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) mod gss;
mod recall;
mod transport;
use super::*;
use crate::status::{DELAY, INVAL, NOENT};
use glidenfs_kernels::callback_security::{Choice, Offered, choose};
use recall::Recall;
pub(in crate::session) use recall::Window;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicUsize;
pub(crate) use transport::Links;

#[cfg(feature = "krb5i")]
pub(super) use crate::rpc::krb5i::Peer;
// Without the feature no RPCSEC_GSS context can exist.
#[cfg(not(feature = "krb5i"))]
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub(super) enum Peer {}
#[cfg(not(feature = "krb5i"))]
impl Peer {
    pub(super) fn is_live(&self) -> bool {
        match *self {}
    }
    pub(super) fn seq(&self) -> Option<u32> {
        match *self {}
    }
    pub(super) fn mic(&self, _: &[u8]) -> Option<Vec<u8>> {
        match *self {}
    }
    pub(super) fn verify(&self, _: &[u8], _: &[u8]) -> bool {
        match *self {}
    }
}

/// RFC 8881 §18.36.3 `gss_cb_handles4` after resolution: the back handle
/// the client maps to the context, and the context itself. The service is
/// always integrity.
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub(super) struct Gss {
    handle: Box<[u8]>,
    peer: Peer,
}

#[derive(Default)]
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub(super) enum Security {
    #[default]
    Unavailable,
    AuthNone,
    Gss(Gss),
    AuthSys {
        stamp: u32,
        machine: Box<[u8]>,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    },
}

#[derive(Default)]
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub(super) struct Callback {
    pub(super) program: u32,
    pub(super) security: Security,
}

/// The longest GSS context handle that fits an RFC 5531 §8.2 credential body
/// (400 bytes) beside the four RFC 2203 §5.3.1 header words and its length.
const MAX_HANDLE: usize = 400 - 16 - 4;

enum Alt {
    None,
    Sys {
        stamp: u32,
        machine: Box<[u8]>,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    },
    Gss {
        service: u32,
        from_server: Box<[u8]>,
        from_client: Box<[u8]>,
    },
}

pub(crate) struct Offer {
    program: u32,
    alts: Vec<Alt>,
}

/// Callback security offers whose back handle the peer malformed.
pub(crate) static MALFORMED_HANDLES: crate::server::Counter = crate::server::Counter::new();

impl Offer {
    pub(crate) fn read(x: &mut Input<'_>) -> Result<Self> {
        let program = x.word()?;
        let count = x.word()?;
        // The fixture accepts up to 16 alternatives. Validate all of them.
        if count > 16 {
            return Err(INVAL);
        }
        let mut alts = Vec::with_capacity(count as usize);
        for _ in 0..count {
            alts.push(match x.word()? {
                0 => Alt::None,
                1 => {
                    let stamp = x.word()?;
                    let machine = x.opaque(255)?.into();
                    let uid = x.word()?;
                    let gid = x.word()?;
                    let n = x.word()?;
                    if n > 16 {
                        return Err(BAD_XDR);
                    }
                    Alt::Sys {
                        stamp,
                        machine,
                        uid,
                        gid,
                        groups: (0..n).map(|_| x.word()).collect::<Result<_>>()?,
                    }
                }
                6 => {
                    let service = x.word()?;
                    if !matches!(service, 1..=3) {
                        return Err(BAD_XDR);
                    }
                    // RFC 5531 §8.2: a credential body is at most 400 bytes,
                    // and RFC 2203 §5.3.1 spends 16 on version, procedure,
                    // sequence and service plus 4 on the handle length. A
                    // longer handle could never name a context in a call.
                    let from_server = x.opaque(MAX_HANDLE)?.into();
                    // The back handle is sent in a credential: same limit,
                    // held lower here to leave room.
                    // A peer's malformed handle is answered INVAL, whether too
                    // long or truncated; the count is how an operator sees it.
                    let from_client = x
                        .opaque(256)
                        .map_err(|_| {
                            MALFORMED_HANDLES.bump(
                                "callback_handle_malformed",
                                &"opaque over 256 bytes or truncated",
                            );
                            INVAL
                        })?
                        .into();
                    Alt::Gss {
                        service,
                        from_server,
                        from_client,
                    }
                }
                _ => return Err(BAD_XDR),
            });
        }
        Ok(Self { program, alts })
    }

    // RFC 8881 §2.10.8.2: use an offered flavor, never an unoffered one.
    // `callback_security::choose` decides. An unknown handle invalidates even
    // a mixed offer. Delay the semantic check until CREATE_SESSION can
    // record its per-client replay result.
    pub(super) fn resolve(&self, sessions: &Sessions) -> Result<Callback> {
        // Pair each alternative with the live context its handle names.
        let alts: Vec<(&Alt, Option<Peer>)> = self
            .alts
            .iter()
            .map(|alt| {
                let peer = match alt {
                    Alt::Gss { from_server, .. } => sessions.peer(from_server),
                    _ => None,
                };
                (alt, peer)
            })
            .collect();
        let offered: Vec<Offered> = alts
            .iter()
            .map(|(alt, peer)| match alt {
                Alt::None => Offered::AuthNone,
                Alt::Sys { .. } => Offered::AuthSys,
                Alt::Gss { service, .. } => Offered::Gss {
                    service: *service,
                    known: peer.is_some(),
                },
            })
            .collect();
        let security = match choose(sessions.protected(), &offered) {
            Choice::UnknownHandle => return Err(NOENT),
            Choice::NoUsable => Security::Unavailable,
            Choice::Pick(i) => match alts.into_iter().nth(i) {
                Some((Alt::None, _)) => Security::AuthNone,
                Some((
                    Alt::Sys {
                        stamp,
                        machine,
                        uid,
                        gid,
                        groups,
                    },
                    _,
                )) => Security::AuthSys {
                    stamp: *stamp,
                    machine: machine.clone(),
                    uid: *uid,
                    gid: *gid,
                    groups: groups.clone(),
                },
                Some((
                    Alt::Gss {
                        from_client: handle,
                        ..
                    },
                    Some(peer),
                )) => Security::Gss(Gss {
                    handle: handle.clone(),
                    peer,
                }),
                _ => return Err(INVAL),
            },
        };
        Ok(Callback {
            program: self.program,
            security,
        })
    }
}

impl Sessions {
    // Callback reception cannot pin leases. Recheck expiration and
    // incarnation under the registry lock after releasing the routes lock.
    pub(in crate::session) fn renew_callback(
        &self,
        channel: &Arc<Backchannel>,
        volume: &Volume,
    ) -> Result<()> {
        let mut table = lock(&self.table)?;
        let now = Instant::now();
        table.expire(volume, now)?;
        if let Some(s) = table.sessions.get(&channel.id)
            && Arc::ptr_eq(&s.callback, channel)
            && let Some(c) = table.clients.get(&s.client)
        {
            let mut last = lock(&c.last_renewal)?;
            *last = now.max(*last);
        }
        Ok(())
    }
}

impl Session {
    pub(crate) fn backchannel_ctl(
        &self,
        offer: &Result<Offer>,
        budget: Budget,
        sessions: &Sessions,
    ) -> Result<()> {
        let callback = offer.as_ref().map_err(|e| *e)?.resolve(sessions)?;
        budget.check(0)?;
        let mut routes = lock(&self.callback.routes)?;
        routes.epoch = routes.epoch.checked_add(1).ok_or(DELAY)?;
        routes.config = callback;
        self.callback
            .paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
        self.callback.update_loss(&routes);
        routes.notify();
        Ok(())
    }
}

// Connections own their probes. The session retains only notification
// handles, and the client shares one count across all its sessions.
#[derive(Default)]
pub(super) struct Backchannel {
    pub(super) routes: Mutex<Routes>,
    paths: Arc<AtomicUsize>,
    lost: AtomicBool,
    id: SessionId,
    back: Channel,
    window: AtomicU32,
    fault: AtomicBool,
    advancing: AtomicBool,
}

#[derive(Default)]
pub(super) struct Routes {
    epoch: u64,
    recall: Recall,
    pub(super) config: Callback,
    confirmed: usize,
    retired: bool,
    peers: Vec<Weak<transport::Wake>>,
}

impl Routes {
    fn notify(&self) {
        for peer in self.peers.iter().filter_map(Weak::upgrade) {
            peer.notify();
        }
    }
}

impl Backchannel {
    pub(super) fn new(
        config: Callback,
        paths: Arc<AtomicUsize>,
        id: SessionId,
        back: Channel,
        highest: u32,
    ) -> Self {
        Self {
            routes: Mutex::new(Routes {
                config,
                ..Routes::default()
            }),
            paths,
            id,
            back,
            window: AtomicU32::new(Window::initial(highest)),
            fault: AtomicBool::new(false),
            advancing: AtomicBool::new(false),
            lost: AtomicBool::new(false),
        }
    }

    pub(super) fn status(&self) -> u32 {
        let client = if self.paths.load(Ordering::Acquire) == 0 {
            CB_PATH_DOWN
        } else {
            0
        };
        let session = if self.lost.load(Ordering::Acquire) {
            CB_PATH_DOWN_SESSION
        } else {
            0
        };
        let fault = if self.fault.load(Ordering::Acquire) {
            BACKCHANNEL_FAULT
        } else {
            0
        };
        client | session | fault
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // A callback worker can still be finishing an RPC after the
        // registry released the session and its slot reservation.
        let channel = &self.callback;
        let Ok(mut routes) = lock(&channel.routes) else {
            return;
        };
        routes.retired = true;
        channel
            .paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
    }
}

/// How a callback's reply is verified. Retained per call: BACKCHANNEL_CTL
/// can change a session's credentials while an earlier callback is on the wire.
#[cfg_attr(test, derive(PartialEq, Eq, Debug))]
pub(super) enum Reply {
    Plain,
    Sys,
    /// The call's RPCSEC_GSS sequence number, which the reply verifier must sign.
    Gss {
        peer: Peer,
        seq: u32,
    },
}

impl Reply {
    pub(super) fn sys(&self) -> bool {
        matches!(self, Self::Sys)
    }

    // RFC 2203 §5.3.3.2 and §5.3.3.4.2. An accepted reply to an integrity
    // call carries a verifier that is a MIC of the call's sequence number
    // and results wrapped as `{seq_num, results}` with their MIC. Return
    // the reply as if no RPCSEC_GSS were used. A rejected or failed reply
    // has nothing to verify and only ends the attempt.
    pub(super) fn open<'a>(&self, bytes: &'a [u8]) -> Result<std::borrow::Cow<'a, [u8]>> {
        let Self::Gss { peer, seq } = self else {
            return Ok(bytes.into());
        };
        let mut x = Input(bytes);
        if x.word()? != 0 {
            return Ok(bytes.into());
        }
        let flavor = x.word()?;
        let verifier = x.opaque(400)?;
        let status = x.word()?;
        let mut plain = vec![0; 12];
        if status != 0 {
            plain.extend_from_slice(&status.to_be_bytes());
            plain.extend_from_slice(x.0);
            return Ok(plain.into());
        }
        if flavor != 6 || !peer.verify(&seq.to_be_bytes(), verifier) {
            return Err(BAD_XDR);
        }
        let body = x.opaque(usize::MAX)?;
        let tag = x.opaque(usize::MAX)?;
        x.end()?;
        if !peer.verify(body, tag) {
            return Err(BAD_XDR);
        }
        let mut data = Input(body);
        if data.word()? != *seq {
            return Err(BAD_XDR);
        }
        plain.extend_from_slice(&0u32.to_be_bytes());
        plain.extend_from_slice(data.0);
        Ok(plain.into())
    }

    // RFC 5531 Appendix A. Validate the shorthand but keep sending the
    // original credential. An accepted void result must end at SUCCESS.
    pub(super) fn check_null(&self, reply: &[u8]) -> Result<()> {
        let reply = self.open(reply)?;
        let mut reply = Input(&reply);
        if !Callback::accepted(&mut reply, self.sys())? {
            return Err(BAD_XDR);
        }
        reply.end()
    }
}

impl Callback {
    /// The credential can still be used: RPCSEC_GSS contexts end.
    pub(super) fn usable(&self) -> bool {
        match &self.security {
            Security::Unavailable => false,
            Security::Gss(g) => g.peer.is_live(),
            _ => true,
        }
    }

    // RFC 5531 §9. Distinguish a definitive RPC rejection (false)
    // from a reply whose execution outcome cannot be established.
    fn accepted(reply: &mut Input<'_>, sys: bool) -> Result<bool> {
        match reply.word()? {
            0 => {}
            1 => {
                match reply.word()? {
                    0 => {
                        reply.take(8)?;
                    }
                    1 => {
                        reply.word()?;
                    }
                    _ => return Err(BAD_XDR),
                }
                reply.end()?;
                return Ok(false);
            }
            _ => return Err(BAD_XDR),
        }
        match (reply.word()?, reply.opaque(400)?) {
            (0, []) => {}
            (2, bytes) if sys => {
                let mut short = Input(bytes);
                if short.word()? != 2 {
                    return Err(BAD_XDR);
                }
                short.opaque(400)?;
                short.end()?;
            }
            _ => return Err(BAD_XDR),
        }
        match reply.word()? {
            0 => return Ok(true),
            1 | 3 | 4 => {}
            2 => {
                reply.take(8)?;
            }
            _ => return Err(BAD_XDR),
        }
        reply.end()?;
        Ok(false)
    }

    // Without RPCSEC_GSS support the credential arm cannot run.
    #[cfg_attr(not(feature = "krb5i"), allow(unreachable_code))]
    fn encode_header(&self, out: &mut Output, xid: u32, procedure: u32) -> Result<Reply> {
        // RFC 5662 NFS_CB version 1 and Linux nfsd agree here, despite
        // §18.36.3 of RFC 8881 naming version 4 in the prose.
        out.0.clear();
        out.words(&[0, xid, 0, 2, self.program, 1, procedure]);
        match &self.security {
            Security::Unavailable => return Err(INVAL),
            Security::AuthNone => out.words(&[0, 0]),
            Security::AuthSys {
                stamp,
                machine,
                uid,
                gid,
                groups,
            } => {
                out.word(1);
                let offset = out.0.len();
                out.words(&[0, *stamp]);
                out.opaque(machine)?;
                out.words(&[
                    *uid,
                    *gid,
                    // discard: TryFromIntError carries no information; the size is the caller's
                    u32::try_from(groups.len()).map_err(|_| BAD_XDR)?,
                ]);
                out.words(groups);
                // discard: TryFromIntError carries no information; the size is the caller's
                let size = u32::try_from(out.0.len() - offset - 4).map_err(|_| BAD_XDR)?;
                out.patch(offset, size)?;
            }
            Security::Gss(Gss { handle, peer }) => {
                // RFC 2203 §5.3.1: the credential names the back handle and the
                // integrity service the client chose; the verifier is a MIC of
                // the header through the credential.
                let seq = peer.seq().ok_or(INVAL)?;
                // discard: TryFromIntError carries no information
                let size = u32::try_from(16 + 4 + handle.len().next_multiple_of(4))
                    .map_err(|_| BAD_XDR)?;
                out.words(&[6, size, 1, 0, seq, 2]);
                out.opaque(handle)?;
                let tag = peer.mic(out.0.get(4..).ok_or(INVAL)?).ok_or(INVAL)?;
                out.word(6);
                out.opaque(&tag)?;
                return Ok(Reply::Gss {
                    peer: peer.clone(),
                    seq,
                });
            }
        }
        out.words(&[0, 0]);
        Ok(if matches!(self.security, Security::AuthNone) {
            Reply::Plain
        } else {
            Reply::Sys
        })
    }

    // RFC 2203 §5.3.2.2. Wrap the arguments written after the header.
    fn seal(out: &mut Output, body: usize, reply: &Reply) -> Result<()> {
        let Reply::Gss { peer, seq } = reply else {
            return Ok(());
        };
        let args = out.0.split_off(body);
        let mut data = Vec::with_capacity(4 + args.len());
        data.extend_from_slice(&seq.to_be_bytes());
        data.extend_from_slice(&args);
        let tag = peer.mic(&data).ok_or(INVAL)?;
        out.opaque(&data)?;
        out.opaque(&tag)
    }
}
