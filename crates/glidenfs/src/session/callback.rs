//! Callback negotiation and path health (RFC 8881 §§18.33–36, 18.46, 19.1).
mod recall;
mod transport;
use super::*;
use recall::{Recall, Window};
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicUsize;
pub(crate) use transport::Links;

#[derive(Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) enum Security {
    #[default]
    Unavailable,
    AuthNone,
    AuthSys {
        stamp: u32,
        machine: Box<[u8]>,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    },
}

#[derive(Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct Callback {
    pub(super) program: u32,
    pub(super) security: Security,
}

pub(super) struct Offer {
    callback: Callback,
    missing_context: bool,
}

impl Offer {
    pub(super) fn read(x: &mut Input<'_>) -> Result<Self> {
        let program = x.word()?;
        let count = x.word()?;
        // The fixture accepts up to 16 alternatives and retains only the
        // first supported credential. Validate all remaining alternatives.
        if count > 16 {
            return Err(INVAL);
        }
        let mut security = Security::Unavailable;
        let mut missing_context = false;
        for _ in 0..count {
            match x.word()? {
                0 => {
                    if security == Security::Unavailable {
                        security = Security::AuthNone;
                    }
                }
                1 => {
                    let stamp = x.word()?;
                    let machine = x.opaque(255)?;
                    let uid = x.word()?;
                    let gid = x.word()?;
                    let n = x.word()?;
                    if n > 16 {
                        return Err(BAD_XDR);
                    }
                    if security == Security::Unavailable {
                        security = Security::AuthSys {
                            stamp,
                            machine: machine.into(),
                            uid,
                            gid,
                            groups: (0..n).map(|_| x.word()).collect::<Result<_>>()?,
                        };
                    } else {
                        x.take(n as usize * 4)?;
                    }
                }
                6 => {
                    if !matches!(x.word()?, 1..=3) {
                        return Err(BAD_XDR);
                    }
                    // Both opaque handles are borrowed within the RPC record.
                    x.opaque(usize::MAX)?;
                    x.opaque(usize::MAX)?;
                    missing_context = true;
                }
                _ => return Err(BAD_XDR),
            }
        }
        Ok(Self {
            callback: Callback { program, security },
            missing_context,
        })
    }

    // An unknown handle invalidates even a mixed offer. Delay the semantic
    // check until CREATE_SESSION can record its per-client replay result.
    pub(super) fn resolve(self) -> Result<Callback> {
        if self.missing_context {
            Err(Status(2))
        } else {
            Ok(self.callback)
        }
    }
}

impl Sessions {
    // Callback reception cannot pin leases. Recheck expiration and
    // incarnation under the registry lock after releasing the routes lock.
    fn renew_callback(&self, channel: &Arc<Backchannel>, volume: &Volume) -> Result<()> {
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
    pub(crate) fn backchannel_ctl(&self, x: &mut Input<'_>, budget: Budget) -> Result<()> {
        let callback = Offer::read(x)?.resolve()?;
        budget.check_end(x)?;
        budget.check(x, 0)?;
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
            0x200
        } else {
            0
        };
        let fault = if self.fault.load(Ordering::Acquire) {
            0x400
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
        let mut routes = channel.routes.lock().unwrap_or_else(|e| e.into_inner());
        routes.retired = true;
        channel
            .paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
    }
}

impl Callback {
    // RFC 5531 Appendix A. Validate the shorthand but keep sending the
    // original credential. An accepted void result must end at SUCCESS.
    fn check_null(&self, mut reply: Input<'_>) -> Result<()> {
        if !Self::accepted(&mut reply, self.sys())? {
            return Err(BAD_XDR);
        }
        reply.end()
    }

    fn sys(&self) -> bool {
        matches!(self.security, Security::AuthSys { .. })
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

    fn encode_header(&self, out: &mut Output, xid: u32, procedure: u32) -> Result<()> {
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
                    u32::try_from(groups.len()).map_err(|_| BAD_XDR)?,
                ]);
                out.words(groups);
                let size = u32::try_from(out.0.len() - offset - 4).map_err(|_| BAD_XDR)?;
                out.patch(offset, size)?;
            }
        }
        out.words(&[0, 0]);
        Ok(())
    }
}
