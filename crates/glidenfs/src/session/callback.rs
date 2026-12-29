//! Callback negotiation and path health (RFC 8881 §§18.33–36, 18.46, 19.1).
#[cfg(test)]
pub(crate) mod credentials;
mod recall;
mod table;
mod transport;
#[cfg(test)]
mod updates;
use crate::{
    status::{DELAY, INVAL},
    xdr::{BAD_XDR, Input, Output, Result},
};
use glidenfs_kernels::callback_security::{Choice, Offered, choose};
use std::sync::Arc;
pub(crate) use table::{Backchannel, Backchannels, CarriedBackchannel};
pub(crate) use transport::{CarriedLinks, Links};

/// SEQ4_STATUS_CB_PATH_DOWN, SEQ4_STATUS_CB_PATH_DOWN_SESSION and
/// SEQ4_STATUS_BACKCHANNEL_FAULT (RFC 8881 §18.46.3).
pub(crate) const CB_PATH_DOWN: u32 = 1;
pub(crate) const CB_PATH_DOWN_SESSION: u32 = 0x200;
pub(crate) const BACKCHANNEL_FAULT: u32 = 0x400;

#[derive(Clone, serde::Serialize, serde::Deserialize, Default)]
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

/// A backchannel's program and credential, as CREATE_SESSION and
/// BACKCHANNEL_CTL negotiate them.
#[derive(Clone, serde::Serialize, serde::Deserialize, Default)]
pub(crate) struct Callback {
    pub(super) program: u32,
    pub(super) security: Security,
}

enum Alt {
    None,
    Sys {
        stamp: u32,
        machine: Box<[u8]>,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    },
}

pub(crate) struct Offer {
    program: u32,
    alts: Vec<Alt>,
}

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
                        groups: (0..n)
                            .map(|_| x.word())
                            .collect::<std::result::Result<_, _>>()?,
                    }
                }
                _ => return Err(BAD_XDR),
            });
        }
        Ok(Self { program, alts })
    }

    // RFC 8881 §2.10.8.2: use an offered flavor, never an unoffered one.
    // `callback_security::choose` decides.
    pub(crate) fn resolve(&self) -> Result<Callback> {
        let offered: Vec<Offered> = self
            .alts
            .iter()
            .map(|alt| match alt {
                Alt::None => Offered::AuthNone,
                Alt::Sys { .. } => Offered::AuthSys,
            })
            .collect();
        let security = match choose(&offered) {
            Choice::NoUsable => Security::Unavailable,
            Choice::Pick(i) => match self.alts.get(i) {
                Some(Alt::None) => Security::AuthNone,
                Some(Alt::Sys {
                    stamp,
                    machine,
                    uid,
                    gid,
                    groups,
                }) => Security::AuthSys {
                    stamp: *stamp,
                    machine: machine.clone(),
                    uid: *uid,
                    gid: *gid,
                    groups: groups.clone(),
                },
                None => return Err(INVAL),
            },
        };
        Ok(Callback {
            program: self.program,
            security,
        })
    }
}

/// How a callback's reply is verified. Retained per call: BACKCHANNEL_CTL
/// can change a session's credentials while an earlier callback is on the wire.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy)]
pub(super) enum Reply {
    Plain,
    Sys,
}

impl Reply {
    pub(super) fn sys(self) -> bool {
        matches!(self, Self::Sys)
    }

    // RFC 5531 Appendix A. Validate the shorthand but keep sending the
    // original credential. An accepted void result must end at SUCCESS.
    pub(super) fn check_null(self, reply: &[u8]) -> Result<()> {
        let mut reply = Input(reply);
        if !Callback::accepted(&mut reply, self.sys())? {
            return Err(BAD_XDR);
        }
        Ok(reply.end()?)
    }
}

impl Callback {
    /// A credential was negotiated.
    pub(crate) fn usable(&self) -> bool {
        !matches!(self.security, Security::Unavailable)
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
                close_body(out, offset)?;
            }
        }
        out.words(&[0, 0]);
        Ok(if matches!(self.security, Security::AuthNone) {
            Reply::Plain
        } else {
            Reply::Sys
        })
    }
}

/// Write at `offset`, where a zero stands for it, the length of the
/// `opaque_auth` body that follows.
fn close_body(out: &mut Output, offset: usize) -> Result<()> {
    // discard: TryFromIntError carries no information; the size is the caller's
    let size = out
        .0
        .len()
        .checked_sub(offset.saturating_add(4))
        .and_then(|size| u32::try_from(size).ok())
        .ok_or(BAD_XDR)?;
    Ok(out.patch(offset, size)?)
}
