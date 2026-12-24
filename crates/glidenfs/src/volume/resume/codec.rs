//! The bytes of `.glidenfs-state`: a version, what the start compares, then
//! `state::Image` in XDR. A reader refuses anything it does not know, to the
//! last byte.
use super::Saved;
use crate::core::{ObjectId, Server};
use crate::xdr::{BAD_XDR, Input, Output, Result};
use glidenfs_kernels::{admission::Principal, grace::Kind, range::Range};
use glidenfs_state::{
    Channel, ClientId, ClientImage, CreateImage, HeldImage, Image, MAX_OWNER, SessionId,
    StateImage, Types,
};

type Object = <Server as Types>::Object;

const MAGIC: [u8; 6] = *b"GNFSST";
/// Raised when the layout changes, as saving delegations will.
const VERSION: u32 = 1;
/// The longest GSS source name read back.
const MAX_PRINCIPAL: usize = 64 << 10;

const PRINCIPAL_PEER: u32 = 0;
const PRINCIPAL_GSS: u32 = 1;
const HELD_OPEN: u32 = 0;
const HELD_LOCK: u32 = 1;
const HELD_REVOKED: u32 = 2;
const RECORD_NONE: u32 = 0;
const RECORD_PARTICIPANT: u32 = 1;
const RECORD_ELIGIBLE: u32 = 2;

pub(super) fn encode(saved: &Saved) -> Result<Vec<u8>> {
    let mut out = Output::default();
    out.0.extend_from_slice(&MAGIC);
    out.word(VERSION);
    out.quad(saved.epoch);
    out.0.extend_from_slice(&saved.policy);
    out.0.extend_from_slice(&saved.boot);
    out.quad(saved.image.time);
    out.quad(saved.image.issued);
    count(&mut out, saved.image.clients.len())?;
    for client in &saved.image.clients {
        put_client(&mut out, client)?;
    }
    count(&mut out, saved.image.stateids.len())?;
    for stateid in &saved.image.stateids {
        put_stateid(&mut out, stateid)?;
    }
    count(&mut out, saved.image.ranges.len())?;
    for (other, range) in &saved.image.ranges {
        out.quad(*other);
        out.quad(range.lo);
        out.quad(range.hi);
        flag(&mut out, range.write);
    }
    Ok(out.0)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Saved> {
    let mut input = Input(bytes);
    if input.fixed::<6>()? != MAGIC || input.word()? != VERSION {
        return Err(BAD_XDR);
    }
    let epoch = input.quad()?;
    let policy = input.fixed()?;
    let boot = input.fixed()?;
    let image = Image {
        time: input.quad()?,
        issued: input.quad()?,
        clients: list(&mut input, client)?,
        stateids: list(&mut input, stateid)?,
        ranges: list(&mut input, |input| {
            let other = input.quad()?;
            let range = Range {
                lo: input.quad()?,
                hi: input.quad()?,
                write: input.boolean()?,
            };
            Ok((other, range))
        })?,
    };
    input.end()?;
    Ok(Saved {
        epoch,
        policy,
        boot,
        image,
    })
}

fn flag(out: &mut Output, set: bool) {
    out.word(u32::from(set));
}

fn count(out: &mut Output, n: usize) -> Result<()> {
    let Ok(n) = u32::try_from(n) else {
        return Err(BAD_XDR);
    };
    out.word(n);
    Ok(())
}

/// A counted list. Nothing is allocated ahead of what the bytes hold.
fn list<T>(input: &mut Input<'_>, item: impl Fn(&mut Input<'_>) -> Result<T>) -> Result<Vec<T>> {
    let mut all = Vec::new();
    for _ in 0..input.word()? {
        all.push(item(input)?);
    }
    Ok(all)
}

fn optional<T>(
    input: &mut Input<'_>,
    item: impl FnOnce(&mut Input<'_>) -> Result<T>,
) -> Result<Option<T>> {
    if input.boolean()? {
        item(input).map(Some)
    } else {
        Ok(None)
    }
}

fn put_optional(out: &mut Output, value: Option<u64>) {
    flag(out, value.is_some());
    if let Some(value) = value {
        out.quad(value);
    }
}

fn put_channel(out: &mut Output, c: &Channel) {
    out.words(&[c.request, c.response, c.cached, c.ops, c.slots]);
}

fn channel(input: &mut Input<'_>) -> Result<Channel> {
    Ok(Channel {
        request: input.word()?,
        response: input.word()?,
        cached: input.word()?,
        ops: input.word()?,
        slots: input.word()?,
    })
}

fn put_client(out: &mut Output, c: &ClientImage) -> Result<()> {
    out.quad(c.id.0);
    out.opaque(&c.owner)?;
    out.quad(c.verifier);
    match &c.principal {
        Principal::Peer(address) => out.words(&[PRINCIPAL_PEER, *address]),
        Principal::Gss(name) => {
            out.word(PRINCIPAL_GSS);
            out.opaque(name)?;
        }
    }
    put_optional(out, c.machine);
    flag(out, c.created.is_some());
    if let Some(created) = &c.created {
        out.word(created.serial);
        flag(out, created.session.is_some());
        if let Some((session, fore, back, backchannel)) = &created.session {
            out.0.extend_from_slice(&session.0.to_be_bytes());
            put_channel(out, fore);
            put_channel(out, back);
            flag(out, *backchannel);
        }
    }
    out.word(match c.record {
        None => RECORD_NONE,
        Some(Kind::Participant) => RECORD_PARTICIPANT,
        Some(Kind::Eligible) => RECORD_ELIGIBLE,
    });
    flag(out, c.complete);
    put_optional(out, c.courtesy);
    Ok(())
}

fn principal(input: &mut Input<'_>) -> Result<Principal> {
    match input.word()? {
        PRINCIPAL_PEER => Ok(Principal::Peer(input.word()?)),
        PRINCIPAL_GSS => Ok(Principal::Gss(input.opaque(MAX_PRINCIPAL)?.to_vec())),
        _ => Err(BAD_XDR),
    }
}

fn created(input: &mut Input<'_>) -> Result<CreateImage> {
    Ok(CreateImage {
        serial: input.word()?,
        session: optional(input, |input| {
            let session = SessionId(u128::from_be_bytes(input.fixed()?));
            let (fore, back) = (channel(input)?, channel(input)?);
            Ok((session, fore, back, input.boolean()?))
        })?,
    })
}

fn client(input: &mut Input<'_>) -> Result<ClientImage> {
    Ok(ClientImage {
        id: ClientId(input.quad()?),
        owner: input.opaque(MAX_OWNER)?.to_vec(),
        verifier: input.quad()?,
        principal: principal(input)?,
        machine: optional(input, |input| Ok(input.quad()?))?,
        created: optional(input, created)?,
        record: match input.word()? {
            RECORD_NONE => None,
            RECORD_PARTICIPANT => Some(Kind::Participant),
            RECORD_ELIGIBLE => Some(Kind::Eligible),
            _ => return Err(BAD_XDR),
        },
        complete: input.boolean()?,
        courtesy: optional(input, |input| Ok(input.quad()?))?,
    })
}

fn put_stateid(out: &mut Output, s: &StateImage<Object>) -> Result<()> {
    out.quad(s.other);
    out.quad(s.client.0);
    out.opaque(&s.file)?;
    out.word(s.seq);
    out.opaque(&s.owner)?;
    match s.held {
        HeldImage::Open { modes, grants, fds } => {
            out.words(&[HELD_OPEN, modes.0, modes.1]);
            for bit in grants.0.into_iter().chain(grants.1).chain(fds) {
                flag(out, bit);
            }
        }
        HeldImage::Lock { open } => {
            out.word(HELD_LOCK);
            out.quad(open);
        }
        HeldImage::Revoked { under } => {
            out.word(HELD_REVOKED);
            put_optional(out, under);
        }
    }
    Ok(())
}

fn flags<const N: usize>(input: &mut Input<'_>) -> Result<[bool; N]> {
    let mut all = [false; N];
    for bit in &mut all {
        *bit = input.boolean()?;
    }
    Ok(all)
}

fn stateid(input: &mut Input<'_>) -> Result<StateImage<Object>> {
    let other = input.quad()?;
    let client = ClientId(input.quad()?);
    let file = ObjectId::new(input.opaque(crate::volume::HANDLE_BYTES)?).ok_or(BAD_XDR)?;
    let seq = input.word()?;
    let owner = input.opaque(MAX_OWNER)?.to_vec();
    let held = match input.word()? {
        HELD_OPEN => HeldImage::Open {
            modes: (input.word()?, input.word()?),
            grants: (flags(input)?, flags(input)?),
            fds: flags(input)?,
        },
        HELD_LOCK => HeldImage::Lock {
            open: input.quad()?,
        },
        HELD_REVOKED => HeldImage::Revoked {
            under: optional(input, |input| Ok(input.quad()?))?,
        },
        _ => return Err(BAD_XDR),
    };
    Ok(StateImage {
        other,
        client,
        file,
        seq,
        owner,
        held,
    })
}
