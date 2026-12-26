//! The ownership RPC program (`glidenfs_wire::owner`): decode, check, answer.
use super::{
    Ownership,
    apply::Ran,
    calls::{From, Greeting},
};
use crate::{
    export::Export,
    limits::BUFFER,
    session::{Bindings, SysCred},
    status::{DELAY, NOTSUPP},
    volume::redo::Handles,
    xdr::Input,
    xdr::Output,
};
use glidenfs_kernels::admission::Principal;
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{self as wire, Answer, procedure},
    xdr::{Coded, Malformed},
};

/// What a reply's buffer keeps for the headers around what it lists and for
/// the one entry that may pass the line: a name and a link's text at their
/// longest.
const AROUND: usize = 8192;
/// The bytes of one handle in NAMES' results.
const KNOWN: usize = 8 + 4 + 32;

/// The bytes a list in a reply may take without growing the buffer under it,
/// which is counted at its first size.
pub(super) fn room(out: &Output) -> usize {
    out.0.capacity().max(BUFFER) - AROUND
}

/// NAMES pages refused because no buffer could be lent for the last one's
/// results.
static NO_ROOM_FOR_NAMES: crate::report::Counter = crate::report::Counter::new();

/// Whether `number` is a procedure an owner may call.
pub(crate) fn has(number: u32) -> bool {
    number <= procedure::WOKE
        || matches!(
            number,
            procedure::ADOPT | procedure::RENEW | procedure::NAMES
        )
}

/// Read the whole of `args`: nothing may follow a message.
fn read<'a, T: Xdr<'a>>(args: &mut Input<'a>) -> Coded<T> {
    let value = T::decode(args)?;
    args.end()?;
    Ok(value)
}

fn answer<'a, T: Xdr<'a>>(
    out: &mut Output,
    result: std::result::Result<T, crate::xdr::Status>,
) -> Coded<()> {
    match result {
        Ok(value) => Answer::Done(value),
        Err(status) => Answer::Refused(status),
    }
    .encode(out)
}

/// HELLO: greet the owner and bind it to this connection.
fn hello(
    export: &Export,
    bindings: &mut Bindings,
    owners: &Ownership,
    hello: &wire::HelloArgs,
    (principal, conn): (&Principal, u64),
    out: &mut Output,
) -> Coded<()> {
    if hello.version != wire::VERSION {
        return Answer::Done(wire::Hello::Version(wire::VERSION)).encode(out);
    }
    let Some(pusher) = bindings.pusher.clone() else {
        return answer::<()>(out, Err(NOTSUPP));
    };
    match owners.hello(export, hello, principal, conn, pusher) {
        Ok(Greeting::Welcome {
            owner,
            applied,
            held,
            restarted,
        }) => {
            bindings.owner = Some(owner);
            Answer::Done(if restarted {
                wire::Hello::Restarted { applied, held }
            } else {
                wire::Hello::Welcome { applied, held }
            })
            .encode(out)
        }
        Ok(Greeting::Unknown { owner }) => {
            bindings.owner = Some(owner);
            Answer::Done(wire::Hello::Unknown).encode(out)
        }
        Ok(Greeting::Failed { at, status }) => Answer::<()>::Failed { at, status }.encode(out),
        Err(status) => answer::<()>(out, Err(status)),
    }
}

fn names_made(out: &mut Output, made: &Handles) -> Coded<()> {
    let known = made
        .iter()
        .map(|(id, object)| wire::Known {
            id: *id,
            handle: Bytes(&object[..]),
        })
        .collect();
    let made = wire::List::new(known).ok_or(Malformed)?;
    Answer::Done(wire::NamesMade { made }).encode(out)
}

fn apply(
    export: &Export,
    owners: &Ownership,
    change: &wire::ApplyArgs<'_>,
    principal: &Principal,
    from: From,
    out: &mut Output,
) -> Coded<()> {
    match owners.change(export, change, principal, from) {
        Ok(Ran::Done { upto, made }) => {
            let made = made.as_ref().map(|(id, object)| wire::Known {
                id: *id,
                handle: Bytes(&object[..]),
            });
            let made = wire::List::new(made.into_iter().collect()).ok_or(Malformed)?;
            Answer::Done(wire::Apply::Taken(wire::Applied { upto, made })).encode(out)
        }
        Ok(Ran::Unplaced { at }) => Answer::Done(wire::Apply::Unplaced { at }).encode(out),
        Ok(Ran::Failed { at, status }) => Answer::<()>::Failed { at, status }.encode(out),
        Err(status) => {
            owners.report_refused(from.owner, change, status);
            answer::<()>(out, Err(status))
        }
    }
}

/// The results of one call into `out`. `Malformed`: the arguments do not
/// decode (GARBAGE_ARGS).
pub(crate) fn call(
    export: &Export,
    bindings: &mut Bindings,
    sys: Option<&SysCred>,
    number: u32,
    args: &mut Input<'_>,
    out: &mut Output,
) -> Coded<()> {
    let Some(owners) = export.owners.as_deref() else {
        return Err(Malformed);
    };
    let conn = bindings.conn().0;
    let Some(principal) = bindings.principal.clone() else {
        return Err(Malformed);
    };
    let from = From {
        conn,
        owner: bindings.owner,
    };
    match number {
        procedure::NULL => args.end(),
        procedure::HELLO => hello(
            export,
            bindings,
            owners,
            &read(args)?,
            (&principal, conn),
            out,
        ),
        procedure::APPLY => apply(export, owners, &read(args)?, &principal, from, out),
        procedure::NAMES => {
            let page: wire::NamesArgs<'_> = read(args)?;
            names(export, owners, &page, &principal, from, out)
        }
        procedure::SYNC => {
            let sync = read(args)?;
            match owners.sync(export, &sync, &principal, from) {
                Ok(answered) => answered.encode(out),
                Err(status) => answer::<()>(out, Err(status)),
            }
        }
        procedure::GRANT => {
            let grant = read(args)?;
            answer(out, owners.grant(export, &grant, &principal, from))
        }
        procedure::RELEASE => {
            let release = read(args)?;
            answer(out, owners.release(export, &release, &principal, from))
        }
        procedure::SLEEP | procedure::WOKE => {
            let session = read(args)?;
            let sleeping = number == procedure::SLEEP;
            answer(
                out,
                owners.sleep(export, session, &principal, from, sleeping),
            )
        }
        procedure::META => {
            let meta = read(args)?;
            owners
                .meta(export, &meta, &principal, from, out)
                .or_else(|status| answer::<()>(out, Err(status)))
        }
        procedure::ADOPT => {
            let adopt = read(args)?;
            match owners.adopt(export, &adopt, &principal, sys, from) {
                Ok(answered) => answered.encode(out),
                Err(status) => answer::<()>(out, Err(status)),
            }
        }
        procedure::RENEW => {
            let renew = read(args)?;
            answer(out, owners.renew(export, &renew, &principal, from))
        }
        _ => answer::<()>(out, Err(NOTSUPP)),
    }
}

/// One page of NAMES.
fn names(
    export: &Export,
    owners: &Ownership,
    page: &wire::NamesArgs<'_>,
    principal: &Principal,
    from: From,
    out: &mut Output,
) -> Coded<()> {
    // Before anything is taken: the last page answers with a handle for each
    // CREATE of all the pages, and is sent again.
    let listed = usize::try_from(page.before)
        .unwrap_or(usize::MAX)
        .saturating_add(page.names.len());
    if page.last && listed.saturating_mul(KNOWN) > room(out) {
        NO_ROOM_FOR_NAMES.bump("owner_names_put_off", &"no large buffer for the handles");
        return answer::<()>(out, Err(DELAY));
    }
    match owners.names(export, page, principal, from) {
        Ok(made) => names_made(out, &made),
        Err(status) => answer::<()>(out, Err(status)),
    }
}
