//! The ownership RPC program (`glidenfs_wire::owner`): decode, check, answer.
use super::calls::{From, Greeting, Ran};
use crate::{export::Export, session::Bindings, status::NOTSUPP, xdr::Input, xdr::Output};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{self as wire, Answer, procedure},
    xdr::{Coded, Malformed},
};

/// Whether `number` is a procedure an owner may call.
pub(crate) fn has(number: u32) -> bool {
    number <= procedure::WOKE || number == procedure::NAMES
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

/// The results of one call into `out`. `Malformed`: the arguments do not
/// decode (GARBAGE_ARGS).
pub(crate) fn call(
    export: &Export,
    bindings: &mut Bindings,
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
        procedure::HELLO => {
            let hello: wire::HelloArgs = read(args)?;
            if hello.version != wire::VERSION {
                let version = wire::Hello::Version(wire::VERSION);
                return Answer::Done(version).encode(out);
            }
            let Some(pusher) = bindings.pusher.clone() else {
                return answer::<()>(out, Err(NOTSUPP));
            };
            match owners.hello(export, &hello, &principal, conn, pusher) {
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
                Ok(Greeting::Unknown { owner, next }) => {
                    bindings.owner = Some(owner);
                    Answer::Done(wire::Hello::Unknown { next }).encode(out)
                }
                Ok(Greeting::Failed { at, status }) => {
                    Answer::<()>::Failed { at, status }.encode(out)
                }
                Err(status) => answer::<()>(out, Err(status)),
            }
        }
        procedure::APPLY => {
            let change = read(args)?;
            match owners.change(export, &change, &principal, from) {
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
                Err(status) => answer::<()>(out, Err(status)),
            }
        }
        procedure::NAMES => {
            let names = read(args)?;
            match owners.names(export, &names, &principal, from) {
                Ok(made) => {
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
                Err(status) => answer::<()>(out, Err(status)),
            }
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
        // META is not served yet: refused.
        _ => answer::<()>(out, Err(NOTSUPP)),
    }
}
