//! READ with the special stateids (RFC 8881 §8.2.3): anonymous (0, 0), READ bypass (all ones) and the
//! current stateid (1, 0). A READ changes no byte of the fixture, so the paired run's before-and-after
//! digest check (verify/linux/init `observe`) holds; nothing here writes.
use super::*;

const ANONYMOUS: Stateid = [0; 16];
const BYPASS: Stateid = [0xff; 16];
const CURRENT: Stateid = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const DENY_READ: u32 = 1;

fn open_file(client: &Client, owner: &str, access: u32, deny: u32) -> Result<Call> {
    open(&Open {
        seqid: 0,
        access,
        deny,
        clientid: client.id,
        owner,
        claim: Claim::Fh,
    })
}

pub(super) fn run(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    handles: &Handles<'_>,
) -> Result<()> {
    // No open denies anything: both specials read.
    let call = at_file(handles, &read(&ANONYMOUS))?;
    send(rec, a, "sp-anon-read", &[S12], 2, &call)?;
    let call = at_file(handles, &read(&BYPASS))?;
    send(rec, a, "sp-bypass-read", &[S14], 2, &call)?;

    // Another client's open denies READ: the anonymous stateid is denied, the bypass stateid MAY read.
    let call = at_file(handles, &open_file(b, "xd", ACCESS_READ, DENY_READ)?)?;
    let reply = send(rec, b, "sp-open-deny", &[], 2, &call)?;
    let denying = open_stateid(&reply, &[22])?;
    let call = at_file(handles, &read(&ANONYMOUS))?;
    send(rec, a, "sp-anon-read-denied", &[S12, H08], 2, &call)?;
    let call = at_file(handles, &read(&BYPASS))?;
    send(rec, a, "sp-bypass-read-denied", &[S14], 2, &call)?;
    let call = at_file(handles, &close(0, &denying))?;
    send(rec, b, "sp-close-deny", &[], 2, &call)?;

    // The current stateid names what OPEN returned (§8.2.3, Figure 4), and nothing after a PUTFH (Figure 6).
    let call = then(
        then(
            putfh(handles.file)?,
            &open_file(a, "xc", ACCESS_READ, DENY_NONE)?,
        ),
        &then(read(&CURRENT), &close(0, &CURRENT)),
    );
    send(rec, a, "sp-open-read-current", &[S15], 4, &call)?;
    let call = at_file(handles, &read(&CURRENT))?;
    send(rec, a, "sp-current-after-putfh", &[S16], 2, &call)?;
    // A PUTFH between OPEN and the use drops the current stateid (§8.2.3, §16.2.3.1.2).
    let call = then(
        then(
            putfh(handles.file)?,
            &open_file(a, "xc", ACCESS_READ, DENY_NONE)?,
        ),
        &then(putfh(handles.file)?, &close(0, &CURRENT)),
    );
    let reply = send(rec, a, "sp-current-other-fh", &[S19], 4, &call)?;
    let opened = open_stateid(&reply, &[22])?;
    let call = at_file(handles, &close(0, &opened))?;
    send(rec, a, "sp-close-current", &[], 2, &call)?;
    Ok(())
}
