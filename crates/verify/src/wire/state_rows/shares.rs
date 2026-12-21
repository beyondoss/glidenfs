//! Share reservations, upgrade and downgrade, seqid ordering, delegation wants and claim types (RFC 8881
//! §9.7-§9.10, §18.2, §18.16, §18.18) on a file this case creates in its own directory inside the export and
//! removes again, so the fixture the paired run compares before and after is unchanged. Two clients take
//! part: A holds shares, B tries to conflict with them. Rows are in verify/evidence/state.toml.
use super::scratch::{create_dir, named};
use super::*;
use crate::wire::locking_rows::open_result;

const OP_OPENATTR: u32 = 19;
const DIR: &str = "shr";
const FILE: &str = "h";
const ACCESS_WRITE: u32 = 2;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;
/// OPEN4_SHARE_ACCESS_WANT_NO_DELEG and _WANT_READ_DELEG (RFC 8881 §18.16.1): no delegation is wanted, or a
/// read delegation is. Every open that is not about delegations says "none", so Linux nfsd grants no
/// delegation that would recall into the next step.
const WANT_NO_DELEG: u32 = 0x400;
const WANT_READ_DELEG: u32 = 0x100;
/// The current stateid (RFC 8881 §8.2.3): seqid one, other zero.
pub(super) const CURRENT: Stateid = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// OPEN of the current file (CLAIM_FH) by `owner`.
fn on(client: &Client, owner: &str, access: u32, deny: u32) -> Result<Call> {
    named_open(client, owner, access, deny, Claim::Fh)
}

fn named_open(
    client: &Client,
    owner: &str,
    access: u32,
    deny: u32,
    claim: Claim<'_>,
) -> Result<Call> {
    open(&Open {
        seqid: 0,
        access,
        deny,
        clientid: client.id,
        owner,
        claim,
    })
}

/// The stateid an OPEN, OPEN_DOWNGRADE or similar reply carries after SEQUENCE, PUTFH.
fn after_putfh(reply: &[u8], op: u32) -> Result<Stateid> {
    result_stateid(reply, &[22], op)
}

pub(super) fn run(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    handles: &Handles<'_>,
) -> Result<()> {
    let call = then(putfh(handles.directory)?, &create_dir(DIR)?);
    send(rec, a, "sh-mkdir", &[], 2, &call)?;
    let call = then(then(putfh(handles.directory)?, &lookup(DIR)?), &getfh());
    let reply = send(rec, a, "sh-lookup", &[], 3, &call)?;
    let dir = handle_after(&reply, &[22, OP_LOOKUP])?;
    let in_dir = |tail: &Call| -> Result<Call> { Ok(then(putfh(&dir)?, tail)) };

    // A creates the file with write access and deny WRITE: the first stateid is seqid one.
    let create = Open {
        seqid: 0,
        access: ACCESS_BOTH,
        deny: DENY_WRITE,
        clientid: a.id,
        owner: "sa",
        claim: Claim::Null(FILE),
    };
    let tail = then(open_how(&create, &Create::Unchecked)?, &getfh());
    let reply = send(
        rec,
        a,
        "sh-create-a",
        &[O15, O34, S04, O36, S11],
        3,
        &in_dir(&tail)?,
    )?;
    let (_, file) = open_result(&reply)?;
    let at_file = |tail: &Call| -> Result<Call> { Ok(then(putfh(&file)?, tail)) };

    // B reads: no conflict. B then asks for what A's share denies (§9.7: access & deny, deny & access).
    let call = at_file(&on(b, "sb", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?)?;
    let reply = send(rec, b, "sh-b-read", &[], 2, &call)?;
    let b_read = open_stateid(&reply, &[22])?;
    let call = at_file(&on(b, "sb2", ACCESS_WRITE | WANT_NO_DELEG, DENY_NONE)?)?;
    send(rec, b, "sh-b-write-denied", &[H02], 2, &call)?;
    let call = at_file(&on(b, "sb2", ACCESS_READ | WANT_NO_DELEG, DENY_READ)?)?;
    send(rec, b, "sh-b-deny-read-denied", &[H02], 2, &call)?;

    // A truncating OPEN (UNCHECKED4 with size 0) conflicts like a write (RFC 8881 §18.16.4). With A's deny WRITE
    // it is a share conflict (§9.7). With read-only access the RFC names no error (the open could not truncate):
    // the row records what both peers answer, and the file stays untouched.
    let client = b.id;
    let truncating = |access, owner| {
        open_how(
            &Open {
                seqid: 0,
                access,
                deny: DENY_NONE,
                clientid: client,
                owner,
                claim: Claim::Null(FILE),
            },
            &Create::Truncate,
        )
    };
    let call = in_dir(&truncating(ACCESS_WRITE | WANT_NO_DELEG, "sb3")?)?;
    send(rec, b, "sh-b-truncate-write-denied", &[O37], 2, &call)?;
    let call = in_dir(&truncating(ACCESS_READ | WANT_NO_DELEG, "sb4")?)?;
    send(rec, b, "sh-b-truncate-read", &[O37], 2, &call)?;

    // A opens as a second owner, then the first owner upgrades: same other, seqid one higher (§9.9, §9.10).
    let call = at_file(&on(a, "sc", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?)?;
    let reply = send(rec, a, "sh-a-second-owner", &[], 2, &call)?;
    let other_open = open_stateid(&reply, &[22])?;
    let call = at_file(&on(a, "sa", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?)?;
    let reply = send(rec, a, "sh-a-upgrade", &[H14, S04, O36], 2, &call)?;
    let upgraded = open_stateid(&reply, &[22])?;
    // One CLOSE of the upgraded open frees every share of that owner; the other owner's open is untouched.
    let call = at_file(&close(0, &upgraded))?;
    send(rec, a, "sh-close-upgraded", &[], 2, &call)?;
    send(
        rec,
        a,
        "sh-test-other-open",
        &[C02],
        1,
        &test_stateids(&[other_open])?,
    )?;
    let call = at_file(&on(b, "sb2", ACCESS_WRITE | WANT_NO_DELEG, DENY_NONE)?)?;
    let reply = send(rec, b, "sh-b-write-after-close", &[H06], 2, &call)?;
    let b_write = open_stateid(&reply, &[22])?;
    let call = at_file(&close(0, &b_write))?;
    send(rec, b, "sh-b-close-write", &[], 2, &call)?;
    // A CLOSE may carry a zero seqid with the open's other (§9.9).
    let call = at_file(&close(0, &with_seqid(&other_open, 0)))?;
    send(rec, a, "sh-close-seqid-zero", &[H10], 2, &call)?;

    // Downgrade: owner "sd" holds read, then read-write with deny WRITE; the downgrade back to read with no
    // deny frees what B was denied, and a downgrade is never refused for a share conflict (§18.18.3).
    let call = at_file(&on(a, "sd", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?)?;
    send(rec, a, "sh-sd-first", &[], 2, &call)?;
    let call = at_file(&on(a, "sd", ACCESS_BOTH | WANT_NO_DELEG, DENY_WRITE)?)?;
    let reply = send(rec, a, "sh-sd-upgrade", &[S04], 2, &call)?;
    let held = open_stateid(&reply, &[22])?;
    let call = at_file(&on(b, "sb2", ACCESS_WRITE | WANT_NO_DELEG, DENY_NONE)?)?;
    send(rec, b, "sh-b-write-denied-2", &[], 2, &call)?;
    let call = at_file(&downgrade(&held, 0, ACCESS_READ, DENY_NONE))?;
    let reply = send(rec, a, "sh-downgrade", &[D01, D05], 2, &call)?;
    let downgraded = after_putfh(&reply, OP_OPEN_DOWNGRADE)?;
    let call = at_file(&on(b, "sb2", ACCESS_WRITE | WANT_NO_DELEG, DENY_NONE)?)?;
    let reply = send(rec, b, "sh-b-write-after-downgrade", &[D04], 2, &call)?;
    let b_write = open_stateid(&reply, &[22])?;
    let call = at_file(&close(0, &b_write))?;
    send(rec, b, "sh-b-close-write-2", &[], 2, &call)?;

    // The open-owner's own opens count in the share check (§9.7).
    let call = at_file(&on(a, "se", ACCESS_READ | WANT_NO_DELEG, DENY_WRITE)?)?;
    let reply = send(rec, a, "sh-se-first", &[], 2, &call)?;
    let se_open = open_stateid(&reply, &[22])?;
    let call = at_file(&on(a, "se", ACCESS_WRITE | WANT_NO_DELEG, DENY_NONE)?)?;
    send(rec, a, "sh-se-second", &[H03], 2, &call)?;
    let call = at_file(&close(0, &se_open))?;
    send(rec, a, "sh-close-se", &[], 2, &call)?;

    // The current stateid chains OPEN, OPEN_DOWNGRADE and CLOSE in one COMPOUND (§8.2.3).
    let chain = then(
        then(
            on(a, "sf", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?,
            &downgrade(&CURRENT, 0, ACCESS_READ, DENY_NONE),
        ),
        &close(0, &CURRENT),
    );
    send(rec, a, "sh-chain-current", &[D08], 4, &at_file(&chain)?)?;

    // Delegation wants (§18.16.3): no delegation, a read delegation, or no preference.
    let call = at_file(&on(a, "sw", ACCESS_READ | WANT_NO_DELEG, DENY_NONE)?)?;
    send(rec, a, "sh-want-none", &[O21], 2, &call)?;
    let call = at_file(&on(a, "sw", ACCESS_READ | WANT_READ_DELEG, DENY_NONE)?)?;
    send(rec, a, "sh-want-read", &[O22], 2, &call)?;
    let call = at_file(&on(a, "sw", ACCESS_READ, DENY_NONE)?)?;
    let reply = send(rec, a, "sh-want-unsaid", &[O23], 2, &call)?;
    let wanted = open_stateid(&reply, &[22])?;
    let call = at_file(&close(0, &with_seqid(&wanted, 0)))?;
    send(rec, a, "sh-close-sw", &[], 2, &call)?;

    // Claims and names an OPEN refuses.
    let claim = named_open(a, "sx", ACCESS_READ, DENY_NONE, Claim::DelegatePrev(FILE))?;
    send(
        rec,
        a,
        "sh-claim-delegate-prev",
        &[O10],
        2,
        &in_dir(&claim)?,
    )?;
    let empty = named_open(a, "sx", ACCESS_READ, DENY_NONE, Claim::Null(""))?;
    send(rec, a, "sh-open-empty-name", &[O17], 2, &in_dir(&empty)?)?;
    // OPENATTR is optional (§18.17); neither peer supports named attributes.
    let mut openattr = ops(&[OP_OPENATTR]);
    openattr.words(&[0]);
    send(rec, a, "sh-openattr", &[X02], 2, &at_file(&openattr)?)?;
    // Without a current filehandle CLOSE is NOFILEHANDLE; without a session RECLAIM_COMPLETE is refused.
    send(rec, a, "sh-close-no-fh", &[C11], 1, &close(0, &downgraded))?;
    rec.call("sh-reclaim-no-session", &[K12], 1, &reclaim_complete(false))?;
    // The reserved zero other is no stateid FREE_STATEID accepts (§8.2.3).
    send(
        rec,
        a,
        "sh-free-zero",
        &[F12],
        1,
        &free(&stateid(0, [0; 12])),
    )?;

    // Clean up: close what is left, then remove the file and the directory.
    let call = at_file(&close(0, &downgraded))?;
    send(rec, a, "sh-close-sd", &[], 2, &call)?;
    let call = at_file(&close(0, &b_read))?;
    send(rec, b, "sh-b-close-read", &[], 2, &call)?;
    send(
        rec,
        a,
        "sh-remove",
        &[],
        2,
        &in_dir(&named(OP_REMOVE, FILE)?)?,
    )?;
    let call = then(putfh(handles.directory)?, &named(OP_REMOVE, DIR)?);
    send(rec, a, "sh-rmdir", &[], 2, &call)?;
    Ok(())
}
