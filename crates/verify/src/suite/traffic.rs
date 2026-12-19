//! Additional evidence from pynfs --showtraffic.
pub(super) mod courtesy;
pub(super) mod delegations;
pub(super) mod identity;
pub(super) mod layouts;
pub(super) mod limits;
pub(super) mod nodes;
pub(super) mod parameters;
pub(super) mod protection;
mod reclaim;
pub(super) mod utf8;
pub(super) use reclaim::check as reclamation;
const PROGRAM: &str = "Got call using prog=0x40000004";
const VERSION: &str = "Got call using version=1";

pub(super) fn markers(first: Option<&str>, second: Option<&str>) -> Result<(), String> {
    match (first, second) {
        (Some(PROGRAM), Some(VERSION)) | (Some(VERSION), Some(PROGRAM)) => Ok(()),
        _ => Err("missing or unexpected callback program or version before the table".into()),
    }
}

pub(super) fn field<'a>(line: &'a str, key: &str, end: &str) -> Result<&'a str, String> {
    line.split_once(key)
        .and_then(|(_, v)| v.split_once(end))
        .map(|(v, _)| v)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing {key}"))
}

pub(super) fn messages(stderr: &str) -> impl Iterator<Item = &str> {
    stderr
        .lines()
        .filter_map(|line| line.strip_prefix("INFO   :nfs.client.cb:"))
}

// These tests are synchronous. Ignore interleaved callbacks, but never
// accept a missing RPC result or a status belonging to another operation.
pub(super) fn call<'a>(
    stderr: &'a str,
    tag: &str,
    marker: &str,
    status: &str,
) -> Result<(&'a str, &'a str), String> {
    let (args, result, actual) = observe(stderr, tag, marker)?;
    if actual != status {
        return Err(format!("expected one {status} response for {tag}"));
    }
    Ok((args, result))
}

fn observe<'a>(
    stderr: &'a str,
    tag: &str,
    marker: &str,
) -> Result<(&'a str, &'a str, &'a str), String> {
    let mut events = messages(stderr).filter(|m| m.starts_with("compound "));
    let prefix = format!("compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, ");
    let mut found = None;
    while let Some(args) = events.next() {
        let result = events.next().ok_or("incomplete compound trace")?;
        if !args.starts_with("compound args = ") || !result.starts_with("compound result = ") {
            return Err("unpaired compound request or result".into());
        }
        if !args.starts_with(&prefix) || !args.contains(marker) {
            continue;
        }
        let (status, rest) = result
            .strip_prefix("compound result = COMPOUND4res(status=")
            .and_then(|line| line.split_once(", "))
            .ok_or("missing compound status")?;
        if found.is_some() || !rest.starts_with(&format!("tag=b'{tag}', ")) {
            return Err(format!("expected one matching response for {tag}"));
        }
        operation_results(args, result, tag, status, None)?;
        found = Some((args, result, status));
    }
    found.ok_or_else(|| format!("missing request for {tag}"))
}

// EID3 and CSESS19 use compound_async and print the response to stdout.
// The async request can inherit the tag of the previous synchronous call.
pub(super) fn xdr(stderr: &str, log: &str) -> Result<(), String> {
    let mut printed = log.lines().take(2);
    let mut illegal = ["0", "1", "2", "76", "OP_ILLEGAL"].into_iter();
    let mut seen = std::collections::BTreeSet::new();
    let mut events = messages(stderr).filter(|m| m.starts_with("compound "));
    while let Some(args) = events.next() {
        let (tag, ops) = args
            .strip_prefix("compound args = COMPOUND4args(tag=")
            .and_then(|a| a.split_once(", minorversion=1, argarray="))
            .ok_or("expected NFSv4.1 request in XDR trace")?;
        let bad = if ops.contains("co_ownerid=b'EID3_") && ops.matches("nfs_impl_id4(").count() == 2
        {
            Some(("EXCHANGE_ID", "opexchange_id", "eir"))
        } else if ops.matches("ca_rdma_ird=[13, 57]").count() == 2 {
            Some(("CREATE_SESSION", "opcreate_session", "csr"))
        } else {
            None
        };
        if let Some((op, field, prefix)) = bad {
            let reply = format!(
                "COMPOUND4res(status=NFS4ERR_BADXDR, tag={tag}, resarray=[nfs_resop4(resop=OP_{op}, {field}={op}4res({prefix}_status=NFS4ERR_BADXDR))])"
            );
            if !seen.insert(op)
                || !ops.starts_with(&format!("[nfs_argop4(argop=OP_{op},"))
                || printed.next() != Some(reply.as_str())
            {
                return Err(format!("wrong XDR request or response for {op}"));
            }
            continue;
        }
        let result = events
            .next()
            .and_then(|line| line.strip_prefix("compound result = "))
            .ok_or("missing synchronous XDR response")?;
        if tag == "b'st_compound.py:testUndefined'" {
            let code = illegal.next().ok_or("extra illegal operation")?;
            if ops != format!("[nfs_argop4(argop={code})])")
                || result
                    != format!(
                        "COMPOUND4res(status=NFS4ERR_OP_ILLEGAL, tag={tag}, resarray=[nfs_resop4(resop=OP_ILLEGAL, opillegal=ILLEGAL4res(status=NFS4ERR_OP_ILLEGAL))])"
                    )
            {
                return Err(format!(
                    "wrong operation or response for illegal opcode {code}"
                ));
            }
        }
    }
    if seen.len() != 2 || illegal.next().is_some() {
        return Err("missing expected XDR errors".into());
    }
    Ok(())
}

// The upstream tests assert only the overall CREATE and RENAME statuses.
// Bind each rename to the client session that just created the object.
pub(super) fn special(stderr: &str, scratch: &str, linux: bool) -> Result<(), String> {
    let mut sessions = std::collections::BTreeSet::new();
    for (case, kind) in [
        ("RNM1a", "NF4LNK, linkdata=b'/etc/X11'"),
        ("RNM1f", "NF4FIFO"),
        ("RNM1s", "NF4SOCK"),
    ] {
        let marker = format!(
            "opcreate=CREATE4args(objtype=createtype4(type={kind}), objname=b'foo', createattrs={{33: 493}}"
        );
        let (create, result) = call(stderr, "environment.py:create_obj", &marker, "NFS4_OK")?;
        let mode = result.ends_with(&format!(", attrset={})))])", 1_u64 << 33));
        let attributes = match case {
            "RNM1a" if linux && mode => {
                println!("Linux reports MODE set on a 0777 symlink after requesting 0755.");
                true
            }
            "RNM1a" => result.ends_with(", attrset=0)))])"),
            _ => mode,
        };
        if !create.contains(&format!("objname=b'suite-{scratch}'"))
            || !create.contains(&format!("objname=b'{case}_"))
            || !create.contains("objname=b'dir1'")
            || !attributes
        {
            return Err(format!("wrong CREATE path or attribute mask for {case}"));
        }
        let session = create
            .split_once("sa_sessionid=")
            .and_then(|(_, rest)| rest.split_once(", sa_sequenceid="))
            .map(|(id, _)| id)
            .ok_or("missing CREATE session")?;
        let marker = format!("sa_sessionid={session}, sa_sequenceid=");
        let (rename, _) = call(stderr, "environment.py:rename_obj", &marker, "NFS4_OK")?;
        if !sessions.insert(session)
            || !rename.ends_with("oprename=RENAME4args(oldname=b'foo', newname=b'bar'))])")
            || !stderr
                .split_once(create)
                .is_some_and(|(_, after)| after.contains(rename))
        {
            return Err(format!("missing distinct CREATE then RENAME for {case}"));
        }
    }
    Ok(())
}

// A failed operation ends a COMPOUND. Only allow unreturned operations
// when the case identifies the failing operation or tests REQ_TOO_BIG.
fn operation_results(
    args: &str,
    result: &str,
    tag: &str,
    status: &str,
    expected_failure: Option<&str>,
) -> Result<(), String> {
    let mut ops = args.split("nfs_argop4(argop=OP_").skip(1);
    let mut replies = result.split("nfs_resop4(resop=OP_").skip(1).peekable();
    if replies.peek().is_none() || !result.ends_with("])") {
        return Err(format!("incomplete result for {tag}"));
    }
    while let Some(reply) = replies.next() {
        let op = ops.next().and_then(|s| s.split([',', ')']).next());
        let code = reply
            .split_once("status=")
            .and_then(|(_, s)| s.split([',', ')']).next());
        let last = replies.peek().is_none();
        if reply.split_once(',').map(|(name, _)| name) != op
            || code != Some(if last { status } else { "NFS4_OK" })
            || (last && expected_failure.is_some() && expected_failure != op)
        {
            return Err(format!("wrong operation or status for {tag}"));
        }
    }
    if ops.next().is_some() && expected_failure.is_none() && status != "NFS4ERR_REQ_TOO_BIG" {
        return Err(format!("missing final operation for {tag}"));
    }
    Ok(())
}

// The profile fixes both the lease and the initial grace period. Check
// every on-wire sample, even if both peers made the same setup mistake.
fn reboot_lease(attrs: &str) -> Result<u32, String> {
    let value = attrs
        .split_once("obj_attributes={10: ")
        .and_then(|(_, s)| s.split_once('}'))
        .map(|(n, _)| n)
        .ok_or("missing reboot lease")?;
    if value != "90" {
        return Err(format!("expected 90-second reboot lease, observed {value}"));
    }
    Ok(90)
}

#[test]
fn reboot_requires_the_configured_lease_on_the_wire() {
    assert_eq!(reboot_lease("obj_attributes={10: 90}"), Ok(90));
    for wrong in ["", "obj_attributes={10: 12}", "obj_attributes={10: 900}"] {
        assert!(reboot_lease(wrong).is_err());
    }
}

// REBT1 waits for the longer of the two advertised leases, plus five.
fn reboot_wait(log: &str, lease: u32, elapsed: &str) -> Result<(), String> {
    let seconds = u64::from(lease) + 5;
    let sleep = format!("Sleeping for {seconds} seconds: Waiting for grace period to end");
    let waits = log
        .lines()
        .filter_map(|line| line.strip_prefix("INFO   :test.env:"))
        .filter(|line| line.starts_with("Sleeping") || line.starts_with("Woke"));
    let duration = elapsed
        .strip_suffix('\n')
        .and_then(|s| s.parse::<u64>().ok());
    if !waits.eq([sleep.as_str(), "Woke up"]) || duration.is_none_or(|cs| cs < seconds * 100) {
        return Err("missing or short reboot wait".into());
    }
    Ok(())
}

pub(super) fn reboot(log: &str, elapsed: &str) -> Result<(), String> {
    let (old, stale) = call(
        log,
        "st_reboot.py:create_session",
        "OP_CREATE_SESSION,",
        "NFS4ERR_STALE_CLIENTID",
    )?;
    let (before, _) = log.split_once(old).ok_or("missing old session request")?;
    let (_, after) = log
        .split_once(stale)
        .ok_or("missing old client rejection")?;
    let mut lease = 0;
    let mut original = None;
    for (phase, claim) in [(before, "CLAIM_NULL"), (after, "CLAIM_PREVIOUS")] {
        let (_, exchanged) = call(
            phase,
            "st_reboot.py:testRebootValid",
            "OP_EXCHANGE_ID,",
            "NFS4_OK",
        )?;
        let id = exchanged
            .split_once("eir_clientid=")
            .and_then(|(_, s)| s.split_once(','))
            .and_then(|(n, _)| n.parse::<u64>().ok())
            .ok_or("missing REBT1 client ID")?;
        if old.contains(&format!("csa_clientid={id},")) != original.is_none() {
            return Err("wrong old or replacement REBT1 client ID".into());
        }
        let (_, attrs) = call(
            phase,
            "st_reboot.py:_getleasetime",
            "OP_GETATTR,",
            "NFS4_OK",
        )?;
        lease = lease.max(reboot_lease(attrs)?);
        call(
            phase,
            "st_reboot.py:reclaim_complete",
            "rca_one_fs=0",
            "NFS4_OK",
        )?;
        let (request, reply) = call(phase, "environment.py:open_create_file", claim, "NFS4_OK")?;
        let handle = reply
            .split_once("GETFH4resok(object=")
            .and_then(|(_, h)| h.strip_suffix(")))])"))
            .ok_or("missing REBT1 open handle")?;
        if let Some(saved) = original
            && (saved != handle || !request.contains(&format!("PUTFH4args(object={saved})")))
        {
            return Err("REBT1 did not reclaim the original file".into());
        }
        original = Some(handle);
    }
    reboot_wait(after, lease, elapsed)
}

// EID1b checks only that at least one role bit is set. Bind both
// EXCHANGE_IDs to the session and enforce the exact role of each fixture.
fn exchange_role(stderr: &str, linux: bool) -> Result<(), String> {
    let tag = "st_exchange_id.py:testSupported2";
    let (first, client) = call(stderr, tag, "eia_flags=0,", "NFS4_OK")?;
    let (create, session) = call(stderr, tag, "OP_CREATE_SESSION,", "NFS4_OK")?;
    let (nested, reply) = call(stderr, tag, "eia_flags=262144,", "NFS4_OK")?;
    let stamp = field(first, "co_ownerid=b'EID1b_", "_1'")?;
    let id = field(session, "csr_sessionid=", ", csr_sequence=")?;
    let serial = field(client, "eir_sequenceid=", ",")?;
    let cid = field(client, "eir_clientid=", ",")?;
    let prefix = format!(
        "argarray=[nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(\
         sa_sessionid={id}, sa_sequenceid=1, sa_slotid=0, sa_highest_slotid=0, \
         sa_cachethis=False)), nfs_argop4(argop=OP_EXCHANGE_ID,"
    );
    let success = format!("SEQUENCE4resok(sr_sessionid={id}, sr_sequenceid=1, sr_slotid=0, ");
    if !messages(stderr)
        .filter(|line| line.contains(tag))
        .eq([first, client, create, session, nested, reply])
        || first.matches("nfs_argop4(").count() != 1
        || create.matches("nfs_argop4(").count() != 1
        || !stamp.bytes().all(|b| b.is_ascii_digit())
        || !nested.contains(&format!("co_ownerid=b'EID1b_{stamp}_2'"))
        || field(first, "co_verifier=", ", co_ownerid=")?
            != field(nested, "co_verifier=", ", co_ownerid=")?
        || field(create, "csa_clientid=", ",")? != cid
        || field(create, "csa_sequence=", ",")? != serial
        || field(session, "csr_sequence=", ",")? != serial
        || field(reply, "eir_clientid=", ",")? == cid
        || !nested.contains(&prefix)
        || nested.matches("nfs_argop4(").count() != 2
        || !reply.contains(&success)
    {
        return Err("EID1b owner change or session linkage mismatch".into());
    }
    // RFC 8881 §§13.1 and 18.35.1. Do not constrain unrelated flags.
    let expected = if linux { 0x20000 } else { 0x10000 };
    for result in [client, reply] {
        let flags = field(result, "eir_flags=", ",")?
            .parse::<u32>()
            .map_err(|_| "invalid EID1b flags")?;
        if flags & 0x70000 != expected {
            return Err(format!(
                "EID1b expected role {expected:#x}, got flags {flags:#x}"
            ));
        }
    }
    Ok(())
}

pub(super) fn session_errors(stderr: &str, linux: bool) -> Result<(), String> {
    fn client(line: &str, field: &str) -> Result<u64, String> {
        line.split_once(field)
            .and_then(|(_, s)| s.split_once(','))
            .and_then(|(n, _)| n.parse().ok())
            .ok_or_else(|| format!("missing {field}"))
    }
    exchange_role(stderr, linux)?;
    let role = if linux {
        "Linux USE_PNFS_MDS"
    } else {
        "candidate USE_NON_PNFS"
    };
    println!("EID1b confirmed {role} with no role hint and with USE_PNFS_DS requested.");
    let create = "st_create_session.py:create_session";
    let (stale, _) = call(
        stderr,
        create,
        "csa_sequence=256, csa_flags=0,",
        "NFS4ERR_STALE_CLIENTID",
    )?;
    let unknown = client(stale, "csa_clientid=")?;
    for line in messages(stderr).filter(|m| m.contains("eir_clientid=")) {
        if client(line, "eir_clientid=")? == unknown {
            return Err("CSESS3 used an issued client ID".into());
        }
    }
    let (_, exchange) = call(
        stderr,
        "st_create_session.py:testBadFlag",
        "OP_EXCHANGE_ID,",
        "NFS4_OK",
    )?;
    let (bad, _) = call(stderr, create, "csa_flags=15,", "NFS4ERR_INVAL")?;
    if client(bad, "csa_clientid=")? != client(exchange, "eir_clientid=")? {
        return Err("CSESS15 used a different client ID".into());
    }
    call(
        stderr,
        "st_exchange_id.py:testBadFlags",
        "eia_flags=4,",
        "NFS4ERR_INVAL",
    )?;
    call(
        stderr,
        "st_exchange_id.py:testSupported1a",
        "eia_flags=2147549184,",
        "NFS4ERR_INVAL",
    )?;
    call(
        stderr,
        "st_putfh.py:testBadHandle",
        "PUTFH4args(object=b'abc')",
        "NFS4ERR_BADHANDLE",
    )?;
    call(
        stderr,
        "st_sequence.py:testBadSession",
        "sa_sessionid=b'Bad Session Id',",
        "NFS4ERR_BADSESSION",
    )?;

    let tag = "st_sequence.py:testRequestTooBig";
    let (_, session) = call(stderr, tag, "OP_CREATE_SESSION,", "NFS4_OK")?;
    let sid = session
        .split_once("csr_sessionid=")
        .and_then(|(_, s)| s.split_once(", csr_sequence="))
        .map(|(id, _)| id)
        .ok_or("SEQ6 missing session ID")?;
    let name = format!("LOOKUP4args(objname=b'{}')", "12345".repeat(100));
    let (request, _) = call(stderr, tag, &name, "NFS4ERR_REQ_TOO_BIG")?;
    if !session
        .contains("csr_fore_chan_attrs=channel_attrs4(ca_headerpadsize=0, ca_maxrequestsize=512,")
        || !request.contains(&format!("sa_sessionid={sid},"))
    {
        return Err("SEQ6 did not exercise the negotiated 512-byte session".into());
    }
    Ok(())
}

// CB_NULL has no session ID. Reject ambiguous traces, including a late setup
// callback that could satisfy CSESS21's check for the default program.
pub(super) fn callbacks(stderr: &str, log: &str) -> Result<(), String> {
    let program = ("st_create_session.py:testCallbackProgram", 0x4000_0004);
    let version = ("st_create_session.py:testCallbackVersion", 0x4000_0000);
    let (first, second) = if log.starts_with(PROGRAM) {
        (program, version)
    } else {
        (version, program)
    };
    let mut events = messages(stderr).filter(|line| {
        line.contains("OP_EXCHANGE_ID")
            || line.contains("OP_CREATE_SESSION")
            || line.starts_with("Handling ")
    });
    for (tag, prog) in [
        ("environment.py:init", 0x4000_0000),
        first,
        second,
        ("environment.py:finish", 0x4000_0000),
    ] {
        let args = format!(
            "compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let ok = format!(
            "compound result = COMPOUND4res(status=NFS4_OK, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_"
        );
        let exchange = events
            .next()
            .is_some_and(|line| line.starts_with(&format!("{args}EXCHANGE_ID,")));
        let exchanged = events.next().is_some_and(|line| {
            line.starts_with(&format!("{ok}EXCHANGE_ID,")) && line.contains("(eir_status=NFS4_OK,")
        });
        let parameters = format!(
            ", csa_cb_program={prog}, csa_sec_parms=[callback_sec_parms4(cb_secflavor=0)]))])"
        );
        let create = events.next().is_some_and(|line| {
            line.starts_with(&format!("{args}CREATE_SESSION,"))
                && line.contains(", csa_flags=2,")
                && line.ends_with(&parameters)
        });
        if !exchange || !exchanged || !create {
            return Err(format!("missing or unexpected session request for {tag}"));
        }
        // The callback can race the forechannel response.
        let pair = [events.next(), events.next()];
        if !pair.contains(&Some("Handling CB_NULL"))
            || !pair.into_iter().flatten().any(|line| {
                line.starts_with(&format!("{ok}CREATE_SESSION,"))
                    && line.contains("(csr_status=NFS4_OK,")
                    && line.contains(", csr_flags=2,")
            })
        {
            return Err(format!(
                "expected backchannel negotiation and one CB_NULL for {tag}"
            ));
        }
    }
    if events.next().is_some() {
        return Err("unexpected session or callback after cleanup".into());
    }
    Ok(())
}

// The upstream test does not check the intervening SEQUENCE's result.
pub(super) fn binding(stderr: &str) -> Result<(), String> {
    let mut replies = messages(stderr).filter(|line| {
        line.starts_with("compound result = ")
            && line.contains("tag=b'st_destroy_session.py:testDestroy',")
    });
    for (op, status) in [
        ("EXCHANGE_ID", "NFS4_OK"),
        ("CREATE_SESSION", "NFS4_OK"),
        ("DESTROY_SESSION", "NFS4ERR_CONN_NOT_BOUND_TO_SESSION"),
        ("SEQUENCE", "NFS4_OK"),
        ("DESTROY_SESSION", "NFS4_OK"),
    ] {
        let prefix = format!(
            "compound result = COMPOUND4res(status={status}, tag=b'st_destroy_session.py:testDestroy', resarray=[nfs_resop4(resop=OP_{op},"
        );
        let operation_status = replies
            .next()
            .and_then(|line| line.strip_prefix(&prefix))
            .and_then(|rest| rest.split_once("_status="))
            .and_then(|(_, rest)| rest.split_once([',', ')']))
            .map(|(value, _)| value);
        if operation_status != Some(status) {
            return Err(format!("expected {op} reply with {status} for DSESS9001"));
        }
    }
    if replies.next().is_some() {
        return Err("unexpected extra DSESS9001 result".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::{BAR, CALLBACKS, table_for};

    const NULL: &str = "INFO   :nfs.client.cb:Handling CB_NULL\n";

    #[test]
    fn reboot_wait_requires_the_full_advertised_lease_plus_five() -> Result<(), String> {
        let sleep = "INFO   :test.env:Sleeping for 17 seconds: Waiting for grace period to end\nINFO   :test.env:Woke up\n";
        reboot_wait(sleep, 12, "1700\n")?;
        assert!(reboot_wait(sleep, 90, "9600\n").is_err());
        assert!(reboot_wait(sleep, 12, "1699\n").is_err());
        assert!(reboot_wait(&sleep.repeat(2), 12, "3400\n").is_err());
        Ok(())
    }

    #[test]
    fn data_server_hint_must_return_the_actual_fixture_role() -> Result<(), String> {
        let request = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'st_exchange_id.py:testSupported2', minorversion=1, argarray=[nfs_argop4(argop=OP_";
        let result = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'st_exchange_id.py:testSupported2', resarray=[nfs_resop4(resop=OP_";
        let candidate = format!(
            "{request}EXCHANGE_ID, co_verifier=b'v', co_ownerid=b'EID1b_12_1', eia_flags=0, ...)])\n\
             {result}EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid=5, eir_sequenceid=1, eir_flags=65536, ...)])\n\
             {request}CREATE_SESSION, csa_clientid=5, csa_sequence=1, ...)])\n\
             {result}CREATE_SESSION, csr_status=NFS4_OK, csr_sessionid=b's', csr_sequence=1, ...)])\n\
             {request}SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b's', sa_sequenceid=1, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), nfs_argop4(argop=OP_EXCHANGE_ID, co_verifier=b'v', co_ownerid=b'EID1b_12_2', eia_flags=262144, ...)])\n\
             {result}SEQUENCE, sr_status=NFS4_OK, SEQUENCE4resok(sr_sessionid=b's', sr_sequenceid=1, sr_slotid=0, ...)), nfs_resop4(resop=OP_EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid=6, eir_flags=65536, ...)])\n"
        );
        let linux = candidate.replace("eir_flags=65536,", "eir_flags=131073,");
        exchange_role(&candidate, false)?;
        exchange_role(&linux, true)?;
        assert!(exchange_role(&linux, false).is_err());
        assert!(exchange_role(&candidate, true).is_err());
        for (original, replacement) in [
            ("EID1b_12_2", "EID1b_12_1"),
            ("eia_flags=262144", "eia_flags=0"),
            ("csa_clientid=5", "csa_clientid=6"),
            ("sr_sessionid=b's'", "sr_sessionid=b't'"),
            ("eir_clientid=6", "eir_clientid=5"),
            (
                "eir_clientid=6, eir_flags=65536",
                "eir_clientid=6, eir_flags=262144",
            ),
            ("eir_flags=65536", "eir_flags=196608"),
            ("eir_flags=65536", "eir_flags=0"),
        ] {
            let changed = candidate.replacen(original, replacement, 1);
            assert!(
                exchange_role(&changed, false).is_err(),
                "accepted change to {original}"
            );
        }
        Ok(())
    }

    #[test]
    fn require_one_matching_call_and_complete_error_reply() -> Result<(), String> {
        let args = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'test', minorversion=1, argarray=[nfs_argop4(argop=OP_SEQUENCE, ...), nfs_argop4(argop=OP_PUTFH, object=b'abc')])\n";
        let reply = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4ERR_BADHANDLE, tag=b'test', resarray=[nfs_resop4(resop=OP_SEQUENCE, sr_status=NFS4_OK), nfs_resop4(resop=OP_PUTFH, PUTFH4res(status=NFS4ERR_BADHANDLE))])\n";
        let check = |s: &str| call(s, "test", "object=b'abc'", "NFS4ERR_BADHANDLE").map(|_| ());
        let trace = format!("{args}{NULL}{reply}");
        check(&trace)?;
        for bad in [
            args.to_owned(),
            reply.to_owned(),
            trace.repeat(2),
            format!("{trace}{reply}"),
            trace.replacen("test", "other", 1),
            trace.replace("b'abc'", "b'xyz'"),
            trace.replace("sr_status=NFS4_OK", "sr_status=NFS4ERR_DELAY"),
            trace.replace("resop=OP_PUTFH", "resop=OP_LOOKUP"),
            trace.replace(
                "PUTFH4res(status=NFS4ERR_BADHANDLE",
                "PUTFH4res(status=NFS4ERR_STALE",
            ),
        ] {
            assert!(check(&bad).is_err());
        }
        Ok(())
    }

    fn session(tag: &str, program: u32, early: bool) -> String {
        let request = format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let response = format!(
            "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_"
        );
        let (before, after) = if early { (NULL, "") } else { ("", NULL) };
        format!(
            "{request}EXCHANGE_ID, ...)\n\
             {response}EXCHANGE_ID, opexchange_id=EXCHANGE_ID4res(eir_status=NFS4_OK, ...))])\n\
             {request}CREATE_SESSION, ..., csa_flags=2, ..., csa_cb_program={program}, csa_sec_parms=[callback_sec_parms4(cb_secflavor=0)]))])\n\
             {before}{response}CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4_OK, ..., csr_flags=2, ...))])\n{after}"
        )
    }

    #[test]
    fn require_each_callback_in_its_session_window() -> Result<(), String> {
        let init = session("environment.py:init", 0x4000_0000, false);
        let finish = session("environment.py:finish", 0x4000_0000, false);
        let program = session(
            "st_create_session.py:testCallbackProgram",
            0x4000_0004,
            true,
        );
        let version = session(
            "st_create_session.py:testCallbackVersion",
            0x4000_0000,
            false,
        );
        let table = format!(
            "{BAR}\nCSESS21 st_create_session.testCallbackVersion : PASS\nCSESS20 st_create_session.testCallbackProgram : PASS\n\
             {BAR}\nCommand line asked for 2 of 266 tests\nOf those: 0 Skipped, 0 Failed, 0 Warned, 2 Passed\n"
        );
        let log = format!("{PROGRAM}\n{VERSION}\n{table}");
        let reversed = format!("{VERSION}\n{PROGRAM}\n{table}");
        let trace = format!("{init}{program}{version}{finish}");
        table_for(&log, CALLBACKS)?;
        table_for(&reversed, CALLBACKS)?;
        callbacks(&trace, &log)?;
        callbacks(&format!("{init}{version}{program}{finish}"), &reversed)?;
        assert!(callbacks(&trace, &reversed).is_err());
        for invalid in [
            log.replace(PROGRAM, VERSION),
            log.replace("0x40000004", "0x40000000"),
            log.replace("version=1", "version=0"),
            log.replace("PASS", "OMIT"),
            format!("{VERSION}\n{log}"),
            table,
        ] {
            assert!(table_for(&invalid, CALLBACKS).is_err());
        }
        for invalid in [
            trace.replacen(NULL, "", 1),
            trace.replacen(NULL, &NULL.repeat(2), 1),
            trace.replace("1073741828", "1073741824"),
            trace.replace("cb_secflavor=0", "cb_secflavor=1"),
            trace.replace("csr_flags=2", "csr_flags=0"),
            trace.replace("csa_flags=2", "csa_flags=0"),
            trace.replace("Handling CB_NULL", "Handling CB_COMPOUND"),
            format!("{trace}{NULL}"),
            format!("{}{program}{version}{NULL}{finish}", init.replace(NULL, "")),
        ] {
            assert!(callbacks(&invalid, &log).is_err());
        }
        Ok(())
    }

    #[test]
    fn require_successful_sequence_between_destroy_replies() -> Result<(), String> {
        let reply = |op, status| {
            format!(
                "INFO   :nfs.client.cb:compound result = COMPOUND4res(status={status}, tag=b'st_destroy_session.py:testDestroy', resarray=[nfs_resop4(resop=OP_{op}, result(res_status={status}))])\n"
            )
        };
        let sequence = reply("SEQUENCE", "NFS4_OK");
        let trace = [
            reply("EXCHANGE_ID", "NFS4_OK"),
            reply("CREATE_SESSION", "NFS4_OK"),
            reply("DESTROY_SESSION", "NFS4ERR_CONN_NOT_BOUND_TO_SESSION"),
            sequence.clone(),
            reply("DESTROY_SESSION", "NFS4_OK"),
        ]
        .concat();
        binding(&trace)?;
        for invalid in [
            trace.replace(&sequence, ""),
            trace.replace(&sequence, &sequence.repeat(2)),
            trace.replace(
                &sequence,
                &sequence.replace("res_status=NFS4_OK", "res_status=NFS4ERR_DELAY"),
            ),
            trace.replace("NFS4ERR_CONN_NOT_BOUND_TO_SESSION", "NFS4_OK"),
            format!("{trace}{sequence}"),
        ] {
            assert!(binding(&invalid).is_err());
        }
        Ok(())
    }
}
