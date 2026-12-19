//! A successful check identifies why the pinned case stopped. It never
//! establishes a device operation, grant, return or upstream pass.
use super::{call, field, messages, operation_results};
use crate::suite::inventory::LEDGER;

const OK: &str = "NFS4_OK";
const REFUSED: &str = "NFS4ERR_LAYOUTUNAVAILABLE";
const LIST: u128 = 1 << 62;
const BLOCK_SIZE_AND_LIST: u128 = LIST | (1 << 65);

fn non_environment_request(m: &str) -> bool {
    m.starts_with("compound args = ")
        && (!m.contains("tag=b'environment.py:")
            || m.contains("argop=OP_LAYOUT")
            || m.contains("argop=OP_GETDEVICE"))
}

fn tag(id: &str) -> Result<String, String> {
    LEDGER
        .lines()
        .find_map(|line| {
            let mut fields = line.split('\t');
            let code = fields.next()?;
            let test = fields.next()?;
            (id == code && ((fields.next()? == "pNFS" && code != "EID1b") || code == "FFLG2"))
                .then(|| test.replace('.', ".py:"))
        })
        .ok_or_else(|| format!("not a pinned layout probe: {id}"))
}

// The pinned client performs synchronous calls and does not retry. Match
// each request to the preceding CREATE_SESSION, including helper calls.
fn step<'a>(
    events: &mut impl Iterator<Item = &'a str>,
    tag: &str,
    operations: &[&str],
    status: &str,
    session: Option<(&str, u32)>,
) -> Result<(&'a str, &'a str), String> {
    let args = events.next().ok_or("missing layout request")?;
    let reply = events.next().ok_or("missing layout reply")?;
    let ops = args
        .split("nfs_argop4(argop=OP_")
        .skip(1)
        .filter_map(|s| s.split([',', ')']).next());
    if !args.starts_with(&format!(
        "compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, "
    )) || !reply.starts_with(&format!(
        "compound result = COMPOUND4res(status={status}, tag=b'{tag}', "
    )) || !ops.eq(operations.iter().copied())
    {
        return Err(format!("expected {operations:?} for {tag}"));
    }
    operation_results(args, reply, tag, status, None)?;
    if let Some((sid, seq)) = session
        && (!args.contains(&format!(
            "sa_sessionid={sid}, sa_sequenceid={seq}, sa_slotid=0,"
        )) || !reply.contains(&format!(
            "sr_sessionid={sid}, sr_sequenceid={seq}, sr_slotid=0,"
        )))
    {
        return Err(format!("wrong layout session or sequence for {tag}"));
    }
    Ok((args, reply))
}

fn attributes<'a>(
    events: &mut impl Iterator<Item = &'a str>,
    tag: &str,
    sid: &str,
    list: bool,
) -> Result<String, String> {
    let (name, mask, returned) = if list {
        (tag, LIST, "{62: []}")
    } else {
        (
            "environment.py:get_blocksize",
            BLOCK_SIZE_AND_LIST,
            "{62: [], 65: 1024}",
        )
    };
    let (args, reply) = step(
        events,
        name,
        &["SEQUENCE", "PUTROOTFH", "LOOKUP", "LOOKUP", "GETATTR"],
        OK,
        Some((sid, 2)),
    )?;
    if !args.ends_with(&format!("GETATTR4args(attr_request={mask}))])"))
        || !reply.ends_with(&format!("obj_attributes={returned})))])"))
    {
        return Err("expected empty fs_layout_types in GETATTR".into());
    }
    Ok(if list {
        "MDS, fs_layout_types empty, no GETDEVICELIST or GETDEVICEINFO".into()
    } else {
        "MDS, fs_layout_types empty, layout_blksize=1024, no block type, no OPEN or LAYOUTGET"
            .into()
    })
}

fn refused<'a>(
    events: &mut impl Iterator<Item = &'a str>,
    id: &str,
    tag: &str,
    sid: &str,
    owner: &str,
) -> Result<String, String> {
    let inline = matches!(id, "CSID7" | "FFLS1");
    let mut ops = vec![
        "SEQUENCE",
        "PUTROOTFH",
        "LOOKUP",
        "LOOKUP",
        "LOOKUP",
        "OPEN",
        "GETFH",
    ];
    if inline {
        ops.push("LAYOUTGET");
    }
    let (open, reply) = step(
        events,
        if inline {
            tag
        } else {
            "environment.py:open_create_file"
        },
        &ops,
        if inline { REFUSED } else { OK },
        Some((sid, 2)),
    )?;
    let suffix = if id == "FFLS1" { "_0" } else { "" };
    if !open.contains(&format!("claim=CLAIM_NULL, file=b'{owner}{suffix}'"))
        || !open.contains("opentype=OPEN4_CREATE,")
    {
        return Err(format!("wrong OPEN for {id}"));
    }
    let (args, state) = if inline {
        (
            open,
            r"stateid4(seqid=1, other=b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')",
        )
    } else {
        let helper = id.starts_with("FFLOR") && id != "FFLOR1";
        let (args, _) = step(
            events,
            if helper {
                "st_flex.py:layoutget_return"
            } else {
                tag
            },
            &["SEQUENCE", "PUTFH", "LAYOUTGET"],
            REFUSED,
            Some((sid, 3)),
        )?;
        let file = field(reply, "GETFH4resok(object=", ")))")?;
        if !args.contains(&format!("PUTFH4args(object={file})),")) {
            return Err("LAYOUTGET file differs from OPEN".into());
        }
        (args, field(reply, "OPEN4resok(stateid=", ", cinfo=")?)
    };
    let (kind, length, min) = match id {
        "CSID7" => ("NFSV4_1_FILES", 8192, 8192),
        "BLOCK4" => ("BLOCK_VOLUME", 16384, 16384),
        "BLOCK1" | "BLOCK2" | "BLOCK3" => ("BLOCK_VOLUME", 8192, 8192),
        "FFST1" => ("FLEX_FILES", 8192, 8192),
        "FFLOOS" | "FFGDI1" | "FFLA1" | "FFLG2" => ("FLEX_FILES", u64::MAX, 8192),
        _ => ("FLEX_FILES", u64::MAX, 4196),
    };
    let mode = if id == "FFLOR1" || id.ends_with("READ") {
        "READ"
    } else {
        "RW"
    };
    let get = format!(
        "LAYOUTGET4args(loga_signal_layout_avail=False, loga_layout_type=LAYOUT4_{kind}, \
         loga_iomode=LAYOUTIOMODE4_{mode}, loga_offset=0, loga_length={length}, \
         loga_minlength={min}, loga_stateid={state}, loga_maxcount=65535))])"
    );
    if !args.ends_with(&get) {
        return Err(format!("wrong first layout request for {id}"));
    }
    Ok(format!(
        "MDS, OPEN succeeded, first {kind} {mode} LAYOUTGET returned {REFUSED}, no grant"
    ))
}

pub(in crate::suite) fn check(id: &str, stderr: &str, linux: bool) -> Result<String, String> {
    let tag = tag(id)?;
    let exchange = "OP_EXCHANGE_ID,";
    let (init, _) = call(stderr, "environment.py:init", exchange, OK)?;
    let (request, reply) = call(stderr, &tag, exchange, OK)?;
    let (finish, _) = call(stderr, "environment.py:finish", exchange, OK)?;
    let stamp = field(init, "co_ownerid=b'Environment.init_", "'")?;
    let owner = format!("{id}_{stamp}");
    let role = if linux { 131073 } else { 65536 };
    let expected = init
        .replacen("environment.py:init", &tag, 1)
        .replacen(
            "co_ownerid=b'Environment.init_",
            &format!("co_ownerid=b'{id}_"),
            1,
        )
        .replacen("eia_flags=0,", "eia_flags=131072,", 1);
    if stamp.parse::<u64>().is_err()
        || request != expected
        || !request.contains("eia_flags=131072,")
        || !reply.contains(&format!("eir_sequenceid=1, eir_flags={role},"))
        || request.matches("nfs_argop4(").count() != 1
    {
        return Err(format!("unexpected MDS request or role for {id}"));
    }
    let client = field(reply, "eir_clientid=", ", eir_sequenceid=")?;
    let mut events = messages(stderr).filter(|m| m.starts_with("compound "));
    if events.next() != Some(init)
        || events.find(|m| non_environment_request(m)) != Some(request)
        || events.next() != Some(reply)
    {
        return Err("missing case exchange after setup".into());
    }
    let report = if linux {
        let (args, res) = step(&mut events, &tag, &["CREATE_SESSION"], OK, None)?;
        if !args.contains(&format!("csa_clientid={client}, csa_sequence=1,")) {
            return Err("wrong client in layout session".into());
        }
        let sid = field(res, "csr_sessionid=", ", csr_sequence=1,")?;
        step(
            &mut events,
            &tag,
            &["SEQUENCE", "RECLAIM_COMPLETE"],
            OK,
            Some((sid, 1)),
        )?;
        if tag.starts_with("st_getdevicelist.py:") {
            let list = matches!(id, "GETDINFO1" | "GETDLIST1");
            let report = attributes(&mut events, &tag, sid, list)?;
            if list {
                // The two apparent PASS rows run their cleanup immediately.
                // There must be no intervening device operation.
                let (destroy, _) = step(
                    &mut events,
                    "environment.py:clean_sessions",
                    &["DESTROY_SESSION"],
                    OK,
                    None,
                )?;
                let (retire, _) = step(
                    &mut events,
                    "environment.py:clean_clients",
                    &["DESTROY_CLIENTID"],
                    OK,
                    None,
                )?;
                if !destroy.ends_with(&format!("dsa_sessionid={sid}))])"))
                    || !retire.ends_with(&format!("dca_clientid={client}))])"))
                {
                    return Err("wrong cleanup after empty layout list".into());
                }
            }
            report
        } else {
            refused(&mut events, id, &tag, sid, &owner)?
        }
    } else {
        "NON_PNFS after MDS request, no case session or device/layout operation".into()
    };
    if events.next() != Some(finish) || events.any(non_environment_request) {
        return Err(format!(
            "unexpected continuation or missing teardown for {id}"
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pnfs_requires_the_selected_case_between_setup_and_teardown() -> Result<(), String> {
        let exchange = |tag, owner, flags| {
            format!(
                "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, \
             argarray=[nfs_argop4(argop=OP_EXCHANGE_ID, co_ownerid=b'{owner}_7', eia_flags={flags}, ...)])\n\
             INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'{tag}', \
             resarray=[nfs_resop4(resop=OP_EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid=2, eir_sequenceid=1, eir_flags=65536, ...)])\n"
            )
        };
        let init = exchange("environment.py:init", "Environment.init", 0);
        let case = exchange("st_block.py:testStateid1", "BLOCK1", 131072);
        let finish = exchange("environment.py:finish", "Environment.init", 0);
        let full = format!("{init}{case}{finish}");
        check("BLOCK1", &full, false)?;
        assert!(check("BLOCK2", &full, false).is_err());
        assert!(check("BLOCK1", &full, true).is_err());
        for bad in [
            format!("{init}{finish}"),
            format!("{init}{case}"),
            format!("{init}{case}{case}{finish}"),
            full.replace("BLOCK1_7", "BLOCK4_7"),
            full.replace("eir_flags=65536", "eir_flags=131073"),
            full.replace("eia_flags=131072", "eia_flags=0"),
        ] {
            assert!(check("BLOCK1", &bad, false).is_err());
        }
        Ok(())
    }

    #[test]
    fn empty_device_list_requires_a_matching_getattr_exchange() -> Result<(), String> {
        let args = format!(
            "compound args = COMPOUND4args(tag=b't', minorversion=1, \
             argarray=[nfs_argop4(argop=OP_SEQUENCE, sa_sessionid=b's', sa_sequenceid=2, sa_slotid=0, ...), \
             nfs_argop4(argop=OP_PUTROOTFH), \
             nfs_argop4(argop=OP_LOOKUP), \
             nfs_argop4(argop=OP_LOOKUP), \
             nfs_argop4(argop=OP_GETATTR, opgetattr=GETATTR4args(attr_request={LIST}))])"
        );
        let reply = "compound result = COMPOUND4res(status=NFS4_OK, tag=b't', \
             resarray=[nfs_resop4(resop=OP_SEQUENCE, sr_status=NFS4_OK, sr_sessionid=b's', sr_sequenceid=2, sr_slotid=0, ...), \
             nfs_resop4(resop=OP_PUTROOTFH, status=NFS4_OK), \
             nfs_resop4(resop=OP_LOOKUP, status=NFS4_OK), \
             nfs_resop4(resop=OP_LOOKUP, status=NFS4_OK), \
             nfs_resop4(resop=OP_GETATTR, status=NFS4_OK, resok4=GETATTR4resok(obj_attributes={62: []})))])";
        let inspect =
            |result: &str| attributes(&mut [args.as_str(), result].into_iter(), "t", "b's'", true);
        inspect(reply)?;
        for bad in [
            String::new(),
            reply.replace("62: []", "62: [3]"),
            reply.replace("sr_sessionid=b's'", "sr_sessionid=b'x'"),
            reply.replace("sr_sequenceid=2", "sr_sequenceid=3"),
            reply.replace("OP_GETATTR", "OP_GETDEVICELIST"),
        ] {
            assert!(inspect(&bad).is_err());
        }
        Ok(())
    }
}
