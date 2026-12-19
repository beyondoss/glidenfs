//! Pinned AUTH_SYS client record tests. The driver log starts at COMPOUND.
//! It provides no independent evidence of an authenticated user.
use super::{call, field, messages, operation_results};
use crate::suite::IDENTITY;
use std::collections::VecDeque;

const OK: &str = "NFS4_OK";
const IN_USE: &str = "NFS4ERR_CLID_INUSE";
const SESSION: &str = "st_create_session.py:create_session";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Rpc<'a> {
    args: &'a str,
    res: &'a str,
    status: &'a str,
}

struct Trace<'a> {
    setup: &'a str,
    calls: VecDeque<Rpc<'a>>,
}

impl<'a> Trace<'a> {
    fn read(stderr: &'a str) -> Result<Self, String> {
        let (setup, _) = call(stderr, "environment.py:init", "OP_EXCHANGE_ID,", OK)?;
        if !setup.contains("eia_flags=0, eia_state_protect=state_protect4_a(spa_how=SP4_NONE)")
            || field(setup, "co_ownerid=b'Environment.init_", "'")?
                .parse::<u64>()
                .is_err()
        {
            return Err("wrong identity fixture setup".into());
        }
        let mut events = messages(stderr).filter(|m| m.starts_with("compound "));
        let mut calls = VecDeque::new();
        while let Some(args) = events.next() {
            let res = events.next().ok_or("missing compound result")?;
            let tag = field(args, "tag=b'", "'")?;
            if tag.starts_with("environment.py:") {
                continue;
            }
            let status = field(res, "COMPOUND4res(status=", ", ")?;
            if !args.starts_with(&format!("compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_"))
                || args.matches("nfs_argop4(").count() != 1
                || !res.starts_with(&format!("compound result = COMPOUND4res(status={status}, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_"))
            {
                return Err(format!("expected single tagged operation for {tag}"));
            }
            operation_results(args, res, tag, status, None)?;
            calls.push_back(Rpc { args, res, status });
        }
        Ok(Self { setup, calls })
    }

    fn take(&mut self, tag: &str, op: &str, prefix: &str) -> Result<Rpc<'a>, String> {
        let rpc = self
            .calls
            .pop_front()
            .ok_or_else(|| format!("missing {tag} {op}"))?;
        if field(rpc.args, "tag=b'", "'")? != tag
            || field(rpc.args, "argop=OP_", ",")? != op
            || !rpc
                .res
                .contains(&format!("{op}4res({prefix}_status={}", rpc.status))
            || (rpc.status != OK
                && !rpc
                    .res
                    .ends_with(&format!("{prefix}_status={}))])", rpc.status)))
        {
            return Err(format!("wrong {tag} {op} request or result"));
        }
        Ok(rpc)
    }

    fn first(&mut self, id: &str, tag: &str) -> Result<u64, String> {
        let rpc = self.take(tag, "EXCHANGE_ID", "eir")?;
        let expected = self.setup.replacen("environment.py:init", tag, 1).replacen(
            "co_ownerid=b'Environment.init_",
            &format!("co_ownerid=b'{id}_"),
            1,
        );
        if rpc.args != expected {
            return Err(format!("wrong initial owner or verifier for {id}"));
        }
        client(rpc, false)
    }

    fn session(&mut self, tag: &str, client: u64, seq: u32) -> Result<Rpc<'a>, String> {
        let rpc = self.take(tag, "CREATE_SESSION", "csr")?;
        let (flags, program) = if tag == SESSION {
            (0, 123)
        } else {
            (2, 1073741824)
        };
        let channel = "channel_attrs4(ca_headerpadsize=0, ca_maxrequestsize=8192, ca_maxresponsesize=8192, ca_maxresponsesize_cached=8192, ca_maxoperations=128, ca_maxrequests=8, ca_rdma_ird=[])";
        if !rpc.args.ends_with(&format!("opcreate_session=CREATE_SESSION4args(csa_clientid={client}, csa_sequence={seq}, csa_flags={flags}, csa_fore_chan_attrs={channel}, csa_back_chan_attrs={channel}, csa_cb_program={program}, csa_sec_parms=[callback_sec_parms4(cb_secflavor=0)]))])"))
            || (rpc.status == OK && (!rpc.res.contains("csr_sessionid=b")
                  || !rpc.res.contains(&format!("csr_sequence={seq}, csr_flags={flags}, csr_fore_chan_attrs="))))
        {
            return Err(format!("incorrect CREATE_SESSION for {tag}"));
        }
        Ok(rpc)
    }

    fn collision(&mut self, id: &str) -> Result<&'a str, String> {
        let tag = case_tag(id)?;
        let client = self.first(id, &tag)?;
        let first = self.session(SESSION, client, 1)?;
        match (id, first.status) {
            ("CSESS6", IN_USE) | ("CSESS10", OK) => {
                let repeated = self.session(SESSION, client, 1)?;
                if first != repeated {
                    return Err(format!("different request or cached result for {id}"));
                }
            }
            ("CSESS6" | "CSESS9", OK) | ("CSESS9", IN_USE) => {}
            _ => return Err(format!("unexpected {id} status {}", first.status)),
        }
        Ok(first.status)
    }
}

fn case_tag(id: &str) -> Result<String, String> {
    let (_, name) = IDENTITY
        .iter()
        .find(|(code, _)| *code == id)
        .ok_or("unknown identity case")?;
    Ok(name.replacen('.', ".py:", 1))
}

fn client(rpc: Rpc<'_>, confirmed: bool) -> Result<u64, String> {
    let flags = field(rpc.res, "eir_flags=", ",")?
        .parse::<u32>()
        .map_err(|_| "bad flags")?;
    let seq = if confirmed { "2" } else { "1" };
    if rpc.status != OK
        || (flags & (1 << 31) != 0) != confirmed
        || field(rpc.res, "eir_sequenceid=", ",")? != seq
        || !rpc
            .res
            .contains("eir_state_protect=state_protect4_r(spr_how=SP4_NONE)")
    {
        return Err("incorrect EXCHANGE_ID sequence, confirmation or protection".into());
    }
    field(rpc.res, "eir_clientid=", ",")?
        .parse()
        .map_err(|_| "bad client ID".into())
}

pub(in crate::suite) fn forced(stderr: &str, argv: &str) -> Result<(), String> {
    if !argv.ends_with(
        " --minorversion=1 --uid=1000 --gid=1000 --showomit --showtraffic --force CSESS6\n",
    ) {
        return Err("expected isolated CSESS6 with default AUTH_SYS".into());
    }
    let mut trace = Trace::read(stderr)?;
    let status = trace.collision("CSESS6")?;
    if !trace.calls.is_empty() {
        return Err("extra CSESS6 traffic".into());
    }
    if status != IN_USE {
        return Err(format!(
            "CSESS6 first CREATE_SESSION returned {status}, upstream never repeated it"
        ));
    }
    Ok(())
}

impl<'a> Trace<'a> {
    fn replacement(&mut self, id: &str, tag: &str) -> Result<Rpc<'a>, String> {
        let label = if id == "EID6e" {
            "st_exchange_id.py:_raw_exchange_id"
        } else {
            tag
        };
        let rpc = self.take(label, "EXCHANGE_ID", "eir")?;
        let before = field(self.setup, "co_verifier=", ", co_ownerid=")?;
        let after = field(rpc.args, "co_verifier=", ", co_ownerid=")?;
        let changed = id.ends_with(['a', 'e']);
        let flags = if id.starts_with("EID6") {
            "eia_flags=1073741824"
        } else {
            "eia_flags=0"
        };
        let expected = self
            .setup
            .replacen("environment.py:init", label, 1)
            .replacen(
                "co_ownerid=b'Environment.init_",
                &format!("co_ownerid=b'{id}_"),
                1,
            )
            .replacen(before, after, 1)
            .replacen("eia_flags=0", flags, 1);
        if rpc.args != expected || (before != after) != changed || !after.starts_with('b') {
            return Err(format!(
                "wrong owner, change of verifier or update flag for {id}"
            ));
        }
        Ok(rpc)
    }

    fn exchange(&mut self, id: &str) -> Result<(&'static str, &'a str), String> {
        let tag = case_tag(id)?;
        let original = self.first(id, &tag)?;
        let mut session = None;
        if id.ends_with(['e', 'g']) {
            let create = self.session(&tag, original, 1)?;
            let sid = field(create.res, "csr_sessionid=", ", csr_sequence=")?;
            if id.starts_with("EID5") {
                let destroy = self.take(&tag, "DESTROY_SESSION", "dsr")?;
                if destroy.status != OK
                    || !destroy
                        .args
                        .ends_with(&format!("DESTROY_SESSION4args(dsa_sessionid={sid}))])"))
                {
                    return Err(format!("wrong session destroyed for {id}"));
                }
            }
            session = Some(sid);
        }
        let second = self.replacement(id, &tag)?;
        let status = second.status;
        match (id, status) {
            ("EID6a" | "EID6c", "NFS4ERR_NOENT")
            | ("EID6e", "NFS4ERR_PERM" | "NFS4ERR_NOT_SAME")
            | ("EID6g", "NFS4ERR_PERM") => Ok(("PASS", status)),
            ("EID5g" | "EID6g", OK)
                if field(second.res, "eir_clientid=", ",")? == original.to_string() =>
            {
                client(second, true)?;
                Ok(("FAILURE", "same confirmed ID"))
            }
            ("EID5a" | "EID5c" | "EID5e" | "EID5g", OK) if client(second, false)? != original => {
                match id {
                    "EID5e" => {
                        let old = self.session(&tag, original, 2)?;
                        match old.status {
                            "NFS4ERR_STALE_CLIENTID" => Ok(("PASS", old.status)),
                            OK => {
                                if session
                                    == Some(field(old.res, "csr_sessionid=", ", csr_sequence=")?)
                                {
                                    return Err("EID5e reused destroyed session".into());
                                }
                                Ok(("FAILURE", "old ID still accepted"))
                            }
                            _ => Err(format!("unexpected EID5e result {}", old.status)),
                        }
                    }
                    "EID5g" => {
                        let seq = self.take(&tag, "SEQUENCE", "sr")?;
                        let sid = session.ok_or("missing EID5g session")?;
                        if seq.status != "NFS4ERR_BADSESSION" || !seq.args.ends_with(&format!("SEQUENCE4args(sa_sessionid={sid}, sa_sequenceid=1, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False))])")) {
                            return Err("missing EID5g on the destroyed session".into());
                        }
                        Ok(("PASS", "fresh pending ID, BADSESSION"))
                    }
                    _ => Ok(("PASS", "fresh pending ID")),
                }
            }
            _ => Err(format!("unexpected {id} result {status}")),
        }
    }
}

fn row(log: &str, id: &str, expected: &str) -> Result<(), String> {
    let (_, test) = IDENTITY
        .iter()
        .find(|(code, _)| *code == id)
        .ok_or("unknown identity case")?;
    let mut matching = log
        .lines()
        .map(str::split_ascii_whitespace)
        .filter(|words| words.clone().next() == Some(id));
    if !matching
        .next()
        .is_some_and(|words| words.eq([id, test, ":", expected]))
        || matching.next().is_some()
    {
        return Err(format!("expected {id} {expected} in the upstream table"));
    }
    Ok(())
}

pub(in crate::suite) fn check(stderr: &str, log: &str, linux: bool) -> Result<String, String> {
    let mut trace = Trace::read(stderr)?;
    let mut report = Vec::new();
    let mut omitted = false;
    // Dependency ordering in the pinned driver places CSESS9 first.
    for id in [
        "CSESS9", "CSESS6", "CSESS10", "EID6g", "EID6e", "EID6c", "EID6a", "EID5g", "EID5e",
        "EID5c", "EID5a",
    ] {
        let (outcome, detail) = if id == "CSESS6" && omitted {
            if !log.contains("Dependency CSESS9\n           st_create_session.testPrincipalCollision1 had status\n           FAILURE.") {
                return Err("missing CSESS9 dependency failure".into());
            }
            ("OMIT", "CSESS9 failed")
        } else if id.starts_with("CSESS") {
            let status = trace.collision(id)?;
            if id != "CSESS10" && status == OK {
                omitted = id == "CSESS9";
                ("FAILURE", status)
            } else {
                ("PASS", status)
            }
        } else {
            trace.exchange(id)?
        };
        row(log, id, outcome)?;
        report.push(format!("{id} {outcome} ({detail})"));
    }
    if !trace.calls.is_empty() {
        return Err("extra identity requests".into());
    }
    if linux && omitted {
        return Err("Linux did not exercise CSESS6".into());
    }
    Ok(report.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::{OK, Trace, row};

    fn exchange(tag: &str, owner: &str, verifier: &str, client: u64) -> String {
        format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_EXCHANGE_ID, opexchange_id=EXCHANGE_ID4args(eia_clientowner=client_owner4(co_verifier=b'{verifier}', co_ownerid=b'{owner}_123'), eia_flags=0, eia_state_protect=state_protect4_a(spa_how=SP4_NONE), eia_client_impl_id=[]))])\n\
             INFO   :nfs.client.cb:compound result = COMPOUND4res(status={OK}, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_EXCHANGE_ID, opexchange_id=EXCHANGE_ID4res(eir_status={OK}, eir_resok4=EXCHANGE_ID4resok(eir_clientid={client}, eir_sequenceid=1, eir_flags=65536, eir_state_protect=state_protect4_r(spr_how=SP4_NONE), eir_server_impl_id=[])))])\n"
        )
    }

    #[test]
    fn pending_replacement_binds_caller_record_and_both_results() -> Result<(), String> {
        let tag = "st_exchange_id.py:testNoUpdate000";
        let setup = exchange("environment.py:init", "Environment.init", "original", 111);
        let original = exchange(tag, "EID5a", "original", 222);
        let replacement = exchange(tag, "EID5a", "modified", 333);
        let verify = |second: &str| {
            let capture = format!("{setup}{original}{second}");
            let mut trace = Trace::read(&capture)?;
            trace.exchange("EID5a").map(|(outcome, _)| outcome)
        };
        assert_eq!(verify(&replacement)?, "PASS");
        for (from, to) in [
            ("EID5a_123", "EID5a_124"),
            ("modified", "original"),
            ("eia_flags=0", "eia_flags=1073741824"),
            ("SP4_NONE", "SP4_SSV"),
            ("eir_clientid=333", "eir_clientid=222"),
            ("eir_sequenceid=1", "eir_sequenceid=2"),
            ("eir_flags=65536", "eir_flags=2147549184"),
            ("eir_status=NFS4_OK", "eir_status=NFS4ERR_PERM"),
            ("resop=OP_EXCHANGE_ID", "resop=OP_CREATE_SESSION"),
        ] {
            assert!(verify(&replacement.replace(from, to)).is_err(), "{from}");
        }
        assert!(verify("").is_err());
        Ok(())
    }

    #[test]
    fn table_cannot_hide_an_omission() -> Result<(), String> {
        let line = "CSESS6   st_create_session.testReplay2  : OMIT\n";
        row(line, "CSESS6", "OMIT")?;
        assert!(row(line, "CSESS6", "PASS").is_err());
        assert!(row(&line.repeat(2), "CSESS6", "OMIT").is_err());
        Ok(())
    }
}
