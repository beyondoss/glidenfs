//! Evidence within the pinned delegation tests. The asynchronous second OPEN
//! has a request trace only. pynfs logs callback dispatch and the reply it
//! built, but not the incoming callback arguments or RPC credentials.
use super::{field, messages, operation_results};
use std::collections::VecDeque;

const OK: &str = "NFS4_OK";
const REVOKED: &str = "NFS4ERR_DELEG_REVOKED";
const DELAY: &str = "NFS4ERR_DELAY";
const NONE: &str = "callback_sec_parms4(cb_secflavor=0)";
const SYS: &str = "callback_sec_parms4(cb_secflavor=1, cbsp_sys_cred=authsys_parms(stamp=13, machinename=b'fake name', uid=17, gid=19, gids=[]))";
const CHANGED: &str = "callback_sec_parms4(cb_secflavor=1, cbsp_sys_cred=authsys_parms(stamp=13, machinename=b'fake name', uid=29, gid=31, gids=[]))";

fn require(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}

struct Body<'a>(VecDeque<&'a str>);

impl<'a> Body<'a> {
    fn take(&mut self, marker: &str) -> Result<&'a str, String> {
        self.0
            .pop_front()
            .filter(|v| v.contains(marker))
            .ok_or_else(|| format!("expected {marker}"))
    }

    fn request(&mut self, session: &str, marker: &str) -> Result<&'a str, String> {
        let req = self.take(marker)?;
        require(
            req.starts_with("compound args = COMPOUND4args(tag=b'")
                && req.contains("', minorversion=1, argarray=[nfs_argop4(argop=OP_"),
            "wrong delegation request",
        )?;
        if !session.is_empty() {
            require(req.contains(&format!("argarray=[nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid={session}, ")), "wrong delegation session")?;
        }
        Ok(req)
    }

    fn reply(&mut self, req: &str, status: &str) -> Result<&'a str, String> {
        let tag = field(req, "tag=b'", "', minorversion=1, ")?;
        let reply = self.take("compound result = ")?;
        require(
            reply.starts_with(&format!(
                "compound result = COMPOUND4res(status={status}, tag=b'{tag}', "
            )),
            &format!("wrong {status} result for {tag}"),
        )?;
        operation_results(req, reply, tag, status, None)?;
        if req.contains("argop=OP_SEQUENCE,") {
            let slot = field(req, "sa_sessionid=", ", sa_sequenceid=")?;
            let sequence = field(req, "sa_sequenceid=", ", sa_slotid=0, ")?;
            require(
                reply.contains(&format!(
                    "sr_sessionid={slot}, sr_sequenceid={sequence}, sr_slotid=0, "
                )),
                "reply for different session or sequence",
            )?;
        }
        Ok(reply)
    }

    fn pair(&mut self, session: &str, marker: &str) -> Result<(&'a str, &'a str), String> {
        let req = self.request(session, marker)?;
        Ok((req, self.reply(req, OK)?))
    }

    fn session(&mut self, client: &str, serial: u32, security: &str) -> Result<&'a str, String> {
        let (req, reply) = self.pair(
            "",
            &format!(
                "CREATE_SESSION4args(csa_clientid={client}, csa_sequence={serial}, csa_flags=2, "
            ),
        )?;
        require(
            req.ends_with(&format!(
                "csa_cb_program=1073741824, csa_sec_parms=[{security}]))])"
            )),
            "wrong callback offer",
        )?;
        field(
            reply,
            "csr_sessionid=",
            &format!(", csr_sequence={serial}, csr_flags=2, "),
        )
    }

    fn client(&mut self, name: &str, security: &str) -> Result<(&'a str, &'a str), String> {
        let (_, reply) = self.pair("", &format!("co_ownerid=b'{name}'"))?;
        let client = field(reply, "eir_clientid=", ", eir_sequenceid=1, ")?;
        let session = self.session(client, 1, security)?;
        self.pair(session, "OP_RECLAIM_COMPLETE,")?;
        Ok((client, session))
    }

    fn replace(&mut self, client: &str, previous: &str) -> Result<&'a str, String> {
        self.pair(
            "",
            &format!("DESTROY_SESSION4args(dsa_sessionid={previous})"),
        )?;
        let next = self.session(client, 2, NONE)?;
        require(next != previous, "session replacement reused ID")?;
        Ok(next)
    }

    fn open(
        &mut self,
        session: &str,
        file: &str,
        access: u32,
        create: bool,
    ) -> Result<Opened<'a>, String> {
        let (req, reply) = self.pair(session, "argop=OP_OPEN,")?;
        let parent = open_target(req, file, access, create)?;
        require(
            req.contains(&format!("owner=b'{file}'"))
                && req.ends_with("nfs_argop4(argop=OP_GETFH)])"),
            "wrong OPEN owner or missing GETFH",
        )?;
        let handle = reply
            .split_once("GETFH4resok(object=")
            .and_then(|(_, tail)| tail.strip_suffix(")))])"))
            .filter(|s| s.len() > 3)
            .ok_or("missing OPEN handle")?;
        let state = field(reply, "OPEN4resok(stateid=", ", cinfo=")?;
        let delegation = field(
            reply,
            "delegation=open_delegation4(",
            ")))), nfs_resop4(resop=OP_GETFH,",
        )?;
        Ok(Opened {
            parent,
            handle,
            state,
            delegation,
        })
    }

    fn finish(&self) -> Result<(), String> {
        require(self.0.is_empty(), "unexpected extra delegation operation")
    }
}

fn open_target<'a>(req: &'a str, file: &str, access: u32, create: bool) -> Result<&'a str, String> {
    let kind = if create {
        "OPEN4_CREATE, how=createhow4(mode=GUARDED4,"
    } else {
        "OPEN4_NOCREATE)"
    };
    require(
        req.contains(&format!("share_access={access}, share_deny=0, "))
            && req.contains(&format!("openflag4(opentype={kind}"))
            && req.contains(&format!("claim=CLAIM_NULL, file=b'{file}'")),
        "wrong OPEN access, create flag or file",
    )?;
    field(
        req,
        "nfs_argop4(argop=OP_PUTROOTFH), ",
        ", nfs_argop4(argop=OP_OPEN,",
    )
}

struct Opened<'a> {
    parent: &'a str,
    handle: &'a str,
    state: &'a str,
    delegation: &'a str,
}

impl<'a> Opened<'a> {
    fn denied(&self, reason: &str) -> Result<(), String> {
        require(
            self.delegation
                == format!(
                    "delegation_type=OPEN_DELEGATE_NONE_EXT, od_whynone=open_none_delegation4(ond_why=WND4_{reason})"
                ),
            "wrong OPEN delegation refusal",
        )
    }

    fn grant(&self, write: bool) -> Result<&'a str, String> {
        let kind = if write {
            "OPEN_DELEGATE_WRITE, write=open_write_delegation4"
        } else {
            "OPEN_DELEGATE_READ, read=open_read_delegation4"
        };
        let state = field(
            self.delegation,
            &format!("delegation_type={kind}(stateid="),
            ", recall=False, ",
        )?;
        require(
            state.starts_with("stateid4(seqid=1, other=b") && state != self.state,
            "invalid delegation stateid",
        )?;
        Ok(state)
    }

    fn same_open(&self, prior: &Self) -> Result<(), String> {
        require(
            self.parent == prior.parent
                && self.handle == prior.handle
                && prior.state.starts_with("stateid4(seqid=1, other=b")
                && self.state == prior.state.replacen("seqid=1,", "seqid=2,", 1),
            "OPEN retry changed handle or failed to advance stateid",
        )
    }

    fn on_handle<'b>(
        &self,
        body: &mut Body<'b>,
        sid: &str,
        operation: &str,
        status: &str,
    ) -> Result<&'b str, String> {
        let req = body.request(sid, operation)?;
        require(
            req.contains(&format!("PUTFH4args(object={})", self.handle)),
            "operation used wrong OPEN handle",
        )?;
        body.reply(req, status)
    }
}

fn recall(stderr: &str, conflict: &str, sid: &str) -> Result<(), String> {
    let (_, after) = stderr
        .split_once(conflict)
        .ok_or("missing conflicting OPEN")?;
    let mut cb = messages(after)
        .take_while(|l| {
            !l.contains("argop=OP_DELEGRETURN,")
                && !l.contains("argop=OP_READ,")
                && !l.contains("environment.py:clean_sessions")
        })
        .filter(|l| {
            l.starts_with("*** OP_CB_")
                || l.starts_with("In CB_")
                || l.starts_with("[nfs_cb_resop4(")
        });
    for expected in [
        "*** OP_CB_SEQUENCE (11) ***",
        "In CB_SEQUENCE",
        "*** OP_CB_RECALL (4) ***",
        "In CB_RECALL",
    ] {
        require(
            cb.next() == Some(expected),
            "missing or reordered recall dispatch",
        )?;
    }
    let reply = cb.next().ok_or("missing callback reply")?;
    require(reply.starts_with(&format!("[nfs_cb_resop4(resop=11, opcbsequence=CB_SEQUENCE4res(csr_status=NFS4_OK, csr_resok4=CB_SEQUENCE4resok(csr_sessionid={sid}, csr_sequenceid=1, csr_slotid=0, "))
        && reply.ends_with("))), nfs_cb_resop4(resop=4, opcbrecall=CB_RECALL4res(status=NFS4_OK))]")
        && cb.next().is_none() && stderr.matches("*** OP_CB_RECALL (4) ***").count()==1,
        "wrong session, status or callback count")
}

fn revoked(
    body: &mut Body<'_>,
    sid: &str,
    opened: &Opened<'_>,
    grant: &str,
) -> Result<String, String> {
    let read = opened.on_handle(
        body,
        sid,
        &format!("READ4args(stateid={grant}, offset=0, count=1000)"),
        REVOKED,
    )?;
    require(
        read.contains("sr_status_flags=64)"),
        "missing revoked flag on READ",
    )?;
    let (_, before) = body.pair(sid, "sa_cachethis=False))])")?;
    require(
        before.contains("sr_status_flags=64)"),
        "missing revoked flag",
    )?;
    let (_, test) = body.pair(sid, &format!("TEST_STATEID4args(ts_stateids=[{grant}])"))?;
    require(
        test.contains("tsr_status_codes=NFS4ERR_DELEG_REVOKED)"),
        "wrong TEST_STATEID verdict",
    )?;
    body.pair(sid, &format!("FREE_STATEID4args(fsa_stateid={grant})"))?;
    let (_, after) = body.pair(sid, "sa_cachethis=False))])")?;
    require(
        after.contains("sr_status_flags=0)"),
        "revoked flag not cleared",
    )?;
    body.finish()?;
    Ok("read grant, recall, conflicting writer, revoked READ and TEST_STATEID, FREE_STATEID cleared flag".into())
}

fn post_close(
    body: &mut Body<'_>,
    session: &str,
    file: &str,
    linux: bool,
) -> Result<String, String> {
    let created = body.open(session, file, 1027, true)?;
    created.denied("NOT_WANTED")?;
    let write = created.on_handle(
        body,
        session,
        &format!(
            "WRITE4args(stateid={}, offset=0, stable=FILE_SYNC4, data=b'data')",
            created.state
        ),
        OK,
    )?;
    require(
        write.contains("WRITE4resok(count=4, committed=FILE_SYNC4,"),
        "wrong data write",
    )?;
    created.on_handle(
        body,
        session,
        &format!("CLOSE4args(seqid=0, open_stateid={})", created.state),
        OK,
    )?;
    let opened = body.open(session, file, 257, false)?;
    require(
        opened.parent == created.parent && opened.handle == created.handle,
        "changed path or handle on reopen",
    )?;
    if !linux {
        opened.denied("NOT_SUPP_FTYPE")?;
        body.finish()?;
        return Ok("WRITE and CLOSE, read delegation declined on reopen, no delegated READ".into());
    }
    let grant = opened.grant(false)?;
    opened.on_handle(
        body,
        session,
        &format!("CLOSE4args(seqid=0, open_stateid={})", opened.state),
        OK,
    )?;
    let read = opened.on_handle(
        body,
        session,
        &format!("READ4args(stateid={grant}, offset=0, count=10)"),
        OK,
    )?;
    require(
        read.contains("READ4resok(eof=True, data=b'data')"),
        "incorrect data via delegated READ",
    )?;
    opened.on_handle(
        body,
        session,
        &format!("DELEGRETURN4args(deleg_stateid={grant})"),
        OK,
    )?;
    body.finish()?;
    Ok("delegated READ after CLOSE returned written data, DELEGRETURN succeeded".into())
}

pub(in crate::suite) fn check(id: &str, stderr: &str, linux: bool) -> Result<String, String> {
    let start = format!("co_ownerid=b'{id}_");
    let mut body = Body(
        messages(stderr)
            .skip_while(|s| !s.contains(&start))
            .take_while(|s| {
                !s.contains("tag=b'environment.py:clean_")
                    && !s.contains("tag=b'environment.py:finish'")
            })
            .filter(|s| s.starts_with("compound "))
            .collect(),
    );
    let owner = field(
        body.0.front().ok_or("missing case client")?,
        "co_ownerid=b'",
        "'",
    )?;
    let dsess = matches!(id, "DSESS9002" | "DSESS9003");
    let base = if dsess {
        owner
    } else {
        owner.strip_suffix("_1").ok_or("missing holder suffix")?
    };
    require(
        base.strip_prefix(&format!("{id}_"))
            .is_some_and(|stamp| stamp.parse::<u64>().is_ok()),
        "wrong case client name",
    )?;
    let (client, mut sid) = body.client(
        owner,
        if matches!(id, "DELEG5" | "DELEG7") {
            SYS
        } else {
            NONE
        },
    )?;
    if id == "DELEG7" {
        body.pair(
            sid,
            &format!("BACKCHANNEL_CTL4args(bca_cb_program=1073741824, bca_sec_parms=[{CHANGED}])"),
        )?;
    }
    if id == "DSESS9002" {
        sid = body.replace(client, sid)?;
    }
    let has_recall = stderr.contains("OP_CB_RECALL") || stderr.contains("In CB_RECALL");
    if matches!(id, "DELEG24" | "DELEG25") {
        let (_,reply)=body.pair(sid,&format!("argop=OP_PUTROOTFH), nfs_argop4(argop=OP_GETATTR, opgetattr=GETATTR4args(attr_request={})",(1u128<<86)|1))?;
        let attrs = field(reply, "obj_attributes={0: ", "}")?
            .parse::<u128>()
            .map_err(|_| "unexpected attribute set")?;
        require(
            attrs & (1 << 86) == 0 && attrs & 1 == 1 && !stderr.contains("OP_CB_GETATTR"),
            "unexpected OPEN_ARGUMENTS or CB_GETATTR",
        )?;
        body.finish()?;
        return Ok("OPEN_ARGUMENTS absent from GETATTR and supported mask, stopped before grant or CB_GETATTR".into());
    }
    if id == "DELEG26" {
        require(!has_recall, "unexpected recall in post-close test")?;
        return post_close(&mut body, sid, &format!("owner_{base}"), linux);
    }
    let (access, opposing) = match id {
        "DELEG2" => (515, 1),
        "DELEG3" => (769, 3),
        "DELEG8" | "DELEG23" => (257, 2),
        "DELEG1" | "DELEG5" | "DELEG6" | "DELEG7" | "DSESS9002" | "DSESS9003" => (257, 3),
        _ => return Err("unsupported delegation case".into()),
    };
    let opened = body.open(sid, base, access, true)?;
    if !linux {
        opened.denied("NOT_SUPP_FTYPE")?;
        require(!has_recall, "recall without a delegation")?;
        if !dsess {
            let again = body.open(sid, base, access, false)?;
            again.same_open(&opened)?;
            again.denied("NOT_SUPP_FTYPE")?;
            body.finish()?;
            return Ok(
                "CREATE and OPEN retry both declined delegation with NOT_SUPP_FTYPE, no recall"
                    .into(),
            );
        }
    }
    if linux && id == "DELEG23" {
        let own = body.open(sid, base, 1026, false)?;
        own.same_open(&opened)?;
        own.denied("NOT_WANTED")?;
    }
    let (opponent, peer) = body.client(&format!("{base}_2"), NONE)?;
    require(
        client != opponent && sid != peer,
        "conflict reused holder identity",
    )?;
    let conflict = body.request(peer, "argop=OP_OPEN,")?;
    require(
        open_target(conflict, base, opposing, false)? == opened.parent,
        "peer opened a different directory",
    )?;
    if !linux {
        body.finish()?;
        return Ok(
            "delegation declined with NOT_SUPP_FTYPE, conflicting OPEN sent, no grant to recall"
                .into(),
        );
    }
    let grant = opened.grant(id == "DELEG2")?;
    if id == "DSESS9003" {
        body.replace(client, sid)?;
        body.finish()?;
        require(
            has_recall && stderr.contains("TypeError: data.status == None"),
            "missing DSESS9003 callback failure evidence",
        )?;
        return Err("Linux granted READ. pynfs failed encoding CB_RECALL response before session replacement. Callback retry unproven".into());
    }
    recall(stderr, conflict, sid)?;
    if id == "DSESS9002" {
        body.finish()?;
        return Ok(
            "read grant and recall on replacement session, no DELEGRETURN in pinned body".into(),
        );
    }
    if id == "DELEG8" {
        let mut request = conflict;
        loop {
            if !body.0.front().is_some_and(|s| {
                s.starts_with("compound result = COMPOUND4res(status=NFS4ERR_DELAY,")
            }) {
                body.reply(request, OK)?;
                break;
            }
            body.reply(request, DELAY)?;
            if body
                .0
                .front()
                .is_some_and(|s| s.ends_with("sa_cachethis=False))])"))
            {
                body.pair(sid, "sa_cachethis=False))])")?;
            }
            request = body.request(peer, "argop=OP_OPEN,")?;
            require(
                open_target(request, base, opposing, false)? == opened.parent,
                "retry changed directory",
            )?;
        }
        return revoked(&mut body, sid, &opened, grant);
    }
    opened.on_handle(
        &mut body,
        sid,
        &format!("DELEGRETURN4args(deleg_stateid={grant})"),
        OK,
    )?;
    body.finish()?;
    Ok(format!(
        "{} delegation, conflicting peer OPEN sent, holder CB_SEQUENCE and CB_RECALL response, matching DELEGRETURN",
        if id == "DELEG2" { "WRITE" } else { "READ" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recall_is_ordered_and_tied_to_holder_session() -> Result<(), String> {
        const TRACE: &str = "conflicting OPEN
INFO   :nfs.client.cb:*** OP_CB_SEQUENCE (11) ***
INFO   :nfs.client.cb:In CB_SEQUENCE
INFO   :nfs.client.cb:*** OP_CB_RECALL (4) ***
INFO   :nfs.client.cb:In CB_RECALL
INFO   :nfs.client.cb:[nfs_cb_resop4(resop=11, opcbsequence=CB_SEQUENCE4res(csr_status=NFS4_OK, csr_resok4=CB_SEQUENCE4resok(csr_sessionid=b'holder', csr_sequenceid=1, csr_slotid=0, csr_highest_slotid=8, csr_target_highest_slotid=8))), nfs_cb_resop4(resop=4, opcbrecall=CB_RECALL4res(status=NFS4_OK))]";
        let check_recall = |s: &str| recall(s, "conflicting OPEN", "b'holder'");
        check_recall(TRACE)?;
        for (from, to) in [
            ("In CB_SEQUENCE", "In CB_RECALL"),
            ("In CB_RECALL", "argop=OP_DELEGRETURN,"),
            ("b'holder'", "b'peer'"),
            ("csr_sequenceid=1", "csr_sequenceid=2"),
            ("csr_status=NFS4_OK", "csr_status=NFS4ERR_DELAY"),
            (
                "CB_RECALL4res(status=NFS4_OK",
                "CB_RECALL4res(status=NFS4ERR_DELAY",
            ),
        ] {
            assert!(check_recall(&TRACE.replace(from, to)).is_err());
        }
        assert!(check_recall(&TRACE.repeat(2)).is_err());
        Ok(())
    }

    #[test]
    fn refusals_require_specific_reason_and_state_progression() -> Result<(), String> {
        let original = Opened {
            parent: "directory",
            handle: "file",
            state: "stateid4(seqid=1, other=b'open')",
            delegation: "delegation_type=OPEN_DELEGATE_NONE_EXT, od_whynone=open_none_delegation4(ond_why=WND4_NOT_SUPP_FTYPE)",
        };
        original.denied("NOT_SUPP_FTYPE")?;
        assert!(original.denied("NOT_WANTED").is_err());
        assert!(original.grant(false).is_err());
        assert!(original.same_open(&original).is_err());
        let retry = Opened {
            state: "stateid4(seqid=2, other=b'open')",
            ..original
        };
        retry.same_open(&original)?;
        for wrong in [
            Opened {
                parent: "different",
                ..retry
            },
            Opened {
                handle: "different",
                ..retry
            },
            Opened {
                state: "stateid4(seqid=2, other=b'changed')",
                ..retry
            },
        ] {
            assert!(wrong.same_open(&original).is_err());
        }
        Ok(())
    }
}
