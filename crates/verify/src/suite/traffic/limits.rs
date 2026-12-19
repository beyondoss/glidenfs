//! Validate pinned CREATE_SESSION offers separately from the pynfs verdict.
use super::{messages, operation_results};
use std::fmt;

const MAX: &str = "st_create_session.py:testMaxreqs";
const LEAK: &str = "st_create_session.py:testDRCMemLeak";
const OK: &str = "NFS4_OK";
const SMALL: &str = "NFS4ERR_TOOSMALL";
const ATTEMPTS: u32 = 10_000;

pub(in crate::suite) struct Report {
    slots: u32,
    attempts: u32,
    pub(in crate::suite) final_ok: bool,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let outcome = if self.final_ok {
            "OK (differs from the cached error in RFC 8881 §18.36.4 phase 2)"
        } else {
            "TOOSMALL (cached error, differs from pynfs)"
        };
        write!(
            f,
            "CSESS22 granted {}/2049 slots. CSESS29 {} TOOSMALL replies, changed final offer reused the CREATE_SESSION sequence and returned {outcome}.",
            self.slots, self.attempts
        )
    }
}

fn number(line: &str, key: &str) -> Result<u32, String> {
    super::field(line, key, ",")?
        .parse()
        .map_err(|_| format!("invalid {key}"))
}

struct Trace<'a> {
    tag: &'static str,
    calls: std::vec::IntoIter<&'a str>,
}

fn create(client: u64, serial: u32, slots: u32, initial: bool, bad: bool) -> String {
    let (flags, program, security) = if initial {
        (2, 1073741824, "callback_sec_parms4(cb_secflavor=0)")
    } else {
        (0, 123, "")
    };
    let (size, count) = if bad { (10, 1) } else { (8192, 8) };
    format!(
        "nfs_argop4(argop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4args(\
             csa_clientid={client}, csa_sequence={serial}, csa_flags={flags}, \
             csa_fore_chan_attrs=channel_attrs4(ca_headerpadsize=0, ca_maxrequestsize=8192, ca_maxresponsesize=8192, ca_maxresponsesize_cached=8192, ca_maxoperations=128, ca_maxrequests={slots}, ca_rdma_ird=[]), \
             csa_back_chan_attrs=channel_attrs4(ca_headerpadsize=0, ca_maxrequestsize={size}, ca_maxresponsesize=8192, ca_maxresponsesize_cached=8192, ca_maxoperations=128, ca_maxrequests={count}, ca_rdma_ird=[]), \
             csa_cb_program={program}, csa_sec_parms=[{security}]))"
    )
}

struct Session<'a> {
    client: u64,
    id: &'a str,
    serial: u32,
    slots: u32,
}

fn grant(reply: &str, serial: u32, limit: u32) -> Result<(&str, u32), String> {
    let id = super::field(reply, "csr_sessionid=", ", csr_sequence=")?;
    let (fore, back) = reply
        .split_once(", csr_back_chan_attrs=")
        .ok_or("missing backchannel grant")?;
    let slots = number(fore, "ca_maxrequests=")?;
    if !(id.starts_with("b'") || id.starts_with("b\""))
        || number(fore, "csr_sequence=")? != serial
        || !(1..=limit).contains(&slots)
        || number(back, "ca_maxrequests=")? != 8
        || number(back, "ca_maxoperations=")? != 128
        || !back.ends_with("ca_rdma_ird=[]))))])")
    {
        return Err("unexpected CREATE_SESSION response or channel counts".into());
    }
    Ok((id, slots))
}

impl<'a> Trace<'a> {
    fn new(stderr: &'a str, tag: &'static str) -> Self {
        let marker = format!("tag=b'{tag}',");
        let calls = messages(stderr)
            .filter(|m| m.contains(&marker))
            .collect::<Vec<_>>()
            .into_iter();
        Self { tag, calls }
    }

    fn take(&mut self) -> Result<(&'a str, &'a str, &'a str), String> {
        let args = self
            .calls
            .next()
            .ok_or_else(|| format!("missing request for {}", self.tag))?;
        let reply = self.calls.next().ok_or("missing session limit reply")?;
        let ops = args
            .strip_prefix(&format!(
                "compound args = COMPOUND4args(tag=b'{}', minorversion=1, argarray=[",
                self.tag
            ))
            .and_then(|s| s.strip_suffix("])"))
            .ok_or("invalid session limit request")?;
        let status = super::field(reply, "compound result = COMPOUND4res(status=", ",")?;
        if !reply.starts_with(&format!(
            "compound result = COMPOUND4res(status={status}, tag=b'{}', resarray=[",
            self.tag
        )) {
            return Err("unexpected session limit result".into());
        }
        operation_results(args, reply, self.tag, status, None)?;
        Ok((ops, reply, status))
    }

    fn start(&mut self, case: &str, offered: u32) -> Result<Session<'a>, String> {
        let (ops, reply, status) = self.take()?;
        if !ops.starts_with("nfs_argop4(argop=OP_EXCHANGE_ID,")
            || ops.matches("nfs_argop4(").count() != 1
            || !ops.contains(&format!("co_ownerid=b'{case}_"))
            || status != OK
        {
            return Err(format!("missing successful {case} EXCHANGE_ID"));
        }
        let client = super::field(reply, "eir_clientid=", ",")?
            .parse()
            .map_err(|_| "invalid client ID")?;
        let serial = number(reply, "eir_sequenceid=")?;
        let (ops, reply, status) = self.take()?;
        if ops != create(client, serial, offered, true, false) || status != OK {
            return Err(format!("unexpected initial {case} CREATE_SESSION"));
        }
        let (id, slots) = grant(reply, serial, offered)?;
        Ok(Session {
            client,
            id,
            serial,
            slots,
        })
    }
}

pub(in crate::suite) fn check(stderr: &str) -> Result<Report, String> {
    inspect(stderr, ATTEMPTS)
}

fn inspect(stderr: &str, attempts: u32) -> Result<Report, String> {
    let mut max = Trace::new(stderr, MAX);
    let large = max.start("CSESS22", 2049)?;
    if large.slots == 2049 || max.calls.next().is_some() {
        return Err("expected a reduced CSESS22 forechannel offer".into());
    }
    let mut leak = Trace::new(stderr, LEAK);
    let s = leak.start("CSESS29", 8)?;
    if s.client == large.client || s.id == large.id {
        return Err("reused CSESS22 client or session".into());
    }
    let serial = s.serial.wrapping_add(1);
    let bad = create(s.client, serial, 8, false, true);
    // Only SEQUENCE advances. The embedded CREATE_SESSION and the
    // corrected standalone call all reuse the same CREATE_SESSION sequence ID.
    for n in 1..=attempts {
        let (ops, reply, status) = leak.take()?;
        if status != SMALL || ops != format!("nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid={}, sa_sequenceid={n}, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), {bad}", s.id)
            || !reply.contains(&format!("SEQUENCE4resok(sr_sessionid={}, sr_sequenceid={n}, sr_slotid=0, ", s.id))
            || !reply.ends_with("nfs_resop4(resop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4ERR_TOOSMALL))])")
        {
            return Err(format!("CSESS29 expected SEQUENCE {n} and CREATE_SESSION TOOSMALL, got {status} after {} verified rejections", n-1));
        }
    }
    let (ops, reply, status) = leak.take()?;
    if ops != create(s.client, serial, 8, false, false) || leak.calls.next().is_some() {
        return Err(
            "expected one corrected standalone offer with the same CREATE_SESSION sequence".into(),
        );
    }
    match status {
        OK => {
            let (id, _) = grant(reply, serial, 8)?;
            if id == s.id || id == large.id {
                return Err("CSESS29 returned an existing session".into());
            }
        }
        SMALL
            if reply.ends_with(
                "opcreate_session=CREATE_SESSION4res(csr_status=NFS4ERR_TOOSMALL))])",
            ) => {}
        _ => return Err(format!("unexpected final CSESS29 result {status}")),
    }
    Ok(Report {
        attempts,
        slots: large.slots,
        final_ok: status == OK,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tag: &str, args: &str, status: &str, reply: &str) -> String {
        format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[{args}])\n\
                 INFO   :nfs.client.cb:compound result = COMPOUND4res(status={status}, tag=b'{tag}', resarray=[{reply}])\n"
        )
    }

    fn created(id: &str, serial: u32) -> String {
        format!(
            "nfs_resop4(resop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4_OK, csr_resok4=CREATE_SESSION4resok(\
            csr_sessionid=b'{id}', csr_sequence={serial}, csr_flags=0, csr_fore_chan_attrs=channel_attrs4(ca_maxrequests=4, ca_rdma_ird=[]), \
            csr_back_chan_attrs=channel_attrs4(ca_maxoperations=128, ca_maxrequests=8, ca_rdma_ird=[]))))"
        )
    }

    #[test]
    fn checks_both_sequence_domains_and_terminal_outcomes() -> Result<(), String> {
        let mut trace = String::new();
        for (tag, code, client, slots, id) in [
            (MAX, "CSESS22", 9, 2049, "large"),
            (LEAK, "CSESS29", 10, 8, "small"),
        ] {
            trace.push_str(&call(tag,
                &format!("nfs_argop4(argop=OP_EXCHANGE_ID, co_ownerid=b'{code}_10')"),
                OK,&format!("nfs_resop4(resop=OP_EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid={client}, eir_sequenceid=1, eir_flags=0)")));
            trace.push_str(&call(
                tag,
                &create(client, 1, slots, true, false),
                OK,
                &created(id, 1),
            ));
        }
        let rejected = "nfs_resop4(resop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4ERR_TOOSMALL))";
        for n in 1..=2 {
            let args = format!(
                "nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b'small', sa_sequenceid={n}, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), {}",
                create(10, 2, 8, false, true)
            );
            let reply = format!(
                "nfs_resop4(resop=OP_SEQUENCE, opsequence=SEQUENCE4res(sr_status=NFS4_OK, sr_resok4=SEQUENCE4resok(sr_sessionid=b'small', sr_sequenceid={n}, sr_slotid=0, sr_status_flags=0))), {rejected}"
            );
            trace.push_str(&call(LEAK, &args, SMALL, &reply));
        }
        let final_op = create(10, 2, 8, false, false);
        let replay = call(LEAK, &final_op, SMALL, rejected);
        let success = call(LEAK, &final_op, OK, &created("fresh", 2));
        assert!(!inspect(&format!("{trace}{replay}"), 2)?.final_ok);
        let full = format!("{trace}{success}");
        assert!(inspect(&full, 2)?.final_ok);
        assert!(check(&full).is_err());
        assert!(inspect(&format!("{full}{success}"), 2).is_err());
        assert!(
            inspect(
                &format!(
                    "{trace}{}",
                    success.replace("csa_sequence=2", "csa_sequence=3")
                ),
                2
            )
            .is_err()
        );
        for (seen, replacement) in [
            ("ca_maxrequests=2049", "ca_maxrequests=2048"),
            ("ca_maxrequests=4", "ca_maxrequests=0"),
            ("ca_maxrequests=4", "ca_maxrequests=2049"),
            ("ca_maxrequestsize=10,", "ca_maxrequestsize=11,"),
            (
                "csa_clientid=10, csa_sequence=2",
                "csa_clientid=9, csa_sequence=2",
            ),
            ("sa_sequenceid=2", "sa_sequenceid=1"),
            ("sr_sequenceid=1", "sr_sequenceid=2"),
            ("sr_sessionid=b'small'", "sr_sessionid=b'large'"),
            ("sr_status=NFS4_OK", "sr_status=NFS4ERR_TOOSMALL"),
            ("csr_status=NFS4ERR_TOOSMALL", "csr_status=NFS4_OK"),
            ("csr_sessionid=b'fresh'", "csr_sessionid=b'small'"),
        ] {
            let altered = full.replacen(seen, replacement, 1);
            assert!(inspect(&altered, 2).is_err(), "accepted change to {seen}");
        }
        Ok(())
    }
}
