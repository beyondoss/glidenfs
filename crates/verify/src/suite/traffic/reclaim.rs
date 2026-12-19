//! Check pinned pynfs multi-client and late-reclaim traces.

use super::{field, messages, reboot_wait};
use std::collections::BTreeSet;

const OK: &str = "NFS4_OK";

struct Trace<'a> {
    events: std::vec::IntoIter<&'a str>,
}

struct Session<'a> {
    owner: &'a str,
    id: &'a str,
    client: &'a str,
}

impl<'a> Trace<'a> {
    fn new(log: &'a str) -> Self {
        let events = messages(log)
            .filter(|m| {
                m.contains("tag=b'st_reboot.py:")
                    || m.contains("tag=b'environment.py:open_create_file'")
                    || m.contains("tag=b'environment.py:close_file'")
            })
            .collect::<Vec<_>>()
            .into_iter();
        Self { events }
    }

    // Only the pinned synchronous calls. Check every result through the failing op.
    fn take(&mut self, op: &str, status: &str) -> Result<(&'a str, &'a str), String> {
        let args = self
            .events
            .next()
            .ok_or_else(|| format!("missing {op} request"))?;
        let reply = self
            .events
            .next()
            .ok_or_else(|| format!("missing {op} reply"))?;
        let tag = field(
            args,
            "compound args = COMPOUND4args(tag=b'",
            "', minorversion=1,",
        )?;
        if !args.contains(&format!("argop=OP_{op},"))
            || !reply.starts_with(&format!(
                "compound result = COMPOUND4res(status={status}, tag=b'{tag}',"
            ))
        {
            return Err(format!("expected {op} {status}, got {tag}"));
        }
        super::operation_results(args, reply, tag, status, (status != OK).then_some(op))?;
        Ok((args, reply))
    }

    fn session(&mut self) -> Result<Session<'a>, String> {
        let (exchange, result) = self.take("EXCHANGE_ID", OK)?;
        let owner = field(exchange, "co_ownerid=b'", "'")?;
        let client = field(result, "eir_clientid=", ",")?;
        let (create, result) = self.take("CREATE_SESSION", OK)?;
        if field(create, "csa_clientid=", ",")? != client {
            return Err("session attached to wrong client".into());
        }
        let id = field(result, "csr_sessionid=", ", csr_sequence=")?;
        Ok(Session { owner, id, client })
    }

    fn stale(&mut self, previous: &Session<'_>) -> Result<(), String> {
        let (args, _) = self.take("SEQUENCE", "NFS4ERR_BADSESSION")?;
        let (create, _) = self.take("CREATE_SESSION", "NFS4ERR_STALE_CLIENTID")?;
        if field(args, "sa_sessionid=", ", sa_sequenceid=")? != previous.id
            || field(create, "csa_clientid=", ",")? != previous.client
        {
            return Err("stale probes used different state".into());
        }
        Ok(())
    }

    fn time(&mut self) -> Result<u32, String> {
        let (_, attrs) = self.take("GETATTR", OK)?;
        super::reboot_lease(attrs)
    }

    fn open(
        &mut self,
        session: &Session<'_>,
        handle: Option<&str>,
        status: &str,
    ) -> Result<&'a str, String> {
        let (args, reply) = self.take("OPEN", status)?;
        let claim = if handle.is_some() {
            "claim=CLAIM_PREVIOUS"
        } else {
            "claim=CLAIM_NULL"
        };
        if !args.contains(claim)
            || field(args, "owner=b'owner_", "'")? != session.owner
            || field(args, "sa_sessionid=", ", sa_sequenceid=")? != session.id
            || handle.is_some_and(|h| !args.contains(&format!("PUTFH4args(object={h})")))
        {
            return Err("OPEN does not match client, claim or handle".into());
        }
        if status != OK {
            return Ok("");
        }
        let got = reply
            .split_once("GETFH4resok(object=")
            .and_then(|(_, h)| h.strip_suffix(")))])"))
            .ok_or("OPEN missing GETFH")?;
        if handle.is_some_and(|h| h != got) {
            return Err("reclaim returned another file".into());
        }
        Ok(got)
    }

    fn close(&mut self, session: &Session<'_>, handle: &str) -> Result<(), String> {
        let (args, _) = self.take("CLOSE", OK)?;
        if !args.contains(&format!("PUTFH4args(object={handle})"))
            || field(args, "sa_sessionid=", ", sa_sequenceid=")? != session.id
        {
            return Err("wrong CLOSE session or handle".into());
        }
        Ok(())
    }

    fn complete(&mut self, session: &Session<'_>, duplicate: bool) -> Result<(), String> {
        let status = if duplicate {
            "NFS4ERR_COMPLETE_ALREADY"
        } else {
            OK
        };
        let (args, _) = self.take("RECLAIM_COMPLETE", status)?;
        if !args.contains("rca_one_fs=0")
            || field(args, "sa_sessionid=", ", sa_sequenceid=")? != session.id
        {
            return Err("mismatched RECLAIM_COMPLETE".into());
        }
        Ok(())
    }
}

fn late_wait(log: &str, lease: u32, elapsed: &str) -> Result<(), String> {
    let delay = lease.checked_sub(5).ok_or("lease too short for REBT5")?;
    let wait =
        format!("INFO   :test.env:Sleeping for {delay} seconds: Delaying start of reclaim\n");
    let (before, mut after) = log.split_once(&wait).ok_or("missing REBT5 delay")?;
    if before.lines().any(|line| {
        line.starts_with("INFO   :test.env:Sleeping") || line.starts_with("INFO   :test.env:Woke")
    }) {
        return Err("unexpected earlier REBT5 wait".into());
    }
    // The poll thread can finish closing the old transport while the
    // driver sleeps. No NFS traffic may occur inside this wait.
    while let Some(rest) = after.strip_prefix("INFO   :rpc.poll:Closing ") {
        let (fd, tail) = rest.split_once('\n').ok_or("incomplete poll event")?;
        fd.parse::<u32>().map_err(|_| "invalid poll descriptor")?;
        after = tail;
    }
    let after = after
        .strip_prefix("INFO   :test.env:Woke up\n")
        .ok_or("missing REBT5 wakeup")?;
    let remaining = elapsed
        .strip_suffix('\n')
        .ok_or("missing REBT5 duration")?
        .parse::<u64>()
        .ok()
        .and_then(|cs| cs.checked_sub(u64::from(delay) * 100 + 42 * 25))
        .ok_or("short REBT5 duration")?;
    reboot_wait(after, lease, &format!("{remaining}\n"))
}

pub(in crate::suite) fn check(id: &str, log: &str, elapsed: &str) -> Result<(), String> {
    let mut trace = Trace::new(log);
    let count = super::super::reboot_files(id);
    let mut seen = BTreeSet::new();
    if id == "REBT5" {
        let old = trace.session()?;
        trace.complete(&old, false)?;
        let mut handles = Vec::new();
        for _ in 0..count {
            let handle = trace.open(&old, None, OK)?;
            seen.insert(handle);
            handles.push(handle);
        }
        let lease = trace.time()?;
        trace.stale(&old)?;
        let session = trace.session()?;
        if !old.owner.starts_with("REBT5_") || old.owner != session.owner {
            return Err("REBT5 owner changed".into());
        }
        trace.time()?;
        for h in &handles {
            trace.open(&session, Some(h), OK)?;
        }
        trace.complete(&session, false)?;
        for h in handles {
            trace.close(&session, h)?;
        }
        late_wait(log, lease, elapsed)?;
    } else {
        let block = trace.session()?;
        let prefix = block
            .owner
            .strip_suffix("_block")
            .filter(|p| p.starts_with(id))
            .ok_or("wrong block client")?;
        trace.complete(&block, false)?;
        let mut clients = Vec::new();
        for i in 0..count {
            let session = trace.session()?;
            if session.owner != format!("{prefix}_client_{i}") {
                return Err("repeated or missing client".into());
            }
            trace.complete(&session, false)?;
            let handle = trace.open(&session, None, OK)?;
            seen.insert(handle);
            clients.push((session, handle));
        }
        let lease = trace.time()?;
        let partial = id.starts_with("REBT3") || id.starts_with("REBT4");
        for limit in [if partial { count / 2 } else { 0 }, count] {
            for (i, (previous, h)) in clients.iter_mut().take(limit).enumerate() {
                let duplicate = limit == count && id.starts_with("REBT4") && i < count / 2;
                if !duplicate {
                    trace.stale(previous)?;
                }
                let next = trace.session()?;
                if previous.owner != next.owner {
                    return Err("recovery client changed".into());
                }
                trace.time()?;
                trace.open(
                    &next,
                    Some(h),
                    if duplicate { "NFS4ERR_NO_GRACE" } else { OK },
                )?;
                trace.complete(&next, duplicate)?;
                if !duplicate {
                    trace.close(&next, h)?;
                }
                trace.open(&next, None, "NFS4ERR_GRACE")?;
                *previous = next;
            }
        }
        let final_block = trace.session()?;
        if final_block.owner != block.owner {
            return Err("block client changed".into());
        }
        trace.complete(&final_block, false)?;
        for (session, h) in clients {
            if trace.open(&session, None, OK)? != h {
                return Err("ordinary reopen changed file".into());
            }
            trace.close(&session, h)?;
        }
        reboot_wait(log, lease, elapsed)?;
    }
    if seen.len() != count || trace.events.next().is_some() {
        return Err("wrong file count or extra recovery traffic".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_all_late_reclaim_waits() -> Result<(), String> {
        let log = "INFO   :test.env:Sleeping for 85 seconds: Delaying start of reclaim\nINFO   :test.env:Woke up\nINFO   :test.env:Sleeping for 95 seconds: Waiting for grace period to end\nINFO   :test.env:Woke up\n";
        late_wait(log, 90, "19050\n")?;
        let during = |event: &str| log.replacen("reclaim\n", &format!("reclaim\n{event}\n"), 1);
        late_wait(&during("INFO   :rpc.poll:Closing 6"), 90, "19050\n")?;
        for event in [
            "INFO   :rpc.poll:Closing x",
            "INFO   :nfs.client.cb:compound args = unexpected",
            "INFO   :test.env:Woke up",
            "INFO   :test.env:Sleeping for 85 seconds: Delaying start of reclaim",
        ] {
            assert!(late_wait(&during(event), 90, "19050\n").is_err());
        }
        assert!(late_wait(log, 90, "18000\n").is_err());
        assert!(late_wait(&log.replace("85", "84"), 90, "19050\n").is_err());
        assert!(late_wait(&log.replace("Woke up", ""), 90, "19050\n").is_err());
        assert!(late_wait(&format!("{log}{log}"), 90, "38100\n").is_err());
        assert!(late_wait(log, 90, "19050").is_err());
        Ok(())
    }

    #[test]
    fn reject_earlier_failure_with_expected_compound_status() -> Result<(), String> {
        let args = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'environment.py:open_create_file', minorversion=1, argarray=[nfs_argop4(argop=OP_PUTFH, ...), nfs_argop4(argop=OP_OPEN, ...), nfs_argop4(argop=OP_GETFH)])\n";
        let reply = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4ERR_GRACE, tag=b'environment.py:open_create_file', resarray=[nfs_resop4(resop=OP_PUTFH, status=NFS4_OK), nfs_resop4(resop=OP_OPEN, status=NFS4ERR_GRACE)])\n";
        let text = format!("{args}{reply}");
        Trace::new(&text).take("OPEN", "NFS4ERR_GRACE")?;
        let early = text.replace("status=NFS4_OK), nfs_resop4(resop=OP_OPEN, ", "");
        assert!(Trace::new(&early).take("OPEN", "NFS4ERR_GRACE").is_err());
        Ok(())
    }

    #[test]
    fn require_paired_decoded_close() -> Result<(), String> {
        let args = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'environment.py:close_file', minorversion=1, argarray=[nfs_argop4(argop=OP_CLOSE, ...)])\n";
        let reply = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'environment.py:close_file', resarray=[nfs_resop4(resop=OP_CLOSE, opclose=CLOSE4res(status=NFS4_OK))])\n";
        let text = format!("{args}{reply}");
        Trace::new(&text).take("CLOSE", OK)?;
        for bad in [
            args.to_owned(),
            reply.to_owned(),
            text.replace("CLOSE4res(status=NFS4_OK", "CLOSE4res(status=NFS4ERR_DELAY"),
            text.replace("resop=OP_CLOSE", "resop=OP_OPEN"),
        ] {
            assert!(Trace::new(&bad).take("CLOSE", OK).is_err());
        }
        Ok(())
    }
}
