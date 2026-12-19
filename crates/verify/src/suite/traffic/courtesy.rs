//! RFC 8881 §§8.3–8.4. Verify the actual lease, object, lock or share state,
//! ordered wait, and first request after expiry in the pinned courtesy tests.
use super::{field, operation_results};
use std::collections::BTreeSet;

const OK: &str = "NFS4_OK";
const BADSESSION: &str = "NFS4ERR_BADSESSION";
const DELAY: &str = "NFS4ERR_DELAY";
const ONE: &str = "st_courtesy.py:testLockSleepLockU";
const MANY: &str = "st_courtesy.py:testExpiringManyClients";
const OPEN: &str = "environment.py:open_create_file";

enum Open {
    Lock,
    Writer,
    Breaker,
}

struct Trace<'a> {
    events: std::vec::IntoIter<&'a str>,
    last_marker: Option<&'a str>,
    clients: BTreeSet<u64>,
    sessions: BTreeSet<&'a str>,
}

struct Pair<'a> {
    args: &'a str,
    result: &'a str,
    status: &'a str,
}

impl Pair<'_> {
    fn sequence(&self, session: &str, serial: u32) -> Result<(), String> {
        if !self.args.contains(&format!(
            "sa_sessionid={session}, sa_sequenceid={serial}, sa_slotid=0, "
        )) || (self.status != BADSESSION
            && !self.result.contains(&format!(
                "sr_sessionid={session}, sr_sequenceid={serial}, sr_slotid=0, "
            )))
        {
            return Err("unexpected courtesy session, slot or sequence".into());
        }
        Ok(())
    }
}

impl<'a> Trace<'a> {
    fn new(stderr: &'a str) -> Self {
        // Exclude the driver's setup and cleanup but keep every synchronous
        // RPC within the case, including any unexpected renewal.
        let events = stderr
            .lines()
            .filter_map(|line| {
                if let Some(message) = line.strip_prefix("INFO   :nfs.client.cb:compound ") {
                    return Some(message);
                }
                line.strip_prefix("INFO   :test.env:").filter(|m| {
                    m.starts_with("Sleeping for ")
                        || *m == "Woke up"
                        || m.starts_with(|c: char| c.is_ascii_digit())
                })
            })
            .skip_while(|m| {
                !m.contains("tag=b'environment.py:clean_clients'") || !m.starts_with("result = ")
            })
            .skip(1)
            .take_while(|m| {
                !m.contains("tag=b'environment.py:clean_sessions'")
                    && !m.contains("tag=b'environment.py:finish'")
            })
            .collect::<Vec<_>>()
            .into_iter();
        Self {
            events,
            last_marker: None,
            clients: BTreeSet::new(),
            sessions: BTreeSet::new(),
        }
    }

    fn pair(&mut self, tag: &str, ops: &[&str]) -> Result<Pair<'a>, String> {
        let args = self.events.next().ok_or("missing courtesy request")?;
        let result = self.events.next().ok_or("missing courtesy reply")?;
        let status = field(result, "result = COMPOUND4res(status=", ",")?;
        if !args.starts_with(&format!(
            "args = COMPOUND4args(tag=b'{tag}', minorversion=1, "
        )) || !result.starts_with(&format!(
            "result = COMPOUND4res(status={status}, tag=b'{tag}', "
        )) || !args
            .split("nfs_argop4(argop=OP_")
            .skip(1)
            .filter_map(|op| op.split([',', ')']).next())
            .eq(ops.iter().copied())
        {
            return Err(format!(
                "expected {tag} {ops:?} request and matching result"
            ));
        }
        let failure = match status {
            OK => None,
            DELAY if tag == OPEN => Some("OPEN"),
            BADSESSION if ops.last() == Some(&"LOCKU") => Some("SEQUENCE"),
            _ => return Err(format!("unexpected {status} on {tag}")),
        };
        operation_results(args, result, tag, status, failure)?;
        Ok(Pair {
            args,
            result,
            status,
        })
    }

    fn session(&mut self, tag: &str, expected: &str) -> Result<&'a str, String> {
        let exchange = self.pair(tag, &["EXCHANGE_ID"])?;
        let client = field(exchange.result, "eir_clientid=", ",")?
            .parse::<u64>()
            .map_err(|_| "bad client ID")?;
        let create = self.pair(tag, &["CREATE_SESSION"])?;
        let id = field(create.result, "csr_sessionid=", ", csr_sequence=")?;
        if field(exchange.args, "co_ownerid=b'", "'")? != expected
            || !exchange.result.contains(", eir_sequenceid=1, ")
            || !create
                .args
                .contains(&format!("csa_clientid={client}, csa_sequence=1, "))
            || !create.result.contains(", csr_sequence=1, ")
            || !self.clients.insert(client)
            || !self.sessions.insert(id)
        {
            return Err(format!(
                "expected a distinct client and session for {expected}"
            ));
        }
        self.pair(tag, &["SEQUENCE", "RECLAIM_COMPLETE"])?
            .sequence(id, 1)?;
        Ok(id)
    }

    fn open(
        &mut self,
        session: &str,
        path: &str,
        name: &str,
        kind: Open,
    ) -> Result<(&'a str, &'a str, u32), String> {
        let (access, deny, owner, mode) = match kind {
            Open::Lock => (1027, 0, "", "mode=GUARDED4"),
            Open::Writer => (1026, 0, "", "mode=UNCHECKED4"),
            Open::Breaker => (1025, 2, "owner_", "opentype=OPEN4_NOCREATE"),
        };
        // pynfs retries DELAY on OPEN with the next SEQUENCE serial.
        for delays in 0..10 {
            let pair = self.pair(
                OPEN,
                &[
                    "SEQUENCE",
                    "PUTROOTFH",
                    "LOOKUP",
                    "LOOKUP",
                    "LOOKUP",
                    "OPEN",
                    "GETFH",
                ],
            )?;
            pair.sequence(session, 2 + delays)?;
            if !pair.args.contains(path)
                || !pair.args.contains(&format!("share_access={access}, share_deny={deny}, owner=state_owner4(clientid=0, owner=b'{owner}{name}')"))
                || !pair.args.contains(mode)
                || !pair.args.contains(&format!("claim=CLAIM_NULL, file=b'{name}'"))
            {
                return Err("wrong courtesy file or share reservation".into());
            }
            if pair.status == DELAY {
                if !matches!(kind, Open::Breaker) {
                    return Err("unexpected delay setting up initial writer".into());
                }
                continue;
            }
            let fh = pair
                .result
                .split_once("GETFH4resok(object=")
                .and_then(|(_, s)| s.strip_suffix(")))])"))
                .ok_or("missing OPEN filehandle")?;
            let state = field(pair.result, "OPEN4resok(stateid=", ", cinfo=")?;
            if !state.starts_with("stateid4(seqid=1, other=b") || !fh.starts_with('b') {
                return Err("invalid initial OPEN stateid or filehandle".into());
            }
            return Ok((fh, state, delays));
        }
        Err("conflicting OPEN never succeeded".into())
    }

    fn wait(&mut self, session: &str, lease: u32, many: bool, elapsed: &str) -> Result<(), String> {
        let attrs = self.pair(
            "st_courtesy.py:_getleasetime",
            &["SEQUENCE", "PUTROOTFH", "GETATTR"],
        )?;
        attrs.sequence(session, if many { 3 } else { 4 })?;
        let (secs, reason) = if many {
            (lease + 10, "the lease period + 10 secs")
        } else {
            (lease * 2, "twice the lease period")
        };
        let sleep = format!("Sleeping for {secs} seconds: {reason}");
        if !attrs.args.contains("GETATTR4args(attr_request=1024)")
            || !attrs
                .result
                .contains(&format!("obj_attributes={{10: {lease}}}"))
            || self.events.next() != Some(sleep.as_str())
            || self.events.next() != Some("Woke up")
            || elapsed
                .strip_suffix('\n')
                .and_then(|s| s.parse::<u64>().ok())
                .is_none_or(|t| t < u64::from(secs) * 100)
        {
            return Err("missing, interrupted or short courtesy lease wait".into());
        }
        Ok(())
    }

    fn one(&mut self, path: &str, name: &str, lease: u32, elapsed: &str) -> Result<String, String> {
        let id = self.session(ONE, name)?;
        let (fh, open, _) = self.open(id, path, name, Open::Lock)?;
        let put = format!("PUTFH4args(object={fh})");
        let lock = self.pair(ONE, &["SEQUENCE", "PUTFH", "LOCK"])?;
        lock.sequence(id, 3)?;
        if !lock.args.contains(&put)
            || !lock.args.contains(&format!("locktype=WRITE_LT, reclaim=False, offset=0, length={}, locker=locker4(new_lock_owner=True, open_owner=open_to_lock_owner4(open_seqid=0, open_stateid={open}, lock_seqid=0, lock_owner=state_owner4(clientid=0, owner=b'lock1')", u64::MAX))
        {
            return Err("invalid initial whole-file write lock".into());
        }
        let state = lock
            .result
            .split_once("LOCK4resok(lock_stateid=")
            .and_then(|(_, s)| s.strip_suffix(")))])"))
            .ok_or("missing lock stateid")?;
        if state == open || !state.starts_with("stateid4(seqid=1, other=b") {
            return Err("invalid lock stateid".into());
        }
        self.wait(id, lease, false, elapsed)?;
        let unlock = self.pair(ONE, &["SEQUENCE", "PUTFH", "LOCKU"])?;
        unlock.sequence(id, 5)?;
        if !unlock.args.contains(&put)
            || !unlock.args.contains(&format!(
                "locktype=WRITE_LT, seqid=0, lock_stateid={state}, offset=0, length={}",
                u64::MAX
            ))
        {
            return Err("LOCKU differs from original lock".into());
        }
        if unlock.status == BADSESSION {
            if self.events.next().is_some() {
                return Err("unexpected events after failed SEQUENCE".into());
            }
            return Err(format!(
                "COUR1 after {} seconds, SEQUENCE returned BADSESSION as permitted after client expiry by RFC 8881 §8.4. LOCKU and CLOSE did not run",
                lease * 2
            ));
        }
        if !unlock
            .result
            .contains(&state.replacen("seqid=1,", "seqid=2,", 1))
        {
            return Err("LOCKU failed to advance the lock stateid".into());
        }
        let close = self.pair("environment.py:close_file", &["SEQUENCE", "PUTFH", "CLOSE"])?;
        close.sequence(id, 6)?;
        if !close.args.contains(&put) || !close.args.contains(&format!("open_stateid={open}")) {
            return Err("CLOSE differs from original OPEN".into());
        }
        Ok(format!(
            "COUR1 unlocked and closed the same file after twice the {lease}-second lease"
        ))
    }

    fn marker(&mut self, expected: &str) -> Result<(), String> {
        let (timestamp, message) = self
            .events
            .next()
            .and_then(|m| m.split_once(": "))
            .ok_or("missing COUR7 marker")?;
        if message != expected
            || !matches!(timestamp.len(), 19 | 26)
            || self
                .last_marker
                .replace(timestamp)
                .is_some_and(|previous| timestamp < previous)
        {
            return Err(format!("expected COUR7 marker {expected}"));
        }
        Ok(())
    }

    fn many(
        &mut self,
        path: &str,
        name: &str,
        lease: u32,
        elapsed: &str,
    ) -> Result<String, String> {
        self.marker("opening")?;
        let mut file = None;
        let mut last = None;
        for n in 0..1000 {
            let id = self.session(MANY, &format!("{name}_Client_{n}"))?;
            let (handle, _, _) = self.open(id, path, name, Open::Writer)?;
            if file
                .replace(handle)
                .is_some_and(|previous| previous != handle)
            {
                return Err("COUR7 shared file handle changed".into());
            }
            last = Some(id);
        }
        self.marker("waiting for lease")?;
        self.wait(last.ok_or("missing last writer")?, lease, true, elapsed)?;
        let id = self.session(MANY, &format!("{name}_Breaker"))?;
        self.marker("conflicting open")?;
        let (handle, _, delays) = self.open(id, path, name, Open::Breaker)?;
        if Some(handle) != file {
            return Err("COUR7 conflicting OPEN targeted a different file".into());
        }
        self.marker("conflicting open done")?;
        Ok(format!(
            "COUR7 granted DENY_WRITE on the same file after 1000 writer OPENs and {} seconds of requested sleep. OPEN retries after DELAY = {delays}",
            lease + 10
        ))
    }
}

pub(in crate::suite) fn check(
    id: &str,
    stderr: &str,
    elapsed: &str,
    scratch: &str,
    linux: bool,
) -> Result<String, String> {
    let mut trace = Trace::new(stderr);
    let owner = field(stderr, "co_ownerid=b'COUR", "'")?;
    let stamp = owner
        .split('_')
        .nth(1)
        .ok_or("missing COUR timestamp")?
        .parse::<u64>()
        .map_err(|_| "invalid COUR timestamp")?;
    let name = format!("{id}_{stamp}");
    let path = ["v000", &format!("suite-{scratch}"), "tmp"]
        .map(|part| {
            format!("nfs_argop4(argop=OP_LOOKUP, oplookup=LOOKUP4args(objname=b'{part}')), ")
        })
        .concat();
    let lease = if linux { 12 } else { 90 };
    let result = match id {
        "COUR1" => trace.one(&path, &name, lease, elapsed),
        "COUR7" => trace.many(&path, &name, lease, elapsed),
        _ => return Err("unknown courtesy test".into()),
    }?;
    if trace.events.next().is_some() {
        return Err("unexpected trailing courtesy events".into());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_the_advertised_lease_and_an_uninterrupted_wait() -> Result<(), String> {
        let args = "args = COMPOUND4args(tag=b'st_courtesy.py:_getleasetime', minorversion=1, argarray=[nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b'id', sa_sequenceid=4, sa_slotid=0, sa_cachethis=False)), nfs_argop4(argop=OP_PUTROOTFH), nfs_argop4(argop=OP_GETATTR, opgetattr=GETATTR4args(attr_request=1024))])";
        let result = "result = COMPOUND4res(status=NFS4_OK, tag=b'st_courtesy.py:_getleasetime', resarray=[nfs_resop4(resop=OP_SEQUENCE, sr_status=NFS4_OK, sr_sessionid=b'id', sr_sequenceid=4, sr_slotid=0, sr_status_flags=0), nfs_resop4(resop=OP_PUTROOTFH, status=NFS4_OK), nfs_resop4(resop=OP_GETATTR, status=NFS4_OK, obj_attributes={10: 12})])";
        let sleep = "Sleeping for 24 seconds: twice the lease period";
        let wake = "Woke up";
        let verify = |events: Vec<&str>, elapsed| {
            let mut trace = Trace::new("");
            trace.events = events.into_iter();
            trace.wait("b'id'", 12, false, elapsed)
        };
        verify(vec![args, result, sleep, wake], "2400\n")?;
        for events in [
            vec![args, result, wake, sleep],
            vec![args, result, sleep, args, result, wake],
            vec![args, result, sleep],
            vec![
                args,
                result,
                "Sleeping for 12 seconds: twice the lease period",
                wake,
            ],
            vec![args, &result.replace("10: 12", "10: 90"), sleep, wake],
            vec![
                args,
                &result.replace("sr_sequenceid=4", "sr_sequenceid=5"),
                sleep,
                wake,
            ],
        ] {
            assert!(verify(events, "2400\n").is_err());
        }
        assert!(verify(vec![args, result, sleep, wake], "2399\n").is_err());
        Ok(())
    }

    #[test]
    fn require_ordered_courtesy_markers() -> Result<(), String> {
        let begin = "2026-12-18 11:02:00.234567: opening";
        let end = "2026-12-18 11:01:59.999999: waiting for lease";
        let mut trace = Trace::new("");
        trace.events = vec![begin, end].into_iter();
        trace.marker("opening")?;
        assert!(trace.marker("waiting for lease").is_err());
        assert!(trace.marker("conflicting open").is_err());
        Ok(())
    }
}
