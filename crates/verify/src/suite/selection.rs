//! Select the reviewed fixture for a pinned case. Preserve existing grouped
//! checks, including their setup and dependency evidence.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Probe {
    Conditional,
    Independent,
    MinorTwo,
}

impl Probe {
    pub(super) fn traffic(self) -> &'static str {
        match self {
            Self::Independent => " --showtraffic --force",
            _ => " --showtraffic",
        }
    }
}

type Case = (&'static str, &'static str);

/// In the pinned upstream inventory, but they offer GSS callback security and
/// Kerberos is not supported, so no fixture runs them.
const UNSUPPORTED: &[&str] = &["CSESS16", "CSESS16a"];

fn lookup(id: &str) -> Option<(Case, Option<Probe>)> {
    inventory::LEDGER.lines().skip(1).find_map(|line| {
        let mut fields = line.split('\t');
        let code = fields.next()?;
        if code != id {
            return None;
        }
        let test = fields.next()?;
        let group = fields.next()?;
        let dep = fields.next()?;
        let mode = match (group, code) {
            ("v4.2", _) => Some(Probe::MinorTwo),
            _ if dep != "-" => Some(Probe::Independent),
            ("pNFS", "EID1b") => None,
            ("pNFS" | "delegation" | "stub", _)
            | ("callbacks", "CALLBACK1")
            | ("stress", "FFLG2") => Some(Probe::Conditional),
            _ => None,
        };
        Some(((code, test), mode))
    })
}

pub(super) fn probe(selected: Selection<'_>) -> Option<Probe> {
    let [case] = selected else {
        return None;
    };
    let (original, mode) = lookup(case.0)?;
    if original == *case { mode } else { None }
}

pub(super) fn single(id: &str) -> Result<Case, String> {
    inventory::load()?;
    match lookup(id) {
        Some((case, Some(_))) => Ok(case),
        _ => Err(format!("expected a standalone probe ID, got {id}")),
    }
}

pub(super) fn route(id: &str) -> Result<String, String> {
    let all = inventory::load()?;
    let (case, probe) = lookup(id).ok_or_else(|| format!("unknown pinned case {id}"))?;
    if UNSUPPORTED.contains(&id) {
        return Err(format!("{id} needs Kerberos, which is not supported"));
    }
    if let Some(mode) = probe {
        let name = match mode {
            Probe::Independent => "independent",
            Probe::MinorTwo => "minor-two",
            Probe::Conditional => "conditional",
        };
        return Ok(format!("--{name} {id}"));
    }
    for (flag, group) in [
        ("extended", all.extended.as_slice()),
        ("lease", &all.lease),
        ("reboot", REBOOT),
        ("courtesy", COURTESY),
        ("tree", TREE),
        ("special", SPECIAL),
        ("special-nodes", SPECIAL_NODES),
        ("cross-fs", CROSS_FS),
        ("errors", ERRORS),
        ("session-errors", SESSION_ERRORS),
        ("session-limits", SESSION_LIMITS),
        ("xdr", XDR),
        ("utf8", UTF8),
        ("identity", IDENTITY),
        ("callbacks", CALLBACKS),
        ("binding", BINDING),
        ("protection", PROTECTION),
    ] {
        if group.contains(&case) {
            return Ok(if matches!(flag, "reboot" | "courtesy") {
                format!("--{flag} {id}")
            } else {
                format!("--{flag}")
            });
        }
    }
    Err(format!("no fixture for {id}"))
}

pub(super) fn minor_two(
    status: &str,
    stderr: &str,
    log: &str,
    endpoint: SocketAddrV4,
) -> Result<(), String> {
    let mut messages = traffic::messages(stderr).filter(|m| m.starts_with("compound "));
    let client = format!(
        "INFO   :test.env:Created client to {}, {}",
        endpoint.ip(),
        endpoint.port()
    );
    let init = "compound args = COMPOUND4args(tag=b'environment.py:init', minorversion=2, argarray=[nfs_argop4(argop=OP_EXCHANGE_ID,";
    let rejected = "compound result = COMPOUND4res(status=NFS4ERR_MINOR_VERS_MISMATCH, tag=b'environment.py:init', resarray=[])";
    let clients = stderr
        .lines()
        .filter(|l| l.starts_with("INFO   :test.env:Created client"));
    if status != "1\n"
        || !log.starts_with("Initialization failed, no tests run.\n")
        || clients.ne([client.as_str()])
        || !messages
            .next()
            .is_some_and(|m| m.starts_with(init) && m.matches("argop=").count() == 1)
        || messages.next() != Some(rejected)
        || messages.next().is_some()
    {
        return Err("missing or inconsistent v4.2 negotiation evidence".into());
    }
    Ok(())
}

pub(super) fn observe(
    selected: Selection<'_>,
    argv: &str,
    stderr: &str,
    log: &str,
    linux: bool,
) -> Result<(), String> {
    let role = if linux { "Linux" } else { "candidate" };
    let &[(id, test)] = selected else {
        return Err("expected one probe".into());
    };
    let verdict = log
        .lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == id && words.next()? == test && words.next()? == ":")
                .then(|| words.next())
                .flatten()
        })
        .unwrap_or("NO_RESULT");
    println!("{role} {id} upstream {verdict}");
    if id == "CSESS6" {
        return traffic::identity::forced(stderr, argv);
    }
    if test.starts_with("st_delegation.") || matches!(id, "DSESS9002" | "DSESS9003") {
        let detail = traffic::delegations::check(id, stderr, linux)?;
        println!("{role} {id} {detail}");
        if !linux || matches!(id, "DELEG24" | "DELEG25" | "DSESS9002" | "DSESS9003") {
            return Err(format!("{id} lacks a complete delegation exchange"));
        }
        return Ok(());
    }
    if id == "CSID7"
        || test.starts_with("st_block.")
        || test.starts_with("st_flex.")
        || test.starts_with("st_getdevicelist.")
    {
        let detail = traffic::layouts::check(id, stderr, linux)?;
        println!("{role} {id} {detail}");
        return Err(format!("{id} layout prerequisite unmet"));
    }
    if id == "DSESS9006" {
        let tag = "st_destroy_session.py:testDestroyLockConfRace";
        let mut requests = traffic::messages(stderr)
            .filter(|m| m.starts_with("compound args = ") && m.contains(tag));
        for (marker, count) in [
            ("OP_EXCHANGE_ID,", 1),
            ("OP_CREATE_SESSION,", 1),
            ("OP_RECLAIM_COMPLETE,", 2),
        ] {
            let (args, _) = traffic::call(stderr, tag, marker, "NFS4_OK")?;
            if requests.next() != Some(args)
                || args.matches("argop=").count() != count
                || (count == 2 && !args.contains("argop=OP_SEQUENCE,"))
            {
                return Err("unexpected DSESS9006 setup sequence".into());
            }
        }
        if requests.next().is_some() || stderr.contains("argop=OP_LOCK,") {
            return Err("DSESS9006 has changed, inspect lock coverage".into());
        }
        return Err("upstream stub only establishes a session, no lock conflict".into());
    }
    if id == "CALLBACK1" {
        return callback(stderr, log, linux);
    }
    Err(format!("{id} missing independent check"))
}

fn callback(stderr: &str, log: &str, linux: bool) -> Result<(), String> {
    let role = if linux { "Linux" } else { "candidate" };
    let tag = "st_callback.py:testCbNotifyLockExpiredClient";
    let (first, _) = stderr
        .split_once("INFO   :test.env:Sleeping for 60 seconds")
        .ok_or("missing CALLBACK1 lock wait")?;
    let (write, grant) = traffic::call(first, tag, "LOCK4args(locktype=WRITE_LT,", "NFS4_OK")?;
    let (read, denial) =
        traffic::call(first, tag, "LOCK4args(locktype=READW_LT,", "NFS4ERR_DENIED")?;
    let length = if linux { 1u64 << 63 } else { u64::MAX };
    let conflict = format!(
        "LOCK4res(status=NFS4ERR_DENIED, denied=LOCK4denied(offset=0, length={length}, locktype=WRITE_LT,"
    );
    if ![write, read]
        .iter()
        .all(|r| r.contains("reclaim=False, offset=0, length=18446744073709551615,"))
        || !write.contains("owner=b'lock1'")
        || !read.contains("owner=b'lock2'")
        || !grant.contains("LOCK4res(status=NFS4_OK, resok4=LOCK4resok(")
        || !denial.contains(&conflict)
        || !denial.contains("owner=b'lock1'")
    {
        return Err("unexpected CALLBACK1 initial lock exchange".into());
    }
    let closes = traffic::messages(stderr).filter_map(|line| {
        let result = line.strip_prefix("compound result = COMPOUND4res(status=")?;
        result
            .split_once(", tag=b'environment.py:close_file',")
            .map(|(status, _)| status)
    });
    let (expected, reason): (&[&str], _) = if linux {
        (
            &["NFS4_OK", "NFS4_OK"],
            "OP_CLOSE should return NFS4ERR_BADSESSION",
        )
    } else {
        (
            &["NFS4_OK", "NFS4ERR_BADSESSION", "NFS4_OK"],
            "Did not receive CB_NOTIFY_LOCK",
        )
    };
    if closes.ne(expected.iter().copied())
        || !log.contains(reason)
        || !log.starts_with("Manual operation required on server:\nexpire CALLBACK1_")
        || stderr
            .matches("INFO   :test.env:Sleeping for 60 seconds")
            .count()
            != 3
        || stderr.matches("INFO   :test.env:Woke up").count() != 3
    {
        return Err("unexpected CALLBACK1 wait or CLOSE sequence".into());
    }
    println!("{role} CALLBACK1 denied READW_LT against WRITE_LT, reported length {length}");
    Err("no independent witness of targeted expiry and notification".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registered_case_reaches_a_reviewed_fixture() -> Result<(), String> {
        let mut modes = BTreeMap::new();
        for line in inventory::LEDGER.lines().skip(1) {
            let mut fields = line.split('\t');
            let id = fields.next().ok_or("missing id")?;
            let test = fields.next().ok_or("missing test")?;
            if UNSUPPORTED.contains(&id) {
                assert!(route(id).is_err());
                continue;
            }
            let route = route(id)?;
            let mut words = route.split_whitespace();
            let flag = words.next().ok_or("missing fixture")?.to_owned();
            if matches!(
                flag.as_str(),
                "--conditional" | "--minor-two" | "--independent"
            ) {
                assert_eq!(single(id)?, (id, test));
                assert!(probe(&[(id, test)]).is_some());
                assert_eq!(words.next(), Some(id));
            } else if matches!(flag.as_str(), "--courtesy" | "--reboot") {
                assert_eq!(words.next(), Some(id));
            } else {
                assert!(probe(&[(id, test)]).is_none());
            }
            assert_eq!(words.next(), None);
            *modes.entry(flag).or_insert(0usize) += 1;
        }
        assert_eq!(modes.values().sum::<usize>(), 266 - UNSUPPORTED.len());
        for (mode, n) in [
            ("--extended", 114),
            ("--conditional", 48),
            ("--minor-two", 18),
            ("--independent", 5),
            ("--identity", 10),
        ] {
            assert_eq!(modes.get(mode), Some(&n), "{mode}");
        }
        for bad in ["", "all", "EID50 DELEG1", "--force", "FUTURE1"] {
            assert!(route(bad).is_err());
        }
        assert!(single("COUR7").is_err());
        assert!(probe(&[("CSESS6", "st_other.testWrong")]).is_none());
        Ok(())
    }

    #[test]
    fn minor_version_exclusion_requires_the_actual_init_rejection() -> Result<(), String> {
        let endpoint = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 12345);
        let log = "Initialization failed, no tests run.\n";
        let trace = concat!(
            "INFO   :test.env:Created client to 127.0.0.1, 12345\n",
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'environment.py:init', minorversion=2, argarray=[nfs_argop4(argop=OP_EXCHANGE_ID, ...)])\n",
            "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4ERR_MINOR_VERS_MISMATCH, tag=b'environment.py:init', resarray=[])\n"
        );
        minor_two("1\n", trace, log, endpoint)?;
        for (from, to) in [
            ("12345", "23456"),
            ("minorversion=2", "minorversion=1"),
            ("EXCHANGE_ID", "CREATE_SESSION"),
            ("NFS4ERR_MINOR_VERS_MISMATCH", "NFS4_OK"),
            ("resarray=[]", "resarray=[1]"),
        ] {
            assert!(minor_two("1\n", &trace.replace(from, to), log, endpoint).is_err());
        }
        assert!(minor_two("0\n", trace, log, endpoint).is_err());
        assert!(minor_two("1\n", &trace.repeat(2), log, endpoint).is_err());
        Ok(())
    }
}
