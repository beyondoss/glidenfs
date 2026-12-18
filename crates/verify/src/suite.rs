//! Independent, pinned pynfs NFSv4.1 results.
mod inventory;
mod traffic;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddrV4;
use std::path::Path;

const PIN: &str = "e315fb80532a0d304d5abc8b5cd2801c00a4fe4e";
const BAR: &str = "**************************************************";
const FLAGS: &str = "--minorversion=1 --uid=1000 --gid=1000 --showomit";
const CASES: &[(&str, &str)] = &[
    ("COMP1", "st_compound.testZeroOps"),
    ("COMP2", "st_compound.testGoodTag"),
    ("EID1", "st_exchange_id.testSupported"),
    ("CSESS1", "st_create_session.testSupported1"),
    ("CSESS5", "st_create_session.testReplay1"),
    ("SEQ1", "st_sequence.testSupported"),
    ("SEQ2", "st_sequence.testNotFirst"),
    ("SEQ9a", "st_sequence.testReplayCache001"),
    ("RECC1", "st_reclaim_complete.testSupported"),
    ("DSESS1", "st_destroy_session.testDestroyBasic"),
    ("OPEN1", "st_open.testSupported"),
    ("OPEN2", "st_open.testServerStateSeqid"),
    ("OPEN30", "st_open.testReadWrite"),
    ("RNM1r", "st_rename.testValidFile"),
    ("RNM15", "st_rename.testFileToFile"),
];

type Selection<'a> = &'a [(&'a str, &'a str)];

const CALLBACKS: Selection<'_> = &[
    ("CSESS20", "st_create_session.testCallbackProgram"),
    ("CSESS21", "st_create_session.testCallbackVersion"),
];
const BINDING: Selection<'_> = &[("DSESS9001", "st_destroy_session.testDestroy")];
const TREE: Selection<'_> = &[
    ("LKPP1b", "st_lookupp.testBlock"),
    ("LKPP1c", "st_lookupp.testChar"),
    ("LKPP1f", "st_lookupp.testFifo"),
    ("LKPP1s", "st_lookupp.testSock"),
    ("PUTFH1b", "st_putfh.testBlock"),
    ("PUTFH1c", "st_putfh.testChar"),
    ("PUTFH1f", "st_putfh.testFifo"),
    ("PUTFH1s", "st_putfh.testSocket"),
    ("RNM2b", "st_rename.testSfhBlock"),
    ("RNM2c", "st_rename.testSfhChar"),
    ("RNM2f", "st_rename.testSfhFifo"),
    ("RNM2s", "st_rename.testSfhSocket"),
    ("RNM3b", "st_rename.testCfhBlock"),
    ("RNM3c", "st_rename.testCfhChar"),
    ("RNM3f", "st_rename.testCfhFifo"),
    ("RNM3s", "st_rename.testCfhSocket"),
];

fn cases(selected: Selection<'_>) -> String {
    let names = selected.iter().map(|(code, _)| *code).collect::<Vec<_>>();
    names.join(" ")
}

// SECNN2 and CSESS26 use print() before the table. Check the two expected
// records even though their order can vary. This fixture offers only AUTH_SYS.
const SECNN2: &str = concat!(
    "COMPOUND4res(status=NFS4ERR_NOFILEHANDLE, tag=b'st_secinfo_no_name.py:testSupported2', ",
    "resarray=[nfs_resop4(resop=OP_PUTROOTFH, opputrootfh=PUTROOTFH4res(status=NFS4_OK)), ",
    "nfs_resop4(resop=OP_SECINFO_NO_NAME, opsecinfo_no_name=SECINFO4res(status=NFS4_OK, ",
    "resok4=[secinfo4(flavor=1)])), nfs_resop4(resop=OP_GETFH, ",
    "opgetfh=GETFH4res(status=NFS4ERR_NOFILEHANDLE))])"
);
const CSESS26: &str = "[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19]";

fn table_for(log: &str, selected: Selection<'_>) -> Result<(), String> {
    let mut lines = log.split_terminator('\n');
    if selected == CALLBACKS {
        traffic::markers(lines.next(), lines.next())?;
    }
    if selected.iter().any(|(code, _)| *code == "SECNN2") {
        let printed = [lines.next(), lines.next()];
        if !printed.contains(&Some(SECNN2)) {
            return Err("SECNN2 result mismatch before table. Expected only AUTH_SYS (flavor 1) followed by NFS4ERR_NOFILEHANDLE".into());
        }
        if !printed.contains(&Some(CSESS26)) {
            return Err(
                "missing or unexpected CSESS26 mandatory attribute list before table".into(),
            );
        }
    }
    if !log.ends_with('\n') || lines.next() != Some(BAR) {
        return Err("missing initial pynfs delimiter or final newline".into());
    }
    // Ignore only row order and horizontal padding. The function identity must
    // match the ID and each of the selected rows must occur exactly once.
    let mut pending: BTreeMap<_, _> = selected.iter().copied().collect();
    loop {
        let row = lines.next().ok_or("missing end of pynfs table")?;
        if row == BAR {
            break;
        }
        let mut fields = row.split([' ', '\t']).filter(|part| !part.is_empty());
        let code = fields.next().ok_or("blank result row")?;
        let function = pending
            .remove(code)
            .ok_or_else(|| format!("unexpected or duplicate case {code}"))?;
        if fields.next() != Some(function) || fields.next() != Some(":") {
            return Err(format!("expected {code} {function}"));
        }
        if !fields.eq(["PASS"]) {
            return Err(format!("expected PASS for {code}, found {row}"));
        }
    }
    if !pending.is_empty() {
        return Err(format!("missing cases {:?}", pending.keys()));
    }
    let count = selected.len();
    if !lines.eq([
        format!("Command line asked for {count} of 266 tests"),
        format!("Of those: 0 Skipped, 0 Failed, 0 Warned, {count} Passed"),
    ]) {
        return Err("invalid totals, interrupted run or trailing output".into());
    }
    Ok(())
}

fn table(log: &str) -> Result<(), String> {
    table_for(log, CASES)
}

// Diagnostics only. Never accept a run based on partial rows.
fn nonpassing(log: &str, selected: Selection<'_>) -> Vec<String> {
    log.lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let (id, function) = (fields.next()?, fields.next()?);
            if !selected.contains(&(id, function)) || fields.next()? != ":" {
                return None;
            }
            let status = fields.next()?;
            (status != "PASS").then(|| id.to_owned())
        })
        .collect()
}

// The pinned courtesy tests pass a trailing newline to the logger. Account
// for each resulting blank line only after its exact, expected INFO record.
fn courtesy_records(selected: Selection<'_>) -> Vec<&'static str> {
    let mut expected = Vec::new();
    for &(code, _) in selected {
        let records: &[&str] = match code {
            "COUR3" => &[
                "local open conflict detected - PASSED",
                "2nd client open conflict detected - PASSED",
                "force lease to expire...",
                "3nd client opened OK - no conflict detected - PASSED",
            ],
            "COUR4" => &["2nd client open OK - PASSED"],
            "COUR5" => &[
                "client 1 creates file OK",
                "force lease to expire...",
                "2nd client open OK - PASSED",
            ],
            "COUR6" => &[
                "client 1 creates file OK",
                "client 2 open file OK",
                "force lease to expire...",
                "3rd client open OK - PASSED",
            ],
            _ => continue,
        };
        expected.extend_from_slice(records);
    }
    expected
}

fn diagnostics(
    stderr: &str,
    endpoint: SocketAddrV4,
    selected: Selection<'_>,
) -> Result<(), String> {
    let client = format!("Created client to {}, {}", endpoint.ip(), endpoint.port());
    let mut connected = false;
    let mut listing = false;
    let mut listings = 0;
    let mut expected = courtesy_records(selected);
    let mut lines = stderr.split_terminator('\n');
    while let Some(line) = lines.next() {
        let Some((level, logger, message)) = line.split_once(':').and_then(|(level, rest)| {
            rest.split_once(':')
                .map(|(logger, message)| (level, logger, message))
        }) else {
            return Err(format!("unexpected diagnostic: {line}"));
        };
        if !matches!(level, "INFO   " | "DEBUG  ") || logger.is_empty() || message.is_empty() {
            return Err(format!("unexpected diagnostic: {line}"));
        }
        if logger != "test.env" {
            continue;
        }
        if let Some(i) = expected.iter().position(|&text| message == text) {
            if level != "INFO   " || listings == 0 || lines.next() != Some("") {
                return Err(format!("invalid courtesy diagnostic: {line}"));
            }
            expected.swap_remove(i);
        } else if message.starts_with("Created client") {
            if connected || message != client {
                return Err("duplicate client or wrong server in diagnostics".into());
            }
            connected = true;
        } else if message == "Called do_readdir()" {
            if !connected || listing {
                return Err("incomplete directory listing".into());
            }
            listing = true;
        } else if message.starts_with("do_readdir() = ") {
            if !listing
                || !message.ends_with(']')
                || (listings == 0 && message != "do_readdir() = []")
            {
                return Err("scratch directory was not empty or listing is incomplete".into());
            }
            listing = false;
            listings += 1;
        }
    }
    if !expected.is_empty() {
        return Err(format!("missing courtesy diagnostics: {expected:?}"));
    }
    if !stderr.ends_with('\n') || listing || listings < 2 {
        return Err("missing diagnostics for fixture setup or cleanup".into());
    }
    Ok(())
}

fn lease_timing(stderr: &str, elapsed: &str) -> Result<(), String> {
    // Four COUR cases use env.sleep(). EID9 uses time.sleep() directly.
    let mut waits = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("INFO   :test.env:"))
        .filter(|line| line.starts_with("Sleeping") || line.starts_with("Woke"));
    let mut delay = None;
    for _ in 0..4 {
        let seconds = waits
            .next()
            .and_then(|line| line.strip_prefix("Sleeping for "))
            .and_then(|line| line.strip_suffix(" seconds: the lease period + 10 secs"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&s| s > 10)
            .ok_or("expected a positive lease plus ten seconds")?;
        if delay
            .replace(seconds)
            .is_some_and(|previous| previous != seconds)
            || waits.next() != Some("Woke up")
        {
            return Err("inconsistent lease waits or missing wakeup".into());
        }
    }
    if waits.next().is_some() {
        return Err("extra lease wait or wakeup".into());
    }
    let minimum = u64::from(delay.ok_or("missing lease delay")?) * 5 * 100;
    let observed = elapsed
        .strip_suffix('\n')
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or("missing or invalid driver duration")?;
    if observed < minimum {
        return Err(format!(
            "lease driver ran {observed} centiseconds, expected at least {minimum}"
        ));
    }
    Ok(())
}

fn read(dir: &Path, name: &str) -> Result<String, String> {
    const LIMIT: u64 = 1 << 20;
    let mut data = String::new();
    File::open(dir.join(name))
        .and_then(|file| file.take(LIMIT + 1).read_to_string(&mut data))
        .map_err(|e| format!("{name}: {e}"))?;
    if data.len() > 1 << 20 {
        return Err(format!("{name} exceeds 1 MiB"));
    }
    Ok(data)
}

struct Capture {
    endpoint: SocketAddrV4,
    scratch: String,
    digest: String,
    linux: bool,
}

fn hex_digit(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn check_capture(dir: &Path, selected: Selection<'_>) -> Result<Capture, String> {
    if read(dir, "revision")? != format!("{PIN}\n") {
        return Err("wrong pynfs revision".into());
    }
    let linux = match read(dir, "role")?.as_str() {
        "linux\n" => true,
        "candidate\n" => false,
        _ => return Err("unrecognized fixture role".into()),
    };
    let digest = read(dir, "fixture.sha256")?;
    if !digest
        .strip_suffix('\n')
        .is_some_and(|s| s.len() == 64 && s.bytes().all(hex_digit))
    {
        return Err("invalid fixture SHA-256".into());
    }
    if selected != TREE && !linux && !read(dir, "residue")?.is_empty() {
        return Err("candidate cleanup left entries behind".into());
    }
    let argv = read(dir, "argv")?;
    let traffic = if selected == CALLBACKS || selected == BINDING {
        " --showtraffic"
    } else {
        ""
    };
    let target = argv
        .strip_suffix(&format!(" {FLAGS}{traffic} {}\n", cases(selected)))
        .ok_or("wrong profile or case list")?;
    let (address, scratch) = target
        .split_once("/v000/suite-")
        .ok_or("missing scratch directory")?;
    let endpoint = address
        .parse::<SocketAddrV4>()
        .map_err(|_| "expected IPv4:port")?;
    if !endpoint.ip().is_loopback()
        || endpoint.port() < 1024
        || scratch.len() != 16
        || !scratch.bytes().all(hex_digit)
    {
        return Err("expected a loopback fixture with a fresh scratch directory".into());
    }
    if selected == TREE {
        tree_witness(&read(dir, "fixture.log")?, scratch)?;
        tree_binary(
            &read(dir, "fixture.stderr")?,
            (!linux).then(|| digest.trim_end()),
        )?;
    }
    match read(dir, "status")?.as_str() {
        "0\n" => {}
        "124\n" => return Err("pynfs driver timed out".into()),
        _ => return Err("pynfs driver did not exit cleanly".into()),
    }
    let log = read(dir, "pynfs.log")?;
    table_for(&log, selected).map_err(|e| {
        let ids = nonpassing(&log, selected);
        if ids.is_empty() {
            e
        } else {
            format!("{e}. {} non-passing rows: {}", ids.len(), ids.join(" "))
        }
    })?;
    let stderr = read(dir, "stderr")?;
    diagnostics(&stderr, endpoint, selected)?;
    if selected == CALLBACKS {
        traffic::callbacks(&stderr, &log)?;
    } else if selected == BINDING {
        traffic::binding(&stderr)?;
    }
    if selected.iter().any(|(code, _)| *code == "EID9") {
        let elapsed = read(dir, "elapsed-centiseconds")
            .map_err(|e| format!("lease table passed but driver duration is unavailable: {e}"))?;
        lease_timing(&stderr, &elapsed)?;
    }
    Ok(Capture {
        endpoint,
        scratch: scratch.into(),
        digest,
        linux,
    })
}

fn tree_witness(log: &str, scratch: &str) -> Result<(), String> {
    let objects = format!("suite-{scratch} nodev block char fifo socket");
    if log != format!("OBSERVED SEED {objects}\nREADY\nOBSERVED CLEAN {objects}\n") {
        return Err("missing or inconsistent special file observations".into());
    }
    Ok(())
}

fn tree_binary(log: &str, expected: Option<&str>) -> Result<(), String> {
    let mut binaries = log
        .lines()
        .filter(|line| line.ends_with("/root/bin/glidenfs"));
    match (binaries.next(), expected) {
        (None, None) => Ok(()),
        (Some(line), Some(sum))
            if line.split_once("  ").is_some_and(|(hash, _)| hash == sum)
                && binaries.next().is_none() =>
        {
            Ok(())
        }
        _ => Err("guest executable disagrees with the fixture role or digest".into()),
    }
}

fn compare(nfsd: &Path, second: &Path, selected: Selection<'_>) -> Result<(), String> {
    let captures = (
        check_capture(nfsd, selected),
        check_capture(second, selected),
    );
    if selected == CALLBACKS || selected == BINDING {
        for (name, result) in [("reference", &captures.0), ("second", &captures.1)] {
            if let Ok(capture) = result {
                let role = if capture.linux { "Linux" } else { "candidate" };
                println!(
                    "{name} ({role}) passed individual capture checks for {}. Fixture SHA-256 {}",
                    cases(selected),
                    capture.digest.trim_end()
                );
            }
        }
    }
    let (left, right) = match captures {
        (Ok(left), Ok(right)) => (left, right),
        (Err(a), Err(b)) => return Err(format!("Linux reference: {a}\nsecond fixture: {b}")),
        (Err(e), _) => return Err(format!("Linux reference: {e}")),
        (_, Err(e)) => return Err(format!("second fixture: {e}")),
    };
    if !left.linux || left.endpoint == right.endpoint || left.scratch != right.scratch {
        return Err("expected a matched pair with a Linux reference on a distinct port".into());
    }
    if right.linux != (left.digest == right.digest) {
        return Err("fixture hashes disagree with recorded roles".into());
    }
    if right.linux {
        println!("Linux control only. No candidate server tested.");
    } else {
        println!("Candidate SHA-256 {}", right.digest.trim_end());
    }
    Ok(())
}

const LINUX: &str = include_str!("../../../verify/fixtures/suite/linux.txt");
const GANESHA: &str = include_str!("../../../verify/fixtures/suite/ganesha.txt");
const GRACE: &str = include_str!("../../../verify/fixtures/suite/ganesha-grace.txt");

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    match args {
        [cmd] if cmd == "pin" => println!("{PIN}"),
        [cmd] if cmd == "cases" => println!("{}", cases(CASES)),
        [cmd] if cmd == "baseline-cases" => println!("{}", cases(&inventory::load()?.baseline)),
        [cmd] if cmd == "expanded-cases" => println!("{}", cases(&inventory::load()?.expanded)),
        [cmd] if cmd == "extended-cases" => println!("{}", cases(&inventory::load()?.extended)),
        [cmd] if cmd == "lease-cases" => println!("{}", cases(&inventory::load()?.lease)),
        [cmd] if cmd == "callback-cases" => println!("{}", cases(CALLBACKS)),
        [cmd] if cmd == "binding-cases" => println!("{}", cases(BINDING)),
        [cmd] if cmd == "tree-cases" => println!("{}", cases(TREE)),
        [cmd] if cmd == "inventory" => inventory::load()?.show(),
        [cmd] if cmd == "registry" => print!("{}", inventory::load()?.registry),
        [cmd] if cmd == "replay" => {
            table(LINUX)?;
            table(GANESHA)?;
            if table(GRACE).is_ok() {
                return Err("accepted the known failure during Ganesha grace".into());
            }
            println!(
                "Historical tables only. Linux and Ganesha passed 15/15. Ganesha during grace rejected. No candidate tested."
            );
        }
        [cmd, reference, candidate] if cmd == "compare" => {
            compare(Path::new(reference), Path::new(candidate), CASES)?;
            println!(
                "Both captures passed the same 15 pynfs NFSv4.1 cases. This checks smoke verdicts only."
            );
        }
        [cmd, reference, candidate] if matches!(cmd.as_str(), "compare-expanded" | "compare-baseline" | "compare-extended" | "compare-lease" | "compare-callbacks" | "compare-binding" | "compare-tree") => {
            let inventory = inventory::load()?;
            let selected: Selection<'_> = match cmd.as_str() {
                "compare-callbacks" => CALLBACKS,
                "compare-binding" => BINDING,
                "compare-tree" => TREE,
                "compare-extended" => &inventory.extended,
                "compare-lease" => &inventory.lease,
                "compare-expanded" => &inventory.expanded,
                _ => &inventory.baseline,
            };
            compare(Path::new(reference), Path::new(candidate), selected)?;
            println!("Both captures passed {} pynfs NFSv4.1 cases.", selected.len());
        }
        _ => return Err("suite pin | inventory | registry | cases | baseline-cases | expanded-cases | extended-cases | tree-cases | lease-cases | callback-cases | binding-cases | replay | compare|compare-baseline|compare-expanded|compare-extended|compare-tree|compare-lease|compare-callbacks|compare-binding <nfsd-dir> <candidate-dir>".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn special_file_observations_must_bracket_the_same_run() -> Result<(), String> {
        let scratch = "1234567890abcdef";
        let seed = format!("OBSERVED SEED suite-{scratch} nodev block char fifo socket\n");
        let clean = seed.replace("SEED", "CLEAN");
        let expected = format!("{seed}READY\n{clean}");
        tree_witness(&expected, scratch)?;
        let line = "abcd  /guest/root/bin/glidenfs\n";
        tree_binary("", None)?;
        tree_binary(line, Some("abcd"))?;
        assert!(tree_binary(line, None).is_err());
        assert!(tree_binary("", Some("abcd")).is_err());
        assert!(tree_binary(line, Some("1234")).is_err());
        assert!(tree_binary(&line.repeat(2), Some("abcd")).is_err());
        for bad in [
            format!("READY\n{clean}"),
            format!("{seed}READY\n"),
            format!("{seed}READY\n{seed}{clean}"),
            expected.replace(" nodev", ""),
            expected.replace("fifo", "file"),
            expected.replacen(scratch, "0123456789abcdef", 1),
        ] {
            assert!(tree_witness(&bad, scratch).is_err());
        }
        Ok(())
    }

    #[test]
    fn reject_extra_auth_flavor_even_when_all_verdicts_pass() -> Result<(), String> {
        let inventory = inventory::load()?;
        let linux = include_str!("../../../verify/fixtures/suite/expanded-linux.txt");
        let candidate = linux.replace(
            "secinfo4(flavor=1)",
            "secinfo4(flavor=1), secinfo4(flavor=0)",
        );
        assert!(nonpassing(&candidate, &inventory.expanded).is_empty());
        assert!(
            table_for(&candidate, &inventory.expanded)
                .is_err_and(|error| error.contains("AUTH_SYS"))
        );
        Ok(())
    }

    #[test]
    fn expanded_requires_every_row_and_strict_output() -> Result<(), String> {
        let expanded = include_str!("../../../verify/fixtures/suite/expanded-linux.txt");
        let milestone = include_str!("../../../verify/fixtures/suite/expanded-milestone.txt");
        let linux = include_str!("../../../verify/fixtures/suite/baseline-linux.txt");
        let baseline = include_str!("../../../verify/fixtures/suite/baseline-milestone.txt");
        let inventory = inventory::load()?;
        let selected = &inventory.baseline;
        table_for(expanded, &inventory.expanded)?;
        assert!(table_for(expanded, &inventory.extended).is_err());
        assert!(table_for(expanded, selected).is_err());
        assert!(table_for(milestone, &inventory.expanded).is_err());
        let mut failures = nonpassing(baseline, selected);
        assert_eq!(failures.len(), 35);
        failures.extend(["LKPP1r".to_string(), "VF1r".to_string()]);
        failures.sort();
        let mut actual = nonpassing(milestone, &inventory.expanded);
        actual.sort();
        assert_eq!(actual, failures);
        assert!(table_for(linux, &inventory.expanded).is_err());
        table_for(linux, selected)?;
        assert!(table(linux).is_err());
        assert!(table_for(LINUX, selected).is_err());
        assert!(table_for(baseline, selected).is_err());
        for (old, new) in [
            (SECNN2, "unexpected output"),
            (CSESS26, SECNN2),
            ("101 Passed", "100 Passed"),
            ("PASS", "OMIT"),
            ("PASS", "WARNING"),
            ("EID6h", "EID5h"),
            ("testUpdate111", "testUpdate110"),
        ] {
            assert!(
                table_for(&linux.replacen(old, new, 1), selected).is_err(),
                "accepted {new}"
            );
        }
        Ok(())
    }

    #[test]
    fn saved_results_and_bad_candidates() -> Result<(), String> {
        table(LINUX)?;
        table(GANESHA)?;
        assert!(table(GRACE).is_err());
        for (old, new) in [
            ("PASS", "FAILURE"),
            ("PASS", "WARNING"),
            ("PASS", "OMIT"),
            ("PASS", "UNSUPPORTED"),
            ("PASS", "WAITING TO RUN"),
            ("PASS", "PASS extra"),
            ("RNM1r", "RNM15"),
            ("RNM1r", "RNM999"),
            ("st_rename.testValidFile", "st_rename.testOther"),
            ("0 Skipped", "1 Skipped"),
            ("0 Failed", "1 Failed"),
            ("0 Warned", "1 Warned"),
            ("15 Passed", "14 Passed"),
            ("266 tests", "265 tests"),
            ("Command line", "Tests interrupted!"),
        ] {
            assert!(
                table(&LINUX.replacen(old, new, 1)).is_err(),
                "accepted {new}"
            );
        }
        let row = LINUX.lines().nth(1).ok_or("missing fixture row")?;
        assert!(table(&LINUX.replace(&format!("{row}\n"), "")).is_err());
        assert!(table(&LINUX.replace(row, &format!("{row}\n{row}"))).is_err());
        assert!(table(&LINUX.replace(row, &format!("{row}\nWARNING: cleanup"))).is_err());
        assert!(table(LINUX.trim_end()).is_err());
        assert!(table(&format!("{LINUX}{LINUX}")).is_err());
        assert!(table(&format!("{LINUX}WARNING: cleanup\n")).is_err());
        assert!(table(&format!("Traceback\n{LINUX}")).is_err());
        Ok(())
    }

    #[test]
    fn require_four_matching_courtesy_waits_and_time_for_eid9() -> Result<(), String> {
        let wait = "INFO   :test.env:Sleeping for 22 seconds: the lease period + 10 secs\n";
        let wake = "INFO   :test.env:Woke up\n";
        let record = format!("{wait}{wake}");
        let logs = record.repeat(4);
        lease_timing(&logs, "11000\n")?;
        lease_timing(&logs.replace("22", "100"), "50100\n")?;
        for invalid in [
            record.repeat(3),
            record.repeat(5),
            logs.replacen("22", "24", 1),
            logs.replace("22", "10"),
            logs.replace("22", "0"),
            logs.replace("22", "4294967295"),
            logs.replacen(wake, "", 1),
            logs.replacen(wait, "", 1),
            format!("{wake}{logs}"),
            format!("{logs}{wait}"),
        ] {
            assert!(lease_timing(&invalid, "55000\n").is_err());
        }
        for elapsed in ["10999\n", "11000", "11000\n\n", "x\n", "0\n", ""] {
            assert!(lease_timing(&logs, elapsed).is_err());
        }
        Ok(())
    }

    #[test]
    fn require_clean_diagnostics() -> Result<(), String> {
        let endpoint = "127.0.0.1:2049".parse().map_err(|_| "invalid endpoint")?;
        let listing = "INFO   :test.env:Called do_readdir()\nINFO   :test.env:do_readdir() = []\n";
        let client = "INFO   :test.env:Created client to 127.0.0.1, 2049\n";
        let clean = format!("{client}{listing}{listing}");
        diagnostics(&clean, endpoint, CASES)?;
        let probe =
            "INFO   :nfs.client.cb:********************\nINFO   :nfs.client.cb:Handling CB_NULL\n";
        diagnostics(
            &format!("{client}{probe}{listing}{listing}"),
            endpoint,
            CASES,
        )?;
        let extended = &inventory::load()?.extended;
        let record = "INFO   :test.env:2nd client open OK - PASSED\n\n";
        let courtesy = format!("{client}{listing}{record}{listing}");
        diagnostics(&courtesy, endpoint, extended)?;
        assert!(diagnostics(&courtesy, endpoint, CASES).is_err());
        for invalid in [
            clean.clone(),
            courtesy.replace("\n\n", "\n"),
            courtesy.replace("\n\n", "\n\n\n"),
            courtesy.replace("PASSED", "FAILED"),
            courtesy.replace(record, &record.repeat(2)),
            courtesy.replace("\n\n", "\nWARNING:test.env:cleanup\n"),
        ] {
            assert!(diagnostics(&invalid, endpoint, extended).is_err());
        }
        for invalid in [
            String::new(),
            clean.replace("2049", "2050"),
            clean.replacen("[]", "[existing]", 1),
            format!("{client}{listing}"),
            format!("{clean}WARNING:test.env:cleanup\n"),
            format!("{clean}Traceback\n"),
            format!("{clean}INFO   :test.env:Called do_readdir()\n"),
            clean.trim_end().to_string(),
        ] {
            assert!(diagnostics(&invalid, endpoint, CASES).is_err());
        }
        Ok(())
    }

    #[test]
    fn paired_captures_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        use std::fs;
        use std::time::SystemTime;

        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let pair =
            std::env::temp_dir().join(format!("glidenfs-suite-{}-{stamp}", std::process::id()));
        fs::create_dir(&pair)?;
        let left = pair.join("linux");
        let right = pair.join("second");
        let listing = "INFO   :test.env:Called do_readdir()\nINFO   :test.env:do_readdir() = []\n";
        for (dir, port) in [(&left, 25511), (&right, 25512)] {
            fs::create_dir(dir)?;
            fs::write(dir.join("revision"), format!("{PIN}\n"))?;
            fs::write(
                dir.join("argv"),
                format!(
                    "127.0.0.1:{port}/v000/suite-0011223344556677 {FLAGS} {}\n",
                    cases(CASES)
                ),
            )?;
            fs::write(dir.join("role"), "linux\n")?;
            fs::write(dir.join("fixture.sha256"), format!("{:064x}\n", 1))?;
            fs::write(dir.join("pynfs.log"), LINUX)?;
            fs::write(
                dir.join("stderr"),
                format!("INFO   :test.env:Created client to 127.0.0.1, {port}\n{listing}{listing}"),
            )?;
            fs::write(dir.join("status"), "0\n")?;
        }

        compare(&left, &right, CASES)?;
        assert!(compare(&left, &left, CASES).is_err());
        fs::write(right.join("role"), "candidate\n")?;
        fs::write(right.join("residue"), "")?;
        assert!(compare(&left, &right, CASES).is_err());
        fs::write(right.join("fixture.sha256"), format!("{:064x}\n", 2))?;
        compare(&left, &right, CASES)?;
        assert!(compare(&right, &left, CASES).is_err());
        let argv = fs::read_to_string(right.join("argv"))?;
        for (field, value) in [
            ("pynfs.log", GRACE),
            ("residue", "leftover"),
            ("status", "124\n"),
            ("revision", "wrong\n"),
            ("argv", &argv.replace("minorversion=1", "minorversion=2")),
            ("argv", &argv.replace("0011", "2211")),
            ("argv", &argv.replace("25512", "25513")),
            ("stderr", ""),
        ] {
            let path = right.join(field);
            let original = fs::read(&path)?;
            fs::write(&path, value)?;
            assert!(
                compare(&left, &right, CASES).is_err(),
                "accepted bad {field}"
            );
            fs::write(&path, original)?;
        }
        fs::remove_file(left.join("pynfs.log"))?;
        assert!(compare(&left, &right, CASES).is_err());
        fs::remove_dir_all(pair)?;
        Ok(())
    }
}
