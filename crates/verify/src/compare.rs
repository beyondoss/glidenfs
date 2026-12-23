//! Compare observations after independently validating each complete conversation.

use crate::wire::{self, Report};
use std::fmt::Write;
use std::fs;
use std::io::Cursor;
use std::ops::Range;
use std::path::Path;

pub(crate) struct Evidence {
    pub report: Report,
    bytes: Vec<u8>,
    replies: Vec<Range<usize>>,
}

// Index the unframed RPCs for byte diagnostics and offline controls.
fn ranges(bytes: &[u8], pairs: usize) -> Result<Vec<Range<usize>>, String> {
    let mut frames = Vec::new();
    let mut pos: usize = 0;
    for _ in 0..pairs * 2 {
        let header = bytes.get(pos..pos + 4).ok_or("missing capture header")?;
        let len = u32::from_be_bytes(header.try_into().map_err(|_| "short header")?);
        pos += 4;
        let end = pos.checked_add(len as usize).ok_or("capture overflow")?;
        if len == 0 || end > bytes.len() {
            return Err("short capture body".into());
        }
        frames.push(pos..end);
        pos = end;
    }
    if pos != bytes.len() {
        return Err("extra RPCs in trace".into());
    }
    Ok(frames)
}

pub(crate) fn read(path: &Path, iterations: u32) -> Result<Evidence, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
        return Err("expected a regular trace file up to 64 MiB".into());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let report = wire::replay(&mut Cursor::new(&bytes), iterations)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if report.pairs != 7 + 20 * iterations as usize
        || report.replays != 5 * iterations as usize
        || report.events.len() != report.pairs
        || report.differences.is_empty()
        || report.data.len() != 1 << 20
    {
        return Err("unexpected coverage or missing observations".into());
    }
    let replies = ranges(&bytes, report.pairs)?
        .into_iter()
        .skip(1)
        .step_by(2)
        .collect();
    Ok(Evidence {
        report,
        bytes,
        replies,
    })
}

/// OPEN4_RESULT_MAY_NOTIFY_LOCK (RFC 8881 §18.16.3), a hint to the client.
const MAY_NOTIFY_LOCK: u32 = 0x20;

/// GlideNFS has no CB_NOTIFY_LOCK sender (RFC 8881 §20.11 makes the callback
/// optional), so no OPEN it answers may promise one. Flip this only with a sender.
const CB_NOTIFY_LOCK_SENDER: bool = false;

/// How one `pair.N.open.flags=` observation compares with the reference.
#[derive(Debug, PartialEq)]
enum OpenFlags {
    /// Equal, or not an OPEN flags line: the ordinary comparison decides.
    Ordinary,
    /// Only difference: the reference sets MAY_NOTIFY_LOCK and the candidate
    /// leaves it clear. §18.16.3 calls the flag a hint and §20.11 makes
    /// CB_NOTIFY_LOCK optional, so the absent feature is correct, not a deviation.
    OptionalFeatureAbsent,
    /// The candidate sets MAY_NOTIFY_LOCK with no sender behind it.
    PromisesWithoutSender,
}

fn open_flags_line(line: Option<&String>) -> Option<(&str, u32)> {
    let (key, value) = line?.split_once('=')?;
    key.ends_with(".open.flags").then_some(())?;
    let hex = value.strip_prefix("0x")?;
    Some((key, u32::from_str_radix(hex, 16).ok()?))
}

fn open_flags(left: Option<&String>, right: Option<&String>) -> OpenFlags {
    let flags = open_flags_line;
    let Some((candidate_key, candidate)) = flags(right) else {
        return OpenFlags::Ordinary;
    };
    if candidate & MAY_NOTIFY_LOCK != 0 && !CB_NOTIFY_LOCK_SENDER {
        return OpenFlags::PromisesWithoutSender;
    }
    match flags(left) {
        Some((key, reference))
            if key == candidate_key
                && reference & MAY_NOTIFY_LOCK != 0
                && reference & !MAY_NOTIFY_LOCK == candidate =>
        {
            OpenFlags::OptionalFeatureAbsent
        }
        _ => OpenFlags::Ordinary,
    }
}

/// The channel sizes the baseline client's `ca_maxrequestsize` and
/// `ca_maxresponsesize` offer of 1 MiB gets (RFC 8881 §18.36.3). GlideNFS grants
/// up to 1 MiB + 4 KiB, so exactly the offer; the reference stops at its own limit.
const GRANTS: [(&str, u32, u32); 2] = [
    (".fore.max_request", 69_632, 1 << 20),
    (".fore.max_response", 69_632, 1 << 20),
];

/// Whether the candidate's run shows exactly the two grants, when `line` is one.
fn grant(left: Option<&String>, right: Option<&String>) -> Option<bool> {
    let (key, _) = left.or(right)?.split_once('=')?;
    let (_, reference, candidate) = GRANTS.iter().find(|(name, ..)| key.ends_with(name))?;
    Some(
        left.is_some_and(|s| *s == format!("{key}={reference}"))
            && right.is_some_and(|s| *s == format!("{key}={candidate}")),
    )
}

fn compare_lines(
    what: &str,
    a: &[String],
    b: &[String],
    out: &mut String,
    events: &[String],
) -> usize {
    let mut diff = 0;
    let mut callback_differences = 0;
    let local = what == "field"
        && a.first()
            .is_some_and(|s| s == "pair.1.exchange.flags=0x20001")
        && b.first()
            .is_some_and(|s| s == "pair.1.exchange.flags=0x10000");
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i);
        let right = b.get(i);
        // The Linux reference supports referrals and the pNFS MDS role.
        // Our non-pNFS server must not advertise these to mimic its bytes.
        if what == "field"
            && i == 0
            && left.is_some_and(|s| s == "pair.1.exchange.flags=0x20001")
            && right.is_some_and(|s| s == "pair.1.exchange.flags=0x10000")
        {
            let _ = writeln!(
                out,
                "EXCHANGE_ID capabilities differ: Linux MDS+referrals 0x20001, candidate non-pNFS 0x10000 (RFC 8881 §18.35.3)"
            );
            continue;
        }
        // In this profile the candidate never has a callback connection.
        // Linux clears CB_PATH_DOWN on a cached reply. §18.46.3 requires
        // the bit to stay set until a path is available. Keep the raw bytes.
        if local
            && let Some(key) = left.and_then(|s| s.strip_suffix(".sequence.flags=0x0"))
            && let Some(index) = key
                .strip_prefix("pair.")
                .and_then(|s| s.parse::<usize>().ok())
                .and_then(|n| n.checked_sub(1))
            && events.get(index).is_some_and(|e| e.starts_with("REPLAY "))
        {
            if right.is_some_and(|s| s == &format!("{key}.sequence.flags=0x1")) {
                callback_differences += 1;
                continue;
            }
            if left == right {
                diff += 1;
                let _ = writeln!(out, "{key} lost CB_PATH_DOWN on replay");
                continue;
            }
        }
        if local && let Some(exact) = grant(left, right) {
            let line = format!(
                "linux={} other={}",
                left.map_or("<missing>", String::as_str),
                right.map_or("<missing>", String::as_str)
            );
            if exact {
                let _ = writeln!(
                    out,
                    "fore channel grant differs: {line} (RFC 8881 §18.36.3)"
                );
            } else {
                diff += 1;
                let _ = writeln!(out, "{what}[{i}] wrong fore channel grant: {line}");
            }
            continue;
        }
        // Only the candidate run lacks the sender. The Linux repeat control
        // legitimately sets MAY_NOTIFY_LOCK on both sides, so it compares ordinarily.
        let flags = if local {
            open_flags(left, right)
        } else {
            OpenFlags::Ordinary
        };
        match flags {
            OpenFlags::OptionalFeatureAbsent => {
                let _ = writeln!(
                    out,
                    "OPEN MAY_NOTIFY_LOCK absent: Linux sets it, candidate has no CB_NOTIFY_LOCK sender (RFC 8881 §18.16.3 hint, §20.11 optional callback)"
                );
                continue;
            }
            OpenFlags::PromisesWithoutSender => {
                diff += 1;
                let _ = writeln!(
                    out,
                    "{what}[{i}] candidate sets MAY_NOTIFY_LOCK with no CB_NOTIFY_LOCK sender (RFC 8881 §18.16.3)"
                );
                continue;
            }
            OpenFlags::Ordinary => {}
        }
        if left != right {
            diff += 1;
            let _ = writeln!(
                out,
                "{what}[{i}] linux={} other={}",
                left.map_or("<missing>", String::as_str),
                right.map_or("<missing>", String::as_str)
            );
        }
    }
    if callback_differences > 0 {
        let _ = writeln!(
            out,
            "CB_PATH_DOWN on {callback_differences} replay replies differs: Linux 0x0, unbound candidate 0x1 (RFC 8881 §18.46.3)"
        );
    }
    diff
}

pub(crate) fn check_local_capabilities(fields: &[String]) -> Result<(), String> {
    if fields
        .first()
        .is_none_or(|s| s != "pair.1.exchange.flags=0x10000")
    {
        return Err("expected a non-pNFS candidate without referrals".into());
    }
    if fields
        .iter()
        .filter_map(|s| s.split_once(".sequence.flags="))
        .any(|(_, value)| value != "0x1")
    {
        return Err("unbound candidate must report CB_PATH_DOWN on every reply".into());
    }
    Ok(())
}

pub(crate) fn judge(a: &Evidence, b: &Evidence, log: &mut String) -> Result<usize, String> {
    if a.bytes == b.bytes || a.report.nonce == b.report.nonce {
        return Err("need distinct captures from fresh client owners".into());
    }
    let mut identical = 0;
    let mut first = None;
    for (i, (x, y)) in a.replies.iter().zip(&b.replies).enumerate() {
        let left = a.bytes.get(x.clone()).ok_or("invalid reference range")?;
        let right = b.bytes.get(y.clone()).ok_or("invalid candidate range")?;
        if left == right {
            identical += 1;
        } else if first.is_none() {
            let offset = left
                .iter()
                .zip(right)
                .position(|(l, r)| l != r)
                .unwrap_or(left.len().min(right.len()));
            first = Some((i + 1, offset));
        }
    }
    let _ = writeln!(
        log,
        "validated {}/{} pairs, {}/{} replay checks, {identical}/{} byte-identical RPC replies",
        a.report.pairs, b.report.pairs, a.report.replays, b.report.replays, a.report.pairs
    );
    if let Some((pair, offset)) = first {
        let _ = writeln!(
            log,
            "first raw difference at reply {pair}, byte {offset} (zero-based offset)"
        );
    }
    let actions = compare_lines("event", &a.report.events, &b.report.events, log, &[]);
    let fields = compare_lines(
        "field",
        &a.report.differences,
        &b.report.differences,
        log,
        &a.report.events,
    );
    if a.report.data != b.report.data || actions != 0 || fields != 0 {
        return Err(format!(
            "profile mismatch: {actions} events, {fields} fields, data_equal={}",
            a.report.data == b.report.data
        ));
    }
    Ok(identical)
}

pub(crate) fn files(a: &Path, b: &Path, iterations: u32, exact: bool) -> Result<(), String> {
    let left = read(a, iterations)?;
    let right = read(b, iterations)?;
    let mut log = String::new();
    let result = judge(&left, &right, &mut log);
    print!("{log}");
    let identical = result?;
    if exact && identical != left.report.pairs {
        return Err(format!(
            "{} RPC replies differ byte-for-byte",
            left.report.pairs - identical
        ));
    }
    println!("MATCH recorded wire profile only. No live server or backing files verified.");
    Ok(())
}
// Offline only. Alter each grant in an accepted candidate capture to the
// reference's size: it then equals Linux and must still be refused.
pub(crate) fn grant_controls(
    reference: &Evidence,
    candidate: &Evidence,
    iterations: u32,
) -> Result<(), String> {
    let reply = candidate.replies.get(1).ok_or("missing CREATE_SESSION")?;
    let offered = (1_u32 << 20).to_be_bytes();
    let sizes: Vec<usize> = candidate
        .bytes
        .get(reply.clone())
        .ok_or("invalid CREATE_SESSION range")?
        // XDR words are aligned; the back channel's two 4096s overlap this pattern.
        .chunks_exact(4)
        .enumerate()
        .filter_map(|(word, bytes)| (bytes == offered).then_some(reply.start + 4 * word))
        .collect();
    if sizes.len() != GRANTS.len() {
        return Err("control expects two granted sizes".into());
    }
    for at in sizes {
        let mut bytes = candidate.bytes.clone();
        bytes
            .get_mut(at..at + 4)
            .ok_or("control outside trace")?
            .copy_from_slice(&69_632_u32.to_be_bytes());
        let report = wire::replay(&mut Cursor::new(&bytes), iterations)?;
        let altered = Evidence {
            report,
            bytes,
            replies: candidate.replies.clone(),
        };
        if judge(reference, &altered, &mut String::new())
            != Err("profile mismatch: 0 events, 1 fields, data_equal=true".into())
        {
            return Err("verifier accepted an altered grant".into());
        }
    }
    Ok(())
}
// Offline only. Deliberately damage a previously accepted trace.
pub(crate) fn controls(good: &Evidence, iterations: u32) -> Result<(), String> {
    let mut copy = good.bytes.clone();
    let reject = |input: &[u8], reason: &str| -> Result<(), String> {
        if wire::replay(&mut Cursor::new(input), iterations).is_ok() {
            return Err(format!("verifier accepted altered {reason}"));
        }
        Ok(())
    };
    for (pair, reason) in [
        (6, "GETATTR size"),
        (7, "failed LOOKUP"),
        (11, "COMMIT verifier"),
        (13, "cached WRITE reply"),
        (15, "READ data"),
        (21, "created file data"),
    ] {
        let range = good
            .replies
            .get(pair - 1)
            .ok_or("missing control reply")?
            .clone();
        let byte = range.last().ok_or("short control reply")?;
        *copy.get_mut(byte).ok_or("control outside trace")? ^= 1;
        reject(&copy, reason)?;
        *copy.get_mut(byte).ok_or("control outside trace")? ^= 1;
    }
    // Downgrade the original and its replay equally to catch an equality-only check.
    for pair in [12, 13] {
        let end = good.replies.get(pair - 1).ok_or("missing WRITE")?.end;
        let stable = copy
            .get_mut(end.checked_sub(9).ok_or("short WRITE")?)
            .ok_or("missing stability")?;
        if *stable != 2 {
            return Err("control expects FILE_SYNC".into());
        }
        *stable = 0;
    }
    reject(&copy, "write stability")?;
    let (_, short) = good.bytes.split_last().ok_or("empty trace")?;
    reject(short, "truncated trace")?;
    if judge(good, good, &mut String::new()).is_ok() {
        return Err("self-comparison passed".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_length_and_order() {
        let pair = [0, 0, 0, 1, 3, 0, 0, 0, 2, 4, 5];
        assert_eq!(ranges(&pair, 1), Ok(vec![4..5, 9..11]));
        for n in 0..pair.len() {
            assert!(pair.get(..n).is_some_and(|p| ranges(p, 1).is_err()));
        }
        assert!(ranges(&pair, 0).is_err());
        assert!(ranges(&[255; 8], 1).is_err());
    }
    #[test]
    fn record_only_the_expected_non_pnfs_role_difference() {
        let mut log = String::new();
        let reference = ["pair.1.exchange.flags=0x20001".to_string()];
        let candidate = ["pair.1.exchange.flags=0x10000".to_string()];
        assert_eq!(
            compare_lines("field", &reference, &candidate, &mut log, &[]),
            0
        );
        assert!(log.contains("non-pNFS"));
        for flag in ["0x0", "0x10001", "0x30000", "0x80010000"] {
            let other = [format!("pair.1.exchange.flags={flag}")];
            assert_eq!(compare_lines("field", &reference, &other, &mut log, &[]), 1);
        }
        // The candidate's fore channel grant is exactly the client's offer.
        let grants = |role: &str, size: u32| {
            [
                format!("pair.1.exchange.flags={role}"),
                format!("pair.2.fore.max_request={size}"),
                format!("pair.2.fore.max_response={size}"),
            ]
        };
        let linux = grants("0x20001", 69_632);
        let judged =
            |other: &[String]| compare_lines("field", &linux, other, &mut String::new(), &[]);
        assert_eq!(judged(&grants("0x10000", 1 << 20)), 0);
        for size in [69_632, (1 << 20) - 1, (1 << 20) + 4096] {
            assert_eq!(judged(&grants("0x10000", size)), 2, "{size}");
        }
        assert_eq!(judged(&grants("0x10000", 1 << 20)[..2]), 1);
        // The Linux repeat control is compared as it is.
        assert_eq!(judged(&linux), 0);
        assert_eq!(judged(&grants("0x20001", 1 << 20)), 2);
    }

    #[test]
    fn callback_flag_variance_only_on_a_recognized_cached_replay() {
        let mut log = String::new();
        let fields = |role, flag| {
            [
                format!("pair.1.exchange.flags={role}"),
                "pair.2.sequence.flags=0x1".into(),
                format!("pair.3.sequence.flags={flag}"),
            ]
        };
        let linux = fields("0x20001", "0x0");
        let candidate = fields("0x10000", "0x1");
        let events = ["EXCHANGE_ID".into(), "WRITE".into(), "REPLAY WRITE".into()];
        assert_eq!(
            compare_lines("field", &linux, &candidate, &mut log, &events),
            0
        );
        assert!(log.contains("CB_PATH_DOWN"));
        assert!(check_local_capabilities(&candidate).is_ok());
        assert!(check_local_capabilities(&linux).is_err());
        assert!(check_local_capabilities(&fields("0x10000", "0x0")).is_err());
        assert_eq!(compare_lines("field", &linux, &candidate, &mut log, &[]), 1);
        for flag in ["0x0", "0x200", "0x201"] {
            assert_eq!(
                compare_lines("field", &linux, &fields("0x10000", flag), &mut log, &events),
                1
            );
        }
        assert_eq!(compare_lines("field", &linux, &linux, &mut log, &events), 0);
    }

    // Kept: tests the verification harness itself, which has no server behind it.
    #[test]
    fn open_may_notify_lock_is_an_optional_feature_the_candidate_lacks() {
        let mut log = String::new();
        // The exchange line marks the right-hand run as the candidate: Linux MDS against non-pNFS.
        let side = |exchange: &str, flags: &str| {
            [
                format!("pair.1.exchange.flags={exchange}"),
                format!("pair.4.open.flags={flags}"),
            ]
        };
        let linux = |flags: &str| side("0x20001", flags);
        let candidate = |flags: &str| side("0x10000", flags);
        // Linux 0x24 against GlideNFS 0x4: only the optional hint differs.
        assert_eq!(
            compare_lines("field", &linux("0x24"), &candidate("0x4"), &mut log, &[]),
            0
        );
        assert!(log.contains("§20.11"));
        // Any other difference still fails.
        for (reference, other) in [
            ("0x24", "0x0"),
            ("0x24", "0x14"),
            ("0x4", "0x24"),
            ("0x4", "0x0"),
            ("0x24", "0x6"),
        ] {
            assert_eq!(
                compare_lines("field", &linux(reference), &candidate(other), &mut log, &[]),
                1,
                "{reference} vs {other}"
            );
        }
        // Control: the candidate setting 0x20 with no sender is red even when it equals Linux.
        assert_eq!(
            compare_lines("field", &linux("0x24"), &candidate("0x24"), &mut log, &[]),
            1
        );
        assert!(log.contains("no CB_NOTIFY_LOCK sender"));
        // The Linux repeat control sets the hint on both sides, as Linux does: no difference.
        assert_eq!(
            compare_lines("field", &linux("0x24"), &linux("0x24"), &mut log, &[]),
            0
        );
        // The exemption is for the OPEN flags line only.
        let other = |v: &str| [format!("pair.4.open.attrset={v}")];
        assert_eq!(
            compare_lines("field", &other("0x24"), &other("0x4"), &mut log, &[]),
            1
        );
    }

    #[test]
    fn missing_and_changed_fields_are_failures() {
        let mut log = String::new();
        let a = ["seq=1".into(), "size=42".into()];
        assert_eq!(compare_lines("field", &a, &a, &mut log, &[]), 0);
        assert_eq!(
            compare_lines("field", &a, &["seq=2".into()], &mut log, &[]),
            2
        );
        assert!(log.contains("<missing>"));
    }
}
