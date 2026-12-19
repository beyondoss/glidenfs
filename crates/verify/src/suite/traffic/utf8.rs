//! Exact --showtraffic spellings of get_invalid_utf8strings() in the
//! pinned server41tests/environment.py. The last ten end in a space.
//! EF BF BE is the noncharacter U+FFFE. Keep the upstream expectation
//! separate from the specification verdict and the raw-byte driver.
use super::{messages, operation_results};

const VECTORS: [&str; 24] = [
    r"\xc0\xc1",
    r"\xe0\x8a",
    r"\xc0\xaf",
    r"\xfc\x80\x80\x80\x80\xaf",
    r"\xfc\x80\x80\x80\x80\x80",
    r"\xed\xa0\x80",
    r"\xed\xbf\xbf",
    r"\xef\xbf\xbe",
    r"\xe3\xc0\xc0",
    r"\xc0\x90",
    r"\x80",
    r"\xbf",
    r"\xfe",
    r"\xff",
    r"\xc0 ",
    r"\xdf ",
    r"\xe0 ",
    r"\xef ",
    r"\xf0 ",
    r"\xf7 ",
    r"\xf8 ",
    r"\xfb ",
    r"\xfc ",
    r"\xfd ",
];
const TAG: &str = "environment.py:rename_obj";
const INVAL: &str = "NFS4ERR_INVAL";
const PUTFH: &str = "nfs_argop4(argop=OP_PUTFH, opputfh=PUTFH4args(object=";
const RENAME: &str = "nfs_argop4(argop=OP_RENAME, oprename=RENAME4args(oldname=";

#[derive(Default)]
struct Series<'a> {
    seen: usize,
    wrong: usize,
    name: Option<&'a str>,
}
impl<'a> Series<'a> {
    fn record(&mut self, value: &str, ok: bool) -> Result<(), String> {
        if VECTORS.get(self.seen).copied() != Some(value) {
            return Err(format!(
                "unexpected UTF-8 vector {value} at index {}",
                self.seen
            ));
        }
        self.seen += 1;
        self.wrong += usize::from(!ok);
        Ok(())
    }
    fn rename(&mut self, name: &'a str, vector: &str, ok: bool) -> Result<(), String> {
        if !name.split_once('_').is_some_and(|(_, stamp)| {
            !stamp.is_empty() && stamp.bytes().all(|c| c.is_ascii_digit())
        }) || self
            .name
            .replace(name)
            .is_some_and(|previous| previous != name)
        {
            return Err("inconsistent UTF-8 rename fixture name".into());
        }
        self.record(vector, ok)
    }
}

pub(in crate::suite) fn check(stderr: &str) -> Result<(), String> {
    let mut tags = Series::default();
    let mut old = Series::default();
    let mut new = Series::default();
    let mut events = messages(stderr).filter(|m| m.starts_with("compound "));
    while let Some(args) = events.next() {
        let result = events.next().ok_or("incomplete UTF-8 request")?;
        let (tag, ops) = args
            .strip_prefix("compound args = COMPOUND4args(tag=b'")
            .and_then(|rest| rest.split_once("', minorversion=1, argarray=["))
            .ok_or("invalid UTF-8 profile request")?;
        let (status, replies) = result
            .strip_prefix("compound result = COMPOUND4res(status=")
            .and_then(|r| r.split_once(", tag="))
            .ok_or("missing UTF-8 profile result")?;
        if ops == "])" {
            tags.record(
                tag,
                status == INVAL && replies == format!("b'{tag}', resarray=[])"),
            )?;
            continue;
        }
        if tag != TAG {
            if ops.contains("argop=OP_RENAME") || tag.starts_with(r"\x") {
                return Err("misidentified UTF-8 profile request".into());
            }
            continue;
        }
        let (seq, handles) = ops
            .strip_prefix("nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=")
            .and_then(|ops| ops.split_once(")), "))
            .ok_or("missing UTF-8 SEQUENCE")?;
        let (session, serial) = seq
            .split_once(", sa_sequenceid=")
            .ok_or("missing sequence ID")?;
        let (serial, _) = serial.split_once(", sa_slotid=0, ").ok_or("missing slot")?;
        let (parent, rename) = handles
            .strip_prefix(PUTFH)
            .and_then(|s| s.split_once(")), nfs_argop4(argop=OP_SAVEFH), "))
            .ok_or("missing source directory")?;
        let (oldname, newname) = rename
            .strip_prefix(&format!("{PUTFH}{parent})), {RENAME}b'"))
            .and_then(|s| s.strip_suffix("'))])"))
            .and_then(|s| s.split_once("', newname=b'"))
            .ok_or("expected same-directory RENAME")?;
        operation_results(args, result, TAG, status, None)?;
        let ok = status == INVAL && replies.starts_with(&format!("b'{TAG}', resarray=[nfs_resop4(resop=OP_SEQUENCE, opsequence=SEQUENCE4res(sr_status=NFS4_OK, sr_resok4=SEQUENCE4resok(sr_sessionid={session}, sr_sequenceid={serial}, sr_slotid=0, "))
            && replies.ends_with("nfs_resop4(resop=OP_RENAME, oprename=RENAME4res(status=NFS4ERR_INVAL))])");
        if newname.starts_with("RNM8_") {
            old.rename(newname, oldname, ok)?;
        } else if oldname.starts_with("RNM9_") {
            new.rename(oldname, newname, ok)?;
        } else {
            return Err("unexpected UTF-8 rename pair".into());
        }
    }
    let mut failures = Vec::new();
    for (case, series) in [("COMP3", tags), ("RNM8", old), ("RNM9", new)] {
        if series.seen != VECTORS.len() || series.wrong != 0 {
            failures.push(format!(
                "{case} {}/{} observed, {} wrong replies",
                series.seen,
                VECTORS.len(),
                series.wrong
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn traffic() -> String {
        let mut output = String::new();
        for (i, value) in VECTORS.iter().enumerate() {
            let prefix = "INFO   :nfs.client.cb:compound";
            output.push_str(&format!(
                "{prefix} args = COMPOUND4args(tag=b'{value}', minorversion=1, argarray=[])\n\
                 {prefix} result = COMPOUND4res(status=NFS4ERR_INVAL, tag=b'{value}', resarray=[])\n"
            ));
            for (a, b) in [(*value, "RNM8_100"), ("RNM9_100", *value)] {
                output.push_str(&format!(
                    "{prefix} args = COMPOUND4args(tag=b'{TAG}', minorversion=1, argarray=[\
                     nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b's', sa_sequenceid={i}, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), \
                     {PUTFH}b'h')), nfs_argop4(argop=OP_SAVEFH), {PUTFH}b'h')), {RENAME}b'{a}', newname=b'{b}'))])\n\
                     {prefix} result = COMPOUND4res(status=NFS4ERR_INVAL, tag=b'{TAG}', resarray=[\
                     nfs_resop4(resop=OP_SEQUENCE, opsequence=SEQUENCE4res(sr_status=NFS4_OK, sr_resok4=SEQUENCE4resok(sr_sessionid=b's', sr_sequenceid={i}, sr_slotid=0, sr_highest_slotid=7, sr_target_highest_slotid=7, sr_status_flags=0))), \
                     nfs_resop4(resop=OP_PUTFH, opputfh=PUTFH4res(status=NFS4_OK)), \
                     nfs_resop4(resop=OP_SAVEFH, opsavefh=SAVEFH4res(status=NFS4_OK)), \
                     nfs_resop4(resop=OP_PUTFH, opputfh=PUTFH4res(status=NFS4_OK)), \
                     nfs_resop4(resop=OP_RENAME, oprename=RENAME4res(status=NFS4ERR_INVAL))])\n"
                ));
            }
        }
        output
    }

    #[test]
    fn requires_complete_pinned_vectors_on_both_sides_of_rename() -> Result<(), String> {
        let trace = traffic();
        check(&trace)?;
        for (source, replacement) in [
            (r"\xe0\x8a", r"\xc0\xc1"),
            (r"oldname=b'\xff'", r"oldname=b'\xfe'"),
            (r"newname=b'\xef\xbf\xbe'", r"newname=b'\xff'"),
            (r"\xfd ", r"\xfd"),
            ("resarray=[])", "resarray=[extra])"),
            ("NFS4ERR_INVAL", "NFS4_OK"),
            (
                "RENAME4res(status=NFS4ERR_INVAL",
                "RENAME4res(status=NFS4ERR_NOENT",
            ),
            (
                "SAVEFH4res(status=NFS4_OK",
                "SAVEFH4res(status=NFS4ERR_INVAL",
            ),
            ("sr_sequenceid=1,", "sr_sequenceid=2,"),
            ("sr_sessionid=b's'", "sr_sessionid=b't'"),
            ("object=b'h'", "object=b'i'"),
            ("RNM9_100", "RNM9_101"),
            ("minorversion=1", "minorversion=2"),
        ] {
            let changed = trace.replacen(source, replacement, 1);
            assert_ne!(trace, changed);
            assert!(check(&changed).is_err(), "accepted alteration of {source}");
        }
        assert!(check(&trace.lines().take(6).collect::<Vec<_>>().join("\n")).is_err());
        assert!(check(&trace.repeat(2)).is_err());
        assert!(check(&trace.lines().take(143).collect::<Vec<_>>().join("\n")).is_err());
        Ok(())
    }
}
