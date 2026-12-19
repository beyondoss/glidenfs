//! Pinned sources for LKPP4 with the Python 3 command-line adapter.
use super::{
    read,
    traffic::{call, field},
};
use std::path::Path;

pub(super) const HASHES: &str = "\
a85f2de4a57f5106a906eecd766a8afa8bcda322343e3c36be6a059afe65b504  testserver.py
6813288f4c62fe18100a6963c0456876b131ca6a6bb7ce918daff572180a30a5  testserver-lkpp4.py
bfa3c19cafaa67c36d2b3df01b16e31017ef593c3f540c186dc96625e71fbf01  server41tests/st_lookupp.py
";

const DIFF: &str = "--- testserver.py
+++ testserver-lkpp4.py
@@ -274 +274,2 @@
-                if path[0] != b'/':
+                path = os.fsencode(path)
+                if path[:1] != b'/':
@@ -277 +278 @@
-                if path[-1] == b'/' and attr != 'usedir':
+                if path[-1:] == b'/' and attr != 'usedir':
";
const ERROR: &str = "Usage: testserver.py SERVER:/PATH [options] flags|testcodes
       testserver.py --help
       testserver.py SHOWOPTION

testserver.py: error: Need to use absolute path for --usespecial
";

fn evidence(argv: &str) -> [(&'static str, &str); 6] {
    [
        ("original.argv", argv),
        ("original.status", "2\n"),
        ("original.log", ""),
        ("original.stderr", ERROR),
        ("cli.sha256", HASHES),
        ("cli.diff", DIFF),
    ]
}

pub(super) fn check(dir: &Path, argv: &str, stderr: &str) -> Result<(), String> {
    for (name, expected) in evidence(argv) {
        if read(dir, name)? != expected {
            return Err(format!(
                "wrong LKPP4 original rejection or CLI adapter in {name}"
            ));
        }
    }
    traversal(stderr)
}

const TAG: &str = "st_lookupp.py:testXdev";
const WALK: &str = "nfs_argop4(argop=OP_PUTROOTFH), nfs_argop4(argop=OP_GETFH), \
                    nfs_argop4(argop=OP_LOOKUP, oplookup=LOOKUP4args(objname=b'v000')), \
                    nfs_argop4(argop=OP_GETFH), nfs_argop4(argop=OP_LOOKUPP), \
                    nfs_argop4(argop=OP_GETFH)])";
const GETFH: &str = "GETFH, opgetfh=GETFH4res(status=NFS4_OK, resok4=GETFH4resok(object=";

fn traversal(stderr: &str) -> Result<(), String> {
    let (exchange, identity) = call(stderr, TAG, "OP_EXCHANGE_ID,", "NFS4_OK")?;
    let client = field(identity, "eir_clientid=", ", eir_sequenceid=1, ")?;
    let (setup, established) = call(stderr, TAG, "OP_CREATE_SESSION,", "NFS4_OK")?;
    let session = field(established, "csr_sessionid=", ", csr_sequence=1, ")?;
    let (request, result) = call(stderr, TAG, "OP_SEQUENCE,", "NFS4_OK")?;
    if !exchange.contains("co_ownerid=b'LKPP4_")
        || !setup.contains(&format!("csa_clientid={client}, csa_sequence=1, "))
        || !stderr
            .split_once(identity)
            .and_then(|(_, after)| after.split_once(established))
            .is_some_and(|(_, after)| after.contains(request))
        || !result.contains(&format!(
            "sr_sessionid={session}, sr_sequenceid=1, sr_slotid=0, "
        ))
    {
        return Err("wrong client or session for LKPP4".into());
    }
    let expected = format!(
        "argarray=[nfs_argop4(argop=OP_SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid={session}, \
         sa_sequenceid=1, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), {WALK}"
    );
    if !request.ends_with(&expected) {
        return Err("wrong path traversal for LKPP4".into());
    }

    // call() has already verified all seven operation names and statuses.
    // Compare the driver's byte-string representations within this server.
    let mut handles = result
        .split("nfs_resop4(resop=OP_")
        .filter_map(|op| op.strip_prefix(GETFH));
    let mut next = || {
        handles
            .next()
            .and_then(|value| {
                value
                    .strip_suffix("))), ")
                    .or_else(|| value.strip_suffix(")))])"))
            })
            .filter(|s| {
                s.len() > 3
                    && ((s.starts_with("b'") && s.ends_with('\''))
                        || (s.starts_with("b\"") && s.ends_with('"')))
            })
            .ok_or("missing or empty LKPP4 filehandle")
    };
    let (root, volume, parent) = (next()?, next()?, next()?);
    if root == volume || parent != root || handles.next().is_some() {
        return Err("wrong parent or volume filehandle in LKPP4".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace() -> String {
        let args = format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{TAG}', minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let result = format!(
            "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'{TAG}', resarray=[nfs_resop4(resop=OP_"
        );
        format!(
            "{args}EXCHANGE_ID, co_ownerid=b'LKPP4_123')])\n\
             {result}EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid=7, eir_sequenceid=1, ...)])\n\
             {args}CREATE_SESSION, csa_clientid=7, csa_sequence=1, ...)])\n\
             {result}CREATE_SESSION, csr_status=NFS4_OK, csr_sessionid=b's', csr_sequence=1, ...)])\n\
             {args}SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b's', sa_sequenceid=1, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), {WALK}\n\
             {result}SEQUENCE, sr_status=NFS4_OK, sr_sessionid=b's', sr_sequenceid=1, sr_slotid=0, ...), \
             nfs_resop4(resop=OP_PUTROOTFH, status=NFS4_OK), nfs_resop4(resop=OP_{GETFH}b'root'))), \
             nfs_resop4(resop=OP_LOOKUP, status=NFS4_OK), nfs_resop4(resop=OP_{GETFH}b'volume'))), \
             nfs_resop4(resop=OP_LOOKUPP, status=NFS4_OK), nfs_resop4(resop=OP_{GETFH}b'root')))])\n"
        )
    }

    #[test]
    fn both_handles_and_return_path_are_required() -> Result<(), String> {
        let good = trace();
        traversal(&good)?;
        traversal(&good.replace("b'root'", r#"b"a)))b'""#))?;
        for bad in [
            good.replace("csa_clientid=7", "csa_clientid=8"),
            good.replace("sr_sessionid=b's'", "sr_sessionid=b'x'"),
            good.replace("sa_sequenceid=1", "sa_sequenceid=2"),
            good.replace("v000", "v001"),
            good.replace("OP_LOOKUPP", "OP_PUTROOTFH"),
            good.replace("LOOKUPP, status=NFS4_OK", "LOOKUPP, status=NFS4ERR_NOENT"),
            good.replacen("b'root'", "b'other'", 1),
            good.replace("b'volume'", "b'root'"),
            good.replace("b'root'", "b''"),
            good.replace("b'volume'", "missing"),
            good.replace("GETFH4resok", "GETFH4res"),
            good.repeat(2),
        ] {
            assert!(traversal(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn cli_adapter_requires_original_rejection_and_exact_sources()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::{fs, time::SystemTime};
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("glidenfs-lkpp4-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir)?;
        let argv = "--usespecial=/v000 LKPP4\n";
        let stderr = trace();
        for (name, text) in evidence(argv) {
            fs::write(dir.join(name), text)?;
        }
        check(&dir, argv, &stderr)?;
        for (name, text) in evidence(argv) {
            fs::write(dir.join(name), format!("{text}changed"))?;
            assert!(check(&dir, argv, &stderr).is_err());
            fs::write(dir.join(name), text)?;
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
