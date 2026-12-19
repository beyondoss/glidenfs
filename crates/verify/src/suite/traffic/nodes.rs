//! Both pinned cases stop at CREATE. Even testValidChar sends NF4BLK.
use super::{call, field, messages};

const BLOCK: &str = "nfs_argop4(argop=OP_CREATE, opcreate=CREATE4args(objtype=createtype4(\
                    type=NF4BLK, devdata=specdata4(specdata1=1, specdata2=2)), objname=b'foo', \
                    createattrs={33: 493}))])";

// §15.2 permits both errors. Pin each role's observed outcome separately.
pub(crate) fn check(stderr: &str, scratch: &str, linux: bool) -> Result<&'static str, String> {
    let expected = if linux {
        "NFS4ERR_PERM"
    } else {
        "NFS4ERR_BADTYPE"
    };
    let requests = || messages(stderr).filter(|line| line.starts_with("compound args = "));
    if requests()
        .filter(|line| line.contains("type=NF4BLK"))
        .count()
        != 2
        || requests().any(|line| line.contains("argop=OP_RENAME,") || line.contains("type=NF4CHR"))
    {
        return Err("expected two block CREATE requests and no RENAME".into());
    }
    let mut sessions = std::collections::BTreeSet::new();
    for (case, name) in [("RNM1b", "Block"), ("RNM1c", "Char")] {
        let tag = format!("st_rename.py:testValid{name}");
        let (exchange, identity) = call(stderr, &tag, "OP_EXCHANGE_ID,", "NFS4_OK")?;
        let owner = field(exchange, "co_ownerid=b'", "'")?;
        let client = field(identity, "eir_clientid=", ", ")?;
        let (setup, created) = call(stderr, &tag, "OP_CREATE_SESSION,", "NFS4_OK")?;
        let session = field(created, "csr_sessionid=", ", csr_sequence=")?;
        let marker = format!("sa_sessionid={session}, sa_sequenceid=5, sa_slotid=0, ");
        let (create, reply) = call(stderr, "environment.py:create_obj", &marker, expected)?;
        let path = ["v000", &format!("suite-{scratch}"), "tmp", owner, "dir1"]
            .map(|part| {
                format!("nfs_argop4(argop=OP_LOOKUP, oplookup=LOOKUP4args(objname=b'{part}')), ")
            })
            .concat();
        if owner
            .strip_prefix(&format!("{case}_"))
            .is_none_or(|stamp| stamp.parse::<u64>().is_err())
            || !identity.contains(", eir_sequenceid=1, ")
            || !setup.contains(&format!("csa_clientid={client}, csa_sequence=1, "))
            || !created.contains(", csr_sequence=1, ")
            || !sessions.insert(session)
            || !stderr
                .split_once(identity)
                .and_then(|(_, after)| after.split_once(created))
                .is_some_and(|(_, after)| after.contains(create))
            || !create.ends_with(&format!("nfs_argop4(argop=OP_PUTROOTFH), {path}{BLOCK}"))
            || !reply.contains(&format!(
                "sr_sessionid={session}, sr_sequenceid=5, sr_slotid=0, "
            ))
            || !reply.ends_with(&format!(
                "nfs_resop4(resop=OP_CREATE, opcreate=CREATE4res(status={expected}))])"
            ))
        {
            return Err(format!(
                "wrong session, CREATE path, block number or result for {case}"
            ));
        }
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(name: &str, code: &str, client: u64) -> String {
        let tag = format!("st_rename.py:testValid{name}");
        let args = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'";
        let reply = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=";
        let request = "minorversion=1, argarray=[nfs_argop4(argop=OP_";
        let result = "resarray=[nfs_resop4(resop=OP_";
        let lookups = ["v000", "suite-abc", "tmp", &format!("{code}_123"), "dir1"]
            .map(|name| {
                format!("nfs_argop4(argop=OP_LOOKUP, oplookup=LOOKUP4args(objname=b'{name}')), ")
            })
            .concat();
        let ok = "nfs_resop4(resop=OP_LOOKUP, status=NFS4_OK), ".repeat(5);
        format!(
            "{args}{tag}', {request}EXCHANGE_ID, co_ownerid=b'{code}_123')])\n\
             {reply}NFS4_OK, tag=b'{tag}', {result}EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid={client}, eir_sequenceid=1, eir_flags=0)])\n\
             {args}{tag}', {request}CREATE_SESSION, csa_clientid={client}, csa_sequence=1, csa_flags=2)])\n\
             {reply}NFS4_OK, tag=b'{tag}', {result}CREATE_SESSION, csr_status=NFS4_OK, csr_sessionid=b's{client}', csr_sequence=1, csr_flags=0)])\n\
             {args}environment.py:create_obj', {request}SEQUENCE, opsequence=SEQUENCE4args(sa_sessionid=b's{client}', sa_sequenceid=5, sa_slotid=0, sa_highest_slotid=0, sa_cachethis=False)), nfs_argop4(argop=OP_PUTROOTFH), {lookups}{BLOCK}\n\
             {reply}NFS4ERR_PERM, tag=b'environment.py:create_obj', {result}SEQUENCE, sr_status=NFS4_OK, sr_sessionid=b's{client}', sr_sequenceid=5, sr_slotid=0, ...), nfs_resop4(resop=OP_PUTROOTFH, status=NFS4_OK), {ok}nfs_resop4(resop=OP_CREATE, opcreate=CREATE4res(status=NFS4ERR_PERM))])\n"
        )
    }

    #[test]
    fn both_attempts_are_block_nodes_and_stop_at_create() -> Result<(), String> {
        let b = trace("Block", "RNM1b", 7);
        let c = trace("Char", "RNM1c", 8);
        let pair = format!("{b}{c}");
        let candidate = pair.replace("NFS4ERR_PERM", "NFS4ERR_BADTYPE");
        assert_eq!(check(&pair, "abc", true)?, "NFS4ERR_PERM");
        assert_eq!(check(&candidate, "abc", false)?, "NFS4ERR_BADTYPE");
        check(&format!("{c}{b}"), "abc", true)?;
        assert!(check(&pair, "xyz", true).is_err());
        assert!(check(&pair, "abc", false).is_err());
        assert!(check(&candidate, "abc", true).is_err());
        for invalid in [
            b.clone(),
            format!("{b}{pair}"),
            format!("{b}{}", c.replace("NF4BLK", "NF4CHR")),
            pair.replace("specdata2=2", "specdata2=3"),
            pair.replace("sr_sessionid=b's7'", "sr_sessionid=b's8'"),
            pair.replace("eir_sequenceid=1", "eir_sequenceid=7"),
            pair.replace("csa_clientid=8", "csa_clientid=9"),
            pair.replace("sa_sequenceid=5", "sa_sequenceid=6"),
            pair.replace("dir1", "dir2"),
            pair.replace("foo", "bar"),
            pair.replace("RNM1c_123", "RNM1b_123"),
            pair.replace("NFS4ERR_PERM", "NFS4_OK"),
            pair.replace(
                "CREATE4res(status=NFS4ERR_PERM",
                "CREATE4res(status=NFS4_OK",
            ),
            pair.replacen("LOOKUP, status=NFS4_OK", "LOOKUP, status=NFS4ERR_PERM", 1),
            format!(
                "{pair}INFO   :nfs.client.cb:compound args = nfs_argop4(argop=OP_RENAME, ...)\n"
            ),
        ] {
            assert!(check(&invalid, "abc", true).is_err());
        }
        Ok(())
    }
}
