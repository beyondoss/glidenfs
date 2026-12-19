//! CSESS16 and CSESS16a offer a fixed, nonexistent RPCSEC_GSS fore handle.
use super::{call, field, observe};

const NONE: &str = "callback_sec_parms4(cb_secflavor=0)";
const SYS: &str = "callback_sec_parms4(cb_secflavor=1, cbsp_sys_cred=authsys_parms(stamp=5, machinename=b'Random machine name', uid=7, gid=11, gids=";
const GSS: &str = "callback_sec_parms4(cb_secflavor=6, cbsp_gss_handles=gss_cb_handles4(gcbp_service=RPC_GSS_SVC_PRIVACY, gcbp_handle_from_server=b'Handle from server', gcbp_handle_from_client=b'Client handle'))";

fn offer<'a>(
    stderr: &'a str,
    code: &str,
    name: &str,
    parms: &str,
) -> Result<(u64, &'a str), String> {
    let tag = format!("st_create_session.py:{name}");
    let (exchange, identity) = call(stderr, &tag, "OP_EXCHANGE_ID,", "NFS4_OK")?;
    let client = field(identity, "eir_clientid=", ", ")?
        .parse::<u64>()
        .map_err(|_| format!("invalid EXCHANGE_ID client for {code}"))?;
    let (request, reply, status) = observe(stderr, &tag, "OP_CREATE_SESSION,")?;
    let start = format!(
        "argarray=[nfs_argop4(argop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4args(\
         csa_clientid={client}, csa_sequence=1, csa_flags=2, "
    );
    let end = format!(", csa_cb_program=1073741824, csa_sec_parms=[{NONE}, {parms}]))])");
    let noent = "resarray=[nfs_resop4(resop=OP_CREATE_SESSION, \
                 opcreate_session=CREATE_SESSION4res(csr_status=NFS4ERR_NOENT))])";
    if !exchange.contains(&format!("co_ownerid=b'{code}_"))
        || !identity.contains(", eir_sequenceid=1, ")
        || !stderr
            .split_once(identity)
            .is_some_and(|(_, after)| after.contains(request))
        || !request.contains(&start)
        || !request.ends_with(&end)
        || (status == "NFS4ERR_NOENT" && !reply.ends_with(noent))
    {
        return Err(format!("wrong client, callback offer or result for {code}"));
    }
    Ok((client, status))
}

// RFC 8881 §18.36.3 requires NOENT even when another flavor is offered.
// Report both outcomes before evaluating the unmodified driver's OK verdict.
pub(crate) fn check(stderr: &str) -> Result<(), String> {
    let (client, first) = offer(
        stderr,
        "CSESS16",
        "testCbSecParms",
        &format!("{SYS}[13, 17, 19, 23, 29])), {GSS}"),
    )?;
    let (other, second) = offer(
        stderr,
        "CSESS16a",
        "testCbSecParmsDec",
        &format!("{GSS}, {SYS}[]))"),
    )?;
    if client == other {
        return Err("mixed callback offers reused a client ID".into());
    }
    if first != "NFS4ERR_NOENT" || second != "NFS4ERR_NOENT" {
        return Err(format!(
            "RFC 8881 §18.36.3 requires NFS4ERR_NOENT for both missing handles, observed CSESS16={first} CSESS16a={second}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(code: &str, name: &str, client: u64, parms: &str) -> String {
        let tag = format!("b'st_create_session.py:{name}'");
        let args = format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag={tag}, minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let reply = "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=";
        format!(
            "{args}EXCHANGE_ID, co_ownerid=b'{code}_123')])\n\
             {reply}NFS4_OK, tag={tag}, resarray=[nfs_resop4(resop=OP_EXCHANGE_ID, eir_status=NFS4_OK, eir_clientid={client}, eir_sequenceid=1, eir_flags=65536)])\n\
             {args}CREATE_SESSION, opcreate_session=CREATE_SESSION4args(csa_clientid={client}, csa_sequence=1, csa_flags=2, ..., csa_cb_program=1073741824, csa_sec_parms=[{parms}]))])\n\
             {reply}NFS4ERR_NOENT, tag={tag}, resarray=[nfs_resop4(resop=OP_CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4ERR_NOENT))])\n"
        )
    }

    #[test]
    fn mixed_offers_require_both_missing_context_replies() -> Result<(), String> {
        let a = trace(
            "CSESS16",
            "testCbSecParms",
            7,
            &format!("{NONE}, {SYS}[13, 17, 19, 23, 29])), {GSS}"),
        );
        let b = trace(
            "CSESS16a",
            "testCbSecParmsDec",
            9,
            &format!("{NONE}, {GSS}, {SYS}[]))"),
        );
        let both = format!("{a}{b}");
        check(&both)?;
        check(&format!("{b}{a}"))?;
        for bad in [
            a.clone(),
            format!("{a}{both}"),
            both.replacen("eir_clientid=7", "eir_clientid=9", 1),
            both.replace("csa_sequence=1", "csa_sequence=2"),
            both.replace("13, 17, 19, 23, 29", ""),
            both.replace("gids=[]", "gids=[13]"),
            both.replace("Handle from server", "different"),
            both.replace("cb_secflavor=0", "cb_secflavor=1"),
            both.replace("RPC_GSS_SVC_PRIVACY", "RPC_GSS_SVC_NONE"),
            both.replace("csr_status=NFS4ERR_NOENT", "csr_status=NFS4_OK"),
            both.replacen("NFS4ERR_NOENT", "NFS4_OK", 1),
            both.replace("NFS4ERR_NOENT", "NFS4ERR_BADXDR"),
            format!("{a}{}", b.replace("NFS4ERR_NOENT", "NFS4_OK")),
        ] {
            assert!(check(&bad).is_err());
        }
        Ok(())
    }
}
