//! EID50 under the pinned AUTH_SYS fixture is solely a rejection witness.
//! Keep the upstream table failure even for a well-formed rejection.
use super::{call, field, messages, observe};

const TAG: &str = "st_exchange_id.py:testSSV";
const OFFER: &str = concat!(
    "spa_how=SP4_SSV, spa_ssv_parms=ssv_sp_parms4(ssp_ops=state_protect_ops4(",
    "spo_must_enforce=144144874889805824, spo_must_allow=16), ",
    r"ssp_hash_algs=[b'\x06\t`\x86H\x01e\x03\x04\x02\x01', b'\x06\x05+\x0e\x03\x02\x1a'], ",
    r"ssp_encr_algs=[b'giberrish_oid', b'\x06\t`\x86H\x01e\x03\x04\x01*'], ",
    "ssp_window=4, ssp_num_gss_handles=2)"
);

// The parent validates the fixture endpoint and scratch path. The pinned
// default and exact argv establish driver configuration, not RPC header bytes.
pub(in crate::suite) fn check<'a>(stderr: &'a str, argv: &str) -> Result<&'a str, String> {
    if argv.split_once(' ').map(|(_, args)| args)
        != Some("--minorversion=1 --uid=1000 --gid=1000 --showomit --showtraffic EID50\n")
    {
        return Err("expected pinned AUTH_SYS EID50 invocation".into());
    }
    let (init, _) = call(stderr, "environment.py:init", "OP_EXCHANGE_ID,", "NFS4_OK")?;
    let (request, reply, status) = observe(stderr, TAG, "OP_EXCHANGE_ID,")?;
    // The driver uses the same verifier, timestamp and implementation ID
    // for setup and EID50. Only the tag, owner prefix and offer change.
    let stamp = field(init, "co_ownerid=b'Environment.init_", "'")?;
    let expected = init
        .replacen("environment.py:init", TAG, 1)
        .replacen("co_ownerid=b'Environment.init_", "co_ownerid=b'EID50_", 1)
        .replacen("spa_how=SP4_NONE", OFFER, 1);
    if stamp.parse::<u64>().is_err()
        || !init.contains("eia_flags=0, eia_state_protect=state_protect4_a(spa_how=SP4_NONE)")
        || init.matches("nfs_argop4(").count() != 1
        || request != expected
        || !reply.ends_with(&format!("resarray=[nfs_resop4(resop=OP_EXCHANGE_ID, opexchange_id=EXCHANGE_ID4res(eir_status={status}))])"))
    {
        return Err("wrong EID50 identity, protection offer or reply".into());
    }
    // Setup and teardown each establish an unprotected client. The EID50
    // rejection must go straight to teardown, without a protected session.
    let (finish, _) = call(
        stderr,
        "environment.py:finish",
        "OP_EXCHANGE_ID,",
        "NFS4_OK",
    )?;
    let mut requests = messages(stderr).filter(|m| m.starts_with("compound args = "));
    let environment = |m: &str| {
        m.contains("tag=b'environment.py:")
            && !m.contains("argop=OP_SET_SSV,")
            && !m.contains("argop=OP_EXCHANGE_ID,")
    };
    if finish != init.replacen("environment.py:init", "environment.py:finish", 1)
        || requests.next() != Some(init)
        || requests.find(|m| !environment(m)) != Some(request)
        || requests.next() != Some(finish)
        || !requests.all(environment)
    {
        return Err("unexpected EID50 operation or missing teardown".into());
    }
    // NOTSUPP is an observed failure outside the EXCHANGE_ID error table.
    // Reporting it preserves the discrepancy. None is a successful handshake.
    match status {
        "NFS4ERR_NOTSUPP" | "NFS4ERR_ENCR_ALG_UNSUPP" | "NFS4ERR_INVAL" => Ok(status),
        _ => Err(format!("unexpected EID50 result {status}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{OFFER, TAG, check};

    const ARGV: &str = "127.0.0.1:2049/v000/suite-test --minorversion=1 --uid=1000 --gid=1000 --showomit --showtraffic EID50\n";

    fn trace(status: &str) -> String {
        let exchange = |tag: &str, owner: &str, protection: &str, result: &str| {
            format!(
                "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_EXCHANGE_ID, opexchange_id=EXCHANGE_ID4args(eia_clientowner=client_owner4(co_verifier=b'12345678', co_ownerid=b'{owner}_101'), eia_flags=0, eia_state_protect=state_protect4_a({protection}), eia_client_impl_id=[]))])\n\
                 INFO   :nfs.client.cb:compound result = COMPOUND4res(status={result}, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_EXCHANGE_ID, opexchange_id=EXCHANGE_ID4res(eir_status={result}))])\n"
            )
        };
        let init = exchange(
            "environment.py:init",
            "Environment.init",
            "spa_how=SP4_NONE",
            "NFS4_OK",
        );
        let eid = exchange(TAG, "EID50", OFFER, status);
        let finish = init.replace("environment.py:init", "environment.py:finish");
        format!("{init}{eid}{finish}")
    }

    #[test]
    fn report_rejections_only() -> Result<(), String> {
        for status in [
            "NFS4ERR_ENCR_ALG_UNSUPP",
            "NFS4ERR_NOTSUPP",
            "NFS4ERR_INVAL",
        ] {
            assert_eq!(check(&trace(status), ARGV)?, status);
        }
        for status in ["NFS4_OK", "NFS4ERR_SERVERFAULT"] {
            assert!(check(&trace(status), ARGV).is_err());
        }
        Ok(())
    }

    #[test]
    fn requires_pinned_driver_offer_identity_and_response() {
        let original = trace("NFS4ERR_NOTSUPP");
        for changed in [
            ARGV.replace("--uid=1000", "--uid=0"),
            ARGV.replace("EID50", "--security=krb5i EID50"),
        ] {
            assert!(check(&original, &changed).is_err());
        }
        for (from, to) in [
            ("EID50_101", "EID50_102"),
            ("SP4_SSV", "SP4_NONE"),
            ("144144874889805824", "0"),
            ("spo_must_allow=16", "spo_must_allow=0"),
            ("giberrish_oid", "placeholder"),
            ("ssp_window=4", "ssp_window=5"),
            ("ssp_num_gss_handles=2", "ssp_num_gss_handles=1"),
            ("eir_status=NFS4ERR_NOTSUPP", "eir_status=NFS4_OK"),
            ("environment.py:finish", "st_exchange_id.py:testSSV"),
        ] {
            let changed = original.replace(from, to);
            assert_ne!(original, changed);
            assert!(check(&changed, ARGV).is_err(), "{from}");
        }
        let extra = "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'environment.py:finish', minorversion=1, argarray=[nfs_argop4(argop=OP_SET_SSV, ...)])\n\
                     INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'environment.py:finish', resarray=[])\n";
        assert!(check(&format!("{original}{extra}"), ARGV).is_err());
    }
}
