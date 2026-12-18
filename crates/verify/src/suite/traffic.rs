//! Additional evidence for the two profiles using pynfs --showtraffic.
const PROGRAM: &str = "Got call using prog=0x40000004";
const VERSION: &str = "Got call using version=1";

pub(super) fn markers(first: Option<&str>, second: Option<&str>) -> Result<(), String> {
    match (first, second) {
        (Some(PROGRAM), Some(VERSION)) | (Some(VERSION), Some(PROGRAM)) => Ok(()),
        _ => Err("missing or unexpected callback program or version before the table".into()),
    }
}

fn messages(stderr: &str) -> impl Iterator<Item = &str> {
    stderr
        .lines()
        .filter_map(|line| line.strip_prefix("INFO   :nfs.client.cb:"))
}

// CB_NULL has no session ID. Reject ambiguous traces, including a late setup
// callback that could satisfy CSESS21's check for the default program.
pub(super) fn callbacks(stderr: &str, log: &str) -> Result<(), String> {
    let program = ("st_create_session.py:testCallbackProgram", 0x4000_0004);
    let version = ("st_create_session.py:testCallbackVersion", 0x4000_0000);
    let (first, second) = if log.starts_with(PROGRAM) {
        (program, version)
    } else {
        (version, program)
    };
    let mut events = messages(stderr).filter(|line| {
        line.contains("OP_EXCHANGE_ID")
            || line.contains("OP_CREATE_SESSION")
            || line.starts_with("Handling ")
    });
    for (tag, prog) in [
        ("environment.py:init", 0x4000_0000),
        first,
        second,
        ("environment.py:finish", 0x4000_0000),
    ] {
        let args = format!(
            "compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let ok = format!(
            "compound result = COMPOUND4res(status=NFS4_OK, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_"
        );
        let exchange = events
            .next()
            .is_some_and(|line| line.starts_with(&format!("{args}EXCHANGE_ID,")));
        let exchanged = events.next().is_some_and(|line| {
            line.starts_with(&format!("{ok}EXCHANGE_ID,")) && line.contains("(eir_status=NFS4_OK,")
        });
        let parameters = format!(
            ", csa_cb_program={prog}, csa_sec_parms=[callback_sec_parms4(cb_secflavor=0)]))])"
        );
        let create = events.next().is_some_and(|line| {
            line.starts_with(&format!("{args}CREATE_SESSION,"))
                && line.contains(", csa_flags=2,")
                && line.ends_with(&parameters)
        });
        if !exchange || !exchanged || !create {
            return Err(format!("missing or unexpected session request for {tag}"));
        }
        // The callback can race the forechannel response.
        let pair = [events.next(), events.next()];
        if !pair.contains(&Some("Handling CB_NULL"))
            || !pair.into_iter().flatten().any(|line| {
                line.starts_with(&format!("{ok}CREATE_SESSION,"))
                    && line.contains("(csr_status=NFS4_OK,")
                    && line.contains(", csr_flags=2,")
            })
        {
            return Err(format!(
                "expected backchannel negotiation and one CB_NULL for {tag}"
            ));
        }
    }
    if events.next().is_some() {
        return Err("unexpected session or callback after cleanup".into());
    }
    Ok(())
}

// The upstream test does not check the intervening SEQUENCE's result.
pub(super) fn binding(stderr: &str) -> Result<(), String> {
    let mut replies = messages(stderr).filter(|line| {
        line.starts_with("compound result = ")
            && line.contains("tag=b'st_destroy_session.py:testDestroy',")
    });
    for (op, status) in [
        ("EXCHANGE_ID", "NFS4_OK"),
        ("CREATE_SESSION", "NFS4_OK"),
        ("DESTROY_SESSION", "NFS4ERR_CONN_NOT_BOUND_TO_SESSION"),
        ("SEQUENCE", "NFS4_OK"),
        ("DESTROY_SESSION", "NFS4_OK"),
    ] {
        let prefix = format!(
            "compound result = COMPOUND4res(status={status}, tag=b'st_destroy_session.py:testDestroy', resarray=[nfs_resop4(resop=OP_{op},"
        );
        let operation_status = replies
            .next()
            .and_then(|line| line.strip_prefix(&prefix))
            .and_then(|rest| rest.split_once("_status="))
            .and_then(|(_, rest)| rest.split_once([',', ')']))
            .map(|(value, _)| value);
        if operation_status != Some(status) {
            return Err(format!("expected {op} reply with {status} for DSESS9001"));
        }
    }
    if replies.next().is_some() {
        return Err("unexpected extra DSESS9001 result".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::{BAR, CALLBACKS, table_for};

    const NULL: &str = "INFO   :nfs.client.cb:Handling CB_NULL\n";

    fn session(tag: &str, program: u32, early: bool) -> String {
        let request = format!(
            "INFO   :nfs.client.cb:compound args = COMPOUND4args(tag=b'{tag}', minorversion=1, argarray=[nfs_argop4(argop=OP_"
        );
        let response = format!(
            "INFO   :nfs.client.cb:compound result = COMPOUND4res(status=NFS4_OK, tag=b'{tag}', resarray=[nfs_resop4(resop=OP_"
        );
        let (before, after) = if early { (NULL, "") } else { ("", NULL) };
        format!(
            "{request}EXCHANGE_ID, ...)\n\
             {response}EXCHANGE_ID, opexchange_id=EXCHANGE_ID4res(eir_status=NFS4_OK, ...))])\n\
             {request}CREATE_SESSION, ..., csa_flags=2, ..., csa_cb_program={program}, csa_sec_parms=[callback_sec_parms4(cb_secflavor=0)]))])\n\
             {before}{response}CREATE_SESSION, opcreate_session=CREATE_SESSION4res(csr_status=NFS4_OK, ..., csr_flags=2, ...))])\n{after}"
        )
    }

    #[test]
    fn require_each_callback_in_its_session_window() -> Result<(), String> {
        let init = session("environment.py:init", 0x4000_0000, false);
        let finish = session("environment.py:finish", 0x4000_0000, false);
        let program = session(
            "st_create_session.py:testCallbackProgram",
            0x4000_0004,
            true,
        );
        let version = session(
            "st_create_session.py:testCallbackVersion",
            0x4000_0000,
            false,
        );
        let table = format!(
            "{BAR}\nCSESS21 st_create_session.testCallbackVersion : PASS\nCSESS20 st_create_session.testCallbackProgram : PASS\n\
             {BAR}\nCommand line asked for 2 of 266 tests\nOf those: 0 Skipped, 0 Failed, 0 Warned, 2 Passed\n"
        );
        let log = format!("{PROGRAM}\n{VERSION}\n{table}");
        let reversed = format!("{VERSION}\n{PROGRAM}\n{table}");
        let trace = format!("{init}{program}{version}{finish}");
        table_for(&log, CALLBACKS)?;
        table_for(&reversed, CALLBACKS)?;
        callbacks(&trace, &log)?;
        callbacks(&format!("{init}{version}{program}{finish}"), &reversed)?;
        assert!(callbacks(&trace, &reversed).is_err());
        for invalid in [
            log.replace(PROGRAM, VERSION),
            log.replace("0x40000004", "0x40000000"),
            log.replace("version=1", "version=0"),
            log.replace("PASS", "OMIT"),
            format!("{VERSION}\n{log}"),
            table,
        ] {
            assert!(table_for(&invalid, CALLBACKS).is_err());
        }
        for invalid in [
            trace.replacen(NULL, "", 1),
            trace.replacen(NULL, &NULL.repeat(2), 1),
            trace.replace("1073741828", "1073741824"),
            trace.replace("cb_secflavor=0", "cb_secflavor=1"),
            trace.replace("csr_flags=2", "csr_flags=0"),
            trace.replace("csa_flags=2", "csa_flags=0"),
            trace.replace("Handling CB_NULL", "Handling CB_COMPOUND"),
            format!("{trace}{NULL}"),
            format!("{}{program}{version}{NULL}{finish}", init.replace(NULL, "")),
        ] {
            assert!(callbacks(&invalid, &log).is_err());
        }
        Ok(())
    }

    #[test]
    fn require_successful_sequence_between_destroy_replies() -> Result<(), String> {
        let reply = |op, status| {
            format!(
                "INFO   :nfs.client.cb:compound result = COMPOUND4res(status={status}, tag=b'st_destroy_session.py:testDestroy', resarray=[nfs_resop4(resop=OP_{op}, result(res_status={status}))])\n"
            )
        };
        let sequence = reply("SEQUENCE", "NFS4_OK");
        let trace = [
            reply("EXCHANGE_ID", "NFS4_OK"),
            reply("CREATE_SESSION", "NFS4_OK"),
            reply("DESTROY_SESSION", "NFS4ERR_CONN_NOT_BOUND_TO_SESSION"),
            sequence.clone(),
            reply("DESTROY_SESSION", "NFS4_OK"),
        ]
        .concat();
        binding(&trace)?;
        for invalid in [
            trace.replace(&sequence, ""),
            trace.replace(&sequence, &sequence.repeat(2)),
            trace.replace(
                &sequence,
                &sequence.replace("res_status=NFS4_OK", "res_status=NFS4ERR_DELAY"),
            ),
            trace.replace("NFS4ERR_CONN_NOT_BOUND_TO_SESSION", "NFS4_OK"),
            format!("{trace}{sequence}"),
        ] {
            assert!(binding(&invalid).is_err());
        }
        Ok(())
    }
}
