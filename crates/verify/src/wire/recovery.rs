//! Stop after the acknowledged operation. No replay, CLOSE or teardown.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    FileSync,
    Commit,
    Create,
    Rename,
    Remove,
    AfterLoad,
    AfterMount,
}

pub(crate) fn acknowledge(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    cut: Cut,
) -> Result<Report> {
    ensure(
        !matches!(cut, Cut::AfterLoad | Cut::AfterMount),
        "after-load requires multiple sessions",
    )?;
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "case".into());
    let (client, owner, dir) = trace.setup()?;
    trace.check_replays = false;
    if cut == Cut::Rename {
        let req = trace.rename_request(&dir, "item", "moved")?;
        let reply = trace.rpc(req)?;
        trace.rename_result(&reply, None)?;
    } else if cut == Cut::Remove {
        trace.remove(&dir, "item")?;
    } else if cut == Cut::Create {
        trace.open(&dir, client, &owner, "newcase", true, None)?;
    } else {
        let file = trace.open(&dir, client, &owner, "data", false, None)?;
        let phase = if cut == Cut::Commit { 1 } else { 2 };
        let seed = u32::try_from(nonce & u64::from(u32::MAX)).map_err(|_| "bad seed")?;
        let bytes = trace.write(&file, seed, BLOCK, phase)?;
        trace.update(BLOCK, &bytes)?;
        if cut == Cut::Commit {
            trace.commit(&file)?;
        }
    }
    Ok(trace.report)
}
