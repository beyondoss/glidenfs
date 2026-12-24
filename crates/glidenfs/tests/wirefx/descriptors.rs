//! Open files and the server's descriptor limit, over the wire. The limit is
//! a property of a process, so each test runs the server binary under
//! `prlimit`. Audit row TI-25.
//!
//! What the expectations come from. RFC 8881 §15.1.1.3 (NFS4ERR_DELAY): "The
//! client should wait and then try the request with a new slot and sequence
//! value." A request that can only succeed after its own program closes a
//! file must therefore not get DELAY. §15.1.4.2 (NFS4ERR_DQUOT): "Resource
//! (quota) hard limit exceeded. The user's resource limit on the server has
//! been exceeded."
use crate::{
    limited::Limited,
    wire::{Client, How, Res, fail, nfs},
};
use std::{
    io::{BufRead, BufReader, Read},
    process::Stdio,
};

const DQUOT: u32 = 69;
const READ: u32 = 1;
const DENY_NONE: u32 = 0;

/// Create and keep open one more file; the OPEN's status.
fn open_one(c: &mut Client, n: usize) -> Res<Result<crate::wire::Open, u32>> {
    let name = format!("f{n}");
    c.try_open(
        READ,
        DENY_NONE,
        b"one program",
        How::Create(name.as_bytes()),
    )
}

// Two exports and the usual soft limit of 1,024 once held 128 open files
// each, and no limit held more than 1,024. Every OPEN here is answered NFS4_OK.
#[test]
fn one_program_holds_more_than_128_and_more_than_1024_files_open() -> Res<()> {
    for soft in [1024, 16_384] {
        let server = Limited::start(&format!("many-{soft}"), 2, (soft, 16_384))?;
        let mut c = server.client(0, b"descriptors")?;
        for n in 0..1100 {
            if let Err(status) = open_one(&mut c, n)? {
                return fail(format!("soft limit {soft}: OPEN {} got {status}", n + 1));
            }
        }
    }
    Ok(())
}

// §15.1.4.2, and §15.2 lists NFS4ERR_DQUOT for OPEN. Past the last
// record the refusal is the same however often it is asked (never DELAY),
// the open files stay usable, and a CLOSE makes room for one more. The cap is
// per export: a neighbour still opens (rows ST-O38, ST-T14).
#[test]
fn past_the_open_limit_the_answer_ends_and_a_close_makes_room() -> Res<()> {
    let limit = 512;
    // Each export's process has the limit to itself.
    let opens = glidenfs_kernels::descriptors::plan(limit, 1)
        .ok_or("no plan")?
        .opens;
    let server = Limited::start("past", 2, (limit, limit))?;
    let mut c = server.client(0, b"descriptors")?;
    let mut held = Vec::new();
    for n in 0..opens {
        match open_one(&mut c, n)? {
            Ok(open) => held.push(open),
            Err(status) => return fail(format!("OPEN {} of {opens} got {status}", n + 1)),
        }
    }
    for _ in 0..3 {
        let refused = open_one(&mut c, opens)?.err();
        if refused != Some(DQUOT) {
            return fail(format!("OPEN past the limit got {refused:?}"));
        }
    }
    if let Err(status) = open_one(&mut server.client(1, b"neighbour")?, 0)? {
        return fail(format!("the other export's OPEN got {status}"));
    }
    // The same owner on a file it holds needs no new record.
    if let Err(status) = open_one(&mut c, 0)? {
        return fail(format!("OPEN of a held file got {status}"));
    }
    let last = held.pop().ok_or("nothing held")?;
    let closed = c.close(&last)?;
    if closed != nfs::OK {
        return fail(format!("CLOSE at the limit got {closed}"));
    }
    match open_one(&mut c, opens)? {
        Ok(_) => Ok(()),
        Err(status) => fail(format!("OPEN after CLOSE got {status}")),
    }
}

// A limit too small to serve ends startup, and the message names the least
// one that does: 112 for one export.
#[test]
fn a_descriptor_limit_too_small_to_serve_refuses_to_start() -> Res<()> {
    let (mut command, _) = Limited::command("small", 1, (64, 64))?;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("prlimit: {e}"))?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().ok_or("no stdout")?)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if !line.is_empty() {
        let _ = child.kill();
        let _ = child.wait();
        return fail(format!("the server started on 64 descriptors: {line:?}"));
    }
    let mut why = String::new();
    child
        .stderr
        .take()
        .ok_or("no stderr")?
        .read_to_string(&mut why)
        .map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() || !why.contains("need at least 112") {
        return fail(format!("{status}: {why}"));
    }
    Ok(())
}
