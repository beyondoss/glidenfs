//! What the successor reads from the running server, damaged at random on the
//! way: the carried state is cut, grown or has bits turned. The handover is
//! refused and the old server goes on, or the successor serves it exactly:
//! the holder's stateids, the write verifier, the lock that keeps others out
//! and the reply a slot keeps. Never two servers, none, or a changed one.
//! The test stands on the handoff socket between the two real binaries.
use crate::{
    grace::{DENY_NONE, open_claim_fh},
    launched::Launched,
    launcher::folders,
    ops::{Out, exec, lock_new},
    restored::commit,
    resume::Holder,
    server::Turn,
    settings::settings,
    wire::{Dec, Enc, Res, StateId, fail, nfs},
};
use hegel::{TestCase, generators as gs};
use rustix::{
    fs::{MemfdFlags, memfd_create},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    },
};
use std::{
    fs::File,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::fs::FileExt,
    },
    path::PathBuf,
};

/// The most descriptors one message carries (`SCM_MAX_FD`).
const MOST: usize = 253;
const WRITE: u32 = 2;
const READ: u32 = 1;
const READ_LT: u32 = 1;

#[derive(Clone, Copy, Debug)]
enum Harm {
    /// A bit of the byte at `at` thousandths of the image.
    Flip { at: usize, bit: u8 },
    /// Its first `at` thousandths.
    Cut { at: usize },
}

#[hegel::composite]
fn harm(tc: &TestCase) -> Harm {
    let at = tc.draw(gs::integers::<usize>().max_value(999));
    if tc.draw(gs::weighted_booleans(0.8)) {
        Harm::Flip {
            at,
            bit: tc.draw(gs::integers::<u8>().max_value(7)),
        }
    } else {
        Harm::Cut { at }
    }
}

/// The memfd `image` with `harm` done to it.
fn damaged(image: OwnedFd, harm: &[Harm]) -> Res<OwnedFd> {
    let image = File::from(image);
    let length = image.metadata().map_err(|e| e.to_string())?.len();
    let mut bytes = vec![0; usize::try_from(length).map_err(|e| e.to_string())?];
    image
        .read_exact_at(&mut bytes, 0)
        .map_err(|e| e.to_string())?;
    for harm in harm {
        let len = bytes.len();
        match *harm {
            Harm::Flip { at, bit } => {
                if let Some(byte) = bytes.get_mut(at * len / 1000) {
                    *byte ^= 1 << bit;
                }
            }
            Harm::Cut { at } => bytes.truncate(at * len / 1000),
        }
    }
    let memory =
        File::from(memfd_create("damaged", MemfdFlags::CLOEXEC).map_err(|e| e.to_string())?);
    memory.write_all_at(&bytes, 0).map_err(|e| e.to_string())?;
    Ok(memory.into())
}

fn socket() -> Res<OwnedFd> {
    rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| e.to_string())
}

/// One message and its descriptors; `None` when the other end has closed.
fn receive(from: &OwnedFd) -> Option<(Vec<u8>, Vec<OwnedFd>)> {
    let mut bytes = vec![0; 1 << 16];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let got = rustix::net::recvmsg(
        from,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )
    .ok()?;
    let mut fds = Vec::new();
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(sent) = message {
            fds.extend(sent);
        }
    }
    (got.bytes != 0).then(|| {
        bytes.truncate(got.bytes);
        (bytes, fds)
    })
}

fn send(to: &OwnedFd, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Res<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return fail("no room for the descriptors");
    }
    rustix::net::sendmsg(
        to,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )
    .map(drop)
    .map_err(|e| e.to_string())
}

/// Pass what `from` says to `to` until either closes, the image damaged: it is
/// the first of the two descriptors that come together.
fn relay(from: &OwnedFd, to: &OwnedFd, harm: &[Harm]) {
    while let Some((bytes, mut fds)) = receive(from) {
        if fds.len() == 2 && !harm.is_empty() {
            let old = fds.pop();
            let Some(Ok(image)) = fds.pop().map(|image| damaged(image, harm)) else {
                break;
            };
            fds.push(image);
            fds.extend(old);
        }
        let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        if send(to, &bytes, &borrowed).is_err() {
            break;
        }
    }
    let _ = rustix::net::shutdown(to, rustix::net::Shutdown::Write);
}

/// Listen beside `server` for one successor and stand between it and the
/// server that runs.
fn between(server: &Launched, harm: Vec<Harm>) -> Res<PathBuf> {
    let mut door = server.socket.clone().into_os_string();
    door.push(".handoff");
    let mut path = server.socket.clone().into_os_string();
    path.push(".between");
    let path = PathBuf::from(path);
    let _ = std::fs::remove_file(&path);
    let listener = socket()?;
    let address = SocketAddrUnix::new(&path).map_err(|e| e.to_string())?;
    rustix::net::bind(&listener, &address).map_err(|e| e.to_string())?;
    rustix::net::listen(&listener, 1).map_err(|e| e.to_string())?;
    let old = socket()?;
    let address = SocketAddrUnix::new(PathBuf::from(door)).map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let Ok(new) = rustix::net::accept_with(&listener, SocketFlags::CLOEXEC) else {
            return;
        };
        if rustix::net::connect(&old, &address).is_err() {
            return;
        }
        std::thread::scope(|scope| {
            scope.spawn(|| relay(&new, &old, &[]));
            relay(&old, &new, &harm);
        });
    });
    Ok(path)
}

/// What the holder and another client are told: the same before and after.
fn told(holder: &mut Holder, other: &mut crate::wire::Client) -> Res<String> {
    let mut args = Enc::default();
    args.word(3);
    for id in [
        holder.open,
        holder.lock,
        StateId {
            seq: 1,
            other: [7; 12],
        },
    ] {
        args.stateid(id);
    }
    let (status, stateids) = exec(&mut holder.client, &holder.fh, nfs::TEST_STATEID, &args)?;
    let verifier = commit(&mut holder.client, &holder.fh)?;
    let open = holder.open;
    let write = holder.write(open)?;
    let lock = holder.lock;
    let locked = holder.write(lock)?;
    let (denied, _) = open_claim_fh(other, &holder.fh, (WRITE, DENY_NONE), b"w")?;
    let (_, reader) = open_claim_fh(other, &holder.fh, (READ, DENY_NONE), b"r")?;
    let conflict = match reader {
        Some(reader) => match lock_new(other, &holder.fh, reader, (READ_LT, 0, 8), b"m")? {
            Out::Denied { lo, len } => format!("denied {lo}+{len}"),
            other => format!("{other:?}"),
        },
        None => "no read open".into(),
    };
    Ok(format!(
        "test {status} {stateids:?}, verifier {verifier:?}, write {write} and {locked}, \
         another writer {denied}, its lock {conflict}"
    ))
}

fn run(harm: &[Harm]) -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("handover-damaged", 1)?;
    let folder = folders.first().ok_or("no folder")?;
    let root = crate::server::fresh_root("handover-damaged-0", true)?;
    let folder = crate::launched::Folder {
        port: folder.port,
        root,
    };
    let mut server = Launched::start(&[&folder])?;
    server.ready(&[&folder])?;
    let mut holder = Holder::new(&folder)?;
    let mut other = folder.client(b"other", false)?;
    let before = told(&mut holder, &mut other)?;
    // A reply that a slot keeps.
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&holder.fh).word(nfs::GETFH);
    let seq = holder.client.seq.get(1).ok_or("no slot")?.wrapping_add(1);
    let first = holder.client.call(0, (seq, 1, 1, true), &ops, 2)?;

    let path = between(&server, harm.to_vec())?;
    let served = server.hand_over_from(&path, &[]);
    let said = server.stderr();
    let refused = match served {
        Ok(status) if status.success() => false,
        Ok(status) => return fail(format!("the old server ended {status}: {said}")),
        Err(_) => true,
    };
    if said.contains("panicked") || said.contains("handover: taking up") {
        return fail(format!("a panic: {said}"));
    }
    if refused && harm.is_empty() {
        return fail(format!("an undamaged handover was refused: {said}"));
    }
    // The old server says why it goes on once it sees the successor gone.
    if refused {
        server.says("handover ABORTED")?;
    }
    let again = holder.client.call(0, (seq, 1, 1, true), &ops, 2)?;
    if again.sequence != nfs::OK || again.rest != first.rest {
        return fail(format!(
            "refused {refused}: the kept reply answers {} {:02x?}, was {:02x?}",
            again.sequence, again.rest, first.rest
        ));
    }
    let mut d = Dec(&again.rest);
    d.ok(nfs::PUTFH)?;
    let after = told(&mut holder, &mut other)?;
    // The second writer's open and lock attempts move nothing of this.
    if after != before {
        return fail(format!("refused {refused}: was `{before}`, is `{after}`"));
    }
    Ok(())
}

/// Nothing damaged, or cut short: all the successor can tell.
#[hegel::test(settings().test_cases(20))]
fn a_cut_carried_state_is_refused_and_the_old_server_goes_on(tc: TestCase) {
    let at = tc.draw(gs::optional(gs::integers::<usize>().max_value(999)));
    let cut: Vec<Harm> = at.into_iter().map(|at| Harm::Cut { at }).collect();
    assert_eq!(run(&cut), Ok(()), "harm: {cut:?}");
}

#[hegel::test(settings())]
fn a_damaged_carried_state_is_refused_or_served_exactly(tc: TestCase) {
    let harm = tc.draw(gs::vecs(harm()).min_size(1).max_size(3));
    assert_eq!(run(&harm), Ok(()), "harm: {harm:?}");
}
