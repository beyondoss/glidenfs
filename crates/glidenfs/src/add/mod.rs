//! `glidenfs add`: what needs the host's privilege for one volume, done by a
//! command that ends. It checks the volume root, sets its reserve, makes its
//! two idmapped mounts, sends them to the running server with the `ADD` line
//! and prints the answer. The server itself never holds `CAP_SYS_ADMIN`
//! (onep/privilege.md, ARCHITECTURE.md).
// It looks up the host's paths: it is root's own command, and serves no one.
#![allow(clippy::disallowed_methods)]
mod checks;
mod ids;
mod mounts;
mod reserve;

use crate::{
    handover,
    server::protocol::{Add, Line, window},
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufRead, BufReader},
    os::{fd::AsFd, unix::net::UnixStream},
    path::{Path, PathBuf},
};

/// `glidenfs add --control SOCKET --ids BASE[:COUNT] ADDRESS PORT ROOT GRANT
/// [restored] [resume=TOKEN] [SETTING]...`: returns once the server has said
/// what became of the volume, `Ok` only if it serves.
pub(crate) fn run(args: &[OsString]) -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected add --control SOCKET --ids BASE[:COUNT] ADDRESS PORT ROOT GRANT [restored] [resume=TOKEN] [squash] [any-port] [identity=UID:GID[:GID,...]]",
        )
    };
    let [control, socket, ids, window_of, words @ ..] = args else {
        return Err(usage());
    };
    if control != "--control" || ids != "--ids" {
        return Err(usage());
    }
    let window = window(window_of).ok_or_else(usage)?;
    let words: Vec<&str> = words
        .iter()
        .map(|w| w.to_str())
        .collect::<Option<_>>()
        .ok_or_else(usage)?;
    if words.iter().any(|w| w.contains(char::is_whitespace)) {
        return Err(io::Error::other("a word with a space in it"));
    }
    let line = format!("ADD {}", words.join(" "));
    let add = match Line::parse(line.as_bytes())? {
        Line::Add(add) => *add,
        Line::Stop(_) | Line::Listen(_) => return Err(usage()),
    };
    if !rustix::process::geteuid().is_root() {
        return Err(io::Error::other("glidenfs add must run as root"));
    }
    let [tree, private] = prepare(window, &add)?;
    let stream = UnixStream::connect(Path::new(socket))?;
    handover::send(
        &stream,
        format!("{line}\n").as_bytes(),
        &[tree.as_fd(), private.as_fd()],
    )?;
    answer(stream, &add)
}

/// The checks of the host, then the reserve, then the mounts.
fn prepare(
    window: glidenfs_kernels::identity::Window,
    add: &Add,
) -> io::Result<[std::os::fd::OwnedFd; 2]> {
    let root = PathBuf::from(&add.root);
    mounts::require_util_linux()?;
    ids::require_free(window.base(), window.count())?;
    checks::volume_root(&root)?;
    // The server sees neither the host's mount table nor `/sys`: whether the
    // volume's file system keeps what it acknowledges is asked here.
    crate::volume::require_durable(&File::open(root.join("v000"))?)?;
    // The reserve first: a volume refused for it gets no mount.
    reserve::give(&root, window.private_host())?;
    mounts::idmapped(
        window.base(),
        window.count(),
        [&root.join("v000"), &root.join("private")],
    )
}

/// Print the first line the server says of this volume.
fn answer(stream: UnixStream, add: &Add) -> io::Result<()> {
    let (address, port) = add.name;
    let ready = format!("READY {address} {port}");
    let refused = format!("REFUSED ADD {address} {port} ");
    let down = format!("DOWN {address} {port}");
    for said in BufReader::new(stream).lines() {
        let said = said?;
        if said == ready {
            return crate::server::say(format_args!("{said}"));
        }
        if said == down || said.starts_with(&refused) {
            crate::server::say(format_args!("{said}"))?;
            return Err(io::Error::other("the volume is not served"));
        }
    }
    Err(io::Error::other("the server closed the control socket"))
}
