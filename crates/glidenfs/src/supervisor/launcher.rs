//! The launcher's lines under `--launcher SLOTS`: one export at a time is
//! added or stopped, and every refusal and end is reported. An export is named `ADDRESS PORT`,
//! as two may share a port.
use crate::server::{commands::revoked_port, say, usage};
use glidenfs_kernels::supervise::End;
use std::{
    collections::VecDeque,
    ffi::OsString,
    io,
    net::Ipv4Addr,
    os::fd::{BorrowedFd, OwnedFd},
};

/// The longest line a launcher writes: a path and the settings, and a grant of
/// every peer it may name (15 characters and a comma each).
pub(super) const LINE_MAX: usize = 8192 + 16 * crate::server::MOST_PEERS;
/// The descriptors of one folder with owners: namespace, tree, private, the
/// claim on its host ids and the control socket of its open helper.
pub(super) const HANDED: usize = 5;
/// How many stopped exports are remembered, to repeat their answer to a
/// repeated `STOP`: the most that can be served at once.
const REMEMBERED: usize = glidenfs_kernels::descriptors::MAX_EXPORTS;
const FLAG: &str = "--launcher";

pub(super) type Name = (Ipv4Addr, u16);

/// One line of the controller.
pub(super) enum Line {
    /// Without a launcher the export is named by its port alone, which the
    /// start then requires to be one export's.
    Revoke(Option<Ipv4Addr>, u16),
    Stop(Name),
    /// The launcher's own listening socket for the next `ADD` of this name,
    /// sent with the line.
    Listen(Name),
    Add(Box<Add>),
}

/// How the folder of an `ADD` reaches the server.
pub(super) enum Folder {
    /// As four descriptors sent with the line, with these identity settings.
    Handed(String),
    /// By its path, unconfined: the fixture alone.
    #[cfg(any(test, feature = "fixture"))]
    Direct,
}

/// `ADD ADDRESS PORT ROOT GRANT [restored] [resume=TOKEN] [SETTING]...`; a
/// fixture build also takes `direct` in place of the settings.
pub(super) struct Add {
    pub(super) name: Name,
    pub(super) root: String,
    pub(super) grant: String,
    pub(super) restored: bool,
    /// What `STOPPED ... clean TOKEN` said, to take that state up again.
    pub(super) resume: Option<blake3::Hash>,
    pub(super) folder: Folder,
}

const RESUME: &str = "resume=";

impl Add {
    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split(' ').peekable();
        let name = name(&mut words)?;
        let root = words.next().filter(|w| !w.is_empty())?.to_owned();
        let grant = words.next().filter(|w| !w.is_empty())?.to_owned();
        let restored = words.next_if_eq(&"restored").is_some();
        let resume = match words.next_if(|w| w.starts_with(RESUME)) {
            Some(word) => Some(blake3::Hash::from_hex(word.strip_prefix(RESUME)?).ok()?),
            None => None,
        };
        let folder = match words.collect::<Vec<_>>().as_slice() {
            #[cfg(any(test, feature = "fixture"))]
            ["direct"] => Folder::Direct,
            settings => Folder::Handed(settings.join(" ")),
        };
        Some(Self {
            name,
            root,
            grant,
            restored,
            resume,
            folder,
        })
    }
}

impl Line {
    /// Only a launcher knows more than `REVOKE`. A line that is no command is
    /// a broken controller.
    pub(super) fn parse(line: &[u8], launched: bool) -> io::Result<Self> {
        if let Some(rest) = line.strip_prefix(b"STOP ").filter(|_| launched) {
            let text = std::str::from_utf8(rest).map_err(io::Error::other)?;
            return name(&mut text.split(' '))
                .filter(|_| text.split(' ').count() == 2)
                .map(Self::Stop)
                .ok_or_else(usage);
        }
        if let Some(rest) = line.strip_prefix(b"LISTEN ").filter(|_| launched) {
            let text = std::str::from_utf8(rest).map_err(io::Error::other)?;
            return name(&mut text.split(' '))
                .filter(|_| text.split(' ').count() == 2)
                .map(Self::Listen)
                .ok_or_else(usage);
        }
        if let Some(rest) = line.strip_prefix(b"ADD ").filter(|_| launched) {
            let text = std::str::from_utf8(rest).map_err(io::Error::other)?;
            return Add::parse(text)
                .map(|add| Self::Add(Box::new(add)))
                .ok_or_else(usage);
        }
        if launched {
            let text = std::str::from_utf8(line).map_err(io::Error::other)?;
            return text
                .strip_prefix("REVOKE ")
                .filter(|rest| rest.split(' ').count() == 2)
                .and_then(|rest| name(&mut rest.split(' ')))
                .map(|(address, port)| Self::Revoke(Some(address), port))
                .ok_or_else(usage);
        }
        revoked_port(line).map(|port| Self::Revoke(None, port))
    }
}

fn name<'a>(words: &mut impl Iterator<Item = &'a str>) -> Option<Name> {
    Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
}

/// One read of the controller. A launcher that hands folders over writes to a
/// socket, any other may use a pipe.
pub(super) fn read(pipe: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    match crate::handover::message(pipe, buffer) {
        Err(e) if rustix::io::Errno::from_io_error(&e) == Some(rustix::io::Errno::NOTSOCK) => {
            Ok((rustix::io::read(pipe, buffer)?, Vec::new()))
        }
        read => read,
    }
}

/// Why an `ADD` started nothing.
#[derive(Clone, Copy)]
pub(super) enum Refusal {
    /// The name, or the folder, is another export's.
    Exists,
    /// The export is still being stopped.
    Stopping,
    /// As many exports run as `SLOTS`.
    Full,
    #[cfg(any(test, feature = "fixture"))]
    Revoked,
    /// stderr says what is wrong.
    Invalid,
    /// The address could not be bound.
    Listen,
}

impl Refusal {
    pub(super) fn say(self, (address, port): Name) -> io::Result<()> {
        let why = match self {
            Self::Exists => "exists",
            Self::Stopping => "stopping",
            Self::Full => "full",
            #[cfg(any(test, feature = "fixture"))]
            Self::Revoked => "revoked",
            Self::Invalid => "invalid",
            Self::Listen => "listen",
        };
        say(format_args!("REFUSED ADD {address} {port} {why}"))
    }
}

/// What the supervisor keeps for its launcher.
pub(super) struct Launcher {
    slots: usize,
    /// Exports stopped, oldest first, with the answer each had.
    gone: VecDeque<(Name, End, Option<blake3::Hash>)>,
}

impl Launcher {
    /// `--launcher SLOTS`, after the limits and before the server's flags.
    pub(super) fn take(args: &[OsString]) -> io::Result<(Option<Self>, &[OsString])> {
        match args {
            [flag, slots, rest @ ..] if flag == FLAG => {
                let slots = slots
                    .to_str()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| (1..=REMEMBERED).contains(n))
                    .ok_or_else(usage)?;
                let launcher = Self {
                    slots,
                    gone: VecDeque::new(),
                };
                Ok((Some(launcher), rest))
            }
            _ => Ok((None, args)),
        }
    }

    /// The most exports at once, which every process is sized by.
    pub(super) fn slots(&self, served: usize) -> io::Result<usize> {
        if served <= self.slots {
            Ok(self.slots)
        } else {
            Err(usage())
        }
    }

    /// `name` has stopped and nothing is held for it. A clean stop that saved
    /// its state says the token of it.
    pub(super) fn stopped(
        &mut self,
        name: Name,
        end: End,
        saved: Option<blake3::Hash>,
    ) -> io::Result<()> {
        self.gone.retain(|(other, ..)| *other != name);
        if self.gone.len() == REMEMBERED {
            self.gone.pop_front();
        }
        self.gone.push_back((name, end, saved));
        answer(name, end, saved)
    }

    /// A `STOP` for an export that is not served.
    pub(super) fn again(&self, name: Name) -> io::Result<()> {
        match self.gone.iter().find(|(other, ..)| *other == name) {
            Some(&(_, end, saved)) => answer(name, end, saved),
            None => say(format_args!(
                "STOPPED {} {} unclean unknown",
                name.0, name.1
            )),
        }
    }
}

fn outcome(end: End) -> &'static str {
    match end {
        End::Clean => "clean",
        End::Killed => "unclean killed",
        End::Failed => "unclean failed",
        End::Crashed => "unclean crashed",
        End::Down => "unclean down",
    }
}

fn answer((address, port): Name, end: End, saved: Option<blake3::Hash>) -> io::Result<()> {
    let outcome = outcome(end);
    match saved.filter(|_| end == End::Clean) {
        Some(token) => say(format_args!("STOPPED {address} {port} {outcome} {token}")),
        None => say(format_args!("STOPPED {address} {port} {outcome}")),
    }
}
