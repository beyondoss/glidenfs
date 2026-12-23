//! The launcher's lines under `--launcher SLOTS`: one export at a time is
//! stopped, and every end is reported. An export is named `ADDRESS PORT`,
//! as two may share a port.
use crate::server::{commands::revoked_port, say, usage};
use glidenfs_kernels::supervise::End;
use std::{collections::VecDeque, ffi::OsString, io, net::Ipv4Addr};

/// The longest line a launcher writes: a path, 64 peers and the settings.
pub(super) const LINE_MAX: usize = 8192;
/// How many stopped exports are remembered, to repeat their answer to a
/// repeated `STOP`: the most that can be served at once.
const REMEMBERED: usize = glidenfs_kernels::descriptors::MAX_EXPORTS;
const FLAG: &str = "--launcher";

pub(super) type Name = (Ipv4Addr, u16);

/// One line of the controller.
pub(super) enum Line {
    Revoke(u16),
    Stop(Name),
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
        revoked_port(line).map(Self::Revoke)
    }
}

fn name<'a>(words: &mut impl Iterator<Item = &'a str>) -> Option<Name> {
    Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
}

/// What the supervisor keeps for its launcher.
pub(super) struct Launcher {
    slots: usize,
    /// Exports stopped, oldest first, with the answer each had.
    gone: VecDeque<(Name, End)>,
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

    /// `name` has stopped and nothing is held for it.
    pub(super) fn stopped(&mut self, name: Name, end: End) -> io::Result<()> {
        self.gone.retain(|(other, _)| *other != name);
        if self.gone.len() == REMEMBERED {
            self.gone.pop_front();
        }
        self.gone.push_back((name, end));
        answer(name, outcome(end))
    }

    /// A `STOP` for an export that is not served.
    pub(super) fn again(&self, name: Name) -> io::Result<()> {
        let known = self.gone.iter().find(|(other, _)| *other == name);
        answer(
            name,
            known.map_or("unclean unknown", |&(_, end)| outcome(end)),
        )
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

fn answer((address, port): Name, outcome: &str) -> io::Result<()> {
    say(format_args!("STOPPED {address} {port} {outcome}"))
}
