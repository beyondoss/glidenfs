//! The messages of the control socket, both ways: each is one line of words,
//! without a newline. A volume is named `ADDRESS PORT`, as two may share a port.
use super::usage;
use crate::volume::Token;
use glidenfs_kernels::{identity::Window, tenancy::End};
use std::{ffi::OsString, fmt, io, net::Ipv4Addr};

/// The longest command: a path and the settings, and a grant of every peer it
/// may name (15 characters and a comma each).
pub(crate) const COMMAND_MAX: usize = 8192 + 16 * super::MOST_PEERS;
/// Ids of a volume when `--ids` names no count.
const DEFAULT_IDS: u32 = 1 << 20;

pub(crate) type Name = (Ipv4Addr, u16);

/// One command of a client of the control socket.
pub(crate) enum Line {
    Stop(Name),
    /// The launcher's own listening socket for the next `ADD` of this name,
    /// sent with the line.
    Listen(Name),
    Add(Box<Add>),
    /// Write [`crate::metrics`] into the memory file sent with the line.
    Metrics,
}

/// How the folder of an `ADD` reaches the server.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Folder {
    /// As two descriptors sent with the line, with these identity settings.
    Handed(String),
    /// By its path, unconfined: the fixture alone.
    #[cfg(any(test, feature = "fixture"))]
    Direct,
}

/// `ADD ADDRESS PORT ROOT GRANT [restored] [resume=TOKEN] [SETTING]...`; a
/// fixture build also takes `direct` in place of the settings.
pub(crate) struct Add {
    pub(crate) name: Name,
    pub(crate) root: String,
    pub(crate) grant: String,
    pub(crate) restored: bool,
    /// What `STOPPED ... clean TOKEN` said, to take that state up again.
    pub(crate) resume: Option<Token>,
    pub(crate) folder: Folder,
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
            Some(word) => Some(Token::from_hex(word.strip_prefix(RESUME)?.as_bytes()).ok()?),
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
    /// The words of one message.
    pub(crate) fn parse(line: &[u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(line).map_err(io::Error::other)?;
        // One command is one message: nothing here ends or joins lines.
        if text.contains('\n') {
            return Err(usage());
        }
        if text == "METRICS" {
            return Ok(Self::Metrics);
        }
        let two = |rest: &str| name(&mut rest.split(' ')).filter(|_| rest.split(' ').count() == 2);
        match text.split_once(' ') {
            Some(("STOP", rest)) => two(rest).map(Self::Stop),
            Some(("LISTEN", rest)) => two(rest).map(Self::Listen),
            Some(("ADD", rest)) => Add::parse(rest).map(|add| Self::Add(Box::new(add))),
            _ => None,
        }
        .ok_or_else(usage)
    }
}

fn name<'a>(words: &mut impl Iterator<Item = &'a str>) -> Option<Name> {
    Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
}

/// `BASE[:COUNT]` of `--ids`.
pub(crate) fn window(word: &OsString) -> Option<Window> {
    let word = word.to_str()?;
    let (base, count) = match word.split_once(':') {
        Some((base, count)) => (base, count.parse().ok()?),
        None => (word, DEFAULT_IDS),
    };
    Window::new(base.parse().ok()?, count)
}

/// Why an `ADD` started nothing.
#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    /// The name, or the folder, is another volume's.
    Exists,
    /// The volume is still being stopped.
    Stopping,
    /// The process has no room for one more.
    Full,
    /// stderr says what is wrong.
    Invalid,
    /// The address could not be bound.
    Listen,
}

/// Why a message was not taken as a command.
#[derive(Clone, Copy)]
pub(crate) enum Unread {
    /// Longer than any command.
    Truncated,
    /// Not as many descriptors as its command takes, or more than were read.
    Descriptors,
    /// Not a command.
    Invalid,
}

/// One message the server says.
pub(crate) enum Said {
    /// To the sender alone: its message named nothing that can be answered.
    Unread(Unread),
    /// To the sender alone: its file has the metrics, or could not take them.
    Metrics(bool),
    Ready(Name),
    /// To a client that connects: the volume is served.
    Serving(Name),
    Down(Name),
    Held(Name, bool),
    Refused(Name, Refusal),
    ListenRefused(Name),
    Stopped(Name, End, Option<Token>),
    /// A `STOP` for a volume this process has never had.
    Unknown(Name),
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Metrics(true) => f.write_str("METRICS"),
            Self::Metrics(false) => f.write_str("REFUSED METRICS"),
            Self::Unread(why) => {
                let why = match why {
                    Unread::Truncated => "truncated",
                    Unread::Descriptors => "descriptors",
                    Unread::Invalid => "invalid",
                };
                write!(f, "REFUSED MESSAGE {why}")
            }
            Self::Ready((a, p)) => write!(f, "READY {a} {p}"),
            Self::Serving((a, p)) => write!(f, "SERVING {a} {p}"),
            Self::Down((a, p)) => write!(f, "DOWN {a} {p}"),
            Self::Held((a, p), busy) => {
                let word = if busy { "BUSY" } else { "IDLE" };
                write!(f, "{word} {a} {p}")
            }
            Self::Refused((a, p), why) => {
                let why = match why {
                    Refusal::Exists => "exists",
                    Refusal::Stopping => "stopping",
                    Refusal::Full => "full",
                    Refusal::Invalid => "invalid",
                    Refusal::Listen => "listen",
                };
                write!(f, "REFUSED ADD {a} {p} {why}")
            }
            Self::ListenRefused((a, p)) => write!(f, "REFUSED LISTEN {a} {p}"),
            Self::Stopped((a, p), end, saved) => {
                let outcome = match end {
                    End::Clean => "clean",
                    End::Failed => "unclean failed",
                    End::Crashed => "unclean crashed",
                    End::Down => "unclean down",
                };
                write!(f, "STOPPED {a} {p} {outcome}")?;
                match saved.filter(|_| end == End::Clean) {
                    Some(token) => write!(f, " {token}"),
                    None => Ok(()),
                }
            }
            Self::Unknown((a, p)) => write!(f, "STOPPED {a} {p} unclean unknown"),
        }
    }
}
