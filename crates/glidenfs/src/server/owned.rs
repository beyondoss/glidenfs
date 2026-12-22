//! One handed-over export's identity settings (design: real file owners,
//! sections 4.4 and 4.6), as the preparation program writes them: words
//! `squash`, `any-port` and `identity=UID:GID[:GID,...]`. The launcher alone
//! writes them; nothing a client sends changes them.
use crate::volume::identity::{MAX_GROUPS, Owned};
use glidenfs_kernels::{
    admission::Principal,
    claim::PortPolicy,
    identity::{Credentials, Policy, Wire, credentials},
};
use std::io;

#[derive(Default)]
pub(crate) struct Settings {
    root_squash: bool,
    any_port: bool,
    forced: Option<Credentials>,
}

fn invalid(word: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "identity setting {word:?}: expected squash, any-port or identity=UID:GID[:GID,...]"
        ),
    )
}

fn forced(value: &str) -> Option<Credentials> {
    let mut fields = value.split(':');
    let uid = fields.next()?.parse().ok()?;
    let gid = fields.next()?.parse().ok()?;
    let groups = match fields.next() {
        None => Vec::new(),
        Some(list) => list
            .split(',')
            .map(|g| g.parse().ok())
            .collect::<Option<Vec<u32>>>()?,
    };
    (fields.next().is_none() && groups.len() <= MAX_GROUPS).then_some(Credentials {
        uid,
        gid,
        groups,
    })
}

impl Settings {
    pub(crate) fn parse(words: &str) -> io::Result<Self> {
        let mut settings = Self::default();
        for word in words.split_ascii_whitespace() {
            match word {
                "squash" => settings.root_squash = true,
                "any-port" => settings.any_port = true,
                _ => {
                    let value = word
                        .strip_prefix("identity=")
                        .ok_or_else(|| invalid(word))?;
                    settings.forced = Some(forced(value).ok_or_else(|| invalid(word))?);
                }
            }
        }
        Ok(settings)
    }

    /// RFC 2203: a Kerberos request carries no uid, so such an export must act
    /// as one configured user.
    pub(crate) fn forces_identity(&self) -> bool {
        self.forced.is_some()
    }

    /// What the export does with these settings in a namespace that maps ids
    /// `0..window`. A forced identity outside it starts nothing.
    pub(crate) fn owned(self, window: u32) -> io::Result<Owned> {
        let policy = Policy {
            window,
            root_squash: self.root_squash,
            forced: self.forced,
        };
        if policy.forced.is_some() {
            let nobody = Principal::Peer(0);
            credentials(&policy, &nobody, Wire::Anonymous).map_err(|e| {
                io::Error::other(format!("forced identity outside the window: {e:?}"))
            })?;
        }
        Ok(Owned {
            policy,
            ports: if self.any_port {
                PortPolicy::Any
            } else {
                PortPolicy::Privileged
            },
        })
    }
}

/// The window of the user namespace this process has entered: how many ids its
/// map gives from 0.
pub(crate) fn window() -> io::Result<u32> {
    #[allow(
        clippy::disallowed_methods,
        reason = "a fact about the process, not the export"
    )]
    let map = std::fs::read_to_string("/proc/self/uid_map")?;
    map.lines()
        .find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == "0").then_some(())?;
            fields.nth(1)?.parse().ok()
        })
        .ok_or_else(|| io::Error::other("the namespace maps no id 0"))
}
