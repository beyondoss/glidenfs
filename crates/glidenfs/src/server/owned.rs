//! One volume's identity settings (design: real file owners, sections 4.4
//! and 4.6), as the words of its `ADD` line:
//! `squash`, `any-port` and `identity=UID:GID[:GID,...]`. The launcher alone
//! writes them; nothing a client sends changes them.
use crate::identity::{MAX_GROUPS, Owned};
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

    /// What the export does with these settings where clients have ids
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
