//! The volumes of the process, carried to the next one (`server::takeover`).
use super::super::{
    access::Access,
    gate,
    instance::Serving,
    setup,
    takeover::{Fds, Received},
};
use super::*;
use crate::report::joined;
use crate::rpc::stream::socket::Socket;
use crate::{
    export::{CarriedExport, Carrying},
    volume::CarriedDescriptor,
};
use std::{ffi::OsString, net::TcpStream, os::fd::AsFd, sync::Arc, time::Duration};

#[derive(serde::Serialize, serde::Deserialize)]
pub(in crate::server) struct CarriedVolumes {
    /// The instance numbers given out.
    instances: u64,
    /// Milliseconds this server has run: what a tenancy's times count from.
    age: u64,
    entries: Vec<CarriedEntry>,
    waiting: Vec<(Name, u32)>,
    gone: Vec<(Name, u8, Option<String>)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedSource {
    settings: String,
    tree: u32,
    private: u32,
    dev: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedEntry {
    name: Name,
    root: String,
    grant: String,
    /// `None`: a fixture's folder, by its path.
    source: Option<CarriedSource>,
    /// `Some(since)` serves; `None` is given up.
    since: Option<u64>,
    trips: u32,
    served: bool,
    told: Option<bool>,
    listener: Option<u32>,
    instance: u64,
    serving: Option<CarriedServing>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedServing {
    export: CarriedExport,
    /// Its descriptor holds the lock on the tree.
    tree: u32,
    descriptors: Vec<(u32, CarriedDescriptor)>,
    /// What owners wrote and no sync covers yet.
    written: Vec<u32>,
    connections: Vec<(u32, rpc::CarriedConn)>,
}

/// A carried volume that serves, until its export is made and then installed.
struct Adopting {
    name: Name,
    spec: Arc<Spec>,
    access: Access,
    connections: Vec<(u32, rpc::CarriedConn)>,
}

/// What [`setup::adopt`] makes an export of.
struct Export {
    tree: OwnedFd,
    shares: crate::volume::Shares,
    carried: CarriedExport,
    descriptors: Vec<(OwnedFd, CarriedDescriptor)>,
    written: Vec<OwnedFd>,
}

/// An export made, with its server identity.
type Made = (Arc<crate::export::Export>, Option<[u8; 18]>);

/// Make every export, as many at once as there are CPUs: nobody is served
/// until the last is made. Never on the main thread: a volume that recovers
/// reads its files as their owner.
fn side_by_side(
    flags: &Flags,
    adopting: Vec<(Adopting, Export)>,
) -> io::Result<Vec<(Adopting, Made)>> {
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let each = adopting.len().div_ceil(workers).max(1);
    let mut rest = adopting.into_iter();
    let shares: Vec<Vec<(Adopting, Export)>> =
        std::iter::from_fn(|| Some(rest.by_ref().take(each).collect::<Vec<_>>()))
            .take_while(|share| !share.is_empty())
            .collect();
    let make = |share: Vec<(Adopting, Export)>| -> io::Result<Vec<(Adopting, Made)>> {
        share
            .into_iter()
            .map(|(volume, export)| {
                let root = volume.spec.source.root(&volume.spec.root)?;
                let made = setup::adopt(
                    flags,
                    root,
                    export.tree,
                    export.shares,
                    export.carried,
                    export.descriptors,
                    export.written,
                )?;
                Ok((volume, made))
            })
            .collect()
    };
    std::thread::scope(|scope| {
        let threads = shares
            .into_iter()
            .map(|share| {
                std::thread::Builder::new()
                    .name("glidenfs-take".into())
                    .spawn_scoped(scope, || make(share))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut made = Vec::new();
        for thread in threads {
            made.extend(joined("taking up a volume", thread.join())??);
        }
        Ok(made)
    })
}

const ENDS: [End; 4] = [End::Clean, End::Failed, End::Crashed, End::Down];

fn unfit(what: &str) -> io::Error {
    io::Error::other(format!("volumes: {what}"))
}

/// What [`Volumes::carry`] lends descriptors of, kept until they are sent.
pub(in crate::server) struct Held {
    descriptors: Vec<Carrying>,
    sockets: Vec<Vec<(Arc<Socket>, Option<rpc::CarriedConn>)>>,
    exports: Vec<CarriedExport>,
}

fn carried_source<'a>(source: &'a Source, fds: &mut Fds<'a>) -> Option<CarriedSource> {
    match source {
        Source::Mounts {
            tree,
            private,
            dev,
            settings,
            ..
        } => Some(CarriedSource {
            settings: settings.clone(),
            tree: fds.add(tree.as_fd()),
            private: fds.add(private.as_fd()),
            dev: *dev,
        }),
        #[cfg(any(test, feature = "fixture"))]
        Source::Path => None,
    }
}

/// What a serving volume holds: its export, and the numbers of everything open.
fn carried_serving<'a>(
    serving: &'a Serving,
    export: CarriedExport,
    carrying: &'a Carrying,
    connections: &'a mut [(Arc<Socket>, Option<rpc::CarriedConn>)],
    fds: &mut Fds<'a>,
) -> io::Result<CarriedServing> {
    let tree = fds.add(serving.export.volume.tree_descriptor()?);
    let mut descriptors = Vec::new();
    for descriptor in &carrying.descriptors {
        let (file, held) = descriptor
            .carry()
            .map_err(|status| unfit(&format!("a descriptor: {}", status.0)))?;
        descriptors.push((fds.add(file), held));
    }
    let mut written = Vec::new();
    for file in &carrying.written {
        written.push(fds.add(file.descriptor()));
    }
    let connections = connections
        .iter_mut()
        .filter_map(|(socket, state)| Some((fds.add(socket.descriptor()), state.take()?)))
        .collect();
    Ok(CarriedServing {
        export,
        tree,
        descriptors,
        written,
        connections,
    })
}

fn carried_gone((name, end, saved): (Name, End, Option<Token>)) -> (Name, u8, Option<String>) {
    let end = ENDS.iter().position(|&e| e == end).unwrap_or_default();
    let saved = saved.map(|token| token.to_string());
    (name, u8::try_from(end).unwrap_or_default(), saved)
}

impl Volumes {
    /// Whether every volume is one that can be handed over now.
    pub(in crate::server) fn at_rest(&self) -> io::Result<()> {
        if self.stopping || !self.running.is_empty() || !self.unstarted.is_empty() {
            return Err(unfit(
                "one is being opened or closed, or the server is stopping",
            ));
        }
        let moving = self.entries.values().any(|e| {
            e.tenancy.stop_asked || !matches!(e.tenancy.phase, Phase::Serving { .. } | Phase::Down)
        });
        if moving {
            return Err(unfit("one is changing its phase"));
        }
        Ok(())
    }

    /// Take what each serving volume holds. The loop is paused and still.
    pub(in crate::server) fn hold(&self) -> io::Result<Held> {
        let mut held = Held {
            descriptors: Vec::new(),
            sockets: Vec::new(),
            exports: Vec::new(),
        };
        for serving in self.entries.values().filter_map(|e| e.serving.as_ref()) {
            let connections = serving.served.carry()?;
            held.sockets
                .push(connections.into_iter().map(|(s, c)| (s, Some(c))).collect());
            let (export, carrying) = serving.export.carry()?;
            held.exports.push(export);
            held.descriptors.push(carrying);
        }
        Ok(held)
    }

    /// What the next instance takes up; `held` is [`Volumes::hold`]'s.
    pub(in crate::server) fn carry<'a>(
        &'a self,
        held: &'a mut Held,
        fds: &mut Fds<'a>,
    ) -> io::Result<CarriedVolumes> {
        let Held {
            descriptors,
            sockets,
            exports,
        } = held;
        let mut descriptors = descriptors.iter();
        let mut sockets = sockets.iter_mut();
        let mut exports = exports.drain(..);
        let mut entries = Vec::new();
        for (&name, entry) in &self.entries {
            let source = carried_source(&entry.spec.source, fds);
            let serving = match &entry.serving {
                None => None,
                Some(serving) => {
                    let missing = || unfit("one changed while it was taken");
                    let export = exports.next().ok_or_else(missing)?;
                    let carrying = descriptors.next().ok_or_else(missing)?;
                    let connections = sockets.next().ok_or_else(missing)?;
                    Some(carried_serving(
                        serving,
                        export,
                        carrying,
                        connections,
                        fds,
                    )?)
                }
            };
            entries.push(CarriedEntry {
                name,
                root: entry.spec.root.clone(),
                grant: entry.spec.grant.clone(),
                source,
                since: match entry.tenancy.phase {
                    Phase::Serving { since } => Some(since),
                    _ => None,
                },
                trips: entry.tenancy.trips,
                served: entry.tenancy.served,
                told: entry.tenancy.told,
                listener: entry.listener.as_ref().map(|l| fds.add(l.as_fd())),
                instance: entry.instance,
                serving,
            });
        }
        let waiting = self
            .waiting
            .iter()
            .map(|(&name, listener)| (name, fds.add(listener.as_fd())))
            .collect();
        let gone = self.gone.iter().copied().map(carried_gone).collect();
        Ok(CarriedVolumes {
            instances: self.instances,
            age: self.now_ms(),
            entries,
            waiting,
            gone,
        })
    }

    /// Become what `carried` says. The loop is paused: nothing is read from a
    /// connection, and nothing written for a volume, before it resumes. An
    /// error leaves this half done, and the process must end without dropping
    /// it.
    pub(in crate::server) fn take_up(
        &mut self,
        carried: CarriedVolumes,
        fds: &mut Received,
    ) -> io::Result<()> {
        self.instances = carried.instances;
        self.started = Instant::now()
            .checked_sub(Duration::from_millis(carried.age))
            .unwrap_or_else(Instant::now);
        for (name, at) in carried.waiting {
            self.waiting.insert(name, TcpListener::from(fds.take(at)?));
        }
        for (name, end, saved) in carried.gone {
            let end = ENDS.get(usize::from(end)).copied();
            let end = end.ok_or_else(|| unfit("an end unknown here"))?;
            let saved = saved
                .map(|text| Token::from_hex(text.as_bytes()))
                .transpose()
                .map_err(|e| unfit(&format!("a saved token: {e}")))?;
            self.gone.push_back((name, end, saved));
        }
        let mut adopting = Vec::new();
        for entry in carried.entries {
            adopting.extend(self.take_entry(entry, fds)?);
        }
        let flags = Arc::clone(&self.flags);
        for (volume, made) in side_by_side(&flags, adopting)? {
            self.install(volume, made, fds)?;
        }
        Ok(())
    }

    /// Keep the entry, and take what its export is made of if it serves.
    fn take_entry(
        &mut self,
        carried: CarriedEntry,
        fds: &mut Received,
    ) -> io::Result<Option<(Adopting, Export)>> {
        let name = carried.name;
        let (folder, source) = self.source_taken(carried.source, fds)?;
        let spec = Spec {
            root: carried.root,
            grant: carried.grant,
            folder,
            source,
        };
        let account = Account::open(&self.machine, self.table)
            .ok_or_else(|| unfit("no memory or descriptors left for a carried one"))?;
        let listener = carried
            .listener
            .map(|at| fds.take(at).map(TcpListener::from))
            .transpose()?;
        let mut tenancy = tenancy::new();
        tenancy.phase = match carried.since {
            Some(since) => Phase::Serving { since },
            None => Phase::Down,
        };
        tenancy.trips = carried.trips;
        tenancy.served = carried.served;
        tenancy.told = carried.told;
        let spec = Arc::new(spec);
        self.entries.insert(
            name,
            Entry {
                tenancy,
                spec: Arc::clone(&spec),
                listener,
                restored: false,
                saved: None,
                left: None,
                instance: carried.instance,
                serving: None,
                identity: None,
                account: Arc::clone(&account),
                due: None,
            },
        );
        let Some(serving) = carried.serving else {
            return Ok(None);
        };
        let words: [OsString; 4] = spec.words(name);
        let group = setup::group(&self.flags, &words)?;
        let CarriedServing {
            export,
            tree,
            descriptors,
            written,
            connections,
        } = serving;
        let export = Export {
            tree: fds.take(tree)?,
            shares: self.pools.share(account),
            carried: export,
            descriptors: descriptors
                .into_iter()
                .map(|(at, held)| Ok((fds.take(at)?, held)))
                .collect::<io::Result<Vec<_>>>()?,
            written: written
                .into_iter()
                .map(|at| fds.take(at))
                .collect::<io::Result<Vec<_>>>()?,
        };
        let volume = Adopting {
            name,
            spec,
            access: group.access,
            connections,
        };
        Ok(Some((volume, export)))
    }

    /// Where the files of a carried volume come from.
    fn source_taken(
        &self,
        carried: Option<CarriedSource>,
        fds: &mut Received,
    ) -> io::Result<(Folder, Source)> {
        match carried {
            Some(from) => {
                let window = self
                    .window
                    .ok_or_else(|| unfit("an unconfined server takes no mounts"))?;
                let source = Source::Mounts {
                    tree: fds.take(from.tree)?,
                    private: fds.take(from.private)?,
                    dev: from.dev,
                    settings: from.settings.clone(),
                    window,
                };
                Ok((Folder::Handed(from.settings), source))
            }
            #[cfg(any(test, feature = "fixture"))]
            None => Ok((Folder::Direct, Source::Path)),
            #[cfg(not(any(test, feature = "fixture")))]
            None => Err(unfit("a folder by its path")),
        }
    }

    fn install(
        &mut self,
        volume: Adopting,
        (export, identity): Made,
        fds: &mut Received,
    ) -> io::Result<()> {
        let name = volume.name;
        self.serve(
            name,
            Opened {
                export,
                access: volume.access,
                identity,
            },
        )?;
        let Some(Serving { served, gate, .. }) =
            self.entries.get(&name).and_then(|e| e.serving.as_ref())
        else {
            return Err(unfit("a carried one does not serve"));
        };
        for (at, state) in volume.connections {
            gate::adopt(gate, served, TcpStream::from(fds.take(at)?), state)?;
        }
        Ok(())
    }
}
