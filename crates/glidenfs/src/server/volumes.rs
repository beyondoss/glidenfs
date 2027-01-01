//! The volumes of the process. One thread owns this and nothing else changes
//! it, so it has no lock. What becomes of each volume is decided by
//! [`tenancy`]; this does what it says.
use super::{
    gate,
    instance::{self, Closed, Opened, Serving, Source, Spec},
    owned_listener,
    protocol::{Add, Folder, Line, Name, Refusal, Said},
    setup::{self, Flags},
};
use crate::metrics::{Build, NotAdded, Now, Part};
use crate::{
    account::{Account, Machine},
    admission,
    export::Export,
    pool::Pool,
    report::report,
    rpc,
    volume::{Pools, Token},
};
use glidenfs_kernels::{
    descriptors::Plan,
    identity::Window,
    tenancy::{self, Action, End, Event, Phase, Tenancy},
};
use std::time::SystemTime;
use std::{
    collections::{HashMap, VecDeque},
    io::{self, PipeWriter, Write},
    net::TcpListener,
    os::fd::OwnedFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Weak, mpsc},
    thread,
    time::Instant,
};

/// Listeners kept for an `ADD` that has not come.
const MOST_WAITING: usize = 1024;
/// How many stopped volumes are remembered, to repeat their answer to a
/// repeated `STOP`.
const REMEMBERED: usize = 4096;

mod takeover;
pub(super) use takeover::CarriedVolumes;

/// For an operator: what one volume's owners hold now.
fn measure(entry: &Entry) -> Now {
    let now = Now::default();
    let serving = entry.serving.as_ref();
    let serves = matches!(entry.tenancy.phase, Phase::Serving { .. }) && serving.is_some();
    now.serving.set(u64::from(serves));
    now.instance.set(entry.instance);
    entry.account.measure(&now);
    if let Some(serving) = serving {
        if !serving.served.measure(&now) {
            now.unread(Part::Requests);
        }
        serving.export.core.measure(&now);
        if let Some(owners) = serving.export.owners.as_deref() {
            owners.measure(&now);
        }
    }
    now
}

/// What a volume's threads tell the owner of [`Volumes`].
pub(super) enum Done {
    Opened(Name, u64, io::Result<Box<Opened>>),
    Closed(Name, u64, Closed),
    /// The instance of this number panicked.
    Tripped(Name, u64),
    Beat(Name, u64, bool),
}

/// The way back to the owner: a message, and a byte that wakes its poll.
#[derive(Clone)]
pub(super) struct Mail {
    done: mpsc::Sender<Done>,
    wake: Arc<PipeWriter>,
}

impl Mail {
    pub(super) fn new(done: mpsc::Sender<Done>, wake: PipeWriter) -> io::Result<Self> {
        rustix::io::ioctl_fionbio(&wake, true)?;
        Ok(Self {
            done,
            wake: Arc::new(wake),
        })
    }

    pub(super) fn send(&self, done: Done) {
        // The owner is gone only with the process.
        if self.done.send(done).is_ok() {
            // A full pipe already wakes it.
            (&*self.wake).write_all(&[0]).ok();
        }
    }
}

/// The instances to ask whether clients hold them, by name and number.
pub(super) type Watched = Arc<crate::sync::Ranked<HashMap<Name, Watch>>>;

#[derive(Clone)]
pub(super) struct Watch {
    pub(super) instance: u64,
    pub(super) export: Weak<Export>,
    /// Where a fixture's fault file is.
    #[cfg(feature = "fixture")]
    pub(super) root: String,
}

struct Entry {
    tenancy: Tenancy,
    spec: Arc<Spec>,
    listener: Option<TcpListener>,
    /// The client records go before the next instance reads them.
    restored: bool,
    /// For the first instance alone.
    saved: Option<Token>,
    /// What the last clean close saved.
    left: Option<Token>,
    /// The number of the instance that serves or is being opened.
    instance: u64,
    serving: Option<Serving>,
    identity: Option<[u8; 18]>,
    /// What the volume holds of the machine from `ADD` to its end.
    account: Arc<Account>,
    /// When a stop asked for is overdue.
    due: Option<Instant>,
}

pub(super) struct Volumes {
    flags: Arc<Flags>,
    /// The host ids volumes are served as; none in an unconfined fixture.
    window: Option<Window>,
    event_loop: Arc<rpc::Loop>,
    pools: Pools,
    connections: Arc<Pool>,
    machine: Arc<Machine>,
    /// The handles, and data descriptors, one volume may pin.
    table: usize,
    entries: HashMap<Name, Entry>,
    /// The threads opening or closing an instance, by its number, each with the
    /// volume's name and what it was added with. One whose stop was given up
    /// stays until its disk answers: its folder is not taken meanwhile.
    running: HashMap<u64, (Name, Arc<Spec>)>,
    /// Closes no thread could be made for yet.
    unstarted: Vec<(Name, u64, Serving)>,
    /// Listeners `LISTEN` left.
    waiting: HashMap<Name, TcpListener>,
    /// Volumes stopped, oldest first, with the answer each had.
    gone: VecDeque<(Name, End, Option<Token>)>,
    mail: Mail,
    watched: Watched,
    instances: u64,
    started: Instant,
    /// Lines to say.
    said: Vec<Said>,
    stopping: bool,
    /// ADDs that started nothing, by why.
    not_added: [u64; NotAdded::ALL.len()],
    /// A volume did not end clean while the server was stopping.
    unclean: bool,
    /// Why the last volume that could not be opened was not.
    #[cfg_attr(not(any(test, feature = "fixture")), allow(dead_code))]
    failure: Option<io::Error>,
}

impl Volumes {
    pub(super) fn new(
        flags: Flags,
        window: Option<Window>,
        plan: &Plan,
        memory: usize,
        event_loop: Arc<rpc::Loop>,
        mail: Mail,
    ) -> Self {
        Self {
            flags: Arc::new(flags),
            window,
            event_loop,
            pools: Pools::new(plan),
            connections: Pool::new(admission::connections(plan.connections)),
            machine: Machine::new(memory, plan.objects, memory / 2),
            table: plan.table,
            entries: HashMap::new(),
            running: HashMap::new(),
            unstarted: Vec::new(),
            waiting: HashMap::new(),
            gone: VecDeque::new(),
            mail,
            watched: Arc::new(crate::sync::Ranked::vital(
                crate::sync::Rank::Leaf,
                HashMap::new(),
            )),
            instances: 0,
            started: Instant::now(),
            said: Vec::new(),
            stopping: false,
            not_added: [0; NotAdded::ALL.len()],
            unclean: false,
            failure: None,
        }
    }

    pub(super) fn watched(&self) -> Watched {
        Arc::clone(&self.watched)
    }

    /// The lines said since the last call.
    pub(super) fn said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.said)
    }

    /// What a client that connects now has missed: what is served and held,
    /// and what was given up. `SERVING` and not `READY`, which answers the
    /// `ADD` a client is about to send.
    pub(super) fn now(&self) -> Vec<Said> {
        let mut said = Vec::new();
        for (&name, entry) in &self.entries {
            let tenancy = entry.tenancy;
            match tenancy.phase {
                Phase::Serving { .. } | Phase::Opening | Phase::Reopening if tenancy.served => {
                    said.push(Said::Serving(name));
                    said.extend(tenancy.told.map(|busy| Said::Held(name, busy)));
                }
                Phase::Down => said.push(Said::Down(name)),
                _ => {}
            }
        }
        said
    }

    /// Whether every volume has ended after [`Self::stop_all`].
    pub(super) fn ended(&self) -> Option<io::Result<()>> {
        if !self.stopping || !self.entries.is_empty() {
            return None;
        }
        Some(if self.unclean {
            Err(io::Error::other("a volume did not stop clean"))
        } else {
            Ok(())
        })
    }

    /// Stop every volume, side by side, and take no more.
    pub(super) fn stop_all(&mut self) {
        if std::mem::replace(&mut self.stopping, true) {
            return;
        }
        self.waiting.clear();
        let names: Vec<Name> = self.entries.keys().copied().collect();
        for name in names {
            self.step(name, Event::Stop);
        }
    }

    /// One command of a client, with the descriptors sent with it; what is
    /// returned is for that client alone.
    pub(super) fn command(&mut self, line: Line, fds: Vec<OwnedFd>) -> Option<Said> {
        match line {
            Line::Stop(name) => self.stop(name),
            Line::Listen(name) => self.listen(name, fds),
            Line::Add(add) => self.add(*add, fds),
            Line::Metrics => return Some(Said::Metrics(self.metrics(fds))),
        }
        None
    }

    /// Write the metrics into the one file sent.
    /// Nothing here waits: a volume whose lock is held is said to be unread.
    fn metrics(&self, fds: Vec<OwnedFd>) -> bool {
        let volumes: Vec<_> = self
            .entries
            .iter()
            .map(|(&(address, port), entry)| {
                let label = format!("volume=\"{address}:{port}\"");
                (label, &entry.account.stats, measure(entry))
            })
            .collect();
        let volumes: Vec<_> = volumes
            .iter()
            .map(|(label, stats, now)| (label.as_str(), *stats, now))
            .collect();
        let text = crate::metrics::text(&volumes, &self.measure());
        let Ok([page]) = <[OwnedFd; 1]>::try_from(fds) else {
            return false;
        };
        crate::handover::put(page, text.as_str())
            .map_err(|e| report(format_args!("metrics not written: {e}")))
            .is_ok()
    }

    /// The process's own.
    fn measure(&self) -> Now {
        let now = Now::default();
        self.machine.measure(&now);
        now.fenced.set(crate::fence::fenced());
        for (why, count) in self.not_added.iter().enumerate() {
            if let Some(not_added) = NotAdded::ALL
                .get(why)
                .and_then(|&why| now.not_added.of(why))
            {
                not_added.set(*count);
            }
        }
        if let Some(build) = now.build.of(Build::This) {
            build.set(1_u64);
        }
        let started = SystemTime::now()
            .checked_sub(self.started.elapsed())
            .and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok());
        if let Some(started) = started {
            now.started.set(started.as_secs());
        }
        now
    }

    fn stop(&mut self, name: Name) {
        self.waiting.remove(&name);
        if self.entries.contains_key(&name) {
            self.step(name, Event::Stop);
            return;
        }
        let before = self.gone.iter().find(|(other, ..)| *other == name);
        self.said.push(match before {
            Some(&(_, end, saved)) => Said::Stopped(name, end, saved),
            None => Said::Unknown(name),
        });
    }

    fn listen(&mut self, name: Name, fds: Vec<OwnedFd>) {
        let held = owned_listener(name, fds).and_then(|listener| {
            if self.waiting.len() < MOST_WAITING || self.waiting.contains_key(&name) {
                Ok(listener)
            } else {
                Err(crate::invalid("too many listeners waiting"))
            }
        });
        match held {
            Ok(listener) => drop(self.waiting.insert(name, listener)),
            Err(e) => {
                report(format_args!("export {}: listener not taken: {e}", name.1));
                self.said.push(Said::ListenRefused(name));
            }
        }
    }

    /// `ADD`: one more volume, or why not. Repeating one that serves repeats
    /// its `READY`, and one given up its `DOWN`.
    fn add(&mut self, add: Add, fds: Vec<OwnedFd>) {
        let name = add.name;
        // Taken whatever becomes of this ADD: a refused one is sent again, in
        // full.
        let listener = self.waiting.remove(&name);
        if let Some(entry) = self.entries.get(&name) {
            let tenancy = entry.tenancy;
            let said = if tenancy.stop_asked || tenancy.phase == Phase::Stopping {
                Some(Said::Refused(name, Refusal::Stopping))
            } else if !entry.spec.same(&add) {
                Some(Said::Refused(name, Refusal::Exists))
            } else if tenancy.phase == Phase::Down {
                Some(Said::Down(name))
            } else {
                tenancy.served.then_some(Said::Ready(name))
            };
            self.said.extend(said);
            return;
        }
        if let Err((why, e)) = self.admit(add, fds, listener) {
            report(format_args!("export {}: not added: {e}", name.1));
            self.failure = Some(e);
            if let Some(count) = self.not_added.get_mut(why as usize) {
                *count = count.saturating_add(1);
            }
            self.said.push(Said::Refused(name, why));
        }
    }

    /// Check a volume that is not here, take its places and start opening it.
    fn admit(
        &mut self,
        add: Add,
        fds: Vec<OwnedFd>,
        listener: Option<TcpListener>,
    ) -> Result<(), (Refusal, io::Error)> {
        let invalid = |e| (Refusal::Invalid, e);
        if self.stopping {
            return Err((
                Refusal::Stopping,
                io::Error::other("the server is stopping"),
            ));
        }
        let Add {
            name,
            root,
            grant,
            restored,
            resume,
            folder,
        } = add;
        self.not_taken(|spec| overlap(&spec.root, &root))?;
        let source = self.source(&folder, fds).map_err(invalid)?;
        // One volume a file system: that is what keeps one volume's mounts
        // from another's files, its key and records among them.
        if let Some(dev) = source.dev() {
            self.not_taken(|spec| spec.source.dev() == Some(dev))?;
        }
        let spec = Spec {
            root,
            grant,
            folder,
            source,
        };
        // The words are checked before anything is taken.
        setup::group(&self.flags, &spec.words(name)).map_err(invalid)?;
        let account = Account::open(&self.machine, self.table).ok_or_else(|| {
            let e = io::Error::other("no memory or descriptors left for one more volume");
            (Refusal::Full, e)
        })?;
        let listener = match listener {
            Some(listener) => listener,
            None => TcpListener::bind(name).map_err(|e| (Refusal::Listen, e))?,
        };
        self.entries.insert(
            name,
            Entry {
                tenancy: tenancy::new(),
                spec: Arc::new(spec),
                listener: Some(listener),
                restored,
                saved: resume,
                left: None,
                instance: 0,
                serving: None,
                identity: None,
                account,
                due: None,
            },
        );
        self.open(name);
        Ok(())
    }

    /// Refuse what `has` finds at a volume here, or at one given up on whose
    /// thread still holds it.
    fn not_taken(&self, has: impl Fn(&Spec) -> bool) -> Result<(), (Refusal, io::Error)> {
        let held = self.running.iter().find(|&(instance, (name, spec))| {
            self.entries
                .get(name)
                .is_none_or(|e| e.instance != *instance)
                && has(spec)
        });
        if let Some((_, ((_, port), _))) = held {
            let why = format!(
                "export {port} has not let go of this folder: its disk has not answered its stop"
            );
            return Err((Refusal::Stopping, io::Error::other(why)));
        }
        match self.entries.iter().find(|(_, e)| has(&e.spec)) {
            Some(((_, port), _)) => {
                let why = format!("another export serves this folder: export {port}");
                Err((
                    Refusal::Exists,
                    io::Error::new(io::ErrorKind::InvalidData, why),
                ))
            }
            None => Ok(()),
        }
    }

    fn source(&self, folder: &Folder, fds: Vec<OwnedFd>) -> io::Result<Source> {
        match folder {
            Folder::Handed(settings) => {
                let window = self
                    .window
                    .ok_or_else(|| crate::invalid("an unconfined server takes no mounts"))?;
                let Ok([tree, private]) = <[OwnedFd; 2]>::try_from(fds) else {
                    return Err(crate::invalid("ADD takes two mounts"));
                };
                let dev = super::accept_mounts(window, &tree, &private)?;
                super::owned::Settings::parse(settings)?.owned(window.count())?;
                Ok(Source::Mounts {
                    tree,
                    private,
                    dev,
                    settings: settings.clone(),
                    window,
                })
            }
            #[cfg(any(test, feature = "fixture"))]
            Folder::Direct => Ok(Source::Path),
        }
    }

    /// Start opening an instance of `name`.
    fn open(&mut self, name: Name) {
        self.instances = self.instances.saturating_add(1);
        let Some(entry) = self.entries.get_mut(&name) else {
            return;
        };
        entry.instance = self.instances;
        let spec = Arc::clone(&entry.spec);
        self.running
            .insert(self.instances, (name, Arc::clone(&spec)));
        let flags = Arc::clone(&self.flags);
        let shares = self.pools.share(Arc::clone(&entry.account));
        let mail = self.mail.clone();
        let instance = entry.instance;
        let words = spec.words(name);
        let (restored, saved) = (entry.restored, entry.saved.take());
        let started = thread::Builder::new()
            .name("glidenfs-open".into())
            .spawn(move || {
                let _label = crate::report::labelled(Some(name.1));
                let opened = catch_unwind(AssertUnwindSafe(|| {
                    instance::open(&flags, &spec, &words, shares, restored, saved)
                }))
                .unwrap_or_else(|_| Err(io::Error::other("opening the volume panicked")));
                mail.send(Done::Opened(name, instance, opened.map(Box::new)));
            });
        if let Err(e) = started {
            self.mail.send(Done::Opened(name, instance, Err(e)));
        }
    }

    pub(super) fn done(&mut self, done: Done) {
        // Its thread is over, whether or not anyone still waits for it.
        if let Done::Opened(_, instance, _) | Done::Closed(_, instance, _) = &done {
            self.running.remove(instance);
        }
        match done {
            // A word of an instance a stop gave up on changes nothing.
            Done::Opened(name, instance, opened) if self.current(name, instance) => {
                self.opened(name, opened);
            }
            Done::Closed(name, instance, closed) if self.current(name, instance) => {
                if let Some(entry) = self.entries.get_mut(&name) {
                    entry.left = closed.saved;
                }
                self.step(
                    name,
                    Event::Closed {
                        drained: closed.drained,
                    },
                );
            }
            Done::Tripped(name, instance) if self.current(name, instance) => {
                let now = self.now_ms();
                self.step(name, Event::Tripped { now });
            }
            Done::Beat(name, instance, busy) if self.current(name, instance) => {
                self.step(name, Event::Beat { busy });
            }
            Done::Opened(..) | Done::Closed(..) | Done::Tripped(..) | Done::Beat(..) => {}
        }
    }

    fn current(&self, name: Name, instance: u64) -> bool {
        self.entries
            .get(&name)
            .is_some_and(|e| e.instance == instance)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// An instance was opened, or was not.
    fn opened(&mut self, name: Name, opened: io::Result<Box<Opened>>) {
        let served = opened.and_then(|opened| {
            let export = Arc::clone(&opened.export);
            // Starts State's clock, so grace runs from here.
            self.serve(name, *opened)?;
            export.core.tick();
            Ok(())
        });
        match served {
            Ok(()) => {
                if let Some(entry) = self.entries.get_mut(&name) {
                    // Its records are gone: what its clients write is kept.
                    entry.restored = false;
                }
                let now = self.now_ms();
                self.step(name, Event::Opened { now });
            }
            Err(e) => {
                report(format_args!("export {}: {e}", name.1));
                self.failure = Some(e);
                self.step(name, Event::OpenFailed);
            }
        }
    }

    /// Put an instance on the loop.
    fn serve(&mut self, name: Name, opened: Opened) -> io::Result<()> {
        let Opened {
            export,
            access,
            identity,
        } = opened;
        let twin = identity.is_some()
            && self
                .entries
                .iter()
                .any(|(&other, e)| other != name && e.identity == identity);
        let entry = self
            .entries
            .get_mut(&name)
            .ok_or_else(|| io::Error::other("the volume is gone"))?;
        let listener = match (&entry.listener, twin) {
            (_, true) => Err(io::Error::other("duplicate export identity")),
            (None, _) => Err(io::Error::other("the listener is gone")),
            (Some(listener), _) => listener.try_clone(),
        };
        let listener = match listener {
            Ok(listener) => listener,
            Err(e) => {
                instance::release(export);
                return Err(e);
            }
        };
        let instance = entry.instance;
        let mail = self.mail.clone();
        export.fence.name(name.1);
        let served = self.event_loop.serve(
            Arc::clone(&export),
            Box::new(move || mail.send(Done::Tripped(name, instance))),
        );
        let ports = export.volume.ports();
        let gate = gate::gate(access, ports, self.connections.share());
        let accept = gate::accept(Arc::clone(&gate), served.clone());
        let listening = self.event_loop.listen(listener, Box::new(accept))?;
        let watch = Watch {
            instance,
            export: Arc::downgrade(&export),
            #[cfg(feature = "fixture")]
            root: entry.spec.root.clone(),
        };
        crate::sync::lock_io(&self.watched)?.insert(name, watch);
        entry.identity = identity;
        entry.serving = Some(Serving {
            listening,
            served,
            export,
            gate,
        });
        Ok(())
    }

    /// Give the kernel one event of `name` and do what it says.
    fn step(&mut self, name: Name, event: Event) {
        let Some(entry) = self.entries.get_mut(&name) else {
            return;
        };
        let (next, action) = tenancy::step(entry.tenancy, event);
        entry.tenancy = next;
        if (next.stop_asked || next.phase == Phase::Stopping) && entry.due.is_none() {
            entry.due = Instant::now().checked_add(super::drain_deadline());
        }
        match action {
            Action::Nothing => {}
            Action::Open => self.open(name),
            Action::Announce => self.said.push(Said::Ready(name)),
            Action::Close => self.close(name),
            Action::Tell { busy } => self.said.push(Said::Held(name, busy)),
            Action::Refuse => {
                self.entries.remove(&name);
                self.said.push(Said::Refused(name, Refusal::Invalid));
            }
            Action::GiveUp => {
                report(format_args!(
                    "export {}: down after too many failures in a row",
                    name.1
                ));
                entry.listener = None;
                self.said.push(Said::Down(name));
                if self.stopping {
                    self.step(name, Event::Stop);
                }
            }
            Action::Finished { end } => self.finished(name, end),
        }
    }

    /// Give up on each stop that has had its time: a volume whose disk does
    /// not answer holds up no other, and not the process.
    pub(super) fn expire(&mut self) {
        for (name, instance, serving) in std::mem::take(&mut self.unstarted) {
            self.start_close(name, instance, serving);
        }
        let now = Instant::now();
        let overdue: Vec<Name> = self
            .entries
            .iter()
            .filter(|(_, e)| e.due.is_some_and(|due| due <= now))
            .map(|(&name, _)| name)
            .collect();
        for name in overdue {
            report(format_args!(
                "export {}: stop overdue: what it had not written may be lost, and its folder stays held until its disk answers",
                name.1
            ));
            self.step(name, Event::Overdue);
        }
    }

    /// The instance that serves `name` goes.
    fn close(&mut self, name: Name) {
        if let Ok(mut watched) = crate::sync::lock_io(&self.watched) {
            watched.remove(&name);
        }
        let Some(entry) = self.entries.get_mut(&name) else {
            return;
        };
        let instance = entry.instance;
        let Some(serving) = entry.serving.take() else {
            // Never on the loop: nothing to drain.
            self.mail.send(Done::Closed(
                name,
                instance,
                Closed {
                    drained: true,
                    saved: None,
                },
            ));
            return;
        };
        self.running
            .insert(instance, (name, Arc::clone(&entry.spec)));
        self.start_close(name, instance, serving);
    }

    /// Close `serving` on a thread of its own, or keep it for the next turn if
    /// none can be made: never here, where a disk would stop every volume and
    /// a change of identity would end the process.
    fn start_close(&mut self, name: Name, instance: u64, serving: Serving) {
        let mail = self.mail.clone();
        let port = name.1;
        #[cfg(feature = "fixture")]
        let spec = self
            .running
            .get(&instance)
            .map(|(_, spec)| Arc::clone(spec));
        // Kept here until the thread is there to take it.
        let (give, take) = mpsc::sync_channel::<Serving>(1);
        let started = thread::Builder::new()
            .name("glidenfs-close".into())
            .spawn(move || {
                let _label = crate::report::labelled(Some(port));
                if let Ok(serving) = take.recv() {
                    let closed = catch_unwind(AssertUnwindSafe(|| {
                        #[cfg(feature = "fixture")]
                        if let Some(spec) = &spec {
                            super::fault::at_close(&spec.root);
                        }
                        instance::close(serving, port)
                    }))
                    .unwrap_or_else(|_| {
                        report(format_args!("closing the volume panicked"));
                        Closed {
                            drained: false,
                            saved: None,
                        }
                    });
                    mail.send(Done::Closed(name, instance, closed));
                }
            });
        match started {
            Ok(_) => drop(give.send(serving)),
            Err(e) => {
                report(format_args!("export {port}: no thread to close it: {e}"));
                self.unstarted.push((name, instance, serving));
            }
        }
    }

    /// `name` has ended and nothing is held for it.
    fn finished(&mut self, name: Name, end: End) {
        let saved = self.entries.remove(&name).and_then(|e| e.left);
        self.unclean |= self.stopping && end != End::Clean;
        self.gone.retain(|(other, ..)| *other != name);
        if self.gone.len() >= REMEMBERED {
            self.gone.pop_front();
        }
        self.gone.push_back((name, end, saved));
        self.said.push(Said::Stopped(name, end, saved));
    }

    /// Why the last volume that could not be opened was not: what a fixture's
    /// server ends with.
    #[cfg(any(test, feature = "fixture"))]
    pub(super) fn failed(&mut self) -> Option<io::Error> {
        self.failure.take()
    }

    /// Whether every volume added serves.
    #[cfg(any(test, feature = "fixture"))]
    pub(super) fn all_serve_now(&self) -> bool {
        self.entries.values().all(|e| e.tenancy.served)
    }
}

/// Whether one root is the other or inside it.
fn overlap(a: &str, b: &str) -> bool {
    let (a, b) = (std::path::Path::new(a), std::path::Path::new(b));
    a.starts_with(b) || b.starts_with(a)
}

#[cfg(test)]
mod tests;
