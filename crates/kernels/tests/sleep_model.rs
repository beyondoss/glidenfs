//! Stateright drives `sleep::step` against one volume's server, disk, state
//! file and listening socket.
//!
//! The world is modelled apart from what the launcher believes: what process
//! the server runs, whether the disk is mounted, whether the last process that
//! served synced its data, which token the state file answers to and which
//! tokens a start has had. The launcher does to the world only what an
//! [`Action`] says, and keeps over its own death only [`kept`] and what the
//! disk layer tells it. The environment may at any time: let a client call,
//! hold the volume or let it go; take or refuse an `ADD`; answer a `STOP`;
//! end a process cleanly or not; give the export up; end an attach or release
//! either way; crash the launcher, the server or the machine; and let time
//! pass. The server's lines reach the launcher in the order it said them, so
//! a `BUSY` said before a `STOP` was taken can arrive after it was sent.
//!
//! Histories are unbounded: the kernel only compares times with each other
//! and tokens for where they are, so each state is rebased to one instant and
//! unused tokens are forgotten ([`World::rebase`]). Bounds: one volume, two
//! unread lines of `BUSY`/`IDLE`, and time passing in the steps of [`STEPS`].
//! Volumes do not interact in the kernel. Not covered: an attach or release
//! that a dead launcher leaves running, the bytes on the disk, and what the
//! server does with a token (`resume`, which has its own proof).
//!
//! Rule 7 is checked in every state as well as proven: from each, with a
//! caller and steps that succeed, the volume comes to be served.
use glidenfs_kernels::{
    sleep::{ALERT_AFTER, Action, Event, Phase, Try, Volume, kept, recover, step},
    supervise::{End, MAX_DELAY_MS},
};
use stateright::{Checker, Model, Property};

/// The hold time of the modelled launcher.
const HOLD: u64 = MAX_DELAY_MS;
/// Time passing before a tick: none, short of every deadline, past any.
const STEPS: [u64; 3] = [0, HOLD / 2, HOLD];
/// The instant every state is rebased to.
const NOW: u64 = HOLD;
/// Turns the fair run of rule 7 may take: far above the six helpful events
/// the proof counts, each a few turns of the world.
const TURNS: u32 = 64;

/// A state token. Only where one is held matters.
type Token = u8;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Process {
    None,
    /// Has the state file and has not said `READY`.
    Starting,
    Serving,
    /// Draining; whether it had served.
    Draining {
        served: bool,
    },
    /// Given up: no process, and the server holds the name until a `STOP`.
    Down,
}

/// What the server says.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Line {
    Ready,
    Busy,
    Idle,
    Stopped(End, Option<Token>),
    Refused,
    /// `DOWN`: the server lives and reads on.
    Down,
    /// The end of its output: what is sent to it from now on is lost.
    End,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Disk {
    Attaching,
    Releasing,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    kernel: Volume<Token>,
    /// What the launcher has on disk.
    stored: Option<Token>,
    now: u64,
    process: Process,
    /// The server is ending: it drains and reads no more.
    ending: bool,
    /// The server of a launcher that died still drains; whether its process
    /// had served.
    orphan: Option<bool>,
    /// An `ADD` not yet taken, with its `resume=`.
    add: Option<Option<Token>>,
    /// A `STOP` not yet taken.
    stop: bool,
    lines: Vec<Line>,
    mounted: bool,
    disk: Option<Disk>,
    /// An attach or release that ended and is not yet heard of.
    disk_said: Option<Event<Token>>,
    /// The token the state file answers to.
    file: Option<Token>,
    /// Tokens some start has had.
    spent: u8,
    /// A process has served and none has drained since.
    unsynced: bool,
    /// A client holds the volume.
    busy: bool,
    /// The server's last word of it.
    told: Option<bool>,
    /// A connection waits on the socket.
    calls: bool,
    /// The launcher asked for a stop and has started nothing since.
    asked: bool,
    /// How long the launcher has not heard of a client, `None` while it has.
    idle_for: Option<u64>,
    /// An alert was raised in this streak of failures.
    alerted: bool,
    /// A start took up the saved state.
    resumed: bool,
    /// Set when the launcher did something no state should allow.
    broken: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Step {
    Wait(u64),
    /// The launcher reads the server's next line.
    Read,
    /// The launcher learns how an attach or release ended.
    Learn,
    /// `poll` shows the waiting connection.
    Poll,
    Call,
    Hold(bool),
    /// The server says `BUSY` or `IDLE`.
    Say,
    TakeAdd {
        accept: bool,
    },
    TakeStop,
    Ready,
    GiveUp,
    /// The server ends by itself: every export is drained.
    Shutdown,
    Drained {
        clean: bool,
        saved: bool,
    },
    OrphanEnds {
        clean: bool,
    },
    DiskDone {
        ok: bool,
    },
    LauncherCrash,
    ServerCrash,
    MachineCrash,
}

impl World {
    fn new(mounted: bool) -> Self {
        let mut world = World {
            kernel: recover(None, mounted, HOLD),
            stored: None,
            now: NOW,
            process: Process::None,
            ending: false,
            orphan: None,
            add: None,
            stop: false,
            lines: Vec::new(),
            mounted,
            disk: None,
            disk_said: None,
            file: None,
            spent: 0,
            unsynced: false,
            busy: false,
            told: None,
            calls: false,
            asked: false,
            idle_for: None,
            alerted: false,
            resumed: false,
            broken: None,
        };
        world.rebase();
        world
    }

    /// What is sent to the server now is lost.
    fn deaf(&self) -> bool {
        self.ending || self.lines.contains(&Line::End)
    }

    /// An answer to a `STOP` is on its way.
    fn answered(&self) -> bool {
        self.lines
            .iter()
            .any(|line| matches!(line, Line::Stopped(..)))
    }

    /// Give the kernel one event, store what it says to keep and do what it
    /// says.
    fn tell(&mut self, event: Event<Token>) {
        let (next, action) = step(self.kernel, event, self.now);
        self.kernel = next;
        self.stored = kept(next);
        if next.failures == 0 {
            self.alerted = false;
        }
        match action {
            Action::Nothing => {}
            Action::Stop => {
                if event != Event::Down && self.idle_for != Some(HOLD) {
                    self.broken = Some("8: stopped before the hold time without a client");
                }
                self.asked |= event != Event::Down;
                // One `STOP` at a time: another is not sent before the answer.
                self.stop = !self.deaf() && !self.answered();
            }
            Action::Release => {
                if self.process != Process::None || self.orphan.is_some() || self.add.is_some() {
                    self.broken = Some("1: released while a process may live");
                } else if !self.asked {
                    self.broken = Some("8: released a volume it did not ask to stop");
                } else if self.unsynced {
                    self.broken = Some("1: released after an unclean stop");
                } else if self.disk.is_some() || !self.mounted {
                    self.broken = Some("2: released a disk that is not there or is busy");
                }
                self.disk = Some(Disk::Releasing);
            }
            Action::Attach => {
                if self.disk.is_some() || self.mounted {
                    self.broken = Some("2: attached an attached or busy disk");
                } else if self.process != Process::None {
                    self.broken = Some("2: attached beside a process");
                }
                self.disk = Some(Disk::Attaching);
            }
            Action::Start { token } => {
                if !self.mounted || self.disk.is_some() {
                    self.broken = Some("2: started without its disk");
                } else if self.add.is_some() || self.process != Process::None {
                    self.broken = Some("2: a second start");
                }
                self.asked = false;
                // Held back while the server is ending, and sent to the next.
                self.add = Some(token);
            }
            Action::Alert => {
                if self.alerted {
                    self.broken = Some("7: a streak said twice");
                }
                self.alerted = true;
            }
        }
        if self.kernel.failures >= ALERT_AFTER && !self.alerted {
            self.broken = Some("7: a long streak never said");
        }
    }

    /// The same world seen at [`NOW`], without the tokens nothing holds.
    fn rebase(&mut self) {
        let now = self.now;
        self.kernel.phase = match self.kernel.phase {
            Phase::Awake { idle_since } => Phase::Awake {
                idle_since: idle_since.map(|since| NOW - now.saturating_sub(since).min(HOLD)),
            },
            Phase::Waiting { due, next } => Phase::Waiting {
                due: NOW + due.saturating_sub(now),
                next,
            },
            phase => phase,
        };
        // Past the alert every count behaves alike: the longest delay, said.
        self.kernel.failures = self.kernel.failures.min(ALERT_AFTER + 1);
        self.now = NOW;
        let held = self.held();
        self.spent &= held;
    }

    /// The tokens something holds, as bits.
    fn held(&self) -> u8 {
        let phase = match self.kernel.phase {
            Phase::Resting { token }
            | Phase::Releasing { token }
            | Phase::Asleep { token }
            | Phase::Attaching { token }
            | Phase::Starting { token } => token,
            Phase::Waiting { next, .. } => match next {
                Try::Release(token) | Try::Attach(token) | Try::Start(token) => token,
            },
            Phase::Awake { .. } | Phase::Stopping { .. } => None,
        };
        let lines = self.lines.iter().filter_map(|line| match line {
            Line::Stopped(_, token) => *token,
            _ => None,
        });
        [phase, self.stored, self.file, self.add.flatten()]
            .into_iter()
            .flatten()
            .chain(lines)
            .fold(0, |bits, token| bits | 1 << token)
    }

    /// The token of a state file written now.
    fn mint(&mut self) -> Option<Token> {
        let held = self.held();
        let token = (0..8).find(|token| held & (1 << token) == 0);
        if let Some(token) = token {
            self.spent &= !(1 << token);
        } else {
            self.broken = Some("the model ran out of tokens");
        }
        token
    }

    /// Everything a launcher loses when it dies.
    fn forget(&mut self) {
        self.lines.clear();
        self.add = None;
        self.stop = false;
        self.disk = None;
        self.disk_said = None;
        self.calls = false;
        self.told = None;
        self.idle_for = None;
        self.alerted = false;
    }

    fn actions(&self, actions: &mut Vec<Step>) {
        actions.extend(STEPS.map(Step::Wait));
        if !self.lines.is_empty() {
            actions.push(Step::Read);
        }
        if self.disk_said.is_some() {
            actions.push(Step::Learn);
        }
        if self.calls {
            actions.push(Step::Poll);
        } else if self.process != Process::Serving {
            actions.push(Step::Call);
        }
        actions.push(Step::Hold(!self.busy));
        if self.add.is_some() && !self.deaf() {
            actions.push(Step::TakeAdd { accept: false });
            // The server checks the folder, and a tree another server has.
            if self.mounted && self.orphan.is_none() {
                actions.push(Step::TakeAdd { accept: true });
            }
        } else if self.stop {
            actions.push(Step::TakeStop);
        }
        match self.process {
            Process::Starting => actions.extend([Step::Ready, Step::GiveUp, Step::Shutdown]),
            Process::Serving => {
                actions.extend([Step::GiveUp, Step::Shutdown]);
                if self.told != Some(self.busy) && self.lines.len() < 2 {
                    actions.push(Step::Say);
                }
            }
            Process::Draining { .. } => {
                for (clean, saved) in [(true, true), (true, false), (false, false)] {
                    actions.push(Step::Drained { clean, saved });
                }
            }
            Process::None | Process::Down => {}
        }
        if self.orphan.is_some() {
            actions.extend([true, false].map(|clean| Step::OrphanEnds { clean }));
        }
        if self.disk.is_some() {
            actions.extend([true, false].map(|ok| Step::DiskDone { ok }));
        }
        actions.extend([Step::LauncherCrash, Step::MachineCrash]);
        if !self.lines.contains(&Line::End) {
            actions.push(Step::ServerCrash);
        }
    }

    fn take(&mut self, step: Step) {
        match step {
            Step::Wait(ms) => {
                self.now += ms;
                self.idle_for = self.idle_for.map(|age| (age + ms).min(HOLD));
                self.tell(Event::Tick);
            }
            Step::Read => self.read(),
            Step::Learn => {
                if let Some(event) = self.disk_said.take() {
                    self.tell(event);
                }
            }
            Step::Poll => self.tell(Event::Called),
            Step::Call => self.calls = true,
            Step::Hold(busy) => self.busy = busy,
            Step::Say => {
                self.told = Some(self.busy);
                let word = if self.busy { Line::Busy } else { Line::Idle };
                self.lines.push(word);
            }
            Step::TakeAdd { accept } => self.take_add(accept),
            Step::TakeStop => self.take_stop(),
            Step::Ready => {
                self.process = Process::Serving;
                self.unsynced = true;
                self.calls = false;
                self.told = None;
                self.lines.push(Line::Ready);
            }
            Step::GiveUp => {
                self.process = Process::Down;
                self.lines.push(Line::Down);
            }
            Step::Shutdown => {
                self.ending = true;
                self.add = None;
                self.stop = false;
                self.process = Process::Draining {
                    served: self.process == Process::Serving,
                };
            }
            Step::Drained { clean, saved } => self.drained(clean, saved),
            Step::OrphanEnds { clean } => {
                if self.orphan.take() == Some(true) && clean {
                    self.unsynced = false;
                    // Saved, and said to nobody.
                    self.file = self.mint();
                }
            }
            Step::DiskDone { ok } => {
                let event = match self.disk.take() {
                    Some(Disk::Attaching) => {
                        self.mounted |= ok;
                        Event::Attached { ok }
                    }
                    Some(Disk::Releasing) => {
                        self.mounted &= !ok;
                        Event::Released { ok }
                    }
                    None => return,
                };
                self.disk_said = Some(event);
            }
            Step::LauncherCrash => {
                // The old server's input ends, and it drains what it runs.
                self.orphan = match self.process {
                    Process::Serving => Some(true),
                    Process::Starting => Some(false),
                    Process::Draining { served } => Some(served),
                    Process::None | Process::Down => self.orphan,
                };
                self.process = Process::None;
                self.ending = false;
                self.forget();
                self.kernel = recover(self.stored, self.mounted, HOLD);
            }
            Step::ServerCrash => {
                self.process = Process::None;
                self.ending = false;
                self.add = None;
                self.stop = false;
                self.told = None;
                self.lines.push(Line::End);
            }
            Step::MachineCrash => {
                self.process = Process::None;
                self.ending = false;
                self.orphan = None;
                self.mounted = false;
                self.forget();
                self.kernel = recover(self.stored, false, HOLD);
            }
        }
    }

    fn read(&mut self) {
        if self.lines.is_empty() {
            return;
        }
        let event = match self.lines.remove(0) {
            Line::Ready => {
                self.idle_for = Some(0);
                Event::Ready
            }
            Line::Busy => {
                self.idle_for = None;
                Event::Busy
            }
            Line::Idle => {
                self.idle_for = self.idle_for.or(Some(0));
                Event::Idle
            }
            Line::Stopped(end, token) => Event::Stopped { end, token },
            Line::Refused => Event::Refused,
            Line::Down => Event::Down,
            // The `ADD` held back was never that server's: nothing of this
            // volume ended with it.
            Line::End if self.add.is_some() => return,
            Line::End => Event::Down,
        };
        self.tell(event);
    }

    fn take_add(&mut self, accept: bool) {
        let Some(resume) = self.add.take() else {
            return;
        };
        if !accept {
            self.lines.push(Line::Refused);
            return;
        }
        if let Some(token) = resume {
            if self.spent & (1 << token) != 0 {
                self.broken = Some("3: a token given to two starts");
            }
            self.spent |= 1 << token;
            self.resumed |= self.file == resume;
        }
        // The process may read the file from now on, and empties it.
        self.file = None;
        self.process = Process::Starting;
    }

    fn take_stop(&mut self) {
        self.stop = false;
        match self.process {
            Process::Starting => self.process = Process::Draining { served: false },
            Process::Serving => self.process = Process::Draining { served: true },
            Process::Draining { .. } => {}
            // `STOPPED ... unclean down` or `unknown`.
            Process::Down | Process::None => {
                self.process = Process::None;
                self.lines.push(Line::Stopped(End::Down, None));
            }
        }
    }

    fn drained(&mut self, clean: bool, saved: bool) {
        let Process::Draining { served } = self.process else {
            return;
        };
        self.process = Process::None;
        let line = if clean {
            // The server says clean of an export none of whose processes
            // served: that says nothing of one that served before it.
            if served {
                self.unsynced = false;
            }
            let token = if served && saved { self.mint() } else { None };
            self.file = token;
            Line::Stopped(End::Clean, token)
        } else {
            Line::Stopped(End::Failed, None)
        };
        self.lines.push(line);
        if std::mem::take(&mut self.ending) {
            self.lines.push(Line::End);
        }
    }

    /// Rule 7: a caller waits, every step succeeds, and the volume is served.
    fn comes_to_serve(&self) -> bool {
        let mut world = self.clone();
        (0..TURNS).any(|turn| {
            if world.process == Process::Serving
                && matches!(world.kernel.phase, Phase::Awake { .. })
            {
                return true;
            }
            world.calls |= world.process != Process::Serving;
            let next = if world.orphan.is_some() {
                Step::OrphanEnds { clean: true }
            } else if world.add.is_some() && !world.deaf() {
                Step::TakeAdd {
                    accept: world.mounted,
                }
            } else if world.stop {
                Step::TakeStop
            } else if matches!(world.process, Process::Draining { .. }) {
                Step::Drained {
                    clean: true,
                    saved: true,
                }
            } else if world.process == Process::Starting {
                Step::Ready
            } else if world.disk.is_some() {
                Step::DiskDone { ok: true }
            } else if world.disk_said.is_some() {
                Step::Learn
            } else if !world.lines.is_empty() {
                Step::Read
            } else if turn % 2 == 0 {
                Step::Poll
            } else {
                Step::Wait(HOLD)
            };
            world.take(next);
            world.rebase();
            false
        })
    }
}

struct Sleeping;

impl Model for Sleeping {
    type State = World;
    type Action = Step;

    fn init_states(&self) -> Vec<World> {
        [false, true].map(World::new).to_vec()
    }

    fn actions(&self, world: &World, actions: &mut Vec<Step>) {
        // A broken world is a counterexample already.
        if world.broken.is_none() {
            world.actions(actions);
        }
    }

    fn next_state(&self, world: &World, step: Step) -> Option<World> {
        let mut world = world.clone();
        world.take(step);
        world.rebase();
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("the launcher never breaks a rule", |_, w: &World| {
                w.broken.is_none()
            }),
            Property::always(
                "asleep, nothing runs and no disk is held",
                |_, w: &World| {
                    !matches!(w.kernel.phase, Phase::Asleep { .. })
                        || (!w.mounted && w.process == Process::None && w.orphan.is_none())
                },
            ),
            Property::always("the disk is where the launcher believes", |_, w: &World| {
                let believed = !matches!(
                    w.kernel.phase,
                    Phase::Asleep { .. }
                        | Phase::Attaching { .. }
                        | Phase::Waiting {
                            next: Try::Attach(_),
                            ..
                        }
                );
                w.disk.is_some() || w.disk_said.is_some() || believed == w.mounted
            }),
            Property::always("a caller is served once steps succeed", |_, w: &World| {
                w.comes_to_serve()
            }),
            Property::sometimes("a volume sleeps with its token", |_, w: &World| {
                matches!(w.kernel.phase, Phase::Asleep { token: Some(_) })
            }),
            Property::sometimes("a saved state is taken up", |_, w: &World| {
                w.resumed && w.process == Process::Serving
            }),
            Property::sometimes("a call waits through a release", |_, w: &World| {
                w.calls && matches!(w.kernel.phase, Phase::Releasing { .. })
            }),
            Property::sometimes("BUSY arrives after the STOP was sent", |_, w: &World| {
                w.stop && w.lines.first() == Some(&Line::Busy)
            }),
            Property::sometimes("a release is tried again", |_, w: &World| {
                matches!(
                    w.kernel.phase,
                    Phase::Waiting {
                        next: Try::Release(_),
                        ..
                    }
                )
            }),
            Property::sometimes("a long streak is said", |_, w: &World| w.alerted),
            Property::sometimes("an ADD waits for the next server", |_, w: &World| {
                w.add.is_some() && w.lines.contains(&Line::End)
            }),
        ]
    }
}

#[test]
fn the_sleep_kernel_holds_under_every_interleaving() {
    let checker = Sleeping
        .checker()
        .threads(std::thread::available_parallelism().map_or(1, usize::from))
        .spawn_bfs()
        .join();
    println!("sleep model: {} states", checker.unique_state_count());
    checker.assert_properties();
}

/// A volume in `phase` with no failures behind it.
fn at(phase: Phase<Token>) -> Volume<Token> {
    Volume {
        phase,
        failures: 0,
        hold_ms: HOLD,
    }
}

const TOKEN: Option<Token> = Some(3);

fn stopped(end: End) -> Event<Token> {
    Event::Stopped { end, token: TOKEN }
}

/// Rule 1.
#[test]
fn a_disk_is_released_only_after_a_clean_stop() {
    let stopping = at(Phase::Stopping { again: false });
    let (resting, _) = step(stopping, stopped(End::Clean), 0);
    assert_eq!(resting.phase, Phase::Resting { token: TOKEN });
    assert_eq!(step(resting, Event::Tick, 0).1, Action::Release);
    // A clean stop nobody asked for starts the volume again with its token.
    let awake = at(Phase::Awake {
        idle_since: Some(0),
    });
    let (next, action) = step(awake, stopped(End::Clean), 0);
    assert_eq!(action, Action::Start { token: TOKEN });
    assert_eq!(step(next, Event::Tick, 0).1, Action::Nothing);
    for end in [End::Killed, End::Failed, End::Crashed, End::Down] {
        let (next, _) = step(stopping, stopped(end), 0);
        assert_ne!(step(next, Event::Tick, 0).1, Action::Release, "{end:?}");
    }
    // After a server that gave up, or a start that never served, not even a
    // clean answer releases.
    for phase in [
        Phase::Stopping { again: true },
        Phase::Starting { token: None },
    ] {
        let (next, _) = step(at(phase), stopped(End::Clean), 0);
        assert!(matches!(next.phase, Phase::Starting { .. }), "{next:?}");
    }
}

/// Rule 2.
#[test]
fn one_attach_release_or_start_at_a_time() {
    let under_way = [
        Phase::Releasing { token: TOKEN },
        Phase::Attaching { token: TOKEN },
        Phase::Starting { token: TOKEN },
    ];
    for phase in under_way {
        for event in [Event::Called, Event::Tick, Event::Idle, Event::Busy] {
            assert_eq!(
                step(at(phase), event, HOLD * 2),
                (at(phase), Action::Nothing),
                "{phase:?} {event:?}"
            );
        }
    }
}

/// Rule 3.
#[test]
fn a_token_is_given_to_one_start() {
    let (starting, action) = step(at(Phase::Resting { token: TOKEN }), Event::Called, 0);
    assert_eq!(action, Action::Start { token: TOKEN });
    // Not stored while the process may read the file.
    assert_eq!(kept(starting), None);
    // A refused `ADD` took up nothing: tried again with it, and not stored.
    let (refused, _) = step(starting, Event::Refused, 0);
    assert_eq!(kept(refused), None);
    assert_eq!(
        step(refused, Event::Tick, 0).1,
        Action::Start { token: TOKEN }
    );
    for event in [Event::Down, stopped(End::Killed)] {
        let (mut volume, mut action) = step(starting, event, 0);
        if action == Action::Stop {
            (volume, action) = step(volume, stopped(End::Down), 0);
        }
        assert_eq!(action, Action::Start { token: None }, "{event:?}");
        assert_eq!(kept(volume), None);
    }
}

/// Rule 4.
#[test]
fn an_unclean_stop_starts_again_at_once_without_a_token() {
    let awake = at(Phase::Awake { idle_since: None });
    for volume in [awake, at(Phase::Stopping { again: false })] {
        let (next, action) = step(volume, stopped(End::Crashed), 0);
        assert_eq!(action, Action::Start { token: None });
        assert_eq!(next.phase, Phase::Starting { token: None });
    }
    // A server that is gone is told to stop first.
    assert_eq!(step(awake, Event::Down, 0).1, Action::Stop);
    // A launcher that stored no token knows of no clean stop.
    let volume = recover::<Token>(None, true, HOLD);
    assert_eq!(
        step(volume, Event::Tick, 0).1,
        Action::Start { token: None }
    );
}

/// Rule 5.
#[test]
fn a_failed_release_is_tried_again_and_a_call_starts_the_volume() {
    let releasing = at(Phase::Releasing { token: TOKEN });
    let (failed, _) = step(releasing, Event::Released { ok: false }, 0);
    assert_eq!(step(failed, Event::Tick, 0).1, Action::Release);
    let (_, action) = step(failed, Event::Called, 0);
    assert_eq!(action, Action::Start { token: TOKEN });
}

/// Rule 6.
#[test]
fn a_call_always_wakes() {
    let (_, action) = step(at(Phase::Resting { token: TOKEN }), Event::Called, 0);
    assert_eq!(action, Action::Start { token: TOKEN });
    let (attaching, action) = step(at(Phase::Asleep { token: TOKEN }), Event::Called, 0);
    assert_eq!(action, Action::Attach);
    let (_, action) = step(attaching, Event::Attached { ok: true }, 0);
    assert_eq!(action, Action::Start { token: TOKEN });
}

/// Rule 7: a store that is away for long is tried for ever, further apart up
/// to a ceiling, and said once.
#[test]
fn steps_that_fail_are_tried_for_ever_and_said_once() {
    let mut volume = at(Phase::Asleep { token: TOKEN });
    let (mut now, mut alerts, mut waits) = (0, 0, Vec::new());
    let (next, mut action) = step(volume, Event::Called, now);
    volume = next;
    for _ in 0..4 * ALERT_AFTER {
        assert_eq!(action, Action::Attach, "{volume:?}");
        let (failed, said) = step(volume, Event::Attached { ok: false }, now);
        alerts += u32::from(said == Action::Alert);
        let Phase::Waiting { due, .. } = failed.phase else {
            assert!(matches!(failed.phase, Phase::Waiting { .. }), "{failed:?}");
            return;
        };
        waits.push(due - now);
        now = due;
        (volume, action) = step(failed, Event::Tick, now);
    }
    assert_eq!(alerts, 1);
    assert!(waits.is_sorted(), "{waits:?}");
    assert_eq!(waits.last(), Some(&MAX_DELAY_MS));
    // Served again, the next streak is a new one.
    let (volume, _) = step(volume, Event::Attached { ok: true }, now);
    assert_eq!(step(volume, Event::Ready, now).0.failures, 0);
}

/// Rule 8, and a volume woken by a caller that never becomes a client sleeps
/// again.
#[test]
fn no_stop_before_the_hold_time_without_a_client() {
    let (awake, _) = step(at(Phase::Starting { token: None }), Event::Ready, 10);
    assert_eq!(step(awake, Event::Tick, 9 + HOLD).1, Action::Nothing);
    assert_eq!(step(awake, Event::Tick, 10 + HOLD).1, Action::Stop);
    let (idle, _) = step(awake, Event::Idle, 20);
    assert_eq!(idle, awake, "IDLE starts no new hold time");
    let (held, _) = step(awake, Event::Busy, 20);
    assert_eq!(step(held, Event::Tick, 100 * HOLD).1, Action::Nothing);
    let (left, _) = step(held, Event::Idle, 100 * HOLD);
    assert_eq!(step(left, Event::Tick, 101 * HOLD - 1).1, Action::Nothing);
    assert_eq!(step(left, Event::Tick, 101 * HOLD).1, Action::Stop);
}
