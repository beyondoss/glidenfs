//! The control socket over the real binary (ARCHITECTURE, "The control
//! socket"): one command is one message, one answer or event is one message,
//! and nothing a client does or fails to do holds up the server. The clients
//! here are raw sockets beside the launcher's, which reads as it is told.
use crate::{
    launched::{Folder, LO, Launched, MOST_SENT, dial, receive, send, signal},
    launcher::folders,
    server::Turn,
    wire::{Res, fail},
};
use hegel::{TestCase, generators as gs};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::Signal,
};
use std::{
    net::TcpListener,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::{Duration, Instant},
};

/// Long enough for anything the server says at once.
const SOON: Duration = Duration::from_secs(10);
/// Long enough for a server that owes a client messages to hand them over.
const QUIET: Duration = Duration::from_millis(300);
/// More messages than a socket takes before it is full (about 270).
const FULL: u16 = 400;

/// A client that reads only when the test does.
struct Raw(OwnedFd);

enum Heard {
    Said(String),
    Closed,
    Nothing,
}

impl Raw {
    fn connect(server: &Launched) -> Res<Self> {
        dial(&server.socket).map(Self)
    }

    fn say(&self, words: &str) -> Res<()> {
        send(&self.0, words.as_bytes(), &[])
    }

    /// Whether something is there within `wait`, without taking it.
    fn waiting(&self, wait: Duration) -> Res<bool> {
        let limit = Timespec::try_from(wait).map_err(|e| e.to_string())?;
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        poll(&mut fds, Some(&limit)).map_err(|e| e.to_string())?;
        Ok(!fds[0].revents().is_empty())
    }

    fn heard(&self, wait: Duration) -> Res<Heard> {
        if !self.waiting(wait)? {
            return Ok(Heard::Nothing);
        }
        Ok(receive(&self.0).map_or(Heard::Closed, Heard::Said))
    }

    /// The next message but `BUSY` and `IDLE` is `wanted`.
    fn expect(&self, wanted: &str) -> Res<()> {
        loop {
            match self.heard(SOON)? {
                Heard::Said(s) if s.starts_with("BUSY ") || s.starts_with("IDLE ") => {}
                Heard::Said(s) if s == wanted => return Ok(()),
                Heard::Said(s) => return fail(format!("expected {wanted:?}, got {s:?}")),
                Heard::Closed => return fail(format!("expected {wanted:?}, was dropped")),
                Heard::Nothing => return fail(format!("expected {wanted:?}, heard nothing")),
            }
        }
    }

    /// Take everything said until nothing more comes; whether it was dropped.
    fn drain(&self, into: &mut Vec<String>) -> Res<bool> {
        loop {
            match self.heard(QUIET)? {
                Heard::Said(s) => into.push(s),
                Heard::Closed => return Ok(true),
                Heard::Nothing => return Ok(false),
            }
        }
    }
}

fn stop_of(port: u16) -> String {
    format!("STOP {LO} {port}")
}

/// What a `STOP` of a name never added is answered.
fn unknown(port: u16) -> String {
    format!("STOPPED {LO} {port} unclean unknown")
}

fn add_of(folder: &Folder) -> String {
    let root = folder.root.display();
    format!("ADD {LO} {} {root} {LO} direct", folder.port)
}

/// The descriptors the server holds.
fn held(server: &Launched) -> Res<usize> {
    std::fs::read_dir(format!("/proc/{}/fd", server.child.id()))
        .map(Iterator::count)
        .map_err(|e| e.to_string())
}

/// Stop the server while `act` runs, so that it reads late all that was sent.
fn while_stopped(server: &mut Launched, act: impl FnOnce(&mut Launched) -> Res<()>) -> Res<()> {
    signal(server.child.id(), Signal::STOP)?;
    let done = act(server);
    signal(server.child.id(), Signal::CONT)?;
    done
}

// The first of the three bugs of the byte stream: a client found gone while
// an answer was said moved the others, and the server read one that had said
// nothing, for good.
#[test]
fn a_client_lost_while_others_speak_moves_no_one() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("control-lost", 1)?;
    let mut server = Launched::start(&[])?;
    server.serve(&folders[0], "")?;
    server.hears("IDLE", &folders[0])?;
    let serving = format!("SERVING {LO} {}", folders[0].port);
    let [lost, quiet, speaker] = [(); 3].map(|()| Raw::connect(&server));
    let (lost, quiet, speaker) = (lost?, quiet?, speaker?);
    for client in [&lost, &quiet, &speaker] {
        client.expect(&serving)?;
    }
    while_stopped(&mut server, |server| {
        drop(lost);
        speaker.say(&stop_of(1))?;
        server.tell(&stop_of(2))
    })?;
    server.expect_all(&[unknown(1), unknown(2)])?;
    server.tell(&stop_of(3))?;
    server.expect(&unknown(3))?;
    let mut said = Vec::new();
    assert!(!quiet.drain(&mut said)?, "the quiet client was dropped");
    said.retain(|s| s.starts_with("STOPPED "));
    said.sort();
    assert_eq!(said, [unknown(1), unknown(2), unknown(3)]);
    Ok(())
}

// The other two: a `LISTEN` behind a `STOP`, read late, had its descriptor
// tied to the wrong line, and then cost the launcher its connection. The
// launcher holds the port, so `READY` says the server took its socket.
#[test]
fn commands_read_late_keep_their_borders_and_descriptors() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("control-late", 1)?;
    let folder = &folders[0];
    let listener = TcpListener::bind((LO, folder.port)).map_err(|e| e.to_string())?;
    let mut server = Launched::start(&[])?;
    server.tell(&stop_of(1))?;
    server.expect(&unknown(1))?;
    while_stopped(&mut server, |server| {
        server.tell(&stop_of(2))?;
        server.listen(folder, &listener)?;
        (3..64).try_for_each(|n| server.tell(&stop_of(n)))
    })?;
    for n in 2..64 {
        server.expect(&unknown(n))?;
    }
    server.serve(folder, "")?;
    assert_eq!(server.stop(folder)?, "clean");
    Ok(())
}

// A message that is no command is answered to its sender alone, saying why;
// its descriptors are closed and its sender stays.
#[test]
fn a_message_that_is_no_command_is_refused_and_its_sender_stays() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Launched::start(&[])?;
    let sender = Raw::connect(&server)?;
    sender.say(&stop_of(1))?;
    sender.expect(&unknown(1))?;
    server.expect(&unknown(1))?;
    let before = held(&server)?;
    let (read, write) = std::io::pipe().map_err(|e| e.to_string())?;
    let (stop, long) = (stop_of(2), vec![b'x'; 40_000]);
    let lined = format!("{stop}\n");
    let cases: [(&str, &[u8], usize, &str); 10] = [
        ("longer than any command", &long, 0, "truncated"),
        (
            "a STOP with a descriptor",
            stop.as_bytes(),
            1,
            "descriptors",
        ),
        (
            "more than any command takes",
            stop.as_bytes(),
            MOST_SENT,
            "descriptors",
        ),
        ("words of no command", b"STOP nothing", 0, "invalid"),
        ("the same with descriptors", b"STOP nothing", 2, "invalid"),
        ("a line, as on a stream", lined.as_bytes(), 0, "invalid"),
        (
            "two in one",
            b"STOP 127.0.0.1 2\nSTOP 127.0.0.1 3",
            0,
            "invalid",
        ),
        ("not text", b"\xff\xfe", 0, "invalid"),
        ("empty", b"", 0, "invalid"),
        (
            "a newline in a path",
            b"ADD 127.0.0.1 2 /no\nwhere 127.0.0.1 direct",
            0,
            "invalid",
        ),
    ];
    let pipes = |n: usize| -> Vec<BorrowedFd<'_>> {
        [read.as_fd(), write.as_fd()]
            .into_iter()
            .cycle()
            .take(n)
            .collect()
    };
    for (what, message, descriptors, why) in cases {
        send(&sender.0, message, &pipes(descriptors))?;
        sender
            .expect(&format!("REFUSED MESSAGE {why}"))
            .map_err(|e| format!("{what}: {e}"))?;
    }
    // `ADD` and `LISTEN` answer a wrong count by the name they have.
    for (command, descriptors, refused) in [
        (
            format!("ADD {LO} 2 /nowhere {LO} direct"),
            3,
            format!("REFUSED ADD {LO} 2 invalid"),
        ),
        (
            format!("LISTEN {LO} 4"),
            0,
            format!("REFUSED LISTEN {LO} 4"),
        ),
        (
            format!("LISTEN {LO} 4"),
            2,
            format!("REFUSED LISTEN {LO} 4"),
        ),
    ] {
        send(&sender.0, command.as_bytes(), &pipes(descriptors))?;
        sender.expect(&refused)?;
        server.expect(&refused)?;
    }
    sender.say(&stop_of(5))?;
    sender.expect(&unknown(5))?;
    // The launcher heard no other's refusal.
    server.expect(&unknown(5))?;
    assert_eq!(held(&server)?, before, "a refused message's descriptor");
    Ok(())
}

// A client that takes nothing is dropped, and the server says so; meanwhile
// every other command is answered at once.
#[test]
fn a_client_that_takes_nothing_is_dropped_and_holds_nobody_up() -> Res<()> {
    let _turn = Turn::real_lease();
    let mut server = Launched::start(&[])?;
    let silent = Raw::connect(&server)?;
    let end = Instant::now() + SOON * 3;
    let mut n = 0_u16;
    while !server.stderr().contains("took no message was dropped") {
        if Instant::now() >= end {
            return fail(format!("still there after {n}: {}", server.stderr()));
        }
        for _ in 0..100 {
            n = n.wrapping_add(1).max(1);
            let asked = Instant::now();
            server.tell(&stop_of(n))?;
            server.expect(&unknown(n))?;
            let took = asked.elapsed();
            assert!(took < Duration::from_millis(700), "{n} waited {took:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // It has what its socket took, and then the end.
    let mut said = Vec::new();
    assert!(silent.drain(&mut said)?, "not closed");
    assert!(!said.is_empty());
    Ok(())
}

// What a client's socket has no room for is kept for it, in order, also past
// the server's own end.
#[test]
fn a_client_that_is_behind_loses_nothing_even_at_exit() -> Res<()> {
    let _turn = Turn::real_lease();
    for exits in [false, true] {
        let folders = folders("control-behind", 1)?;
        let mut server = Launched::start(&[])?;
        server.serve(&folders[0], "")?;
        server.hears("IDLE", &folders[0])?;
        let behind = Raw::connect(&server)?;
        behind.expect(&format!("SERVING {LO} {}", folders[0].port))?;
        for n in 1..=FULL {
            server.tell(&stop_of(n))?;
            server.expect(&unknown(n))?;
        }
        let port = folders[0].port;
        if exits {
            server.terminate()?;
            server.expect(&format!("STOPPED {LO} {port} clean"))?;
            // The server has nothing left to do but hand over what it owes: it
            // is still there to do it for a client that reads late.
            std::thread::sleep(QUIET / 2);
        }
        for n in 1..=FULL {
            behind.expect(&unknown(n))?;
        }
        if exits {
            loop {
                match behind.heard(SOON)? {
                    Heard::Said(s) if s.starts_with("IDLE ") => {}
                    Heard::Said(s) => {
                        let stopped = format!("STOPPED {LO} {port} clean");
                        assert!(s.starts_with(&stopped), "{s:?}");
                        break;
                    }
                    Heard::Closed | Heard::Nothing => return fail("the last STOPPED was lost"),
                }
            }
            assert!(server.exit()?.success(), "{}", server.stderr());
        }
    }
    Ok(())
}

// A client that sends and closes without reading is heard: its socket says
// first that it has gone, and only then what it sent.
#[test]
fn a_command_of_a_client_gone_with_messages_unread_is_done() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("control-gone", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(&[])?;
    server.serve(folder, "")?;
    server.hears("IDLE", folder)?;
    let gone = Raw::connect(&server)?;
    assert!(gone.waiting(SOON)?, "not greeted");
    while_stopped(&mut server, |_| {
        gone.say(&stop_of(folder.port))?;
        drop(gone);
        Ok(())
    })?;
    server.expect(&format!("STOPPED {LO} {} clean", folder.port))
}

const SLOTS: usize = 3;
const VOLUMES: usize = 3;
/// How long any command of the property may take to be answered.
const ANSWERED_WITHIN: Duration = Duration::from_secs(10);

/// One of the property's other clients.
struct Slot {
    raw: Raw,
    /// Refusals it is owed, and has read.
    refused: usize,
    read: usize,
    /// It read nothing while more was said than its socket takes, so the
    /// server may have dropped it.
    behind: bool,
}

struct World {
    server: Launched,
    folders: Vec<Folder>,
    slots: [Option<Slot>; SLOTS],
    served: [bool; VOLUMES],
    stopped: [bool; VOLUMES],
    /// Answers that may or may not come: their sender left at once.
    strays: Vec<String>,
    /// The last name never added.
    unknown: u16,
}

impl World {
    /// The launcher hears each of `wanted` once, in any order, in time.
    fn answered(&mut self, mut wanted: Vec<String>) -> Res<()> {
        let asked = Instant::now();
        while !wanted.is_empty() {
            let line = self.server.line()?;
            if let Some(at) = wanted.iter().position(|w| *w == line) {
                wanted.remove(at);
            } else if let Some(at) = self.strays.iter().position(|w| *w == line) {
                self.strays.remove(at);
            } else {
                return fail(format!("expected {wanted:?}, got {line:?}"));
            }
        }
        if asked.elapsed() > ANSWERED_WITHIN {
            return fail(format!("answered after {:?}", asked.elapsed()));
        }
        Ok(())
    }

    /// Read all of `slot`'s: it has its own refusals and no other's.
    fn read(&mut self, slot: usize) -> Res<()> {
        let Some(held) = &mut self.slots[slot] else {
            return Ok(());
        };
        let mut said = Vec::new();
        let dropped = held.raw.drain(&mut said)?;
        held.read += said.iter().filter(|s| s.starts_with("REFUSED ")).count();
        if held.read > held.refused {
            return fail(format!("another's refusal: {said:?}"));
        }
        if dropped && !held.behind {
            return fail("a client that was not behind was dropped");
        }
        if dropped {
            self.slots[slot] = None;
        } else if held.read != held.refused {
            return fail(format!("{} of {} refusals", held.read, held.refused));
        } else {
            held.behind = false;
        }
        Ok(())
    }

    /// `slot` sends `words`, connected and caught up first.
    fn speak(&mut self, slot: usize, words: &str) -> Res<()> {
        if self.slots[slot].as_ref().is_some_and(|s| s.behind) {
            self.read(slot)?;
        }
        if self.slots[slot].is_none() {
            self.slots[slot] = Some(Slot {
                raw: Raw::connect(&self.server)?,
                refused: 0,
                read: 0,
                behind: false,
            });
        }
        match &self.slots[slot] {
            Some(held) => held.raw.say(words),
            None => fail("no client"),
        }
    }

    fn stop_answer(&mut self, volume: usize) -> String {
        let port = self.folders[volume].port;
        if std::mem::take(&mut self.served[volume]) {
            self.stopped[volume] = true;
        }
        if self.stopped[volume] {
            format!("STOPPED {LO} {port} clean")
        } else {
            unknown(port)
        }
    }

    fn step(&mut self, tc: &TestCase) -> Res<()> {
        let slot = tc.draw(gs::integers::<usize>().max_value(SLOTS - 1));
        let volume = tc.draw(gs::integers::<usize>().max_value(VOLUMES - 1));
        match tc.draw(gs::integers::<u8>().max_value(8)) {
            0 => {
                self.unknown += 1;
                self.speak(slot, &stop_of(self.unknown))?;
                self.answered(vec![unknown(self.unknown)])
            }
            1 => {
                self.speak(slot, &add_of(&self.folders[volume]))?;
                self.served[volume] = true;
                let port = self.folders[volume].port;
                self.answered(vec![format!("READY {LO} {port}")])
            }
            2 => {
                self.speak(slot, &stop_of(self.folders[volume].port))?;
                let answer = self.stop_answer(volume);
                self.answered(vec![answer])
            }
            // Every volume added at once, or stopped at once.
            3 => {
                let mut wanted = Vec::new();
                for v in 0..VOLUMES {
                    self.speak((slot + v) % SLOTS, &add_of(&self.folders[v]))?;
                    self.served[v] = true;
                    wanted.push(format!("READY {LO} {}", self.folders[v].port));
                }
                self.answered(wanted)
            }
            4 => {
                let mut wanted = Vec::new();
                for v in 0..VOLUMES {
                    self.speak((slot + v) % SLOTS, &stop_of(self.folders[v].port))?;
                    wanted.push(self.stop_answer(v));
                }
                self.answered(wanted)
            }
            5 => {
                self.speak(slot, "STOP nothing")?;
                if let Some(held) = &mut self.slots[slot] {
                    held.refused += 1;
                }
                Ok(())
            }
            // It goes, with whatever it has not read.
            6 => {
                self.slots[slot] = None;
                Ok(())
            }
            // It goes right behind a command.
            7 => {
                self.unknown += 1;
                self.speak(slot, &stop_of(self.unknown))?;
                self.strays.push(unknown(self.unknown));
                self.slots[slot] = None;
                Ok(())
            }
            // More is said than a client that does not read can hold.
            _ => {
                for held in self.slots.iter_mut().flatten() {
                    held.behind = true;
                }
                for _ in 0..FULL {
                    self.unknown += 1;
                    self.server.tell(&stop_of(self.unknown))?;
                    self.answered(vec![unknown(self.unknown)])?;
                }
                Ok(())
            }
        }
    }

    /// Every volume added and stopped: what the server then holds.
    fn idle(&mut self) -> Res<usize> {
        for v in 0..VOLUMES {
            self.server.serve(&self.folders[v], "")?;
            assert_eq!(self.server.stop(&self.folders[v])?, "clean");
            self.stopped[v] = true;
        }
        held(&self.server)
    }
}

// Several clients send, stall, vanish and connect again in any order while
// volumes are added and stopped: every command of a client that stays is
// answered once, a refusal reaches its sender alone, the server answers in
// time, and it ends holding the descriptors it began with.
#[hegel::test(
    hegel::Settings::new()
        .seed(Some(0x91de_c0de))
        .database(None)
        .test_cases(30)
        .suppress_health_check([hegel::HealthCheck::TooSlow])
)]
fn clients_that_come_and_go_get_one_answer_a_command(tc: TestCase) {
    let _turn = Turn::real_lease();
    let run = || -> Res<()> {
        let folders = folders("control-many", VOLUMES)?;
        let mut world = World {
            server: Launched::start(&[])?,
            folders,
            slots: [None, None, None],
            served: [false; VOLUMES],
            stopped: [false; VOLUMES],
            strays: Vec::new(),
            // Below any port a test is given.
            unknown: 0,
        };
        let before = world.idle()?;
        for _ in 0..tc.draw(gs::integers::<usize>().min_value(1).max_value(30)) {
            world.step(&tc)?;
        }
        for slot in 0..SLOTS {
            world.read(slot)?;
        }
        world.slots = [None, None, None];
        for v in 0..VOLUMES {
            if world.served[v] {
                let port = world.folders[v].port;
                world.server.tell(&stop_of(port))?;
                let answer = world.stop_answer(v);
                world.answered(vec![answer])?;
            }
        }
        let end = Instant::now() + SOON;
        while held(&world.server)? != before {
            if Instant::now() >= end {
                return fail(format!(
                    "{} descriptors, {before} before",
                    held(&world.server)?
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}
