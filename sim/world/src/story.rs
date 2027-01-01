//! Carry out a plan: the server, a link to it for each client, the clients' acts and the faults, each in its own thread.

use crate::client::Client;
use crate::history::History;
use crate::server::{self, Image, Server};
use sim_link::Link;
use sim_story::history::Event;
use sim_story::plan::{CLIENTS, LinkState, Plan, What};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) const PORT: u16 = 2049;
const LINKS: u16 = 3000;

/// The machine's own files the server reads before it takes a volume: the volume is on an ext4 mounted with its journal in order.
pub(crate) fn machine(root: &Path) -> Result<(), String> {
    let dev = std::fs::metadata(root).map_err(|e| e.to_string())?.dev();
    let id = format!("{}:{}", libc::major(dev), libc::minor(dev));
    simos::machine_file("/proc/self/mountinfo", format!("1 0 {id} / / rw - ext4 /dev/sim rw\n"));
    simos::machine_link(&format!("/sys/dev/block/{id}"), "../../block/sim".to_string());
    simos::machine_file("/proc/fs/ext4/sim/options", "rw\nbarrier\ndata=ordered\n".to_string());
    Ok(())
}

/// Bytes and mode. `None`: a directory.
type Files = std::collections::BTreeMap<PathBuf, Option<(Vec<u8>, u32)>>;

/// Every directory under `at`, and every file with its bytes.
fn files(at: &Path) -> std::io::Result<Files> {
    let mut out = Files::new();
    let mut entries: Vec<_> = std::fs::read_dir(at)?.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            out.extend(files(&path)?);
            out.insert(path, None);
        } else {
            let bytes = std::fs::read(&path)?;
            let mode = std::fs::metadata(&path)?.mode();
            out.insert(path, Some((bytes, mode)));
        }
    }
    Ok(out)
}

/// Each file holds what it held in the copy. In place, so that it is the same file to its clients, as in a copy of the disk.
fn restore(at: &Path, copy: &Files) -> std::io::Result<()> {
    // Backwards, a directory comes after what is in it.
    for (path, was) in files(at)?.into_iter().rev().filter(|(path, _)| !copy.contains_key(path)) {
        match was {
            Some(_) => std::fs::remove_file(path)?,
            None => std::fs::remove_dir(path)?,
        }
    }
    for (path, was) in copy {
        match was {
            Some((bytes, mode)) => {
                std::fs::write(path, bytes)?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))?;
            }
            None if path.is_dir() => {}
            None => std::fs::create_dir(path)?,
        }
    }
    Ok(())
}

/// `lends`: whether it lends folders to clients that ask.
pub(crate) fn start(image: Image, start: u32, lease_s: u32, lends: bool) -> Server {
    let port = PORT.to_string();
    let mut args = vec!["--recovery", "127.0.0.1", &port, "volume", "127.0.0.1"];
    if lends {
        args.insert(1, "--owners");
    }
    Server::start(image, simos::Proc(1000 + start), &args, lease_s)
}

pub(crate) fn tell(plan: &Plan, images: Vec<Image>) -> Result<(), String> {
    let root = PathBuf::from("volume");
    server::fresh_volume(&root).map_err(|e| format!("the volume: {e}"))?;
    machine(&root)?;
    let mut images = images.into_iter();
    // A launcher drives the server where the plan stops one; elsewhere a kill can also land while it starts.
    let launched = plan.steps.iter().any(|s| matches!(s.what, What::Stop { .. }));
    let begin = |image, n: u32, words: &str| match launched {
        true => Server::launch(image, simos::Proc(1000 + n), words, plan.lease_s, false),
        false => Ok(start(image, n, plan.lease_s, false)),
    };
    let mut server = Some(begin(images.next().ok_or("no image")?, 0, "")?);
    server::wait_until_serving(PORT)?;
    let links: Vec<Link> = (0..CLIENTS).map(|_| Link::default()).collect();
    for (n, link) in links.iter().enumerate() {
        link.serve(LINKS + n as u16, PORT).map_err(|e| format!("a link: {e}"))?;
    }

    let history = History::new();
    history.tell(Event::Began { lease_s: plan.lease_s });
    let begun = Instant::now();
    let at = |ms: u32| begun + Duration::from_millis(u64::from(ms));
    let lease = Duration::from_secs(u64::from(plan.lease_s));
    // When the last fault has healed.
    let healed = plan
        .steps
        .iter()
        .map(|s| match s.what {
            What::Kill { down_ms } | What::Stop { down_ms, .. } => s.at_ms + down_ms,
            What::Link { ms, .. } => s.at_ms + ms,
            What::Act { .. } | What::Copy | What::Restore => s.at_ms,
        })
        .max()
        .unwrap_or(0);
    // A grace period, a lease to wait for a lapsed client, and room.
    let until = at(healed) + lease * 4 + Duration::from_secs(150);

    let clients: Vec<_> = (0..CLIENTS)
        .map(|n| {
            let acts: Vec<_> = plan
                .steps
                .iter()
                .filter_map(|s| match s.what {
                    What::Act { client, act } if client == n => Some((at(s.at_ms), act)),
                    _ => None,
                })
                .collect();
            let history = history.clone();
            let (done, finish) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>());
            let thread = std::thread::spawn(move || {
                let mut c = Client::new(n, LINKS + u16::from(n), history.clone(), lease, until);
                let ran = c.join().and_then(|()| {
                    acts.into_iter().try_for_each(|(at, act)| {
                        c.wait_until(at)?;
                        c.act(act)
                    })
                });
                drop(done.0.send(()));
                // The others' acts are not over: go on renewing until every fault has healed, then look at everything.
                let ran = ran.and_then(|()| {
                    while finish.1.try_recv().is_err() {
                        c.renew()?;
                        std::thread::sleep(lease / 3);
                    }
                    c.finish()
                });
                drop(done.0);
                // A call with no answer is in the history already; a client that could not join is told here.
                if ran.is_err() {
                    history.tell(Event::Unanswered { client: n, id: 0, at_us: history.now(), why: "the client gave up".into() });
                }
            });
            (thread, done.1, finish.0)
        })
        .collect();

    // The faults, in order; what heals a fault is another of them.
    enum Turn {
        Kill,
        Stop(Option<u8>),
        Start,
        Break(usize, LinkState),
        Heal(usize),
        Copy,
        Restore,
    }
    let mut turns: Vec<(u32, Turn)> = Vec::new();
    for s in &plan.steps {
        match s.what {
            What::Kill { down_ms } => turns.extend([(s.at_ms, Turn::Kill), (s.at_ms + down_ms, Turn::Start)]),
            What::Stop { down_ms, unreadable } => turns.extend([(s.at_ms, Turn::Stop(unreadable)), (s.at_ms + down_ms, Turn::Start)]),
            What::Link { client, state, ms } => {
                turns.extend([(s.at_ms, Turn::Break(client.into(), state)), (s.at_ms + ms, Turn::Heal(client.into()))]);
            }
            What::Copy => turns.push((s.at_ms, Turn::Copy)),
            What::Restore => turns.push((s.at_ms, Turn::Restore)),
            What::Act { .. } => {}
        }
    }
    turns.sort_by_key(|t| t.0);
    let mut starts = 0;
    let mut proc = 0;
    let mut copy = None;
    // What the next start is handed, and the file it cannot open.
    let (mut words, mut bad) = (String::new(), None);
    for (ms, turn) in turns {
        std::thread::sleep(at(ms).saturating_duration_since(Instant::now()));
        match turn {
            Turn::Kill => {
                if server.take().is_some() {
                    history.tell(Event::Killed { at_us: history.now() });
                    simos::kill(simos::Proc(1000 + proc));
                }
            }
            Turn::Stop(unreadable) => {
                if let Some(server) = server.take() {
                    let saved = server.stop()?;
                    history.tell(Event::Stopped { clean: saved.is_some(), at_us: history.now() });
                    words = saved.unwrap_or_default();
                    bad = unreadable.and_then(|file| std::fs::metadata(root.join(format!("v000/d/file-{file}"))).ok()).map(|m| m.ino());
                }
            }
            Turn::Start => {
                if server.is_none() {
                    starts += 1;
                    proc = starts;
                    let unread = bad.take();
                    if unread.is_some() {
                        history.tell(Event::Unreadable { at_us: history.now() });
                    }
                    simos::unreadable(unread);
                    server = Some(begin(images.next().ok_or("no image left")?, starts, &std::mem::take(&mut words))?);
                    simos::unreadable(None);
                    if unread.is_some() {
                        history.tell(Event::Readable { at_us: history.now() });
                    }
                    history.tell(Event::Started { at_us: history.now() });
                }
            }
            Turn::Copy => {
                if server.is_none() {
                    copy = Some(files(&root).map_err(|e| format!("a copy: {e}"))?);
                    history.tell(Event::Copied { at_us: history.now() });
                }
            }
            Turn::Restore => {
                if let (None, Some(copy)) = (&server, &copy) {
                    restore(&root, copy).map_err(|e| format!("a restore: {e}"))?;
                    // Nobody reclaims what the copy says they held: a launcher says so, and without one the records are the restorer's
                    // to remove (ARCHITECTURE.md, "Starting from an older copy").
                    match std::fs::remove_file(root.join("v000/.glidenfs-clients")) {
                        Err(e) if !launched && e.kind() != std::io::ErrorKind::NotFound => return Err(format!("the client records: {e}")),
                        _ => words = " restored".into(),
                    }
                    history.restored();
                    history.tell(Event::Restored { at_us: history.now() });
                }
            }
            Turn::Break(client, state) => {
                history.tell(Event::Link { client: client as u8, state: format!("{state:?}"), at_us: history.now() });
                match state {
                    LinkState::Healthy => links[client].heal(),
                    LinkState::Cut => links[client].cut(),
                    LinkState::Silent => links[client].silence(),
                    LinkState::LoseReplies => links[client].lose_replies(),
                }
            }
            Turn::Heal(client) => {
                history.tell(Event::Link { client: client as u8, state: "Healthy".into(), at_us: history.now() });
                links[client].heal();
            }
        }
    }
    links.iter().for_each(Link::heal);
    for (_, done, _) in &clients {
        drop(done.recv());
    }
    clients.iter().for_each(|(_, _, finish)| drop(finish.send(())));
    for (thread, _, _) in clients {
        thread.join().map_err(|_| "a client panicked".to_string())?;
    }
    history.tell(Event::End { at_us: history.now() });
    Ok(())
}
