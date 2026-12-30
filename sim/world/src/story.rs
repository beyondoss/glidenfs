//! Carry out a plan: the server, a link to it for each client, the clients' acts and the faults, each in its own thread.

use crate::client::Client;
use crate::history::History;
use crate::server::{self, Image, Server};
use sim_link::Link;
use sim_story::history::Event;
use sim_story::plan::{CLIENTS, LinkState, Plan, What};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const PORT: u16 = 2049;
const LINKS: u16 = 3000;

/// The machine's own files the server reads before it takes a volume: the volume is on an ext4 mounted with its journal in order.
fn machine(root: &Path) -> Result<(), String> {
    let dev = std::fs::metadata(root).map_err(|e| e.to_string())?.dev();
    let id = format!("{}:{}", libc::major(dev), libc::minor(dev));
    simos::machine_file("/proc/self/mountinfo", format!("1 0 {id} / / rw - ext4 /dev/sim rw\n"));
    simos::machine_link(&format!("/sys/dev/block/{id}"), "../../block/sim".to_string());
    simos::machine_file("/proc/fs/ext4/sim/options", "rw\nbarrier\ndata=ordered\n".to_string());
    Ok(())
}

fn start(image: Image, start: u32, lease_s: u32) -> Server {
    let port = PORT.to_string();
    let args = ["--recovery", "127.0.0.1", &port, "volume", "127.0.0.1"];
    Server::start(image, simos::Proc(1000 + start), &args, lease_s)
}

pub(crate) fn tell(plan: &Plan, images: Vec<Image>) -> Result<(), String> {
    let root = PathBuf::from("volume");
    server::fresh_volume(&root).map_err(|e| format!("the volume: {e}"))?;
    machine(&root)?;
    let mut images = images.into_iter();
    let mut server = Some(start(images.next().ok_or("no image")?, 0, plan.lease_s));
    server::wait_until_serving(PORT)?;
    let links: Vec<Link> = (0..CLIENTS).map(|_| Link::default()).collect();
    for (n, link) in links.iter().enumerate() {
        link.serve(LINKS + n as u16, PORT).map_err(|e| format!("a link: {e}"))?;
    }

    let history = History::new();
    let begun = Instant::now();
    let at = |ms: u32| begun + Duration::from_millis(u64::from(ms));
    let lease = Duration::from_secs(u64::from(plan.lease_s));
    // When the last fault has healed.
    let healed = plan
        .steps
        .iter()
        .map(|s| match s.what {
            What::Kill { down_ms } => s.at_ms + down_ms,
            What::Link { ms, .. } => s.at_ms + ms,
            What::Act { .. } => s.at_ms,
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
        Start,
        Break(usize, LinkState),
        Heal(usize),
    }
    let mut turns: Vec<(u32, Turn)> = Vec::new();
    for s in &plan.steps {
        match s.what {
            What::Kill { down_ms } => turns.extend([(s.at_ms, Turn::Kill), (s.at_ms + down_ms, Turn::Start)]),
            What::Link { client, state, ms } => {
                turns.extend([(s.at_ms, Turn::Break(client.into(), state)), (s.at_ms + ms, Turn::Heal(client.into()))]);
            }
            What::Act { .. } => {}
        }
    }
    turns.sort_by_key(|t| t.0);
    let mut starts = 0;
    let mut proc = 0;
    for (ms, turn) in turns {
        std::thread::sleep(at(ms).saturating_duration_since(Instant::now()));
        match turn {
            Turn::Kill => {
                if server.take().is_some() {
                    history.tell(Event::Killed { at_us: history.now() });
                    simos::kill(simos::Proc(1000 + proc));
                }
            }
            Turn::Start => {
                if server.is_none() {
                    starts += 1;
                    proc = starts;
                    server = Some(start(images.next().ok_or("no image left")?, starts, plan.lease_s));
                    history.tell(Event::Started { at_us: history.now() });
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
