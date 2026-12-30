//! A random history runs twice, call for call: on a server that hands over to
//! a successor between calls (either side perhaps killed on the way) and on one
//! that never does. Every answer is the same: statuses, stateids, lock
//! conflicts, data, and the replay of a reply a slot keeps (RFC 8881
//! §2.10.6.1.3). A crash (the old server killed before it sent anything) is a
//! restart to both, with its grace period and reclaims (§8.4.2).
use crate::{
    generators::{Kind, Span, kind, span},
    grace::{lock_reclaim, reclaim},
    grant::add,
    launched::{Folder, LO, Launched, signal},
    launcher::folders,
    ops::Out,
    server::{Turn, fresh_root},
    settings::settings,
    wire::{Client, Dec, Enc, How, Res, StateId, fail, nfs},
};
use hegel::{TestCase, generators as gs};
use std::collections::BTreeMap;

const CLIENTS: usize = 2;
const OWNERS: usize = 2;
const FILES: usize = 2;
const SLOTS: u32 = 2;

/// Where a handover kills a side (`server/takeover.rs`); `None` kills nobody.
/// `old-stopped` is not here: nobody holds the state then ([`Step::Crash`]).
const KILLS: [Option<&str>; 6] = [
    None,
    Some("new-asked"),
    Some("new-loaded"),
    Some("old-sent"),
    Some("old-ready"),
    Some("old-committed"),
];

#[derive(Clone, Debug)]
enum Step {
    Open {
        c: usize,
        o: usize,
        f: usize,
        access: u32,
        deny: u32,
    },
    Downgrade {
        pick: usize,
        access: u32,
        deny: u32,
    },
    Close {
        pick: usize,
    },
    Lock {
        pick: usize,
        kind: Kind,
        span: Span,
    },
    Unlock {
        pick: usize,
        span: Span,
    },
    Test {
        c: usize,
        f: usize,
        kind: Kind,
        span: Span,
    },
    /// WRITE under an open's stateid, `stale`: the one before its last change.
    Write {
        pick: usize,
        at: u64,
        byte: u8,
        stale: bool,
    },
    Read {
        pick: usize,
        stale: bool,
    },
    TestStateids {
        c: usize,
    },
    /// The last request of a slot again, byte for byte.
    Replay {
        c: usize,
        slot: u32,
    },
    Resession {
        c: usize,
    },
    Reclaim {
        pick: usize,
    },
    ReclaimComplete {
        c: usize,
    },
    Handover {
        kill: usize,
    },
    Crash,
}

/// Mostly both, so that locks of either kind are asked under it.
#[hegel::composite]
fn access(tc: &TestCase) -> u32 {
    if tc.draw(gs::weighted_booleans(0.6)) {
        3
    } else {
        tc.draw(gs::integers::<u32>().min_value(1).max_value(2))
    }
}

#[hegel::composite]
fn deny(tc: &TestCase) -> u32 {
    if tc.draw(gs::weighted_booleans(0.8)) {
        0
    } else {
        tc.draw(gs::integers::<u32>().min_value(1).max_value(3))
    }
}

#[hegel::composite]
fn opening(tc: &TestCase) -> Step {
    Step::Open {
        c: tc.draw(gs::integers::<usize>().max_value(CLIENTS - 1)),
        o: tc.draw(gs::integers::<usize>().max_value(OWNERS - 1)),
        f: tc.draw(gs::integers::<usize>().max_value(FILES - 1)),
        access: tc.draw(access()),
        deny: tc.draw(deny()),
    }
}

/// What follows a crash: the grace period, perhaps handed over in the middle.
#[hegel::composite]
fn in_grace(tc: &TestCase) -> Step {
    let pick = tc.draw(gs::integers::<usize>().max_value(7));
    let c = tc.draw(gs::integers::<usize>().max_value(CLIENTS - 1));
    match tc.draw(gs::integers::<u8>().max_value(7)) {
        0..=3 => Step::Reclaim { pick },
        4 => Step::ReclaimComplete { c },
        5 | 6 => Step::Handover {
            kill: tc.draw(gs::integers::<usize>().max_value(KILLS.len() - 1)),
        },
        _ => tc.draw(opening()),
    }
}

/// Some state to begin with, then anything.
#[hegel::composite]
fn history(tc: &TestCase) -> Vec<Step> {
    let mut all = Vec::new();
    for _ in 0..tc.draw(gs::integers::<usize>().min_value(1).max_value(3)) {
        all.push(tc.draw(opening()));
        all.push(Step::Lock {
            pick: tc.draw(gs::integers::<usize>().max_value(7)),
            kind: tc.draw(kind()),
            span: tc.draw(span()),
        });
    }
    for next in tc.draw(gs::vecs(step()).min_size(2).max_size(36)) {
        let crash = matches!(next, Step::Crash);
        all.push(next);
        if crash {
            all.extend(tc.draw(gs::vecs(in_grace()).max_size(8)));
        }
    }
    all
}

#[hegel::composite]
fn step(tc: &TestCase) -> Step {
    let c = tc.draw(gs::integers::<usize>().max_value(CLIENTS - 1));
    let f = tc.draw(gs::integers::<usize>().max_value(FILES - 1));
    let pick = tc.draw(gs::integers::<usize>().max_value(7));
    match tc.draw(gs::integers::<u8>().max_value(31)) {
        0..=5 => tc.draw(opening()),
        6 => Step::Downgrade {
            pick,
            access: tc.draw(access()),
            deny: tc.draw(deny()),
        },
        7 => Step::Close { pick },
        8..=12 => Step::Lock {
            pick,
            kind: tc.draw(kind()),
            span: tc.draw(span()),
        },
        13 => Step::Unlock {
            pick,
            span: tc.draw(span()),
        },
        14 | 15 => Step::Test {
            c,
            f,
            kind: tc.draw(kind()),
            span: tc.draw(span()),
        },
        16 | 17 => Step::Write {
            pick,
            at: tc.draw(gs::integers::<u64>().max_value(8)),
            byte: tc.draw(gs::integers::<u8>()),
            stale: tc.draw(gs::weighted_booleans(0.15)),
        },
        18 => Step::Read {
            pick,
            stale: tc.draw(gs::weighted_booleans(0.15)),
        },
        19 => Step::TestStateids { c },
        20..=22 => Step::Replay {
            c,
            slot: tc.draw(gs::integers::<u32>().max_value(SLOTS - 1)),
        },
        23 => Step::Resession { c },
        24 => Step::Reclaim { pick },
        25 => Step::ReclaimComplete { c },
        26..=30 => Step::Handover {
            kill: tc.draw(gs::integers::<usize>().max_value(KILLS.len() - 1)),
        },
        _ => Step::Crash,
    }
}

/// An open or a lock: client, owner, file.
type Key = (usize, usize, usize);

/// A stateid held, the one before it, and what an open was made with.
#[derive(Clone, Copy)]
struct Held {
    id: StateId,
    before: StateId,
    access: u32,
    deny: u32,
}

/// The last request a slot took, and its reply.
struct Sent {
    seq: u32,
    ops: Enc,
    count: u32,
    status: u32,
    rest: Vec<u8>,
}

/// What was held under one key, with the range of its lock.
type Lost = (Key, Held, Option<(Kind, Span)>);

/// One server with its clients and what they hold.
struct World {
    server: Launched,
    folder: Folder,
    clients: Vec<Client>,
    files: Vec<Vec<u8>>,
    opens: BTreeMap<Key, Held>,
    locks: BTreeMap<Key, Held>,
    /// The locked ranges to ask back after a crash.
    ranges: BTreeMap<Key, (Kind, Span)>,
    /// What was held when a server crashed, not yet reclaimed.
    lost: Vec<Lost>,
    sent: BTreeMap<(usize, u32), Sent>,
    /// Stateids `other` fields in the order first seen: they differ between
    /// the two servers, their order does not.
    seen: Vec<[u8; 12]>,
    /// The write verifier of this instance.
    verifier: Option<[u8; 8]>,
    /// The slot the next request goes on.
    slot: u32,
}

fn owner_name(c: usize, o: usize) -> Vec<u8> {
    format!("owner-{c}-{o}").into_bytes()
}

fn client_name(c: usize) -> Vec<u8> {
    format!("client-{c}").into_bytes()
}

fn lock_type(kind: Kind) -> u32 {
    match kind {
        Kind::Read => 1,
        Kind::Write => 2,
    }
}

fn nth<T: Copy>(map: &BTreeMap<Key, T>, pick: usize) -> Option<(Key, T)> {
    let at = pick.checked_rem(map.len())?;
    map.iter().nth(at).map(|(&k, &v)| (k, v))
}

fn start_server(folder: &Folder) -> Res<Launched> {
    let mut server = Launched::with_flags(&["--recovery"], &[])?;
    add(&mut server, folder, LO)?;
    Ok(server)
}

impl World {
    fn new(name: &str, folder: Folder) -> Res<Self> {
        let root = fresh_root(name, true)?;
        let folder = Folder {
            port: folder.port,
            root,
        };
        let server = start_server(&folder)?;
        let mut clients = (0..CLIENTS)
            .map(|c| folder.client(&client_name(c), false))
            .collect::<Res<Vec<_>>>()?;
        let maker = clients.first_mut().ok_or("no client")?;
        let files = (0..FILES)
            .map(|f| {
                let name = format!("f{f}");
                let open = maker.open(3, 0, b"maker", How::Create(name.as_bytes()))?;
                maker.close(&open)?;
                Ok(open.fh)
            })
            .collect::<Res<Vec<_>>>()?;
        Ok(Self {
            server,
            folder,
            clients,
            files,
            opens: BTreeMap::new(),
            locks: BTreeMap::new(),
            ranges: BTreeMap::new(),
            lost: Vec::new(),
            sent: BTreeMap::new(),
            seen: Vec::new(),
            verifier: None,
            slot: 0,
        })
    }

    fn client(&mut self, c: usize) -> Res<&mut Client> {
        self.clients.get_mut(c).ok_or_else(|| "no client".into())
    }

    fn file(&self, f: usize) -> Res<Vec<u8>> {
        self.files.get(f).cloned().ok_or_else(|| "no file".into())
    }

    /// PUTFH and one operation on a slot, its reply cached: the operation's
    /// status and what follows.
    fn send(&mut self, c: usize, fh: &[u8], op: u32, args: &Enc) -> Res<(u32, Vec<u8>)> {
        self.slot = (self.slot + 1) % SLOTS;
        let slot = self.slot;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(fh).word(op).append(args);
        let client = self.client(c)?;
        let at = usize::try_from(slot).map_err(|e| e.to_string())?;
        let seq = client.seq.get(at).ok_or("no slot")?.wrapping_add(1);
        let reply = client.call(0, (seq, slot, SLOTS - 1, true), &ops, 2)?;
        if reply.sequence != nfs::OK {
            return fail(format!("SEQUENCE answered {}", reply.sequence));
        }
        let sent = Sent {
            seq,
            ops,
            count: 2,
            status: reply.compound.status,
            rest: reply.rest.clone(),
        };
        self.sent.insert((c, slot), sent);
        let mut d = Dec(&reply.rest);
        let put = d.op(nfs::PUTFH)?;
        if put != nfs::OK {
            return Ok((put, Vec::new()));
        }
        let status = d.op(op)?;
        Ok((status, d.0.to_vec()))
    }

    /// A stateid as both servers should say it.
    fn label(&mut self, id: StateId) -> String {
        let at = match self.seen.iter().position(|o| *o == id.other) {
            Some(at) => at,
            None => {
                self.seen.push(id.other);
                self.seen.len() - 1
            }
        };
        format!("{}#{at}", id.seq)
    }

    fn denied(d: &mut Dec<'_>) -> Res<String> {
        let (lo, len, kind) = (d.quad()?, d.quad()?, d.word()?);
        d.quad()?;
        let owner = String::from_utf8_lossy(d.opaque(1024)?).into_owned();
        Ok(format!("denied {lo}+{len} type {kind} of {owner}"))
    }

    /// What a stateid answer says.
    fn answer(&mut self, status: u32, body: &[u8]) -> Res<(String, Option<StateId>)> {
        let mut d = Dec(body);
        match status {
            nfs::OK => {
                let id = d.stateid()?;
                Ok((format!("ok {}", self.label(id)), Some(id)))
            }
            nfs::DENIED => Ok((Self::denied(&mut d)?, None)),
            other => Ok((format!("status {other}"), None)),
        }
    }

    fn keep(map: &mut BTreeMap<Key, Held>, key: Key, id: StateId, access: u32, deny: u32) {
        let before = map.get(&key).map_or(id, |held| held.id);
        map.insert(
            key,
            Held {
                id,
                before,
                access,
                deny,
            },
        );
    }

    fn step(&mut self, step: &Step) -> Res<String> {
        match *step {
            Step::Open {
                c,
                o,
                f,
                access,
                deny,
            } => {
                let fh = self.file(f)?;
                let mut args = Enc::default();
                let clientid = self.client(c)?.clientid;
                args.words(&[0, access, deny])
                    .quad(clientid)
                    .opaque(&owner_name(c, o));
                args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
                let (status, body) = self.send(c, &fh, nfs::OPEN, &args)?;
                if status != nfs::OK {
                    return Ok(format!("open status {status}"));
                }
                let id = Dec(&body).stateid()?;
                let key = (c, o, f);
                let (access, deny) = self
                    .opens
                    .get(&key)
                    .map_or((access, deny), |h| (h.access | access, h.deny | deny));
                Self::keep(&mut self.opens, key, id, access, deny);
                Ok(format!("open ok {}", self.label(id)))
            }
            Step::Downgrade { pick, access, deny } => {
                let Some((key, held)) = nth(&self.opens, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let mut args = Enc::default();
                args.stateid(held.id).words(&[0, access, deny]);
                let (status, body) = self.send(key.0, &fh, nfs::OPEN_DOWNGRADE, &args)?;
                let (said, id) = self.answer(status, &body)?;
                if let Some(id) = id {
                    Self::keep(&mut self.opens, key, id, access, deny);
                }
                Ok(format!("downgrade {said}"))
            }
            Step::Close { pick } => {
                let Some((key, held)) = nth(&self.opens, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let mut args = Enc::default();
                args.word(0).stateid(held.id);
                let (status, _) = self.send(key.0, &fh, nfs::CLOSE, &args)?;
                if status == nfs::OK {
                    self.opens.remove(&key);
                    self.locks.remove(&key);
                    self.ranges.remove(&key);
                }
                Ok(format!("close status {status}"))
            }
            Step::Lock { pick, kind, span } => {
                let Some((key, open)) = nth(&self.opens, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let mut args = Enc::default();
                args.words(&[lock_type(kind), 0])
                    .quad(span.lo)
                    .quad(span.len);
                match self.locks.get(&key) {
                    Some(lock) => {
                        args.word(0).stateid(lock.id).word(0);
                    }
                    None => {
                        let clientid = self.client(key.0)?.clientid;
                        args.words(&[1, 0]).stateid(open.id).word(0).quad(clientid);
                        args.opaque(&owner_name(key.0, key.1));
                    }
                }
                let (status, body) = self.send(key.0, &fh, nfs::LOCK, &args)?;
                let (said, id) = self.answer(status, &body)?;
                if let Some(id) = id {
                    Self::keep(&mut self.locks, key, id, 0, 0);
                    self.ranges.insert(key, (kind, span));
                }
                Ok(format!("lock {said}"))
            }
            Step::Unlock { pick, span } => {
                let Some((key, lock)) = nth(&self.locks, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let mut args = Enc::default();
                args.words(&[2, 0])
                    .stateid(lock.id)
                    .quad(span.lo)
                    .quad(span.len);
                let (status, body) = self.send(key.0, &fh, nfs::LOCKU, &args)?;
                let (said, id) = self.answer(status, &body)?;
                if let Some(id) = id {
                    Self::keep(&mut self.locks, key, id, 0, 0);
                    self.ranges.remove(&key);
                }
                Ok(format!("unlock {said}"))
            }
            Step::Test { c, f, kind, span } => {
                let fh = self.file(f)?;
                let clientid = self.client(c)?.clientid;
                let mut args = Enc::default();
                args.word(lock_type(kind)).quad(span.lo).quad(span.len);
                args.quad(clientid).opaque(b"asker");
                let (status, body) = self.send(c, &fh, nfs::LOCKT, &args)?;
                if status == nfs::DENIED {
                    return Ok(format!("lockt {}", Self::denied(&mut Dec(&body))?));
                }
                Ok(format!("lockt status {status}"))
            }
            Step::Write {
                pick,
                at,
                byte,
                stale,
            } => {
                let Some((key, open)) = nth(&self.opens, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let id = if stale { open.before } else { open.id };
                let mut args = Enc::default();
                args.stateid(id).quad(at).word(0).opaque(&[byte; 3]);
                let (status, body) = self.send(key.0, &fh, nfs::WRITE, &args)?;
                if status != nfs::OK {
                    return Ok(format!("write status {status}"));
                }
                let mut d = Dec(&body);
                let (count, how) = (d.word()?, d.word()?);
                let verifier = d.fixed::<8>()?;
                if *self.verifier.get_or_insert(verifier) != verifier {
                    return fail("the write verifier changed with no restart");
                }
                Ok(format!("write {count} {how}"))
            }
            Step::Read { pick, stale } => {
                let Some((key, open)) = nth(&self.opens, pick) else {
                    return Ok("none".into());
                };
                let fh = self.file(key.2)?;
                let id = if stale { open.before } else { open.id };
                let mut args = Enc::default();
                args.stateid(id).quad(0).word(32);
                let (status, body) = self.send(key.0, &fh, nfs::READ, &args)?;
                Ok(format!("read {status} {body:02x?}"))
            }
            Step::TestStateids { c } => {
                let ids: Vec<StateId> = self
                    .opens
                    .iter()
                    .chain(&self.locks)
                    .filter(|(k, _)| k.0 == c)
                    .flat_map(|(_, h)| [h.id, h.before])
                    .collect();
                let mut args = Enc::default();
                args.word(u32::try_from(ids.len()).map_err(|e| e.to_string())?);
                for id in ids {
                    args.stateid(id);
                }
                let fh = self.file(0)?;
                let (status, body) = self.send(c, &fh, nfs::TEST_STATEID, &args)?;
                Ok(format!("test_stateid {status} {body:?}"))
            }
            Step::Replay { c, slot } => {
                let Some(sent) = self.sent.get(&(c, slot)) else {
                    return Ok("none".into());
                };
                let (seq, ops, count) = (sent.seq, sent.ops.clone(), sent.count);
                let (status, rest) = (sent.status, sent.rest.clone());
                let again = self
                    .client(c)?
                    .call(0, (seq, slot, SLOTS - 1, true), &ops, count)?;
                if again.sequence != nfs::OK
                    || again.compound.status != status
                    || again.rest != rest
                {
                    return fail(format!(
                        "the replay differs: {} {} {:02x?}, first {status} {rest:02x?}",
                        again.sequence, again.compound.status, again.rest
                    ));
                }
                Ok("replayed".into())
            }
            Step::Resession { c } => {
                self.client(c)?.resession()?;
                self.sent.retain(|k, _| k.0 != c);
                Ok("resession".into())
            }
            Step::Reclaim { pick } => self.reclaim(pick),
            Step::ReclaimComplete { c } => {
                let fh = self.file(0)?;
                let mut args = Enc::default();
                args.word(0);
                let (status, _) = self.send(c, &fh, nfs::RECLAIM_COMPLETE, &args)?;
                Ok(format!("reclaim_complete {status}"))
            }
            Step::Handover { .. } | Step::Crash => fail("not a call"),
        }
    }

    fn reclaim(&mut self, pick: usize) -> Res<String> {
        let Some(at) = pick.checked_rem(self.lost.len()) else {
            return Ok("none".into());
        };
        let (key, held, range) = self.lost.remove(at);
        let fh = self.file(key.2)?;
        // The reclaim helpers go on slot 0: its kept reply is theirs now.
        self.sent.remove(&(key.0, 0));
        let client = self.clients.get_mut(key.0).ok_or("no client")?;
        let share = (held.access, held.deny);
        let (status, open) = reclaim(client, &fh, share, &owner_name(key.0, key.1))?;
        let Some(open) = open else {
            return Ok(format!("reclaim status {status}"));
        };
        Self::keep(&mut self.opens, key, open, held.access, held.deny);
        let mut said = format!("reclaim ok {}", self.label(open));
        if let Some((kind, span)) = range {
            let client = self.clients.get_mut(key.0).ok_or("no client")?;
            let want = (lock_type(kind), span.lo, span.len);
            match lock_reclaim(client, &fh, open, want, &owner_name(key.0, key.1))? {
                Out::Granted(id) => {
                    Self::keep(&mut self.locks, key, id, 0, 0);
                    self.ranges.insert(key, (kind, span));
                    said = format!("{said}, lock ok {}", self.label(id));
                }
                other => said = format!("{said}, lock {other:?}"),
            }
        }
        Ok(said)
    }

    /// The next server takes over; `kill` says which side dies on the way.
    fn hand_over(&mut self, kill: Option<&str>) -> Res<()> {
        match kill {
            None => self.server.hand_over(),
            Some(at) if at.starts_with("new-") => {
                let env = [("GLIDENFS_HANDOVER_KILL", at)];
                if self.server.hand_over_with(&env).is_ok() {
                    return fail(format!("{at}: a dead successor serves"));
                }
                Ok(())
            }
            Some(at) => {
                // A server is killed by what it was started with.
                self.server
                    .hand_over_with(&[("GLIDENFS_HANDOVER_KILL", at)])?;
                let status = self
                    .server
                    .hand_over_with(&[("GLIDENFS_HANDOVER_KILL", "")])?;
                if status.success() {
                    return fail(format!("{at}: the old server was not killed"));
                }
                Ok(())
            }
        }
    }

    /// The server dies with everything, and the next one starts from the disk:
    /// every client comes back to reclaim.
    fn crash(&mut self, through_handover: bool) -> Res<()> {
        if through_handover {
            let at = "old-stopped";
            self.server
                .hand_over_with(&[("GLIDENFS_HANDOVER_KILL", at)])?;
            if self
                .server
                .hand_over_with(&[("GLIDENFS_HANDOVER_KILL", "")])
                .is_ok()
            {
                return fail("a successor serves what it was never sent");
            }
        } else {
            signal(self.server.child.id(), rustix::process::Signal::KILL)?;
        }
        self.server.exit()?;
        self.server = start_server(&self.folder)?;
        self.clients = (0..CLIENTS)
            .map(|c| self.folder.client(&client_name(c), true))
            .collect::<Res<Vec<_>>>()?;
        self.lost = std::mem::take(&mut self.opens)
            .into_iter()
            .map(|(key, held)| (key, held, self.ranges.get(&key).copied()))
            .collect();
        self.locks.clear();
        self.ranges.clear();
        self.sent.clear();
        self.verifier = None;
        Ok(())
    }
}

#[hegel::test(settings())]
fn a_server_that_hands_over_answers_as_one_that_never_did(tc: TestCase) {
    let history = tc.draw(history());
    let ran = (|| -> Res<()> {
        let _turn = Turn::real_lease();
        let mut ports = folders("random-handover", 2)?.into_iter();
        let (Some(a), Some(b)) = (ports.next(), ports.next()) else {
            return fail("two folders");
        };
        let mut handed = World::new("random-handover-0", a)?;
        let mut stayed = World::new("random-handover-1", b)?;
        for (at, step) in history.iter().enumerate() {
            let here = |why: String| format!("step {at} {step:?}: {why}");
            match *step {
                Step::Handover { kill } => {
                    let kill = KILLS.get(kill).copied().flatten();
                    if std::env::var_os("GNFS_TRACE").is_some() {
                        println!("TRACE handover {kill:?}");
                    }
                    handed.hand_over(kill).map_err(here)?;
                }
                Step::Crash => {
                    if std::env::var_os("GNFS_TRACE").is_some() {
                        println!("TRACE crash");
                    }
                    handed.crash(true).map_err(here)?;
                    stayed.crash(false).map_err(here)?;
                }
                _ => {
                    let ours = handed.step(step).map_err(here)?;
                    let theirs = stayed.step(step).map_err(here)?;
                    if std::env::var_os("GNFS_TRACE").is_some() {
                        println!("TRACE {theirs}");
                    }
                    if ours != theirs {
                        return fail(format!(
                            "step {at} {step:?}: handed over `{ours}`, never `{theirs}`"
                        ));
                    }
                }
            }
        }
        Ok(())
    })();
    assert_eq!(ran, Ok(()), "history: {history:?}");
}
