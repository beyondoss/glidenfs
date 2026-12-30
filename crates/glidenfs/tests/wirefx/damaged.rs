//! The files a server reads back at a start (ARCHITECTURE "Restart on ext4":
//! the key, the epoch counter, the client records, the saved state), damaged
//! at random: cut, bits turned, swapped, replaced or put back to an older
//! version. The start is refused with a reason, and undoing the damage starts
//! it; or it serves as it should: the holder of an open and a lock has them
//! again, and nobody else gets the file while it does. Never a panic, a hang,
//! a dead neighbour or a holder quietly forgotten.
use crate::{
    grace::{BOTH, DENY_NONE, lock_reclaim, open_claim_fh, reclaim, reclaim_complete},
    launched::{Folder, LO, Launched, signal},
    launcher::folders,
    ops::Out,
    restored::{commit, write_unstable},
    resume::{Holder, rejoin},
    server::{Turn, fresh_root},
    settings::settings,
    wire::{How, Res, fail, nfs},
};
use hegel::{TestCase, generators as gs};
use std::{
    path::Path,
    time::{Duration, Instant},
};

const KEY: usize = 0;
const EPOCH: usize = 1;
const CLIENTS: usize = 2;
const STATE: usize = 3;
const FILES: [&str; 4] = [
    ".glidenfs-key",
    ".glidenfs-epoch",
    ".glidenfs-clients",
    ".glidenfs-state",
];
/// What an emptied records file holds: a start reads it as no records.
const NONE: &[u8] = b"GNFSNONE";
const WRITE: u32 = 2;
const DENY_WRITE: u32 = 2;
const WRITE_LT: u32 = 2;

#[derive(Clone, Debug)]
enum Harm {
    Flip {
        at: usize,
        bit: u8,
    },
    Cut {
        to: usize,
    },
    Grow {
        tail: Vec<u8>,
    },
    Replace {
        with: Vec<u8>,
    },
    /// The bytes another of the files holds.
    Swap {
        from: usize,
    },
    /// The bytes it held one instance ago.
    Older,
    /// The marks a new volume and an emptied file have.
    Mark {
        new: bool,
    },
    Remove,
}

#[derive(Clone, Debug)]
struct Damage {
    file: usize,
    how: Harm,
}

#[hegel::composite]
fn damage(tc: &TestCase) -> Damage {
    let file = tc.draw(gs::integers::<usize>().max_value(FILES.len() - 1));
    let at = tc.draw(gs::integers::<usize>().max_value(400));
    let how = match tc.draw(gs::integers::<u8>().max_value(11)) {
        0..=3 => Harm::Flip {
            at,
            bit: tc.draw(gs::integers::<u8>().max_value(7)),
        },
        4 => Harm::Cut { to: at },
        5 => Harm::Grow {
            tail: tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(80)),
        },
        6 => Harm::Replace {
            with: tc.draw(gs::vecs(gs::integers::<u8>()).max_size(200)),
        },
        7 => Harm::Swap {
            from: tc.draw(gs::integers::<usize>().max_value(FILES.len() - 1)),
        },
        8 | 9 => Harm::Older,
        10 => Harm::Mark {
            new: tc.draw(gs::booleans()),
        },
        _ => Harm::Remove,
    };
    Damage { file, how }
}

/// Each file's bytes, `None` where there is none.
type Files = [Option<Vec<u8>>; 4];

fn read(root: &Path) -> Res<Files> {
    let mut files = Files::default();
    for (to, name) in files.iter_mut().zip(FILES) {
        *to = match std::fs::read(root.join(name)) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
    }
    Ok(files)
}

/// Write `files` over the ones there, each with the owner and mode it has.
fn write(root: &Path, files: &Files) -> Res<()> {
    use std::os::unix::fs::OpenOptionsExt;
    for (bytes, name) in files.iter().zip(FILES) {
        let path = root.join(name);
        let done = match bytes {
            Some(bytes) => std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, bytes)),
            None => match std::fs::remove_file(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        };
        done.map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

fn damaged(good: &Files, older: &Files, all: &[Damage]) -> Files {
    let mut files = good.clone();
    for Damage { file, how } in all {
        let (now, file) = (files.clone(), *file);
        let held = now.get(file).cloned().flatten();
        let new = match how {
            Harm::Flip { at, bit } => held.map(|mut b| {
                if let Some(at) = at.checked_rem(b.len()) {
                    b[at] ^= 1 << bit;
                }
                b
            }),
            Harm::Cut { to } => held.map(|mut b| {
                b.truncate(to.checked_rem(b.len()).unwrap_or(0));
                b
            }),
            Harm::Grow { tail } => held.map(|mut b| {
                b.extend_from_slice(tail);
                b
            }),
            Harm::Replace { with } => Some(with.clone()),
            Harm::Swap { from } => now.get(*from).cloned().flatten(),
            Harm::Older => older.get(file).cloned().flatten(),
            Harm::Mark { new } => Some(if *new {
                b"GNFSNEW1".to_vec()
            } else {
                NONE.to_vec()
            }),
            Harm::Remove => None,
        };
        if let Some(slot) = files.get_mut(file) {
            *slot = new;
        }
    }
    files
}

/// `ADD` the folder: `Ok` when it serves, the refusal otherwise.
fn add(server: &mut Launched, folder: &Folder, extra: &str) -> Res<Result<(), String>> {
    let end = Instant::now() + Duration::from_secs(10);
    let listen = format!("REFUSED ADD {LO} {} listen", folder.port);
    loop {
        server.add(folder, extra)?;
        let line = server.line()?;
        if line == format!("READY {LO} {}", folder.port) {
            return Ok(Ok(()));
        }
        // A killed server's process may hold the address a moment longer.
        if line != listen || Instant::now() >= end {
            if !line.starts_with(&format!("REFUSED ADD {LO} {} ", folder.port)) {
                return fail(format!("neither READY nor REFUSED: {line:?}"));
            }
            return Ok(Err(line));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn kill(server: &mut Launched) -> Res<()> {
    signal(server.child.id(), rustix::process::Signal::KILL)?;
    server.exit().map(drop)
}

/// What the holder has after the start.
#[derive(Debug, PartialEq)]
enum Has {
    /// Its open and its lock, on the client ID it had.
    Resumed,
    /// The same, reclaimed in a grace period.
    Reclaimed,
    Nothing(String),
}

fn come_back(holder: &mut Holder, folder: &Folder) -> Res<Has> {
    if rejoin(&mut holder.client, folder).is_ok() {
        let (open, lock) = (holder.open, holder.lock);
        let (open, lock) = (holder.write(open)?, holder.write(lock)?);
        if (open, lock) == (nfs::OK, nfs::OK) {
            return Ok(Has::Resumed);
        }
        return Ok(Has::Nothing(format!("resumed; WRITE {open} and {lock}")));
    }
    let mut client = folder.client(b"holder", true)?;
    let (status, open) = reclaim(&mut client, &holder.fh, (BOTH, DENY_WRITE), b"o")?;
    let Some(open) = open else {
        return Ok(Has::Nothing(format!("OPEN reclaim {status}")));
    };
    let span = (WRITE_LT, 0, 8);
    let lock = lock_reclaim(&mut client, &holder.fh, open, span, b"l")?;
    let Out::Granted(lock) = lock else {
        return Ok(Has::Nothing(format!("LOCK reclaim {lock:?}")));
    };
    let done = reclaim_complete(&mut client)?;
    if done != nfs::OK {
        return fail(format!("RECLAIM_COMPLETE {done}"));
    }
    (holder.client, holder.open, holder.lock) = (client, open, lock);
    Ok(Has::Reclaimed)
}

struct Run<'a> {
    name: &'a str,
    clean: bool,
    damage: &'a [Damage],
}

fn run(
    Run {
        name,
        clean,
        damage,
    }: Run<'_>,
    a: &Folder,
    b: &Folder,
) -> Res<()> {
    let folder = Folder {
        port: a.port,
        root: fresh_root(name, true)?,
    };
    let neighbour = Folder {
        port: b.port,
        root: fresh_root(&format!("{name}-neighbour"), true)?,
    };

    // One instance, in which the client takes its open and its lock.
    let mut server = Launched::with_flags(&["--recovery"], &[])?;
    add(&mut server, &folder, "")??;
    let mut holder = Holder::new(&folder)?;
    let first = commit(&mut holder.client, &holder.fh)?;
    kill(&mut server)?;
    let older = read(&folder.root)?;

    // The next, in which it reclaims them; it then stops or dies.
    let mut server = Launched::with_flags(&["--recovery"], &[])?;
    add(&mut server, &folder, "")??;
    if come_back(&mut holder, &folder)? != Has::Reclaimed {
        return fail("the undamaged restart lost the holder");
    }
    let second = commit(&mut holder.client, &holder.fh)?;
    let token = if clean {
        if server.stop(&folder)? != "clean" {
            return fail("not stopped clean");
        }
        let token = server.resume()?;
        kill(&mut server)?;
        token
    } else {
        kill(&mut server)?;
        String::new()
    };
    let good = read(&folder.root)?;
    let bad = damaged(&good, &older, damage);
    // Putting the whole volume back is not detectable (ARCHITECTURE "Starting
    // from an older copy").
    if bad[EPOCH] != good[EPOCH] && bad[EPOCH] == older[EPOCH] && bad[CLIENTS] == older[CLIENTS] {
        return Ok(());
    }
    write(&folder.root, &bad)?;

    let mut server = Launched::with_flags(&["--recovery"], &[])?;
    add(&mut server, &neighbour, "")??;
    let mut other = neighbour.client(b"neighbour", false)?;
    let file = other.open(BOTH, DENY_NONE, b"o", How::Create(b"n"))?;
    let verifier = write_unstable(&mut other, &file.fh, b"n")?;
    let served = add(&mut server, &folder, &token)?;

    let said = server.stderr();
    if said.contains("panicked") {
        return fail(format!("a panic: {said}"));
    }
    if commit(&mut other, &file.fh)? != verifier {
        return fail("the neighbour was restarted");
    }
    if let Err(refused) = served {
        // stderr is read on a thread of its own: the reason may come after
        // the answer on the socket.
        server
            .says(&format!("export {}: ", folder.port))
            .map_err(|e| format!("{refused}, and no reason said: {e}"))?;
        if bad == good {
            return fail(format!("undamaged, {refused}: {said}"));
        }
        // A refusal destroys nothing: with the files mended it starts.
        write(&folder.root, &good)?;
        if let Err(again) = add(&mut server, &folder, &token)? {
            return fail(format!(
                "mended after {refused}, then {again}: {}",
                server.stderr()
            ));
        }
        return Ok(());
    }

    let has = come_back(&mut holder, &folder)?;
    // Records that are gone authorize no reclaim, which is the safe
    // direction (`volume/epoch.rs`): the file is then free.
    let no_records = bad[CLIENTS].as_deref().is_none_or(|b| b == NONE);
    let resumable = clean && bad[STATE] == good[STATE] && bad[KEY] == good[KEY];
    match &has {
        Has::Resumed if !resumable => {
            return fail("resumed from a damaged or absent saved state");
        }
        Has::Reclaimed if resumable && bad == good => {
            return fail("undamaged and stopped clean, yet not resumed");
        }
        Has::Nothing(why) if !no_records => {
            return fail(format!(
                "it serves, and the holder lost its state: {why}; {said}"
            ));
        }
        _ => {}
    }
    let mut intruder = folder.client(b"intruder", true)?;
    reclaim_complete(&mut intruder)?;
    let (status, _) = open_claim_fh(&mut intruder, &holder.fh, (WRITE, DENY_NONE), b"i")?;
    if !matches!(has, Has::Nothing(_)) {
        if status == nfs::OK {
            return fail(format!(
                "{has:?}, and another client opened the file to write"
            ));
        }
        let now = commit(&mut holder.client, &holder.fh)?;
        if now == first || now == second {
            return fail("a write verifier of an earlier instance");
        }
    }
    Ok(())
}

#[hegel::test(settings())]
fn damaged_files_are_refused_or_serve_correctly(tc: TestCase) {
    let clean = tc.draw(gs::booleans());
    let damage = tc.draw(gs::vecs(damage()).max_size(3));
    let ran = (|| {
        let _turn = Turn::real_lease();
        let mut ports = folders("damaged-ports", 2)?.into_iter();
        let (Some(a), Some(b)) = (ports.next(), ports.next()) else {
            return fail("two folders");
        };
        let run_of = Run {
            name: "damaged",
            clean,
            damage: &damage,
        };
        run(run_of, &a, &b)
    })();
    assert_eq!(ran, Ok(()), "clean: {clean}, damage: {damage:?}");
}
