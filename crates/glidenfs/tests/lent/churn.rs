//! Several programs working across the folders of a lent one, with calls the
//! mount has to send to the server: the folder is not given back and asked for
//! again without end.
use super::{DIR, borrow, check, variable};
use rustix::{
    fs::{CWD, FileType, Mode, makedev, mknodat},
    io::Errno,
};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const PROGRAMS: usize = 4;
const FOLDERS: usize = 8;
const LONG: Duration = Duration::from_secs(20);
/// One give-back for each pause of five seconds, and room to spare.
const FEW: u64 = 8;

/// What the relay counted in the file `name` of `dir`.
fn noted(dir: &Path, name: &str) -> io::Result<u64> {
    match fs::metadata(dir.join(name)) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// What the mount has asked to borrow, was lent, and gave back for its own
/// calls.
fn counts(dir: &Path) -> io::Result<(u64, u64, u64)> {
    let asks = noted(dir, "asks")?;
    let said = fs::read_to_string(dir.join("said-q"))?;
    let lent = said
        .lines()
        .filter(|line| line.contains("lent: grant ") && !line.contains("of no folder"))
        .count();
    let given = said
        .lines()
        .filter_map(|line| line.split_once("giveback_total{cause=own_outside_call} "))
        .filter_map(|(_, total)| total.trim().parse().ok())
        .max();
    Ok((asks, lent as u64, given.unwrap_or(0)))
}

/// One program: a file made in one folder, renamed and linked into others, held
/// open across both, and removed; and a device asked for, which the volume
/// refuses and the log has no word for.
fn work(folders: &[PathBuf], own: usize) -> io::Result<()> {
    let began = Instant::now();
    let at = |i: usize| folders.get(i % folders.len()).cloned().unwrap_or_default();
    for i in 0.. {
        if began.elapsed() > LONG {
            break;
        }
        let name = format!("p{own}-{i}");
        let (made, moved) = (at(own + i).join(&name), at(own + i + 1).join(&name));
        let linked = at(own + i + 2).join(format!("{name}-link"));
        let held = File::create(&made)?;
        fs::rename(&made, &moved)?;
        fs::hard_link(&moved, &linked)?;
        // A third folder's name for it is one the log has no word for.
        let third = at(own + i + 3).join(format!("{name}-third"));
        fs::hard_link(&moved, &third)?;
        fs::metadata(&linked)?;
        fs::remove_file(&third)?;
        fs::remove_file(&moved)?;
        fs::remove_file(&linked)?;
        drop(held);
        let device = at(own + i + 3).join(format!("{name}-device"));
        let mode = Mode::from_raw_mode(0o600);
        let made = mknodat(CWD, &device, FileType::CharacterDevice, mode, makedev(1, 3));
        check(
            || format!("mknod of a device: {made:?}, not EPERM"),
            made == Err(Errno::PERM),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

pub(super) fn run() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let folder = dir.join("q").join("churn");
    fs::create_dir(&folder)?;
    let folders: Vec<PathBuf> = (0..FOLDERS).map(|i| folder.join(format!("d{i}"))).collect();
    folders.iter().try_for_each(fs::create_dir)?;
    borrow(&folder)?;
    let late = dir.join("late-asks");
    File::create(&late)?;
    let before = counts(&dir)?;
    let programs: Vec<_> = (0..PROGRAMS)
        .map(|own| {
            let folders = folders.clone();
            thread::spawn(move || work(&folders, own))
        })
        .collect();
    for program in programs {
        program
            .join()
            .map_err(|_| io::Error::other("a program panicked"))??;
    }
    let after = counts(&dir)?;
    fs::remove_file(&late)?;
    let overlapped = noted(&dir, "overlapped")?;
    let (asks, lent, given) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
    let refused = asks.saturating_sub(lent);
    println!("LENT churn: {asks} asks, {lent} lent, {refused} refused, {given} given back");
    check(|| format!("given back {given} times"), given <= FEW)?;
    // How many are refused is not bounded: the server refuses while another
    // request has its hands on the folder, which the programs' own always may.
    // A mount with one ask out at a time never has a second on the way.
    check(
        || format!("asked {overlapped} times with an ask unanswered"),
        overlapped == 0,
    )
}
