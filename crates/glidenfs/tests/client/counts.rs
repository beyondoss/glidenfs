//! What a mount's workers asked of the server, counted in files beside the
//! mounts: how a test knows that work was done in a lent folder.
use glidenfs_client::probe::Point;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

/// Count `point` of the worker of `mount`, if it is one that is counted.
pub(crate) fn note(dir: &Path, mount: &str, point: Point) {
    let name = match point {
        Point::Applied => "applied",
        Point::Plain => "plain",
        Point::Logged => "logged",
        _ => return,
    };
    let file = dir.join(format!("{name}-{mount}"));
    let noted = OpenOptions::new().append(true).create(true).open(file);
    if let Err(e) = noted.and_then(|mut file| file.write_all(b".")) {
        eprintln!("not counted: {e}");
    }
}

/// How many changes the workers of `mount` have logged.
#[allow(dead_code, reason = "the lent mount test reads it")]
pub(crate) fn logged(dir: &Path, mount: &str) -> io::Result<u64> {
    match fs::metadata(dir.join(format!("logged-{mount}"))) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// Count one reply of a worker of `mount`, and the `locks` its thread took
/// since its reply before: while the file `takes-on` is there.
#[allow(dead_code, reason = "the lent mount test writes it")]
pub(crate) fn took(dir: &Path, mount: &str, locks: u64) {
    if !dir.join("takes-on").exists() {
        return;
    }
    for (name, count) in [("takes", locks), ("replies", 1)] {
        let file = dir.join(format!("{name}-{mount}"));
        let noted = OpenOptions::new().append(true).create(true).open(file);
        let dots = vec![b'.'; usize::try_from(count).unwrap_or(0)];
        if let Err(e) = noted.and_then(|mut file| file.write_all(&dots)) {
            eprintln!("not counted: {e}");
        }
    }
}

/// The locks taken and the replies counted by [`took`] for `mount`.
#[allow(dead_code, reason = "the lent mount test reads it")]
pub(crate) fn takes(dir: &Path, mount: &str) -> io::Result<(u64, u64)> {
    let count = |name: &str| fs::metadata(dir.join(format!("{name}-{mount}"))).map(|m| m.len());
    Ok((count("takes")?, count("replies")?))
}

/// The APPLY answers and the plain changes of `mount` so far.
pub(crate) fn read(dir: &Path, mount: &str) -> io::Result<(u64, u64)> {
    let count = |name: &str| match fs::metadata(dir.join(format!("{name}-{mount}"))) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    };
    Ok((count("applied")?, count("plain")?))
}
