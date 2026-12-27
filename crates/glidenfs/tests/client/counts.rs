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

/// The APPLY answers and the plain changes of `mount` so far.
pub(crate) fn read(dir: &Path, mount: &str) -> io::Result<(u64, u64)> {
    let count = |name: &str| match fs::metadata(dir.join(format!("{name}-{mount}"))) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    };
    Ok((count("applied")?, count("plain")?))
}
