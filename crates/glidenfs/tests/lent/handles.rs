//! A file handle (`open_by_handle_at`) opens its file after the guest kernel
//! forgot it, lent or not, and never another one: not after the file is gone,
//! not through another mount and not after a new one.
use super::{DIR, PID, again, borrow, check, mounted, server::Server, unmounted};
use name_to_handle_at::{FileHandle, name_to_handle_at, open_by_handle_at};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
    thread,
    time::Duration,
};

/// Have the guest kernel drop what it knows of every name and file not held.
fn forgotten() -> io::Result<()> {
    rustix::fs::sync();
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    // FORGET has no answer to wait for.
    thread::sleep(Duration::from_secs(1));
    Ok(())
}

fn handle(folder: &Path, name: &str) -> io::Result<FileHandle> {
    let folder = File::open(folder)?;
    Ok(name_to_handle_at(&folder, Path::new(name), 0)?.0)
}

/// Open `handle` on the mount at `mount`: what it holds, or `None` for ESTALE.
fn opened(mount: &Path, handle: &FileHandle) -> io::Result<Option<String>> {
    let mount = File::open(mount)?;
    match open_by_handle_at(&mount, handle, libc::O_RDONLY) {
        Ok(file) => {
            let mut held = String::new();
            File::from(file).read_to_string(&mut held)?;
            Ok(Some(held))
        }
        Err(e) if e.raw_os_error() == Some(libc::ESTALE) => Ok(None),
        Err(e) => Err(e),
    }
}

fn expect(what: &str, mount: &Path, of: &FileHandle, held: Option<&str>) -> io::Result<()> {
    let got = opened(mount, of)?;
    check(
        || format!("{what}: opened {got:?}, not {held:?}"),
        got.as_deref() == held,
    )
}

/// In the mounts `h1` and `h2`: what needs a lent folder, as a program of its
/// own.
pub(crate) fn program(dir: &Path) -> io::Result<()> {
    let (first, second) = (dir.join("h1"), dir.join("h2"));
    let there = first.join("handles");
    fs::create_dir(&there)?;

    // Made in a lent folder: the client names these itself.
    borrow(&there)?;
    fs::create_dir(there.join("sub"))?;
    for name in ["made", "moved", "removed"] {
        fs::write(there.join("sub").join(name), name)?;
    }
    let sub = handle(&there, "sub")?;
    let made = handle(&there.join("sub"), "made")?;
    let moved = handle(&there.join("sub"), "moved")?;
    let removed = handle(&there.join("sub"), "removed")?;
    forgotten()?;
    let folder = File::from(open_by_handle_at(
        &File::open(&first)?,
        &sub,
        libc::O_RDONLY | libc::O_DIRECTORY,
    )?);
    drop(folder);
    forgotten()?;
    expect("forgotten, lent", &first, &made, Some("made"))?;
    fs::remove_file(there.join("sub/removed"))?;
    forgotten()?;
    expect("removed here", &first, &removed, None)?;
    println!("LENT handles, a lent folder");

    // The other mount takes the folder back and changes it.
    fs::write(second.join("handles/sub/made"), "rewritten")?;
    fs::rename(
        second.join("handles/sub/moved"),
        second.join("handles/sub/elsewhere"),
    )?;
    forgotten()?;
    expect("given back", &first, &made, Some("rewritten"))?;
    expect("renamed elsewhere", &first, &moved, Some("moved"))?;
    // Into another folder: the same file, found where it went.
    fs::rename(
        second.join("handles/sub/elsewhere"),
        second.join("handles/moved-out"),
    )?;
    forgotten()?;
    expect("moved to another folder", &first, &moved, Some("moved"))?;
    fs::remove_file(second.join("handles/moved-out"))?;
    forgotten()?;
    expect("removed elsewhere", &first, &moved, None)?;
    println!("LENT handles, given back and changed elsewhere");

    for name in ["x", "y"] {
        fs::write(there.join(name), name)?;
    }
    Ok(())
}

pub(crate) fn run(dir: &Path, server: &Server) -> io::Result<()> {
    let (first, second) = (dir.join("h1"), dir.join("h2"));
    let there = first.join("handles");
    let both = || {
        let one = mounted(dir, "h1", server.address())?;
        Ok::<_, io::Error>((one, mounted(dir, "h2", server.address())?))
    };
    let (one, two) = both()?;
    let mut phase = again("handles")?;
    phase.env(DIR, dir).env(PID, server.id().to_string());
    let status = phase.status()?;
    check(|| format!("the handles ended: {status}"), status.success())?;

    // Two new mounts, each shown another file first, so that both give it the
    // same node id.
    unmounted(dir, "h1", one)?;
    unmounted(dir, "h2", two)?;
    let (one, two) = both()?;
    let x = handle(&there, "x")?;
    fs::metadata(second.join("handles/y"))?;
    expect("its own mount", &first, &x, Some("x"))?;
    expect("another mount", &second, &x, None)?;
    unmounted(dir, "h1", one)?;
    let one = mounted(dir, "h1", server.address())?;
    fs::metadata(there.join("y"))?;
    expect("a new mount", &first, &x, None)?;
    println!("LENT handles, never another file");
    unmounted(dir, "h1", one)?;
    unmounted(dir, "h2", two)
}
