//! One program keeps a file open in a lent folder and writes and syncs more
//! than a grant has room for: what was spent is set aside again with each
//! sync, so the folder is never given back and every write is answered here.
use super::{borrow, check, counts, mounted_saying, rare, server, unmounted};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

/// Each write takes two blocks of a grant's room, and a grant has at most
/// 111,200: these take more than one grant is given.
const WRITES: u64 = 60_000;
const PAGE: u64 = 4096;
/// The writes go over one another within this many pages: little disk.
const PAGES: u64 = 256;

pub(super) fn run() -> io::Result<()> {
    let server = server::Server::lending("longwrite")?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let said = dir.join("said-w");
    let w = mounted_saying(&dir, "w", server.address(), Some(File::create(&said)?))?;
    let done = rare::run(&dir, "longwrite", server.id());
    unmounted(&dir, "w", w)?;
    let said = fs::read_to_string(said)?;
    check(
        || format!("the long writer's folder was given back for room: {said}"),
        !said.contains("cause=other_room"),
    )?;
    done?;
    fs::remove_dir_all(&dir)
}

pub(super) fn program(dir: &Path) -> io::Result<()> {
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    let folder = dir.join("w").join("long");
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    let file = File::create(folder.join("file"))?;
    let (_, plain) = counts::read(dir, "w")?;
    let logged = counts::logged(dir, "w")?;
    let page = [7_u8; PAGE as usize];
    for write in 0..WRITES {
        file.write_all_at(&page, (write % PAGES) * PAGE)?;
        if write % 500 == 499 {
            file.sync_data()?;
        }
    }
    file.sync_all()?;
    let here = counts::logged(dir, "w")? - logged;
    let there = counts::read(dir, "w")?.1 - plain;
    check(
        || format!("of {WRITES} writes {here} were logged here and {there} went to the server"),
        here >= WRITES && there == 0,
    )?;
    let length = fs::metadata(export.join("long").join("file"))?.len();
    check(
        || format!("the server has {length} bytes of the file"),
        length == PAGES * PAGE,
    )?;
    println!("LONGWRITE ran");
    Ok(())
}
