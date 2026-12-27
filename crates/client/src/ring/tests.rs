//! The log after a death at any point of a write, and reads of files with
//! unsent changes against the file they should make.
use super::*;
use glidenfs_wire::{
    codec::Bytes,
    owner::{Made, Object, SetAttr},
};

const OWNER: OwnerId = OwnerId(7);
const NODE: NodeId = NodeId(3);

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("gnfs-ring-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // A test's scratch: nothing depends on it going.
        drop(std::fs::remove_dir_all(&self.0));
    }
}

const FILE: Object<'static> = Object::Created { id: Made(1) };

fn stamp(position: u64, size_before: u64) -> Stamp {
    Stamp {
        position: Position(position),
        boot: Boot(1),
        mount: Mount(2),
        unique: position * 10,
        result: position * 100,
        node: NODE,
        size_before,
        ..Stamp::default()
    }
}

fn write(ring: &mut Ring, position: u64, offset: u64, data: &[u8], size: u64) -> io::Result<()> {
    let change = Change::Write {
        file: FILE,
        offset,
        data: Bytes(data),
    };
    ring.append(stamp(position, size), Time::default(), &change)
}

fn truncate(ring: &mut Ring, position: u64, size: u64, before: u64) -> io::Result<()> {
    let change = Change::Setattr {
        object: FILE,
        set: SetAttr {
            size: Some(size),
            ..SetAttr::default()
        },
    };
    ring.append(stamp(position, before), Time::default(), &change)
}

/// A worker dies part way into the last entry's write: at every 512 bytes of
/// it, what follows never arrived. The log is what was before, and goes on.
#[test]
fn a_torn_entry_ends_the_log() -> io::Result<()> {
    let folder = Folder::new("torn")?;
    let path = name(&folder.0, 1);
    let mut ring = Ring::open(&folder.0, OWNER)?;
    write(&mut ring, 1, 0, &[1; 5000], 0)?;
    write(&mut ring, 2, 0, &[2; 100], 5000)?;
    let start = ring.end;
    write(&mut ring, 3, 0, &[3; 9000], 5000)?;
    let whole = std::fs::read(&path)?;
    let entry = format::HEADER as u64 + 9000;
    drop(ring);
    for cut in (start..start + entry).step_by(512) {
        let mut torn = whole.clone();
        for byte in torn.iter_mut().skip(usize::try_from(cut).unwrap_or(0)) {
            *byte = 0;
        }
        std::fs::write(&path, &torn)?;
        let mut ring = Ring::open(&folder.0, OWNER)?;
        assert_eq!(ring.last(), Some(Position(2)), "cut at {cut}");
        assert_eq!(ring.answered(Boot(1), Mount(2), 30), None);
        write(&mut ring, 3, 0, &[4; 10], 5000)?;
        drop(ring);
        let ring = Ring::open(&folder.0, OWNER)?;
        assert_eq!(ring.last(), Some(Position(3)), "after cut at {cut}");
        assert_eq!(
            ring.answered(Boot(1), Mount(2), 30).map(|s| s.result),
            Some(300)
        );
    }
    Ok(())
}

/// Segments go as their last entry does, a gap ends the log, and another
/// owner's ring is refused.
#[test]
fn segments_leave_and_nothing_after_a_gap_counts() -> io::Result<()> {
    let folder = Folder::new("segments")?;
    let mut ring = Ring::open(&folder.0, OWNER)?;
    let data = vec![9; 1 << 20];
    for position in 1..=20 {
        write(&mut ring, position, 0, &data, 0)?;
    }
    assert_eq!(found(&folder.0)?, [1, 8, 15]);
    ring.release(Position(9))?;
    assert_eq!(found(&folder.0)?, [8, 15]);
    drop(ring);
    assert!(Ring::open(&folder.0, OwnerId(8)).is_err());
    // A guest that died may have kept a later segment and not all of an
    // earlier one.
    let file = OpenOptions::new().write(true).open(name(&folder.0, 8))?;
    file.write_all_at(&[0; format::PAGE], PAGE + 3 * 257 * PAGE)?;
    let mut ring = Ring::open(&folder.0, OWNER)?;
    assert_eq!(ring.last(), Some(Position(10)));
    assert_eq!(found(&folder.0)?, [8]);
    ring.release(Position(10))?;
    assert!(found(&folder.0)?.is_empty());
    Ok(())
}

/// Random writes and truncations over a small file, partly released: a read of
/// the ring over the server's copy is the file.
#[test]
fn a_read_is_the_file_the_changes_make() -> io::Result<()> {
    const LENGTH: usize = 256;
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let folder = Folder::new("reads")?;
    let mut ring = Ring::open(&folder.0, OWNER)?;
    // The file, and the server's copy of it, which has what was released.
    let mut file: Vec<u8> = vec![8; 100];
    let mut server = vec![file.clone()];
    let mut released = 0;
    for position in 1..=400_u64 {
        let size = file.len() as u64;
        if random(4) == 0 {
            let to = random(LENGTH as u64);
            truncate(&mut ring, position, to, size)?;
            file.resize(usize::try_from(to).unwrap_or(0), 0);
        } else {
            let at = usize::try_from(random(200)).unwrap_or(0);
            let data = vec![u8::try_from(position % 251).unwrap_or(0); 1 + at % 50];
            write(&mut ring, position, at as u64, &data, size)?;
            file.resize(file.len().max(at + data.len()), 0);
            for (to, from) in file.iter_mut().skip(at).zip(&data) {
                *to = *from;
            }
        }
        server.push(file.clone());
        if random(5) == 0 {
            released += random(position - released + 1);
            ring.release(Position(released))?;
        }
        let offset = random(100);
        let mut got = vec![0xee; LENGTH];
        // The server holds `released` and no more, so every entry kept is one.
        let plan = ring.read(NODE, offset, &mut got, None)?;
        let theirs = server.get(usize::try_from(released).unwrap_or(0));
        let theirs = theirs.ok_or(io::ErrorKind::NotFound)?;
        for run in plan.server {
            for at in run {
                let index = usize::try_from(at - offset).unwrap_or(0);
                let byte = theirs.get(usize::try_from(at).unwrap_or(0));
                if let Some(to) = got.get_mut(index) {
                    *to = byte.copied().unwrap_or(0);
                }
            }
        }
        let mut expected: Vec<u8> = file
            .iter()
            .skip(usize::try_from(offset).unwrap_or(0))
            .copied()
            .collect();
        expected.resize(LENGTH, 0);
        if released < position {
            assert_eq!(got, expected, "position {position}, released {released}");
        }
    }
    Ok(())
}

/// The id a loss sets aside is found by the next worker until it is said to
/// be given back, however many ids follow it.
#[test]
fn an_id_set_aside_outlives_its_worker() -> io::Result<()> {
    let folder = Folder::new("spent")?;
    let first = identity(&folder.0, OWNER)?;
    let mut ring = Ring::open(&folder.0, first)?;
    write(&mut ring, 1, 0, &[1; 100], 0)?;
    assert_eq!(ring.spent()?, None);
    let second = ring.set_aside()?;
    drop(ring);
    assert_eq!(identity(&folder.0, OwnerId(8))?, second);
    let mut ring = Ring::open(&folder.0, second)?;
    assert_eq!(ring.spent()?, Some(first));
    // Lost again before the first one's grants were back.
    let third = ring.set_aside()?;
    assert_eq!(ring.spent()?, Some(first));
    ring.returned(third)?;
    assert_eq!(ring.spent()?, Some(first));
    ring.returned(first)?;
    assert_eq!(ring.spent()?, None);
    assert_eq!(identity(&folder.0, OwnerId(8))?, third);
    Ok(())
}

/// Two workers of one log, with a power cut that left `lost` empty between
/// them, the guest booting again: the second is the same owner, finds what was
/// logged, and numbers its boot past the first's.
#[test]
fn an_emptied_name_does_not_orphan_the_log() -> io::Result<()> {
    for lost in ["owner", "boot"] {
        let folder = Folder::new(&format!("emptied-{lost}"))?;
        let id = folder.0.join("boot-id");
        std::fs::write(&id, "one")?;
        identity(&folder.0, OWNER)?;
        let first = Booted::of(&folder.0, &id, Mount(1), None)?;
        let mut ring = Ring::open(&folder.0, OWNER)?;
        write(&mut ring, 1, 0, &[1; 100], 0)?;
        drop(ring);
        std::fs::write(folder.0.join(lost), [])?;
        std::fs::write(&id, "two")?;
        // What a new mount would take for itself.
        let owner = identity(&folder.0, OwnerId(8))?;
        assert_eq!(owner, OWNER, "with {lost} empty");
        let ring = Ring::open(&folder.0, owner)?;
        assert_eq!(ring.last(), Some(Position(1)), "with {lost} empty");
        let second = Booted::of(&folder.0, &id, Mount(2), ring.latest_boot())?;
        assert!(second.number > first.number, "with {lost} empty");
    }
    Ok(())
}

/// A write leaves the log from what the index keeps, also in an index rebuilt
/// from the segments; any other change is read back.
#[test]
fn a_write_leaves_from_the_index() -> io::Result<()> {
    let folder = Folder::new("leaving")?;
    let time = Time {
        seconds: 5,
        nanos: 6,
    };
    let change = Change::Write {
        file: FILE,
        offset: 100,
        data: Bytes(b"abc"),
    };
    let mut ring = Ring::open(&folder.0, OWNER)?;
    ring.append(stamp(1, 0), time, &change)?;
    truncate(&mut ring, 2, 1, 103)?;
    for ring in [ring, Ring::open(&folder.0, OWNER)?] {
        let left = ring.leaving(Position(1))?;
        assert!(
            matches!(left, Some(Leaving::Write { time: t, offset: 100, end: 103, .. }) if t == time),
            "the write"
        );
        assert!(matches!(ring.leaving(Position(2))?, Some(Leaving::Read(_))));
    }
    Ok(())
}

/// A boot number is not kept while the disk refuses it, and the log says so.
#[test]
fn a_boot_number_that_the_disk_refuses_is_not_taken_for_kept() -> io::Result<()> {
    let folder = Folder::new("unrecorded")?;
    let id = folder.0.join("boot-id");
    std::fs::write(&id, "one")?;
    let booted = Booted::of(&folder.0, &id, Mount(1), None)?;
    let mut ring = Ring::open(&folder.0, OWNER)?;
    ring.booted(booted);
    // Every write to it answers ENOSPC.
    let record = folder.0.join("boot");
    std::fs::remove_file(&record)?;
    std::os::unix::fs::symlink("/dev/full", &record)?;
    assert!(ring.keep_names().is_err_and(|e| no_room(&e)));
    assert!(!ring.room()?);
    std::fs::remove_file(&record)?;
    ring.keep_names()?;
    let next = Booted::of(&folder.0, &id, Mount(2), None)?;
    assert!(next.number > booted.number);
    Ok(())
}
