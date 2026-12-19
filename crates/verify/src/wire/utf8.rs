//! Independent byte-oriented probes for the pinned pynfs tag and RENAME vectors.
use super::*;

// environment.py::get_invalid_utf8strings at pynfs e315fb80532a0d304d5abc8b5cd2801c00a4fe4e, in source order.
// Keep U+FFFE (a noncharacter) and the trailing ASCII spaces intact.
const VECTORS: [&[u8]; 24] = [
    b"\xc0\xc1",
    b"\xe0\x8a",
    b"\xc0\xaf",
    b"\xfc\x80\x80\x80\x80\xaf",
    b"\xfc\x80\x80\x80\x80\x80",
    b"\xed\xa0\x80",
    b"\xed\xbf\xbf",
    b"\xef\xbf\xbe",
    b"\xe3\xc0\xc0",
    b"\xc0\x90",
    b"\x80",
    b"\xbf",
    b"\xfe",
    b"\xff",
    b"\xc0 ",
    b"\xdf ",
    b"\xe0 ",
    b"\xef ",
    b"\xf0 ",
    b"\xf7 ",
    b"\xf8 ",
    b"\xfb ",
    b"\xfc ",
    b"\xfd ",
];

const INVAL: u32 = 22;
const MINOR_VERS_MISMATCH: u32 = 10021;

#[derive(Clone, Copy)]
pub(crate) enum Profile {
    Linux,
    Candidate,
}

impl Profile {
    fn expected(self, tag: &[u8]) -> u32 {
        if matches!(self, Self::Candidate) && str::from_utf8(tag).is_err() {
            INVAL
        } else {
            0
        }
    }
}

#[derive(Debug)]
struct Observation {
    tag: Result<u32>,
    mismatch: Result<u32>,
    tagged_rename: Result<u32>,
    missing: Result<u32>,
    unchanged: Result<()>,
    forward: Result<u32>,
    moved: Result<()>,
    reverse: Result<u32>,
    restored: Result<()>,
}

impl Observation {
    fn matches_profile(&self, expected: u32) -> bool {
        self.tag == Ok(expected)
            && self.mismatch == Ok(MINOR_VERS_MISMATCH)
            && self.tagged_rename == Ok(expected)
            && self.missing == Ok(NOENT)
            && self.unchanged.is_ok()
            && self.forward == Ok(0)
            && self.moved.is_ok()
            && self.reverse == Ok(0)
            && self.restored.is_ok()
    }
}

// Preserve the existing AUTH_SYS envelope and operation bytes.
fn retag(req: &mut Request, tag: &[u8], minor: u32) -> Result<()> {
    let start = compound(0)?
        .0
        .len()
        .checked_sub(12)
        .ok_or("short COMPOUND")?;
    let mut header = Call::default();
    header.opaque(tag)?;
    header.words(&[minor]);
    req.args.0.splice(start..start + 8, header.0);
    Ok(())
}

fn tagged_reply(raw: &[u8], tag: &[u8], count: u32) -> Result<(u32, std::ops::Range<usize>)> {
    let mut reply = Xdr(raw);
    reply.expect("REPLY", 1)?;
    for field in ["MSG_ACCEPTED", "AUTH_NONE", "empty verifier", "RPC success"] {
        reply.expect(field, 0)?;
    }
    let status = reply.word()?;
    let start = raw.len() - reply.0.len();
    ensure(reply.opaque(1024)? == tag, "tag bytes changed")?;
    let range = start..raw.len() - reply.0.len();
    let completed = if status == 0 { count } else { 0 };
    reply.expect("returned operations", completed)?;
    if completed == 0 {
        reply.end()?;
    }
    Ok((status, range))
}

fn tag_echo(trace: &mut Trace<'_>, tag: &[u8], minor: u32) -> Result<u32> {
    let mut req = Request::new("tag", 0)?;
    retag(&mut req, tag, minor)?;
    let raw = trace.exchange(&mut req, false)?;
    Ok(tagged_reply(&raw, tag, 0)?.0)
}

fn tagged_rename(trace: &mut Trace<'_>, dir: &[u8], item: &[u8], tag: &[u8]) -> Result<u32> {
    let previous = trace.sequence;
    let mut req = trace.rename_request(dir, "item", "guard")?;
    retag(&mut req, tag, 1)?;
    let mut raw = trace.exchange(&mut req, false)?;
    let (status, range) = tagged_reply(&raw, tag, req.count)?;
    if status == 0 {
        // The shared SEQUENCE decoder expects an empty tag. Only strip
        // the verified echo in memory, leaving the wire capture intact.
        raw.splice(range, 0_u32.to_be_bytes());
        let body = trace.response(&raw, &req, 0, 4)?;
        trace.rename_result(body, None)?;
        lookup(trace, dir, b"guard", Some(item))?;
        lookup(trace, dir, b"item", None)?;
        ensure(
            rename(trace, dir, b"guard", b"item")? == 0,
            "restore failed",
        )?;
    } else {
        // A rejected tag cannot consume SEQUENCE. The next LOOKUP must
        // succeed with the same sequence ID and see the original file.
        trace.sequence = previous;
    }
    lookup(trace, dir, b"item", Some(item))?;
    lookup(trace, dir, b"guard", None)?;
    Ok(status)
}

fn rename(trace: &mut Trace<'_>, dir: &[u8], from: &[u8], to: &[u8]) -> Result<u32> {
    let mut req = trace.sequence("RENAME raw component", 4, true)?;
    req.args.putfh(dir)?;
    req.args.words(&[32, 29]);
    req.args.opaque(from)?;
    req.args.opaque(to)?;
    let raw = trace.exchange(&mut req, false)?;
    let status = Xdr(raw.get(20..).ok_or("missing status")?).word()?;
    let body = trace.response(&raw, &req, status, 4)?;
    if status == 0 {
        trace.rename_result(body, None)?;
    } else {
        let mut res = Xdr(body);
        res.op(22)?;
        res.op(32)?;
        res.expect("RENAME", 29)?;
        res.expect("RENAME status", status)?;
        res.end()?;
    }
    Ok(status)
}

fn lookup(trace: &mut Trace<'_>, dir: &[u8], name: &[u8], expected: Option<&[u8]>) -> Result<()> {
    let mut req = trace.sequence("LOOKUP raw component", 4, true)?;
    req.args.putfh(dir)?;
    req.args.words(&[15]);
    req.args.opaque(name)?;
    req.args.words(&[10]);
    req.miss = expected.is_none();
    let raw = trace.rpc(req)?;
    let mut res = Xdr(&raw);
    res.op(22)?;
    if let Some(handle) = expected {
        res.op(15)?;
        trace.handle(res, Some(handle))?;
        Ok(())
    } else {
        res.expect("LOOKUP", 15)?;
        res.expect("absent name", NOENT)?;
        res.end()
    }
}

// A fresh READDIR of the parent must contain exactly one name, byte for
// byte, even when no Unicode string could represent it.
fn listing(mut reply: Xdr<'_>, name: &[u8]) -> Result<()> {
    reply.op(22)?;
    reply.op(26)?;
    reply.quad()?;
    reply.expect("directory entry", 1)?;
    ensure(reply.quad()? > 2, "reserved directory cookie")?;
    ensure(reply.opaque(255)? == name, "changed directory entry")?;
    let words = reply.word()?;
    ensure(words <= 3, "unexpected attribute bitmap")?;
    for _ in 0..words {
        reply.expect("empty attribute bitmap", 0)?;
    }
    reply.expect("empty attribute list", 0)?;
    reply.expect("no additional entries", 0)?;
    reply.expect("directory complete", 1)?;
    reply.end()
}

#[test]
fn directory_listing_preserves_trailing_bytes_and_eof() -> Result<()> {
    let mut page = Call::default();
    page.words(&[22, 0, 26, 0, 0, 0, 1, 0, 3]);
    page.opaque(b"\xff ")?;
    page.words(&[0, 0, 0, 1]);
    listing(Xdr(&page.0), b"\xff ")?;
    assert!(listing(Xdr(&page.0), b"\xff").is_err());
    assert!(listing(Xdr(&page.0), "� ".as_bytes()).is_err());
    *page.0.last_mut().ok_or("missing EOF")? = 0;
    assert!(listing(Xdr(&page.0), b"\xff ").is_err());
    Ok(())
}

pub(crate) fn exercise(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    log: &mut impl Write,
    profile: Profile,
    mut observe: impl FnMut(&[u8]) -> Result<()>,
) -> Result<usize> {
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "utf8".into());
    let (client, _, dir) = trace.setup()?;
    let item = trace.resolve(Some(&dir), "item")?;
    let mut mismatches = 0;
    for (index, name) in VECTORS.into_iter().enumerate() {
        // Attempt every operation even if the preceding result differed.
        // Each successful move must preserve the original server-local handle.
        let result = Observation {
            tag: tag_echo(&mut trace, name, 1),
            mismatch: tag_echo(&mut trace, name, 99),
            tagged_rename: tagged_rename(&mut trace, &dir, &item, name),
            missing: rename(&mut trace, &dir, name, b"absent"),
            unchanged: lookup(&mut trace, &dir, b"absent", None)
                .and(lookup(&mut trace, &dir, b"item", Some(&item)))
                .and(lookup(&mut trace, &dir, name, None)),
            forward: rename(&mut trace, &dir, b"item", name),
            moved: lookup(&mut trace, &dir, name, Some(&item))
                .and(lookup(&mut trace, &dir, b"item", None)),
            reverse: rename(&mut trace, &dir, name, b"item"),
            restored: lookup(&mut trace, &dir, b"item", Some(&item))
                .and(lookup(&mut trace, &dir, name, None)),
        };
        let expected = profile.expected(name);
        let matches = result.matches_profile(expected);
        mismatches += usize::from(!matches);
        writeln!(
            log,
            "{index:02} {name:02x?} expected_tag={expected} matches={matches} {result:?}"
        )
        .map_err(|e| e.to_string())?;
    }
    // Move the seeded directory itself. Its parent is the volume root,
    // already visited during setup, with a separate change counter.
    let mut req = trace.sequence("LOOKUPP d000 GETFH", 4, true)?;
    req.args.putfh(&dir)?;
    req.args.words(&[16, 10]);
    let raw = trace.rpc(req)?;
    let mut parent = Xdr(&raw);
    parent.op(22)?;
    parent.op(16)?;
    parent.op(10)?;
    let root = parent.opaque(128)?;
    ensure(
        root != dir && trace.handles.contains(root),
        "unexpected LOOKUPP handle",
    )?;
    parent.end()?;
    trace.last_change = None;
    for name in VECTORS {
        for (from, to, expected, current) in [
            (name, b"absent".as_slice(), NOENT, b"d000".as_slice()),
            (b"d000", name, 0, name),
            (name, b"d000", 0, b"d000"),
        ] {
            ensure(
                rename(&mut trace, root, from, to)? == expected,
                "directory rename status",
            )?;
            observe(current)?;
            lookup(&mut trace, root, current, Some(&dir))?;
            lookup(&mut trace, root, from, None)?;
            let mut req = trace.sequence("READDIR raw directory", 3, true)?;
            req.args.putfh(root)?;
            req.args.words(&[26, 0, 0, 0, 0, 4096, 4096, 0]);
            listing(Xdr(&trace.rpc(req)?), current)?;
            writeln!(
                log,
                "directory {current:02x?} status={expected} handle+listing+inode=ok"
            )
            .map_err(|e| e.to_string())?;
        }
    }
    trace.destroy(client)?;
    trace.channel.finish()?;
    Ok(mismatches)
}

#[test]
fn tag_profiles_reject_status_and_namespace_mutations() {
    let malformed = b"\xc0\xc1";
    let valid = "\u{fffe}".as_bytes();
    assert_eq!(
        VECTORS
            .into_iter()
            .filter(|t| str::from_utf8(t).is_ok())
            .collect::<Vec<_>>(),
        [valid]
    );
    assert_eq!(Profile::Candidate.expected(valid), 0);
    assert_eq!(Profile::Linux.expected(malformed), 0);
    let expected = Profile::Candidate.expected(malformed);
    assert_eq!(expected, INVAL);
    let mut row = Observation {
        tag: Ok(INVAL),
        mismatch: Ok(MINOR_VERS_MISMATCH),
        tagged_rename: Ok(INVAL),
        missing: Ok(NOENT),
        unchanged: Ok(()),
        forward: Ok(0),
        moved: Ok(()),
        reverse: Ok(0),
        restored: Ok(()),
    };
    assert!(row.matches_profile(expected));
    assert!(!row.matches_profile(Profile::Candidate.expected(valid)));
    row.tag = Ok(0);
    assert!(!row.matches_profile(expected));
    row.tag = Ok(INVAL);
    row.mismatch = Ok(INVAL);
    assert!(!row.matches_profile(expected));
    row.mismatch = Ok(MINOR_VERS_MISMATCH);
    row.tagged_rename = Ok(0);
    assert!(!row.matches_profile(expected));
    row.tagged_rename = Ok(INVAL);
    row.moved = Err("changed handle".into());
    assert!(!row.matches_profile(expected));
}

#[test]
fn tag_errors_require_exact_echo_and_no_results() -> Result<()> {
    let tag = b"\xc0\xc1";
    for status in [INVAL, MINOR_VERS_MISMATCH] {
        let mut reply = Call::default();
        reply.words(&[1, 0, 0, 0, 0, status]);
        reply.opaque(tag)?;
        reply.words(&[0]);
        for count in [0, 4] {
            assert_eq!(tagged_reply(&reply.0, tag, count)?.0, status);
            assert!(tagged_reply(&reply.0, b"\xc0\xc0", count).is_err());
            assert!(tagged_reply(&reply.0, b"", count).is_err());
        }
        reply.0.truncate(reply.0.len() - 4);
        assert!(tagged_reply(&reply.0, tag, 4).is_err());
        for returned in [0, 1] {
            let mut extra = Call(reply.0.clone());
            extra.words(&[returned, 53, INVAL]);
            assert!(tagged_reply(&extra.0, tag, 4).is_err());
        }
    }
    Ok(())
}
