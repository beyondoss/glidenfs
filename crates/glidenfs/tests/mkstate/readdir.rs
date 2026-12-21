//! READDIR paging (RFC 8881 §18.23).
use crate::{
    util::{NF4FIFO, create, mkdir},
    wire::{Client, Dec, Enc, Res, nfs},
};

/// One READDIR page: the cookie verifier, the (cookie, name) pairs, and eof.
struct Page {
    verifier: [u8; 8],
    entries: Vec<(u64, Vec<u8>)>,
    eof: bool,
}

/// READDIR of `dir` from `cookie`, asking for no attributes.
fn page(
    c: &mut Client,
    dir: &[u8],
    cookie: u64,
    verifier: [u8; 8],
    max: u32,
) -> Res<Result<Page, u32>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(dir)
        .word(nfs::READDIR)
        .quad(cookie)
        .fixed(&verifier)
        .words(&[max, max, 0]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::READDIR)?;
    if status != nfs::OK {
        return Ok(Err(status));
    }
    let verifier = d.fixed::<8>()?;
    let mut entries = Vec::new();
    while d.boolean()? {
        let cookie = d.quad()?;
        let name = d.opaque(255)?.to_vec();
        d.bitmap()?;
        d.opaque(1 << 16)?;
        entries.push((cookie, name));
    }
    Ok(Ok(Page {
        verifier,
        entries,
        eof: d.boolean()?,
    }))
}

/// A directory of `n` entries named "a", "b", ... in a fresh subdirectory.
fn filled(c: &mut Client, n: u8) -> Res<Vec<u8>> {
    let dir = mkdir(c, b"list")?;
    for i in 0..n {
        let (status, _) = create(c, &dir, NF4FIFO, &[b'a' + i], 0o600)?;
        assert_eq!(status, nfs::OK);
    }
    Ok(dir)
}

fn sorted(mut names: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    names.sort();
    names
}

// RFC 8881 §18.23.3: "The maxcount field of the request represents the maximum
// total size of all of the data being returned within the READDIR4resok
// structure and includes the XDR overhead." Following the cookie of the last
// entry and the verifier of the reply continues the listing, so the pages
// together hold each entry once and eof is TRUE on the last. "For READDIR
// results, cookie values of zero, one, and two SHOULD NOT be returned." The
// RFC lets the server "return less data"; this server fills each page to
// maxcount (design: `volume/attrs.rs` `list`), so a page is as full as the
// limit allows.
#[test]
fn r1_a_directory_is_listed_exactly_once_across_pages() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = filled(&mut c, 5)?;
    // 8 bytes of verifier and a trailing no-more-entries and eof: 16; an entry
    // with an empty attribute bitmap and name of one byte is 4+8+4+4+4+4 = 28.
    let max = 16 + 2 * 28;
    let mut seen = Vec::new();
    let (mut cookie, mut verifier) = (0, [0; 8]);
    let mut pages = 0;
    loop {
        let Ok(p) = page(&mut c, &dir, cookie, verifier, max)? else {
            return Err("READDIR refused a page".into());
        };
        pages += 1;
        assert!(
            p.entries.len() <= 2,
            "page {pages} holds {} entries",
            p.entries.len()
        );
        assert!(
            p.entries.iter().all(|(k, _)| *k > 2),
            "cookies below 3 are reserved: {:?}",
            p.entries
        );
        if p.eof {
            seen.extend(p.entries.into_iter().map(|(_, n)| n));
            break;
        }
        assert_eq!(p.entries.len(), 2, "a page that is not the last is full");
        let (last, _) = p.entries[1];
        (cookie, verifier) = (last, p.verifier);
        seen.extend(p.entries.into_iter().map(|(_, n)| n));
    }
    assert_eq!(pages, 3, "five entries, two to a page");
    assert_eq!(
        sorted(seen),
        (b'a'..=b'e').map(|b| vec![b]).collect::<Vec<_>>()
    );
    Ok(())
}

// RFC 8881 §18.23.3: the READDIR4resok total "includes the XDR overhead" and
// "if the server is unable to return a single directory entry within the
// maxcount limit, the error NFS4ERR_TOOSMALL MUST be returned". A reply of
// exactly maxcount bytes is within the limit. Four entries of 28 bytes (cookie,
// one-byte name, empty attribute set) and 16 bytes of verifier and
// terminators make 128: that holds all four with eof, 127 holds three without
// eof, and 43 is room for the 16 bytes of framing and not one 28-byte entry.
#[test]
fn r2_maxcount_is_inclusive_and_too_small_is_toosmall() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = filled(&mut c, 4)?;
    let Ok(all) = page(&mut c, &dir, 0, [0; 8], 128)? else {
        return Err("128 bytes holds four entries".into());
    };
    assert_eq!((all.entries.len(), all.eof), (4, true));
    let Ok(some) = page(&mut c, &dir, 0, [0; 8], 127)? else {
        return Err("127 bytes holds three entries".into());
    };
    assert_eq!((some.entries.len(), some.eof), (3, false));
    let toosmall = page(&mut c, &dir, 0, [0; 8], 16 + 27)?;
    assert_eq!(toosmall.err(), Some(10005), "NFS4ERR_TOOSMALL");
    Ok(())
}
